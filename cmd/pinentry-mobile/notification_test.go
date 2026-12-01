package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type receivedNotification struct {
	click string
	title string
	token string
	body  string
}

func TestDaemonSendsSafeNotificationToLocalEndpoint(t *testing.T) {
	received := make(chan receivedNotification, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- receivedNotification{
			click: r.Header.Get("Click"), title: r.Header.Get("Title"),
			token: r.Header.Get("Authorization"), body: string(body),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer endpoint.Close()
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	configPath := filepath.Join(t.TempDir(), "config.toml")
	devices := filepath.Join(t.TempDir(), "devices.json")
	contents := fmt.Sprintf(`[server]
listen = "127.0.0.1:0"
socket_path = %q
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
[security]
request_timeout_sec = 2
[routing]
mode = "mobile"
[notifier]
provider = "ntfy"
[notifier.ntfy]
server = %q
topic = "local-test-topic"
token = "local-token"
`, socket, devices, endpoint.URL)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, []string{"--config", configPath}, io.Discard) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon shutdown: %v", err)
		}
	}()
	client := ipc.NewClient(socket)
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := client.Health(context.Background()); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("daemon did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	created, err := client.CreateSession(context.Background(), ipc.CreateRequest{Type: "gpg", Mode: "pin", VerifiedInfo: ipc.VerifiedInfo{Description: "must-not-leak"}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case notification := <-received:
		if notification.click != "https://pin.example.com/r/"+created.ID || notification.title != "Pinentry Approval Required" || notification.token != "Bearer local-token" {
			t.Fatalf("notification = %+v", notification)
		}
		if notification.body != "Pinentry approval is waiting. Open the link on your phone." {
			t.Fatalf("notification body = %q", notification.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("notification was not received")
	}
}

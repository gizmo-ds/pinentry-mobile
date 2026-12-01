package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestNotificationFailureLogExcludesSensitiveData(t *testing.T) {
	called := make(chan struct{}, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer endpoint.Close()
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	configPath := filepath.Join(t.TempDir(), "config.toml")
	contents := fmt.Sprintf(`[server]
listen = "127.0.0.1:0"
socket_path = %q
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
[routing]
mode = "mobile"
[notifier]
provider = "ntfy"
[notifier.ntfy]
server = %q
topic = "audit-topic"
token = "local-secret-token"
`, socket, filepath.Join(t.TempDir(), "devices.json"), endpoint.URL)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var logs lockedBuffer
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, []string{"--config", configPath}, &logs) }()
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
	_, err := client.CreateSession(context.Background(), ipc.CreateRequest{
		Type: "gpg", Mode: "pin", VaultKeyID: "vault-secret",
		VerifiedInfo: ipc.VerifiedInfo{Description: "pin-should-not-leak"},
	})
	if err != nil {
		t.Fatal(err)
	}
	<-called
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	output := logs.String()
	if !strings.Contains(output, "notification failed") {
		t.Fatalf("missing notification error: %q", output)
	}
	for _, secret := range []string{"pin-should-not-leak", "vault-secret", "local-secret-token", "super-secret-kprf"} {
		if strings.Contains(output, secret) {
			t.Fatalf("log contains sensitive marker %q: %q", secret, output)
		}
	}
}

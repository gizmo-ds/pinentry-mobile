package ntfy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
)

func TestSendUsesLocalEndpointAndSafePayload(t *testing.T) {
	var received bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		if r.Method != http.MethodPost || r.URL.Path != "/test-topic" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Title") != "Pinentry Approval Required" || r.Header.Get("Priority") != "high" || r.Header.Get("Tags") != "lock" {
			t.Errorf("notification headers = %+v", r.Header)
		}
		if r.Header.Get("Click") != "https://pin.example.com/r/request-a" {
			t.Errorf("Click = %q", r.Header.Get("Click"))
		}
		if r.Header.Get("Authorization") != "Bearer local-test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "Pinentry approval is waiting. Open the link on your phone." || strings.Contains(string(body), "secret-context") {
			t.Errorf("body = %q", body)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := New(Config{Server: server.URL, Topic: "test-topic", Token: "local-test-token"})
	if client.Name() != "ntfy" {
		t.Fatalf("name = %q", client.Name())
	}
	event := notifier.Event{RequestID: "request-a", ApproveURL: "https://pin.example.com/r/request-a", ExpiresIn: 90}
	if err := client.Send(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if !received {
		t.Fatal("local notification endpoint was not called")
	}
}

func TestSendBasicAuthAndHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "user" || password != "password" {
			t.Errorf("Basic Auth = %q, %q, %v", username, password, ok)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	client := New(Config{Server: server.URL, Topic: "test-topic", Username: "user", Password: "password"})
	event := notifier.Event{ApproveURL: "https://pin.example.com/r/request-a"}
	if err := client.Send(context.Background(), event); err == nil {
		t.Fatal("expected HTTP error to be returned")
	}
}

func TestTransportErrorDoesNotLeakTopicOrToken(t *testing.T) {
	client := New(Config{Server: "http://127.0.0.1:1", Topic: "secret-topic-value", Token: "secret-token-value"})
	err := client.Send(context.Background(), notifier.Event{ApproveURL: "https://pin.example.com/r/request-a"})
	if err == nil {
		t.Fatal("expected unreachable endpoint to fail")
	}
	for _, secret := range []string{"secret-topic-value", "secret-token-value", "127.0.0.1"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error = %v, want connection refused category", err)
	}
}

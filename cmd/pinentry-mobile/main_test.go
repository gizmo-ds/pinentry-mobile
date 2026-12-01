package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

func TestExecuteUsageAndInformationPrompt(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := execute(context.Background(), "pinentry-mobile", []string{"--help"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("help exit code = %d", code)
	}
	if !strings.Contains(stderr.String(), "usage:") {
		t.Fatalf("usage output = %q", stderr.String())
	}
	stderr.Reset()
	if code := execute(context.Background(), "pinentry-mobile", []string{"unknown"}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown command exit code = %d", code)
	}
	t.Setenv("SSH_ASKPASS_PROMPT", "none")
	stderr.Reset()
	if code := execute(context.Background(), "askpass-mobile", []string{"--config", "/does/not/exist"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("information prompt exit code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "ignoring informational SSH askpass prompt") {
		t.Fatalf("information prompt was not logged: %q", stderr.String())
	}
}

func TestDaemonAndPinentryOverUDS(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	path := filepath.Join(t.TempDir(), "daemon.toml")
	clientPath := filepath.Join(t.TempDir(), "client.toml")
	devices := filepath.Join(t.TempDir(), "devices.json")
	contents := fmt.Sprintf("[server]\nlisten = \"127.0.0.1:0\"\nsocket_path = %q\nrp_id = \"example.com\"\nrp_origins = [\"https://pin.example.com\"]\npublic_base_url = \"https://pin.example.com\"\n[storage]\ndevices_file = %q\n[security]\nrequest_timeout_sec = 1\n", socket, devices)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientPath, []byte(fmt.Sprintf("[ipc]\nsocket_path = %q\n[routing]\nmode = \"mobile\"\n", socket)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var daemonOutput bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, []string{"--config", path}, &daemonOutput) }()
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
		health, err := client.Health(context.Background())
		if err == nil {
			if !health.Running || health.Version != version || health.PublicBaseURL != "https://pin.example.com" {
				t.Fatalf("health = %+v", health)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	var stdout, stderr bytes.Buffer
	input := strings.NewReader("GETPIN\nBYE\n")
	if err := runPinentry(context.Background(), []string{"--config", clientPath, "--display", ":0"}, input, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	want := "OK Pleased to meet you\nERR 83886179 Operation cancelled\nOK closing connection\n"
	if stdout.String() != want {
		t.Fatalf("pinentry output = %q, want %q", stdout.String(), want)
	}
}

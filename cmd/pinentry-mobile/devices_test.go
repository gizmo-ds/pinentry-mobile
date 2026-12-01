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
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

func TestPairCommandPrintsQRCode(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	openedName := ""
	server, err := ipc.Listen(socket, "", "test", "mobile", ipc.NewManager(time.Second), ipc.WithPairOpener(func(name string) (ipc.PairTicket, error) {
		openedName = name
		return ipc.PairTicket{
			PairID: "pair-a", URL: "https://pin.example.com/pair?id=pair-a#fragment-key",
			ExpiresAt: time.Now().Add(2 * time.Minute),
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"pair", "--name", "Pixel 8", "--config", configPath, "--socket", socket}
	if code := execute(context.Background(), "pinentry-mobile", args, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("pair exit = %d, stderr = %q", code, stderr.String())
	}
	if openedName != "Pixel 8" || !strings.Contains(stdout.String(), "Pairing URL: https://pin.example.com/pair?id=pair-a#fragment-key") {
		t.Fatalf("name = %q, output = %q", openedName, stdout.String())
	}
	if len(stdout.String()) < 1000 {
		t.Fatal("terminal QR code was not rendered")
	}
}

func TestDevicesListAndRevoke(t *testing.T) {
	devicesPath := filepath.Join(t.TempDir(), "devices.json")
	devices := store.New(devicesPath)
	device := store.Device{
		DeviceID: "device-a", Name: "Pixel 8", CredentialID: []byte("credential"),
		PublicKey: []byte("public"), PRFSalt: bytes.Repeat([]byte{1}, 32), KPRF: bytes.Repeat([]byte{2}, 32),
		CreatedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
	}
	if err := devices.Add(device); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "config.toml")
	contents := fmt.Sprintf("[storage]\ndevices_file = %q\n", devicesPath)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := execute(context.Background(), "pinentry-mobile", []string{"devices", "list", "--config", configPath}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("devices list exit = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "device-a\tPixel 8\t2026-12-01T12:00:00Z") || strings.Contains(stdout.String(), string(device.KPRF)) {
		t.Fatalf("devices list output = %q", stdout.String())
	}
	stdout.Reset()
	args := []string{"devices", "revoke", "device-a", "--config", configPath}
	if code := execute(context.Background(), "pinentry-mobile", args, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("devices revoke exit = %d, stderr = %q", code, stderr.String())
	}
	if stdout.String() != "revoked device-a\n" {
		t.Fatalf("revoke output = %q", stdout.String())
	}
	list, err := devices.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("devices after revoke = %+v, %v", list, err)
	}
}

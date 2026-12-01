package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/skip2/go-qrcode"
)

func TestPairCommandPrintsQRCode(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	openedName := ""
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithPairOpener(func(name string) (ipc.PairTicket, error) {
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
	configPath := filepath.Join(t.TempDir(), "daemon.toml")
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

func TestDevicesListAndRevokeOverAdminIPC(t *testing.T) {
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
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDeviceManager(func() ([]ipc.DeviceSummary, error) {
		list, err := devices.List()
		var summaries []ipc.DeviceSummary
		for _, d := range list {
			summaries = append(summaries, ipc.DeviceSummary{DeviceID: d.DeviceID, Name: d.Name, CreatedAt: d.CreatedAt})
		}
		return summaries, err
	}, devices.Revoke))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "daemon.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := execute(context.Background(), "pinentry-mobile", []string{"devices", "list", "--config", configPath, "--socket", socket}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("devices list exit = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "device-a\tPixel 8\t2026-12-01T12:00:00Z") || strings.Contains(stdout.String(), string(device.KPRF)) {
		t.Fatalf("devices list output = %q", stdout.String())
	}
	stdout.Reset()
	args := []string{"devices", "revoke", "device-a", "--config", configPath, "--socket", socket}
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
	stderr.Reset()
	if code := execute(context.Background(), "pinentry-mobile", args, nil, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("second revoke code=%d stderr=%q", code, stderr.String())
	}
}

func TestDailyUserGetsForbiddenOnAdminCommands(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	uid := uint32(os.Getuid())
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDaemonUID(uid+1), ipc.WithAllowedClientUIDs([]uint32{uid}),
		ipc.WithDeviceManager(func() ([]ipc.DeviceSummary, error) { return nil, nil }, func(string) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "daemon.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := execute(context.Background(), "pinentry-mobile", []string{"devices", "list", "--config", configPath, "--socket", socket}, nil, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "sudo -u pinentry-mobile") {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestQRInlineImageDetectionAndRendering(t *testing.T) {
	if got := detectImageProtocol(&bytes.Buffer{}, func(string) string { return "xterm-kitty" }); got != imageNone {
		t.Fatalf("non-TTY buffer got protocol %v, want imageNone", got)
	}

	envCases := []struct {
		name string
		env  map[string]string
		want imageProtocol
	}{
		{"kitty term", map[string]string{"TERM": "xterm-kitty"}, imageKitty},
		{"ghostty term", map[string]string{"TERM": "xterm-ghostty"}, imageKitty},
		{"kitty window", map[string]string{"KITTY_WINDOW_ID": "1"}, imageKitty},
		{"wezterm program", map[string]string{"TERM_PROGRAM": "WezTerm"}, imageKitty},
		{"konsole", map[string]string{"KONSOLE_VERSION": "240800"}, imageKitty},
		{"iterm2", map[string]string{"TERM_PROGRAM": "iTerm.app"}, imageITerm2},
		{"tmux suppressed", map[string]string{"TERM": "xterm-kitty", "TMUX": "/tmp/tmux-1000/default,1,0"}, imageNone},
		{"screen suppressed", map[string]string{"KITTY_WINDOW_ID": "1", "STY": "1234.pts-0"}, imageNone},
		{"plain xterm", map[string]string{"TERM": "xterm-256color"}, imageNone},
	}
	for _, tc := range envCases {
		got := detectImageProtocolFromEnv(func(k string) string { return tc.env[k] })
		if got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	qr, err := qrcode.New("https://pin.example.com/pair?id=pair-a#fragment-key", qrcode.Medium)
	if err != nil {
		t.Fatal(err)
	}

	var kittyOut bytes.Buffer
	if err := renderQR(&kittyOut, qr, imageKitty); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kittyOut.String(), "\x1b_Ga=T,f=100,q=2") || !strings.HasSuffix(kittyOut.String(), "\x1b\\\n") {
		t.Fatalf("unexpected kitty output: %q", kittyOut.String()[:min(60, kittyOut.Len())])
	}
	// Reassemble base64 chunks from Kitty escape sequences and verify PNG header.
	var b64Joined strings.Builder
	for _, seg := range strings.Split(strings.TrimSuffix(kittyOut.String(), "\n"), "\x1b\\") {
		if seg == "" {
			continue
		}
		_, payload, ok := strings.Cut(seg, ";")
		if !ok {
			t.Fatalf("missing ';' in kitty chunk %q", seg)
		}
		b64Joined.WriteString(payload)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64Joined.String())
	if err != nil || !bytes.HasPrefix(decoded, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("decoded kitty PNG invalid: err=%v len=%d", err, len(decoded))
	}

	// Verify chunking when base64 payload exceeds 4096 bytes.
	largePayload := bytes.Repeat([]byte{0x5a}, 4000)
	var chunked bytes.Buffer
	if err := writeKittyImage(&chunked, largePayload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(chunked.String(), ",m=1;") || !strings.Contains(chunked.String(), "\x1b_Gm=0;") {
		t.Fatalf("expected multi-chunk kitty output, got %q", chunked.String()[:min(80, chunked.Len())])
	}
	var reassembled strings.Builder
	for _, seg := range strings.Split(strings.TrimSuffix(chunked.String(), "\n"), "\x1b\\") {
		if seg == "" {
			continue
		}
		_, payload, _ := strings.Cut(seg, ";")
		reassembled.WriteString(payload)
	}
	gotLarge, err := base64.StdEncoding.DecodeString(reassembled.String())
	if err != nil || !bytes.Equal(gotLarge, largePayload) {
		t.Fatalf("chunked reassembly mismatch: err=%v len=%d", err, len(gotLarge))
	}

	var itermOut bytes.Buffer
	if err := renderQR(&itermOut, qr, imageITerm2); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(itermOut.String(), "\x1b]1337;File=inline=1;size=") || !strings.HasSuffix(itermOut.String(), "\x07\n") {
		t.Fatalf("unexpected iterm2 output: %q", itermOut.String()[:min(60, itermOut.Len())])
	}
	_, rest, _ := strings.Cut(strings.TrimSuffix(itermOut.String(), "\x07\n"), ":")
	decodedITerm, err := base64.StdEncoding.DecodeString(rest)
	if err != nil || !bytes.HasPrefix(decodedITerm, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("decoded iterm2 PNG invalid: err=%v len=%d", err, len(decodedITerm))
	}
}

package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

func writeTOML(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigAndDaemonChecks(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "daemon.sock")
	devicesPath := filepath.Join(dir, "devices.json")
	devices := store.New(devicesPath)
	if err := devices.Add(store.Device{
		DeviceID: "device-a", Name: "Test Phone", CredentialID: []byte("credential"), PublicKey: []byte("public"),
		PRFSalt: bytes.Repeat([]byte{1}, 32), KPRF: bytes.Repeat([]byte{2}, 32),
		CreatedAt: time.Now().UTC(), PRFEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDeviceCount(func() int { return 1 }))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	daemonPath := filepath.Join(dir, "daemon.toml")
	writeTOML(t, daemonPath, fmt.Sprintf(`[server]
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
`, devicesPath))
	clientPath := filepath.Join(dir, "client.toml")
	writeTOML(t, clientPath, fmt.Sprintf("[ipc]\nsocket_path = %q\n", socket))
	r := runner{opts: Options{ClientConfigPath: clientPath, DaemonConfigPath: daemonPath}, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
	r.checkConfig(context.Background())
	r.checkDaemon(context.Background())
	report := r.report
	if report.Failed() || len(report.Checks) != 2 || report.Checks[0].Status != Pass || report.Checks[1].Status != Pass {
		t.Fatalf("report = %+v", report)
	}
	var output bytes.Buffer
	report.Print(&output)
	if !bytes.Contains(output.Bytes(), []byte("[PASS] Config & Privilege Separation")) || !bytes.Contains(output.Bytes(), []byte("1 valid PRF device(s)")) {
		t.Fatalf("output = %s", output.String())
	}
}

func TestLooseDaemonConfigPermissionFails(t *testing.T) {
	dir := t.TempDir()
	daemonPath := filepath.Join(dir, "daemon.toml")
	writeTOML(t, daemonPath, "[server]\nrp_id = \"example.com\"\n")
	if err := os.Chmod(daemonPath, 0o644); err != nil {
		t.Fatal(err)
	}
	clientPath := filepath.Join(dir, "client.toml")
	writeTOML(t, clientPath, "")
	r := runner{opts: Options{ClientConfigPath: clientPath, DaemonConfigPath: daemonPath}, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
	r.checkConfig(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Fail || !strings.Contains(r.report.Checks[0].Detail, "0600") {
		t.Fatalf("report = %+v", r.report.Checks)
	}
}

// A daily user under UID separation cannot read daemon.toml; doctor must rely on /ipc/health.
func TestIsolatedUserDoctorUsesHealth(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	configDir := filepath.Join(dir, "pinentry-mobile")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	daemonPath := filepath.Join(configDir, "daemon.toml")
	writeTOML(t, daemonPath, "[server]\nrp_id = \"example.com\"\n")
	if err := os.Chmod(daemonPath, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(daemonPath, 0o600) })
	socket := filepath.Join(dir, "daemon.sock")
	writeTOML(t, filepath.Join(configDir, "client.toml"), fmt.Sprintf("[ipc]\nsocket_path = %q\n", socket))
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDeviceCount(func() int { return 2 }))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()

	r := runner{opts: Options{}, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
	r.checkConfig(context.Background())
	r.checkDaemon(context.Background())
	if r.hasDaemon || !r.isolated || len(r.report.Checks) != 2 || r.report.Checks[0].Status != Pass || !strings.Contains(r.report.Checks[0].Detail, "2 device(s)") || r.report.Checks[1].Status != Pass {
		t.Fatalf("isolated report = %+v", r.report.Checks)
	}
}

func TestDaemonForbiddenSuggestsAllowedClientUIDs(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "daemon.sock")
	uid := uint32(os.Getuid())
	server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDaemonUID(uid+1), ipc.WithAllowedClientUIDs([]uint32{uid + 2}))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	r := runner{opts: Options{SocketPath: socket}, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
	r.checkDaemon(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Fail || !strings.Contains(r.report.Checks[0].Fix, "allowed_client_uids") {
		t.Fatalf("report = %+v", r.report.Checks)
	}
}

func TestOriginValidation(t *testing.T) {
	for _, valid := range []string{"https://example.com", "https://pin.example.com"} {
		if err := sameRootHTTPS(valid, "example.com"); err != nil {
			t.Fatalf("valid origin %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"http://pin.example.com", "https://example.org", "not-a-url"} {
		if err := sameRootHTTPS(invalid, "example.com"); err == nil {
			t.Fatalf("invalid origin %q passed", invalid)
		}
	}
}

func TestReportPrintFormattingAndColor(t *testing.T) {
	report := Report{Checks: []Check{
		{Name: "Config & Privilege Separation", Status: Pass, Detail: "user mode; 1 valid PRF device(s)"},
		{Name: "SSH & ssh-add -c", Status: Warn, Detail: "environ unreadable", Fix: "run ssh-add -c"},
		{Name: "Daemon & UDS", Status: Fail, Detail: "socket missing", Fix: "systemctl --user restart pinentry-mobile"},
	}}

	var plain bytes.Buffer
	report.print(&plain, false)
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain output contains ANSI escapes: %q", plain.String())
	}
	for _, want := range []string{
		"Pinentry Mobile Doctor",
		"[PASS] Config & Privilege Separation",
		"       user mode\n       1 valid PRF device(s)\n",
		"       Fix: run ssh-add -c\n",
		"Summary: 1 passed, 1 warning, 1 failed",
	} {
		if !strings.Contains(plain.String(), want) {
			t.Fatalf("plain output missing %q:\n%s", want, plain.String())
		}
	}

	var colored bytes.Buffer
	report.print(&colored, true)
	for _, want := range []string{"\x1b[1;32m[PASS]\x1b[0m", "\x1b[1;33m[WARN]\x1b[0m", "\x1b[1;31m[FAIL]\x1b[0m", "\x1b[1;36mFix:\x1b[0m"} {
		if !strings.Contains(colored.String(), want) {
			t.Fatalf("colored output missing %q:\n%s", want, colored.String())
		}
	}

	if supportsColor(&bytes.Buffer{}) {
		t.Fatal("non-file buffer should not support color")
	}
	t.Setenv("NO_COLOR", "1")
	if supportsColor(os.Stdout) {
		t.Fatal("NO_COLOR=1 should disable color")
	}
}

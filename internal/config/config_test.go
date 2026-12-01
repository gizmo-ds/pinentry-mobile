package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadUserConfigsAndDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	daemonPath := filepath.Join(dir, "pinentry-mobile", "daemon.toml")
	clientPath := filepath.Join(dir, "pinentry-mobile", "client.toml")
	writeFile(t, daemonPath, "[server]\nallowed_client_uids = [1000, 1001]\n[security]\nrequest_timeout_sec = 12\n")
	writeFile(t, clientPath, "[ipc]\nsocket_path = \"/tmp/x.sock\"\n[routing]\nmode = \"mobile\"\n")

	daemon, gotPath, err := LoadDaemon("")
	if err != nil || gotPath != daemonPath {
		t.Fatalf("daemon path = %q, %v", gotPath, err)
	}
	if daemon.Security.RequestTimeoutSec != 12 || len(daemon.Server.AllowedClientUIDs) != 2 || daemon.Server.AllowedClientUIDs[1] != 1001 {
		t.Fatalf("unexpected daemon config: %+v", daemon)
	}
	if daemon.Server.Listen != "127.0.0.1:18443" || !daemon.Security.RequirePRF {
		t.Fatalf("daemon defaults not applied: %+v", daemon)
	}
	client, gotPath, err := LoadClient("")
	if err != nil || gotPath != clientPath {
		t.Fatalf("client path = %q, %v", gotPath, err)
	}
	if client.Routing.Mode != "mobile" || client.IPC.SocketPath != "/tmp/x.sock" || client.Routing.LocalPinentry == "" {
		t.Fatalf("unexpected client config: %+v", client)
	}
}

func TestLoadMissingUserConfigsUseDefaults(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	daemon, _, err := LoadDaemon("")
	if err != nil || daemon.Security.RequestTimeoutSec != 90 || !daemon.Security.RequirePRF || daemon.Security.PairTimeoutSec != 120 {
		t.Fatalf("daemon defaults: %+v, %v", daemon, err)
	}
	client, _, err := LoadClient("")
	if err != nil || client.Routing.Mode != "auto" {
		t.Fatalf("client defaults: %+v, %v", client, err)
	}
}

func TestLoadRejectsInvalidAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name     string
		load     func(string) error
		contents string
	}{
		{"invalid mode", func(p string) error { _, _, err := LoadClient(p); return err }, "[routing]\nmode = \"dynamic\"\n"},
		{"routing in daemon", func(p string) error { _, _, err := LoadDaemon(p); return err }, "[routing]\nmode = \"mobile\"\n"},
		{"server in client", func(p string) error { _, _, err := LoadClient(p); return err }, "[server]\nlisten = \"127.0.0.1:1\"\n"},
		{"typo in daemon", func(p string) error { _, _, err := LoadDaemon(p); return err }, "[server]\nallowed_client_uid = [1]\n"},
		{"relative client socket", func(p string) error { _, _, err := LoadClient(p); return err }, "[ipc]\nsocket_path = \"x.sock\"\n"},
		{"relative daemon socket", func(p string) error { _, _, err := LoadDaemon(p); return err }, "[server]\nsocket_path = \"x.sock\"\n"},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".toml")
		writeFile(t, path, tc.contents)
		if err := tc.load(path); err == nil {
			t.Fatalf("%s: expected failure", tc.name)
		}
	}
}

func TestLoadDaemonReportsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	path := filepath.Join(t.TempDir(), "daemon.toml")
	writeFile(t, path, "")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) })
	if _, _, err := LoadDaemon(path); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("error = %v, want permission", err)
	}
}

func TestResolveSocketPathPriority(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/runtime/test")
	t.Setenv("PINENTRY_MOBILE_SOCK", "/tmp/from-env.sock")
	for _, resolve := range []func(string, string, string) (string, error){ResolveDaemonSocketPath, ResolveClientSocketPath} {
		if path, err := resolve("/tmp/from-flag.sock", "/tmp/from-config.sock", ""); err != nil || path != "/tmp/from-flag.sock" {
			t.Fatalf("flag path = %q, %v", path, err)
		}
		if path, err := resolve("", "/tmp/from-config.sock", ""); err != nil || path != "/tmp/from-env.sock" {
			t.Fatalf("environment path = %q, %v", path, err)
		}
	}
	t.Setenv("PINENTRY_MOBILE_SOCK", "")
	for _, resolve := range []func(string, string, string) (string, error){ResolveDaemonSocketPath, ResolveClientSocketPath} {
		if path, err := resolve("", "/tmp/from-config.sock", ""); err != nil || path != "/tmp/from-config.sock" {
			t.Fatalf("config path = %q, %v", path, err)
		}
	}
	if path, err := ResolveDaemonSocketPath("", "", ""); err != nil || path != "/runtime/test/pinentry-mobile/daemon.sock" {
		t.Fatalf("daemon user path = %q, %v", path, err)
	}
	if path, err := ResolveDaemonSocketPath("", "", SystemDaemonPath); err != nil || path != SystemSocketPath {
		t.Fatalf("daemon system path = %q, %v", path, err)
	}
	if path, err := ResolveClientSocketPath("", "", SystemClientPath); err != nil || path != SystemSocketPath {
		t.Fatalf("client system path = %q, %v", path, err)
	}
}

func TestExampleConfigs(t *testing.T) {
	daemon, _, err := LoadDaemon("../../deploy/daemon.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if daemon.Server.RPID != "example.com" || daemon.Notifier.Provider != "ntfy" || !daemon.Security.RequirePRF {
		t.Fatalf("unexpected example daemon config: %+v", daemon)
	}
	client, _, err := LoadClient("../../deploy/client.example.toml")
	if err != nil || client.Routing.Mode != "auto" {
		t.Fatalf("example client config: %+v, %v", client, err)
	}
}

func TestResolveSocketPathRejectsRelativePath(t *testing.T) {
	if _, err := ResolveDaemonSocketPath("relative.sock", "", ""); err == nil {
		t.Fatal("expected relative socket path to fail")
	}
	if _, err := ResolveClientSocketPath("relative.sock", "", ""); err == nil {
		t.Fatal("expected relative socket path to fail")
	}
}

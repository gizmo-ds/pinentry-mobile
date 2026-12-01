package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUserConfigAndDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "pinentry-mobile", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("[security]\nrequest_timeout_sec = 12\n[routing]\nmode = \"mobile\"\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, gotPath, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != path {
		t.Fatalf("config path = %q, want %q", gotPath, path)
	}
	if cfg.Security.RequestTimeoutSec != 12 || cfg.Routing.Mode != "mobile" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.Server.Listen != "127.0.0.1:18443" || cfg.Routing.LocalPinentry == "" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestLoadMissingUserConfigUsesDefaults(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg, _, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Routing.Mode != "auto" || cfg.Security.RequestTimeoutSec != 90 || !cfg.Security.RequirePRF || cfg.Security.PairTimeoutSec != 120 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[routing]\nmode = \"dynamic\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path); err == nil {
		t.Fatal("expected invalid routing mode to fail")
	}
}

func TestResolveSocketPathPriority(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/runtime/test")
	t.Setenv("PINENTRY_MOBILE_SOCK", "/tmp/from-env.sock")
	path, err := ResolveSocketPath("/tmp/from-flag.sock", "/tmp/from-config.sock", "")
	if err != nil || path != "/tmp/from-flag.sock" {
		t.Fatalf("flag path = %q, %v", path, err)
	}
	path, err = ResolveSocketPath("", "/tmp/from-config.sock", "")
	if err != nil || path != "/tmp/from-env.sock" {
		t.Fatalf("environment path = %q, %v", path, err)
	}
	t.Setenv("PINENTRY_MOBILE_SOCK", "")
	path, err = ResolveSocketPath("", "/tmp/from-config.sock", "")
	if err != nil || path != "/tmp/from-config.sock" {
		t.Fatalf("config path = %q, %v", path, err)
	}
	path, err = ResolveSocketPath("", "", "")
	if err != nil || path != "/runtime/test/pinentry-mobile/daemon.sock" {
		t.Fatalf("user path = %q, %v", path, err)
	}
	path, err = ResolveSocketPath("", "", SystemPath)
	if err != nil || path != SystemSocketPath {
		t.Fatalf("system path = %q, %v", path, err)
	}
}

func TestExampleConfig(t *testing.T) {
	cfg, _, err := Load("../../deploy/config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.RPID != "example.com" || cfg.Notifier.Provider != "ntfy" || !cfg.Security.RequirePRF {
		t.Fatalf("unexpected example config: %+v", cfg)
	}
}

func TestResolveSocketPathRejectsRelativePath(t *testing.T) {
	if _, err := ResolveSocketPath("relative.sock", "", ""); err == nil {
		t.Fatal("expected relative socket path to fail")
	}
}

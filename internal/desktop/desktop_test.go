package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUseMobile(t *testing.T) {
	tests := []struct {
		name   string
		mode   string
		force  string
		ssh    string
		active bool
		want   bool
	}{
		{name: "static mobile", mode: "mobile", active: true, want: true},
		{name: "static local ignores force", mode: "local", force: "1", want: false},
		{name: "force", mode: "auto", force: "1", active: true, want: true},
		{name: "ssh connection", mode: "auto", ssh: "192.0.2.1", active: true, want: true},
		{name: "active desktop", mode: "auto", active: true, want: false},
		{name: "locked or remote desktop", mode: "auto", active: false, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(key string) string {
				if key == "PINENTRY_MOBILE_FORCE" {
					return tt.force
				}
				if key == "SSH_CONNECTION" {
					return tt.ssh
				}
				return ""
			}
			if got := useMobile(tt.mode, getenv, func() bool { return tt.active }); got != tt.want {
				t.Fatalf("useMobile() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestActiveDesktop(t *testing.T) {
	dir := t.TempDir()
	loginctl := filepath.Join(dir, "loginctl")
	script := "#!/bin/sh\n[ \"$1\" = show-session ] || exit 1\nprintf 'Active=yes\\nLockedHint=no\\n'\n"
	if err := os.WriteFile(loginctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WAYLAND_DISPLAY", "wayland-0")
	t.Setenv("DISPLAY", "")
	t.Setenv("XDG_SESSION_ID", "session-1")
	if !Active(t.Context()) {
		t.Fatal("active unlocked desktop was not detected")
	}
	script = "#!/bin/sh\nprintf 'Active=yes\\nLockedHint=yes\\n'\n"
	if err := os.WriteFile(loginctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if Active(t.Context()) {
		t.Fatal("locked desktop was treated as active")
	}
}

func TestNoDisplayIsNotActive(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	if Active(t.Context()) {
		t.Fatal("session without a display was treated as active")
	}
}

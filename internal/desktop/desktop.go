package desktop

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func UseMobile(ctx context.Context, mode string, getenv func(string) string) bool {
	return useMobile(mode, getenv, func() bool { return Active(ctx) })
}

func useMobile(mode string, getenv func(string) string, active func() bool) bool {
	switch mode {
	case "mobile":
		return true
	case "local":
		return false
	}
	if getenv("PINENTRY_MOBILE_FORCE") == "1" || getenv("SSH_CONNECTION") != "" {
		return true
	}
	return !active()
}

func Active(ctx context.Context) bool {
	if os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DISPLAY") == "" {
		return false
	}
	session := os.Getenv("XDG_SESSION_ID")
	if session == "" {
		cmd := exec.CommandContext(ctx, "loginctl", "show-user", strconv.Itoa(os.Getuid()), "-p", "Display", "--value")
		output, err := cmd.Output()
		if err != nil {
			return false
		}
		session = strings.TrimSpace(string(output))
	}
	if session == "" {
		return false
	}
	cmd := exec.CommandContext(ctx, "loginctl", "show-session", session, "-p", "Active", "-p", "LockedHint")
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	properties := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			properties[key] = value
		}
	}
	return properties["Active"] == "yes" && properties["LockedHint"] == "no"
}

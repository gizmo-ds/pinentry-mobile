package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pelletier/go-toml/v2"
)

const (
	SystemPath       = "/etc/pinentry-mobile/config.toml"
	SystemSocketPath = "/run/pinentry-mobile/daemon.sock"
	writeAccess      = 2
)

type Config struct {
	Server   Server   `toml:"server"`
	Security Security `toml:"security"`
	Routing  Routing  `toml:"routing"`
}

type Server struct {
	Listen      string `toml:"listen"`
	SocketPath  string `toml:"socket_path"`
	SocketGroup string `toml:"socket_group"`
}

type Security struct {
	RequestTimeoutSec int `toml:"request_timeout_sec"`
}

type Routing struct {
	Mode          string `toml:"mode"`
	LocalPinentry string `toml:"local_pinentry"`
	LocalAskpass  string `toml:"local_askpass"`
}

func Default() Config {
	return Config{
		Server:   Server{Listen: "127.0.0.1:18443"},
		Security: Security{RequestTimeoutSec: 90},
		Routing: Routing{
			Mode:          "auto",
			LocalPinentry: "/usr/bin/pinentry-gnome3",
			LocalAskpass:  "/usr/libexec/openssh/gnome-ssh-askpass",
		},
	}
}

func Load(explicit string) (Config, string, error) {
	cfg := Default()
	path, required, err := configPath(explicit)
	if err != nil {
		return cfg, "", err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return cfg, path, nil
	}
	if err != nil {
		return cfg, path, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return cfg, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return cfg, path, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, path, nil
}

func configPath(explicit string) (string, bool, error) {
	if explicit != "" {
		return explicit, true, nil
	}
	if _, err := os.Stat(SystemPath); err == nil {
		return SystemPath, true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, fmt.Errorf("stat config %s: %w", SystemPath, err)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", false, fmt.Errorf("locate user config: %w", err)
	}
	return filepath.Join(dir, "pinentry-mobile", "config.toml"), false, nil
}

func (c *Config) applyDefaults() {
	defaults := Default()
	if c.Server.Listen == "" {
		c.Server.Listen = defaults.Server.Listen
	}
	if c.Security.RequestTimeoutSec == 0 {
		c.Security.RequestTimeoutSec = defaults.Security.RequestTimeoutSec
	}
	if c.Routing.Mode == "" {
		c.Routing.Mode = defaults.Routing.Mode
	}
	if c.Routing.LocalPinentry == "" {
		c.Routing.LocalPinentry = defaults.Routing.LocalPinentry
	}
	if c.Routing.LocalAskpass == "" {
		c.Routing.LocalAskpass = defaults.Routing.LocalAskpass
	}
}

func (c Config) validate() error {
	switch c.Routing.Mode {
	case "auto", "mobile", "local":
	default:
		return fmt.Errorf("routing.mode must be auto, mobile, or local")
	}
	if c.Security.RequestTimeoutSec < 1 {
		return errors.New("security.request_timeout_sec must be positive")
	}
	if c.Server.SocketPath != "" && !filepath.IsAbs(c.Server.SocketPath) {
		return errors.New("server.socket_path must be absolute")
	}
	return nil
}

func ResolveSocketPath(explicit, configured, sourcePath string) (string, error) {
	for _, path := range []string{explicit, os.Getenv("PINENTRY_MOBILE_SOCK"), configured} {
		if path != "" {
			if !filepath.IsAbs(path) {
				return "", errors.New("socket path must be absolute")
			}
			return path, nil
		}
	}
	if sourcePath == SystemPath {
		return SystemSocketPath, nil
	}
	if info, err := os.Stat(SystemSocketPath); err == nil && info.Mode()&os.ModeSocket != 0 && syscall.Access(SystemSocketPath, writeAccess) == nil {
		return SystemSocketPath, nil
	}
	return UserSocketPath()
}

func UserSocketPath() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		return "", errors.New("XDG_RUNTIME_DIR is not set; use --socket or PINENTRY_MOBILE_SOCK")
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("XDG_RUNTIME_DIR must be absolute")
	}
	return filepath.Join(dir, "pinentry-mobile", "daemon.sock"), nil
}

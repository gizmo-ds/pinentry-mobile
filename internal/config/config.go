package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pelletier/go-toml/v2"
)

const (
	SystemDaemonPath = "/etc/pinentry-mobile/daemon.toml"
	SystemClientPath = "/etc/pinentry-mobile/client.toml"
	SystemSocketPath = "/run/pinentry-mobile/daemon.sock"
	writeAccess      = 2
)

// DaemonConfig is the sensitive server-side configuration (daemon.toml).
type DaemonConfig struct {
	Server   Server   `toml:"server"`
	Storage  Storage  `toml:"storage"`
	Security Security `toml:"security"`
	Notifier Notifier `toml:"notifier"`
}

// ClientConfig is the non-sensitive shim configuration (client.toml).
type ClientConfig struct {
	IPC     IPC     `toml:"ipc"`
	Routing Routing `toml:"routing"`
}

type IPC struct {
	SocketPath string `toml:"socket_path"`
}

type Server struct {
	Listen            string   `toml:"listen"`
	SocketPath        string   `toml:"socket_path"`
	SocketGroup       string   `toml:"socket_group"`
	AllowedClientUIDs []uint32 `toml:"allowed_client_uids"`
	RPID              string   `toml:"rp_id"`
	RPOrigins         []string `toml:"rp_origins"`
	PublicBaseURL     string   `toml:"public_base_url"`
	RPName            string   `toml:"rp_name"`
}

type Storage struct {
	DevicesFile string `toml:"devices_file"`
}

type Security struct {
	RequirePRF            bool `toml:"require_prf"`
	RequestTimeoutSec     int  `toml:"request_timeout_sec"`
	PairTimeoutSec        int  `toml:"pair_timeout_sec"`
	MaxAuthFailuresPerMin int  `toml:"max_auth_failures_per_min"`
}

type Routing struct {
	Mode          string `toml:"mode"`
	LocalPinentry string `toml:"local_pinentry"`
	LocalAskpass  string `toml:"local_askpass"`
}

type Notifier struct {
	Provider string     `toml:"provider"`
	Ntfy     NtfyConfig `toml:"ntfy"`
}

type NtfyConfig struct {
	Server   string `toml:"server"`
	Topic    string `toml:"topic"`
	Token    string `toml:"token"`
	Username string `toml:"username"`
	Password string `toml:"password"`
}

func DefaultDaemon() DaemonConfig {
	return DaemonConfig{
		Server: Server{Listen: "127.0.0.1:18443", RPName: "Pinentry Mobile"},
		Security: Security{
			RequirePRF:            true,
			RequestTimeoutSec:     90,
			PairTimeoutSec:        120,
			MaxAuthFailuresPerMin: 10,
		},
		Notifier: Notifier{Ntfy: NtfyConfig{Server: "https://ntfy.sh"}},
	}
}

func DefaultClient() ClientConfig {
	return ClientConfig{Routing: Routing{
		Mode:          "auto",
		LocalPinentry: "/usr/bin/pinentry-gnome3",
		LocalAskpass:  "/usr/libexec/openssh/gnome-ssh-askpass",
	}}
}

// LoadDaemon reads daemon.toml. An unreadable system file returns an error
// satisfying errors.Is(err, fs.ErrPermission) so callers can detect UID separation.
func LoadDaemon(explicit string) (DaemonConfig, string, error) {
	cfg := DefaultDaemon()
	path, required, err := configPath(explicit, SystemDaemonPath, "daemon.toml")
	if err != nil {
		return cfg, "", err
	}
	data, ok, err := readConfig(path, required)
	if err != nil || !ok {
		return cfg, path, err
	}
	if err := decodeStrict(data, &cfg); err != nil {
		return cfg, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return cfg, path, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, path, nil
}

func LoadClient(explicit string) (ClientConfig, string, error) {
	cfg := DefaultClient()
	path, required, err := configPath(explicit, SystemClientPath, "client.toml")
	if err != nil {
		return cfg, "", err
	}
	data, ok, err := readConfig(path, required)
	if err != nil || !ok {
		return cfg, path, err
	}
	if err := decodeStrict(data, &cfg); err != nil {
		return cfg, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return cfg, path, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, path, nil
}

// decodeStrict rejects unknown keys so a legacy or mis-split file fails loudly.
func decodeStrict(data []byte, dst any) error {
	decoder := toml.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dst)
}

func readConfig(path string, required bool) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read config %s: %w", path, err)
	}
	return data, true, nil
}

func configPath(explicit, systemPath, name string) (string, bool, error) {
	if explicit != "" {
		return explicit, true, nil
	}
	if _, err := os.Stat(systemPath); err == nil {
		return systemPath, true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, fmt.Errorf("stat config %s: %w", systemPath, err)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", false, fmt.Errorf("locate user config: %w", err)
	}
	return filepath.Join(dir, "pinentry-mobile", name), false, nil
}

func (c *DaemonConfig) applyDefaults() {
	defaults := DefaultDaemon()
	if c.Server.Listen == "" {
		c.Server.Listen = defaults.Server.Listen
	}
	if c.Server.RPName == "" {
		c.Server.RPName = defaults.Server.RPName
	}
	if c.Notifier.Ntfy.Server == "" {
		c.Notifier.Ntfy.Server = defaults.Notifier.Ntfy.Server
	}
	if c.Security.RequestTimeoutSec == 0 {
		c.Security.RequestTimeoutSec = defaults.Security.RequestTimeoutSec
	}
	if c.Security.PairTimeoutSec == 0 {
		c.Security.PairTimeoutSec = defaults.Security.PairTimeoutSec
	}
	if c.Security.MaxAuthFailuresPerMin == 0 {
		c.Security.MaxAuthFailuresPerMin = defaults.Security.MaxAuthFailuresPerMin
	}
}

func (c *ClientConfig) applyDefaults() {
	defaults := DefaultClient()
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

func (c DaemonConfig) validate() error {
	if c.Security.RequestTimeoutSec < 1 || c.Security.PairTimeoutSec < 1 {
		return errors.New("security timeouts must be positive")
	}
	if c.Security.MaxAuthFailuresPerMin < 1 {
		return errors.New("security.max_auth_failures_per_min must be positive")
	}
	if c.Server.SocketPath != "" && !filepath.IsAbs(c.Server.SocketPath) {
		return errors.New("server.socket_path must be absolute")
	}
	if c.Storage.DevicesFile != "" && !filepath.IsAbs(c.Storage.DevicesFile) {
		return errors.New("storage.devices_file must be absolute")
	}
	return nil
}

func (c ClientConfig) validate() error {
	switch c.Routing.Mode {
	case "auto", "mobile", "local":
	default:
		return fmt.Errorf("routing.mode must be auto, mobile, or local")
	}
	if c.IPC.SocketPath != "" && !filepath.IsAbs(c.IPC.SocketPath) {
		return errors.New("ipc.socket_path must be absolute")
	}
	return nil
}

func explicitSocket(explicit, configured string) (string, error) {
	for _, path := range []string{explicit, os.Getenv("PINENTRY_MOBILE_SOCK"), configured} {
		if path != "" {
			if !filepath.IsAbs(path) {
				return "", errors.New("socket path must be absolute")
			}
			return path, nil
		}
	}
	return "", nil
}

// ResolveDaemonSocketPath picks where the daemon listens.
func ResolveDaemonSocketPath(explicit, configured, sourcePath string) (string, error) {
	if path, err := explicitSocket(explicit, configured); path != "" || err != nil {
		return path, err
	}
	if sourcePath == SystemDaemonPath {
		return SystemSocketPath, nil
	}
	return UserSocketPath()
}

// ResolveClientSocketPath picks which socket a shim or CLI dials.
func ResolveClientSocketPath(explicit, configured, sourcePath string) (string, error) {
	if path, err := explicitSocket(explicit, configured); path != "" || err != nil {
		return path, err
	}
	if sourcePath == SystemClientPath {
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

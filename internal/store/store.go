package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
)

const SystemDevicesPath = "/var/lib/pinentry-mobile/devices.json"

var ErrNotFound = errors.New("device not found")

type Device struct {
	DeviceID          string    `json:"device_id"`
	Name              string    `json:"name"`
	CredentialID      []byte    `json:"credential_id"`
	PublicKey         []byte    `json:"public_key"`
	SignCount         uint32    `json:"sign_count"`
	PRFSalt           []byte    `json:"prf_salt"`
	KPRF              []byte    `json:"k_prf"`
	CreatedAt         time.Time `json:"created_at"`
	AttestationType   string    `json:"attestation_type,omitempty"`
	AttestationFormat string    `json:"attestation_format,omitempty"`
	UserPresent       bool      `json:"user_present,omitempty"`
	UserVerified      bool      `json:"user_verified,omitempty"`
	BackupEligible    bool      `json:"backup_eligible,omitempty"`
	BackupState       bool      `json:"backup_state,omitempty"`
	PRFEnabled        bool      `json:"prf_enabled,omitempty"`
}

type Store struct {
	path string
	mu   sync.Mutex
}

type diskDevices struct {
	Devices []Device `json:"devices"`
}

func ResolvePath(configured, sourcePath string) (string, error) {
	if configured != "" {
		if !filepath.IsAbs(configured) {
			return "", errors.New("devices file path must be absolute")
		}
		return configured, nil
	}
	if sourcePath == config.SystemDaemonPath {
		return SystemDevicesPath, nil
	}
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", errors.New("XDG_DATA_HOME must be absolute")
		}
		return filepath.Join(dir, "pinentry-mobile", "devices.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "pinentry-mobile", "devices.json"), nil
}

func New(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Path() string {
	return s.path
}

func (s *Store) List() ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	devices, err := s.readLocked()
	if err != nil {
		return nil, err
	}
	return append([]Device(nil), devices.Devices...), nil
}

func (s *Store) Add(device Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateDevice(device); err != nil {
		return err
	}
	devices, err := s.readLocked()
	if err != nil {
		return err
	}
	for _, existing := range devices.Devices {
		if existing.DeviceID == device.DeviceID || string(existing.CredentialID) == string(device.CredentialID) {
			return errors.New("device or credential already exists")
		}
	}
	devices.Devices = append(devices.Devices, device)
	return s.writeLocked(devices)
}

func (s *Store) UpdateAssertion(id string, count uint32, backupState bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	devices, err := s.readLocked()
	if err != nil {
		return err
	}
	for i := range devices.Devices {
		if devices.Devices[i].DeviceID == id {
			devices.Devices[i].SignCount = count
			devices.Devices[i].BackupState = backupState
			return s.writeLocked(devices)
		}
	}
	return ErrNotFound
}

func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	devices, err := s.readLocked()
	if err != nil {
		return err
	}
	for i := range devices.Devices {
		if devices.Devices[i].DeviceID == id {
			devices.Devices = append(devices.Devices[:i], devices.Devices[i+1:]...)
			return s.writeLocked(devices)
		}
	}
	return ErrNotFound
}

func (s *Store) readLocked() (diskDevices, error) {
	var devices diskDevices
	info, err := os.Lstat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return devices, nil
	}
	if err != nil {
		return devices, err
	}
	if !info.Mode().IsRegular() {
		return devices, errors.New("devices file is not a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		return devices, fmt.Errorf("devices file permissions are %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return devices, err
	}
	if len(data) == 0 {
		return devices, errors.New("devices file is empty")
	}
	if err := json.Unmarshal(data, &devices); err != nil {
		return devices, fmt.Errorf("parse devices file: %w", err)
	}
	return devices, nil
}

func (s *Store) writeLocked(devices diskDevices) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".devices-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if err := json.NewEncoder(file).Encode(devices); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, s.path); err != nil {
		return err
	}
	return nil
}

func validateDevice(device Device) error {
	if device.DeviceID == "" || device.Name == "" {
		return errors.New("device ID and name are required")
	}
	if len(device.CredentialID) == 0 || len(device.PublicKey) == 0 {
		return errors.New("device credential is incomplete")
	}
	if len(device.PRFSalt) != 32 || len(device.KPRF) != 32 {
		return errors.New("device PRF values must be 32 bytes")
	}
	if device.CreatedAt.IsZero() {
		return errors.New("device creation time is required")
	}
	return nil
}

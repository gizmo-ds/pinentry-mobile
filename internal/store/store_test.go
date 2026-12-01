package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreLifecycleAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "devices.json")
	store := New(path)
	devices, err := store.List()
	if err != nil || len(devices) != 0 {
		t.Fatalf("empty store = %+v, %v", devices, err)
	}
	device := Device{
		DeviceID:     "device-a",
		Name:         "Test Phone",
		CredentialID: []byte("credential-a"),
		PublicKey:    []byte("public-key"),
		PRFSalt:      []byte("0123456789abcdef0123456789abcdef"),
		KPRF:         []byte("abcdef0123456789abcdef0123456789"),
		CreatedAt:    time.Now().UTC().Truncate(time.Second),
	}
	if err := store.Add(device); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("devices mode = %o, want 600", info.Mode().Perm())
	}
	devices, err = store.List()
	if err != nil || len(devices) != 1 || devices[0].Name != "Test Phone" || string(devices[0].KPRF) != string(device.KPRF) {
		t.Fatalf("stored devices = %+v, %v", devices, err)
	}
	if err := store.Add(device); err == nil {
		t.Fatal("expected duplicate device to fail")
	}
	if err := store.UpdateAssertion(device.DeviceID, 7, true); err != nil {
		t.Fatal(err)
	}
	devices, _ = store.List()
	if devices[0].SignCount != 7 {
		t.Fatalf("sign count = %d, want 7", devices[0].SignCount)
	}
	if err := store.Revoke(device.DeviceID); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(device.DeviceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke error = %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".devices-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary files remain: %v, %v", matches, err)
	}
}

func TestStoreRejectsInsecurePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	if err := os.WriteFile(path, []byte(`{"devices":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := New(path).List(); err == nil {
		t.Fatal("expected insecure devices file to fail")
	}
}

func TestResolvePath(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "/data/test")
	path, err := ResolvePath("", "user-config")
	if err != nil || path != "/data/test/pinentry-mobile/devices.json" {
		t.Fatalf("user path = %q, %v", path, err)
	}
	path, err = ResolvePath("", "/etc/pinentry-mobile/config.toml")
	if err != nil || path != SystemDevicesPath {
		t.Fatalf("system path = %q, %v", path, err)
	}
	if _, err := ResolvePath("relative.json", ""); err == nil {
		t.Fatal("expected relative devices path to fail")
	}
}

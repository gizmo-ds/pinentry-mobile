package daemon

import (
	"encoding/base64"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/gizmo-ds/pinentry-mobile/internal/testutil/softauth"
)

func TestPairManagerExpiresAndLocksWindow(t *testing.T) {
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	authService, err := auth.New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, true, devices)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewPairManager(authService, "https://pin.example.com", 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ticket, err := manager.Open("Test Phone")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(ticket.URL)
	if err != nil || parsed.Query().Get("id") != ticket.PairID || parsed.Fragment == "" {
		t.Fatalf("pair URL = %q", ticket.URL)
	}
	key, err := base64.RawURLEncoding.DecodeString(parsed.Fragment)
	if err != nil || len(key) != 32 {
		t.Fatalf("K_pair fragment length = %d, %v", len(key), err)
	}
	if _, err := manager.Open("Second Phone"); !errors.Is(err, ErrPairActive) {
		t.Fatalf("second Open error = %v", err)
	}
	if !manager.Active(ticket.PairID) || manager.Active("wrong-id") {
		t.Fatal("pairing window active state is incorrect")
	}
	if _, err := manager.Begin("wrong-id", nil); !errors.Is(err, ErrPairNotFound) {
		t.Fatalf("wrong pair ID error = %v", err)
	}
	if !manager.Active(ticket.PairID) {
		t.Fatal("wrong pair ID closed the legitimate pairing window")
	}
	time.Sleep(50 * time.Millisecond)
	if manager.Active(ticket.PairID) {
		t.Fatal("pairing window did not expire")
	}
	if _, err := manager.Begin(ticket.PairID, nil); !errors.Is(err, ErrPairNotFound) {
		t.Fatalf("expired Begin error = %v", err)
	}
}

func TestPairManagerFinishPersistsAndZeroizes(t *testing.T) {
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	authService, err := auth.New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, true, devices)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewPairManager(authService, "https://pin.example.com", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ticket, err := manager.Open("Test Phone")
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := softauth.New("example.com", "https://pin.example.com", []byte("pinentry-mobile-v1"))
	if err != nil {
		t.Fatal(err)
	}
	begin, err := manager.Begin(ticket.PairID, nil)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := authenticator.Register(begin.Creation.Response.Challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	begin, err = manager.Begin(ticket.PairID, authenticator.CredentialID())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := authenticator.Assert(begin.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	pairURL, _ := url.Parse(ticket.URL)
	key, _ := base64.RawURLEncoding.DecodeString(pairURL.Fragment)
	kprf := []byte("0123456789abcdef0123456789abcdef")
	envelope, err := pmcrypto.Encrypt(key, pmcrypto.PairAAD(ticket.PairID), kprf)
	if err != nil {
		t.Fatal(err)
	}
	retainedKey := manager.pair.KPair
	if err := manager.Finish(ticket.PairID, registration, assertion, envelope); err != nil {
		t.Fatal(err)
	}
	if manager.Active(ticket.PairID) {
		t.Fatal("successful pairing did not close the window")
	}
	for _, value := range retainedKey {
		if value != 0 {
			t.Fatal("K_pair was not zeroized after pairing")
		}
	}
	stored, err := devices.List()
	if err != nil || len(stored) != 1 || string(stored[0].KPRF) != string(kprf) {
		t.Fatalf("stored devices = %+v, %v", stored, err)
	}
	if err := manager.Finish(ticket.PairID, registration, assertion, envelope); !errors.Is(err, ErrPairNotFound) {
		t.Fatalf("pairing replay error = %v", err)
	}
}

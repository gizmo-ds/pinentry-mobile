package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/gizmo-ds/pinentry-mobile/internal/testutil/softauth"
	"github.com/go-webauthn/webauthn/protocol"
)

func TestPairAndRuntimeAssertion(t *testing.T) {
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	service, err := New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, true, devices)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := softauth.New("example.com", "https://pin.example.com", accountID)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := service.BeginPair("pair-a", "device-a", "Test Phone", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sel := pair.Creation.Response.AuthenticatorSelection
	if sel.ResidentKey != protocol.ResidentKeyRequirementRequired || sel.RequireResidentKey == nil || !*sel.RequireResidentKey {
		t.Fatalf("unexpected authenticator selection: %+v", sel)
	}
	registration, err := authenticator.Register(pair.Creation.Response.Challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.BeginPairAssertion(pair, authenticator.CredentialID()); err != nil {
		t.Fatal(err)
	}
	assertion, err := authenticator.Assert(pair.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	kprf := bytes.Repeat([]byte{3}, 32)
	envelope, err := pmcrypto.Encrypt(pair.KPair, pmcrypto.PairAAD(pair.ID), kprf)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.FinishPair(pair, registration, assertion, envelope); err != nil {
		t.Fatal(err)
	}
	stored, err := devices.List()
	if err != nil || len(stored) != 1 {
		t.Fatalf("paired devices = %+v, %v", stored, err)
	}
	if stored[0].DeviceID != "device-a" || !bytes.Equal(stored[0].KPRF, kprf) || !stored[0].PRFEnabled || stored[0].SignCount != 1 {
		t.Fatalf("paired device = %+v", stored[0])
	}

	second := store.Device{
		DeviceID: "device-b", Name: "Other Phone", CredentialID: []byte("other-credential"),
		PublicKey: []byte("other-key"), PRFSalt: bytes.Repeat([]byte{4}, 32), KPRF: bytes.Repeat([]byte{5}, 32),
		CreatedAt: time.Now().UTC(), UserPresent: true, UserVerified: true,
	}
	if err := devices.Add(second); err != nil {
		t.Fatal(err)
	}
	request, err := service.BeginRequest()
	if err != nil {
		t.Fatal(err)
	}
	prf := request.Options.Response.Extensions.PRF
	if prf == nil || len(prf.EvalByCredential) != 2 || !prf.Eval.IsZero() {
		t.Fatalf("assertion PRF inputs = %+v", prf)
	}
	if !bytes.Equal([]byte(prf.EvalByCredential[encode(stored[0].CredentialID)].First), stored[0].PRFSalt) {
		t.Fatal("device-specific PRF salt was not used")
	}
	assertion, err = authenticator.Assert(request.Options.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := service.FinishRequest(request, assertion)
	if err != nil {
		t.Fatal(err)
	}
	if authenticated.DeviceID != "device-a" || !bytes.Equal(authenticated.KPRF, kprf) {
		t.Fatalf("authenticated device = %+v", authenticated)
	}
	stored, _ = devices.List()
	if stored[0].SignCount != 2 {
		t.Fatalf("updated sign count = %d, want 2", stored[0].SignCount)
	}
}

func TestPairFailsClosedWithoutPRF(t *testing.T) {
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	service, err := New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, true, devices)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, _ := softauth.New("example.com", "https://pin.example.com", accountID)
	pair, err := service.BeginPair("pair-b", "device-b", "No PRF", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	registration, _ := authenticator.Register(pair.Creation.Response.Challenge, false)
	if _, err := service.BeginPairAssertion(pair, authenticator.CredentialID()); err != nil {
		t.Fatal(err)
	}
	assertion, _ := authenticator.Assert(pair.Assertion.Response.Challenge)
	envelope, _ := pmcrypto.Encrypt(pair.KPair, pmcrypto.PairAAD(pair.ID), bytes.Repeat([]byte{3}, 32))
	if err := service.FinishPair(pair, registration, assertion, envelope); err == nil {
		t.Fatal("expected registration without PRF to fail")
	}
	if devices, _ := devices.List(); len(devices) != 0 {
		t.Fatal("device without PRF was persisted")
	}
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func TestRejectPRFResults(t *testing.T) {
	assertion := []byte(`{"clientExtensionResults":{"prf":{"results":{"first":"secret"}}}}`)
	if err := RejectPRFResults(assertion); !errors.Is(err, ErrPRFResults) {
		t.Fatalf("error = %v, want ErrPRFResults", err)
	}
	if err := RejectPRFResults([]byte(`{"clientExtensionResults":{"prf":{"enabled":true}}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestFinishRequestRejectsPRFResultsBeforeValidation(t *testing.T) {
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	service, err := New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, false, devices)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.BeginRequest(); !errors.Is(err, ErrNoDevices) {
		t.Fatalf("empty BeginRequest error = %v", err)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(`{"id":"x"}`), &value); err != nil {
		t.Fatal(err)
	}
	value["clientExtensionResults"] = map[string]any{"prf": map[string]any{"results": map[string]any{"first": "secret"}}}
	raw, _ := json.Marshal(value)
	if _, err := service.FinishRequest(&Request{}, raw); !errors.Is(err, ErrPRFResults) {
		t.Fatalf("FinishRequest error = %v", err)
	}
}

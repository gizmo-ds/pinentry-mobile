package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	ErrNoDevices  = errors.New("no paired devices")
	ErrPRFResults = errors.New("prf.results must not be sent to the server")
)

var accountID = []byte("pinentry-mobile-v1")

type Service struct {
	webauthn   *webauthn.WebAuthn
	devices    *store.Store
	requirePRF bool
}

type Pair struct {
	ID                  string
	DeviceID            string
	Name                string
	KPair               []byte
	PRFSalt             []byte
	Creation            *protocol.CredentialCreation
	Assertion           *protocol.CredentialAssertion
	registrationSession webauthn.SessionData
	assertionSession    webauthn.SessionData
}

type Request struct {
	Options *protocol.CredentialAssertion
	session webauthn.SessionData
}

type user struct {
	name        string
	displayName string
	credentials []webauthn.Credential
}

func New(rpID, rpName string, origins []string, requirePRF bool, devices *store.Store) (*Service, error) {
	if rpID == "" || rpName == "" || len(origins) == 0 {
		return nil, errors.New("server.rp_id, rp_name, and rp_origins are required")
	}
	for _, origin := range origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return nil, fmt.Errorf("RP origin %q must be an HTTPS origin", origin)
		}
	}
	selection := protocol.AuthenticatorSelection{
		ResidentKey:        protocol.ResidentKeyRequirementRequired,
		RequireResidentKey: protocol.ResidentKeyRequired(),
		UserVerification:   protocol.VerificationRequired,
	}
	instance, err := webauthn.New(&webauthn.Config{
		RPID:                   rpID,
		RPDisplayName:          rpName,
		RPOrigins:              origins,
		AuthenticatorSelection: selection,
	})
	if err != nil {
		return nil, err
	}
	return &Service{webauthn: instance, devices: devices, requirePRF: requirePRF}, nil
}

func (s *Service) BeginPair(pairID, deviceID, name string, kPair, prfSalt []byte) (*Pair, error) {
	if pairID == "" || deviceID == "" || name == "" || len(kPair) != 32 || len(prfSalt) != 32 {
		return nil, errors.New("invalid pairing parameters")
	}
	devices, err := s.devices.List()
	if err != nil {
		return nil, err
	}
	u := user{name: "pinentry-mobile", displayName: name, credentials: credentials(devices)}
	creation, session, err := s.webauthn.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()),
	)
	if err != nil {
		return nil, err
	}
	return &Pair{
		ID: pairID, DeviceID: deviceID, Name: name, KPair: kPair, PRFSalt: prfSalt,
		Creation: creation, registrationSession: *session,
	}, nil
}

func (s *Service) BeginPairAssertion(pair *Pair, credentialID []byte) (*protocol.CredentialAssertion, error) {
	if pair == nil || len(credentialID) == 0 {
		return nil, errors.New("credential ID is required")
	}
	u := user{name: "pinentry-mobile", displayName: pair.Name, credentials: []webauthn.Credential{{ID: credentialID}}}
	id := base64.RawURLEncoding.EncodeToString(credentialID)
	assertion, session, err := s.webauthn.BeginLogin(u, webauthn.WithAssertionExtensions(
		webauthn.WithExtensionPRFByCredential(map[string]protocol.PRFValues{
			id: {First: protocol.URLEncodedBase64(pair.PRFSalt)},
		}, nil),
	))
	if err != nil {
		return nil, err
	}
	pair.Assertion = assertion
	pair.assertionSession = *session
	return assertion, nil
}

func (s *Service) FinishPair(pair *Pair, registrationJSON, assertionJSON []byte, encrypted pmcrypto.Envelope) error {
	if pair == nil || pair.Assertion == nil {
		return errors.New("pairing assertion was not begun")
	}
	if err := RejectPRFResults(registrationJSON); err != nil {
		return err
	}
	if err := RejectPRFResults(assertionJSON); err != nil {
		return err
	}
	registration, err := protocol.ParseCredentialCreationResponseBytes(registrationJSON)
	if err != nil {
		return err
	}
	u := user{name: "pinentry-mobile", displayName: pair.Name}
	credential, err := s.webauthn.CreateCredential(u, pair.registrationSession, registration)
	if err != nil {
		return err
	}
	if s.requirePRF && (credential.Extensions.PRFEnabled == nil || !*credential.Extensions.PRFEnabled) {
		return errors.New("authenticator did not enable PRF")
	}
	u.credentials = []webauthn.Credential{*credential}
	assertion, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	if err != nil {
		return err
	}
	validated, err := s.webauthn.ValidateLogin(u, pair.assertionSession, assertion)
	if err != nil {
		return err
	}
	kprf, err := pmcrypto.Decrypt(pair.KPair, pmcrypto.PairAAD(pair.ID), encrypted)
	if err != nil {
		return err
	}
	defer pmcrypto.Zero(kprf)
	if len(kprf) != 32 {
		return errors.New("decrypted K_prf must be 32 bytes")
	}
	return s.devices.Add(store.Device{
		DeviceID:          pair.DeviceID,
		Name:              pair.Name,
		CredentialID:      append([]byte(nil), credential.ID...),
		PublicKey:         append([]byte(nil), credential.PublicKey...),
		SignCount:         validated.Authenticator.SignCount,
		PRFSalt:           append([]byte(nil), pair.PRFSalt...),
		KPRF:              append([]byte(nil), kprf...),
		CreatedAt:         time.Now().UTC(),
		AttestationType:   credential.AttestationType,
		AttestationFormat: credential.AttestationFormat,
		UserPresent:       credential.Flags.UserPresent,
		UserVerified:      credential.Flags.UserVerified,
		BackupEligible:    credential.Flags.BackupEligible,
		BackupState:       validated.Flags.BackupState,
		PRFEnabled:        credential.Extensions.PRFEnabled != nil && *credential.Extensions.PRFEnabled,
	})
}

func (s *Service) BeginRequest() (*Request, error) {
	devices, err := s.devices.List()
	if err != nil {
		return nil, err
	}
	if len(devices) == 0 {
		return nil, ErrNoDevices
	}
	u := user{name: "pinentry-mobile", displayName: "Pinentry Mobile", credentials: credentials(devices)}
	byCredential := make(map[string]protocol.PRFValues, len(devices))
	for _, device := range devices {
		id := base64.RawURLEncoding.EncodeToString(device.CredentialID)
		byCredential[id] = protocol.PRFValues{First: protocol.URLEncodedBase64(device.PRFSalt)}
	}
	assertion, session, err := s.webauthn.BeginLogin(u, webauthn.WithAssertionExtensions(
		webauthn.WithExtensionPRFByCredential(byCredential, nil),
	))
	if err != nil {
		return nil, err
	}
	return &Request{Options: assertion, session: *session}, nil
}

func (s *Service) FinishRequest(request *Request, assertionJSON []byte) (store.Device, error) {
	if request == nil {
		return store.Device{}, errors.New("assertion was not begun")
	}
	if err := RejectPRFResults(assertionJSON); err != nil {
		return store.Device{}, err
	}
	devices, err := s.devices.List()
	if err != nil {
		return store.Device{}, err
	}
	u := user{name: "pinentry-mobile", displayName: "Pinentry Mobile", credentials: credentials(devices)}
	assertion, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	if err != nil {
		return store.Device{}, err
	}
	validated, err := s.webauthn.ValidateLogin(u, request.session, assertion)
	if err != nil {
		return store.Device{}, err
	}
	for _, device := range devices {
		if bytes.Equal(device.CredentialID, validated.ID) {
			if err := s.devices.UpdateAssertion(device.DeviceID, validated.Authenticator.SignCount, validated.Flags.BackupState); err != nil {
				return store.Device{}, err
			}
			return device, nil
		}
	}
	return store.Device{}, errors.New("validated credential has no paired device")
}

func RejectPRFResults(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("invalid WebAuthn JSON")
	}
	return rejectPRFResults(value)
}

func rejectPRFResults(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if key == "prf" {
				if prf, ok := child.(map[string]any); ok {
					if _, present := prf["results"]; present {
						return ErrPRFResults
					}
				}
			}
			if err := rejectPRFResults(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := rejectPRFResults(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func credentials(devices []store.Device) []webauthn.Credential {
	result := make([]webauthn.Credential, 0, len(devices))
	for _, device := range devices {
		result = append(result, webauthn.Credential{
			ID:                device.CredentialID,
			PublicKey:         device.PublicKey,
			AttestationType:   device.AttestationType,
			AttestationFormat: device.AttestationFormat,
			Flags: webauthn.CredentialFlags{
				UserPresent:    device.UserPresent,
				UserVerified:   device.UserVerified,
				BackupEligible: device.BackupEligible,
				BackupState:    device.BackupState,
			},
			Authenticator: webauthn.Authenticator{SignCount: device.SignCount},
		})
	}
	return result
}

func (u user) WebAuthnID() []byte {
	return accountID
}

func (u user) WebAuthnName() string {
	return u.name
}

func (u user) WebAuthnDisplayName() string {
	return u.displayName
}

func (u user) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

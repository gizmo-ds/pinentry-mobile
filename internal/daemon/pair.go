package daemon

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/go-webauthn/webauthn/protocol"
)

var (
	ErrPairActive   = errors.New("a pairing window is already active")
	ErrPairNotFound = errors.New("pairing session not found")
)

type PairTicket struct {
	PairID    string    `json:"pair_id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PairBegin struct {
	PairID    string                        `json:"pair_id"`
	PRFSalt   string                        `json:"prf_salt"`
	Creation  *protocol.CredentialCreation  `json:"creation,omitempty"`
	Assertion *protocol.CredentialAssertion `json:"assertion,omitempty"`
}

type PairManager struct {
	auth      *auth.Service
	baseURL   string
	timeout   time.Duration
	mu        sync.Mutex
	pair      *auth.Pair
	expiresAt time.Time
	timer     *time.Timer
}

func NewPairManager(authService *auth.Service, baseURL string, timeout time.Duration) (*PairManager, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("server.public_base_url must be an HTTPS URL without query or fragment")
	}
	return &PairManager{auth: authService, baseURL: strings.TrimRight(baseURL, "/"), timeout: timeout}, nil
}

func (m *PairManager) Open(name string) (PairTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pair != nil {
		if time.Now().Before(m.expiresAt) {
			return PairTicket{}, ErrPairActive
		}
		m.closeLocked()
	}
	pairID, err := randomHex(16)
	if err != nil {
		return PairTicket{}, err
	}
	deviceID, err := randomHex(16)
	if err != nil {
		return PairTicket{}, err
	}
	kPair := make([]byte, 32)
	if _, err := rand.Read(kPair); err != nil {
		return PairTicket{}, err
	}
	prfSalt := make([]byte, 32)
	if _, err := rand.Read(prfSalt); err != nil {
		pmcrypto.Zero(kPair)
		return PairTicket{}, err
	}
	pair, err := m.auth.BeginPair(pairID, deviceID, name, kPair, prfSalt)
	if err != nil {
		pmcrypto.Zero(kPair)
		return PairTicket{}, err
	}
	m.pair = pair
	m.expiresAt = time.Now().Add(m.timeout)
	m.timer = time.AfterFunc(m.timeout, func() {
		m.mu.Lock()
		if m.pair == pair {
			m.closeLocked()
		}
		m.mu.Unlock()
	})
	return PairTicket{
		PairID:    pairID,
		URL:       m.baseURL + "/pair?id=" + url.QueryEscape(pairID) + "#" + base64.RawURLEncoding.EncodeToString(kPair),
		ExpiresAt: m.expiresAt,
	}, nil
}

func (m *PairManager) Active(pairID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pair != nil && m.pair.ID == pairID && time.Now().Before(m.expiresAt)
}

// HasActive reports whether a pairing window is currently open.
func (m *PairManager) HasActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pair != nil && time.Now().Before(m.expiresAt)
}

func (m *PairManager) Begin(pairID string, credentialID []byte) (PairBegin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pair, err := m.currentLocked(pairID)
	if err != nil {
		return PairBegin{}, err
	}
	result := PairBegin{PairID: pairID, PRFSalt: base64.RawURLEncoding.EncodeToString(pair.PRFSalt)}
	if len(credentialID) == 0 {
		result.Creation = pair.Creation
		return result, nil
	}
	assertion, err := m.auth.BeginPairAssertion(pair, credentialID)
	if err != nil {
		return PairBegin{}, err
	}
	result.Assertion = assertion
	return result, nil
}

func (m *PairManager) Finish(pairID string, registration, assertion []byte, encrypted pmcrypto.Envelope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pair, err := m.currentLocked(pairID)
	if err != nil {
		return err
	}
	if err := m.auth.FinishPair(pair, registration, assertion, encrypted); err != nil {
		return err
	}
	m.closeLocked()
	return nil
}

func (m *PairManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeLocked()
}

func (m *PairManager) currentLocked(pairID string) (*auth.Pair, error) {
	if m.pair == nil {
		return nil, ErrPairNotFound
	}
	if !time.Now().Before(m.expiresAt) {
		m.closeLocked()
		return nil, ErrPairNotFound
	}
	if m.pair.ID != pairID {
		return nil, ErrPairNotFound
	}
	return m.pair, nil
}

func (m *PairManager) closeLocked() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if m.pair != nil {
		pmcrypto.Zero(m.pair.KPair)
		m.pair = nil
	}
	m.expiresAt = time.Time{}
}

func randomHex(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate random ID: %w", err)
	}
	return hex.EncodeToString(value), nil
}

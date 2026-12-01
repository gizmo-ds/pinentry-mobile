package daemon

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

var (
	ErrNotFound       = errors.New("request not found")
	ErrAuthentication = errors.New("authentication failed")
	ErrViewToken      = errors.New("invalid or expired view token")
)

type Service struct {
	sessions *ipc.Manager
	auth     *auth.Service
	pairs    *PairManager
	devices  *store.Store
	timeout  time.Duration
	limiter  *failureLimiter
	mu       sync.Mutex
	requests map[string]*requestState
}

type requestState struct {
	mu          sync.Mutex
	authRequest *auth.Request
	views       map[string]view
}

type view struct {
	deviceID string
	expires  time.Time
}

type authResult struct {
	ViewToken        string            `json:"view_token"`
	DeviceID         string            `json:"device_id"`
	AttemptNo        int               `json:"attempt_no"`
	EncryptedContext pmcrypto.Envelope `json:"encrypted_context"`
}

type submitPayload struct {
	AttemptNo        int               `json:"attempt_no"`
	EncryptedPayload pmcrypto.Envelope `json:"encrypted_payload"`
}

type statusResult struct {
	Status    string    `json:"status"`
	AttemptNo int       `json:"attempt_no"`
	ErrorMsg  string    `json:"error_msg,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

func NewService(sessions *ipc.Manager, authService *auth.Service, pairs *PairManager, devices *store.Store, timeout time.Duration, maxFailures int) *Service {
	return &Service{
		sessions: sessions,
		auth:     authService,
		pairs:    pairs,
		devices:  devices,
		timeout:  timeout,
		limiter:  newFailureLimiter(maxFailures),
		requests: make(map[string]*requestState),
	}
}

func (s *Service) Close() {
	s.pairs.Close()
	s.mu.Lock()
	s.requests = make(map[string]*requestState)
	s.mu.Unlock()
}

func (s *Service) beginRequest(requestID string) (*auth.Request, ipc.SessionStatus, error) {
	status, err := s.sessions.Status(requestID)
	if err != nil || (status.State != "pending" && status.State != "delivered") {
		return nil, status, ErrNotFound
	}
	state := s.state(requestID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.authRequest == nil {
		request, err := s.auth.BeginRequest()
		if err != nil {
			return nil, status, err
		}
		state.authRequest = request
	}
	return state.authRequest, status, nil
}

func (s *Service) finishAuthentication(requestID string, assertion []byte) (authResult, error) {
	status, err := s.sessions.Status(requestID)
	if err != nil || status.State != "pending" {
		return authResult{}, ErrNotFound
	}
	state := s.state(requestID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.authRequest == nil {
		return authResult{}, ErrAuthentication
	}
	device, err := s.auth.FinishRequest(state.authRequest, assertion)
	if err != nil {
		return authResult{}, err
	}
	state.authRequest = nil
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return authResult{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	state.views[token] = view{deviceID: device.DeviceID, expires: time.Now().Add(s.timeout)}
	request, err := s.sessions.Request(requestID)
	if err != nil {
		return authResult{}, err
	}
	contextJSON, err := json.Marshal(request)
	if err != nil {
		return authResult{}, err
	}
	key, err := pmcrypto.DeriveKey(device.KPRF, requestID, pmcrypto.ContextInfo)
	if err != nil {
		return authResult{}, err
	}
	defer pmcrypto.Zero(key)
	envelope, err := pmcrypto.Encrypt(key, pmcrypto.ContextAAD(requestID, device.DeviceID), contextJSON)
	if err != nil {
		return authResult{}, err
	}
	return authResult{ViewToken: token, DeviceID: device.DeviceID, AttemptNo: status.AttemptNo, EncryptedContext: envelope}, nil
}

func (s *Service) submit(requestID, token string, payload submitPayload) error {
	state := s.state(requestID)
	state.mu.Lock()
	defer state.mu.Unlock()
	view, err := s.viewLocked(state, token)
	if err != nil {
		return err
	}
	devices, err := s.devices.List()
	if err != nil {
		return err
	}
	var device *store.Device
	for i := range devices {
		if devices[i].DeviceID == view.deviceID {
			device = &devices[i]
			break
		}
	}
	if device == nil {
		return ErrViewToken
	}
	key, err := pmcrypto.DeriveKey(device.KPRF, requestID, pmcrypto.PINInfo)
	if err != nil {
		return err
	}
	defer pmcrypto.Zero(key)
	plaintext, err := pmcrypto.Decrypt(key, pmcrypto.PINAAD(requestID, view.deviceID, payload.AttemptNo), payload.EncryptedPayload)
	if err != nil {
		return err
	}
	defer pmcrypto.Zero(plaintext)
	var approval struct {
		PIN      string `json:"pin"`
		Approved bool   `json:"approved"`
	}
	if err := json.Unmarshal(plaintext, &approval); err != nil {
		return errors.New("invalid encrypted approval")
	}
	request, err := s.sessions.Request(requestID)
	if err != nil {
		return err
	}
	if request.Mode == "confirm" {
		if !approval.Approved || approval.PIN != "" {
			return errors.New("invalid confirmation payload")
		}
	} else if approval.Approved {
		return errors.New("invalid PIN payload")
	}
	pin := []byte(approval.PIN)
	defer pmcrypto.Zero(pin)
	return s.sessions.Deliver(requestID, payload.AttemptNo, pin)
}

func (s *Service) reject(requestID, token string, attempt int) error {
	state := s.state(requestID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if _, err := s.viewLocked(state, token); err != nil {
		return err
	}
	return s.sessions.Reject(requestID, attempt)
}

func (s *Service) status(requestID, token string) (statusResult, error) {
	s.mu.Lock()
	state, ok := s.requests[requestID]
	s.mu.Unlock()
	if !ok {
		return statusResult{}, ErrViewToken
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if _, err := s.viewLocked(state, token); err != nil {
		return statusResult{}, err
	}
	status, err := s.sessions.Status(requestID)
	if errors.Is(err, ipc.ErrNotFound) {
		return statusResult{Status: "done"}, nil
	}
	if err != nil {
		return statusResult{}, err
	}
	result := statusResult{AttemptNo: status.AttemptNo, ExpiresAt: status.ExpiresAt}
	switch status.State {
	case "pending":
		result.Status = "pending"
		if status.AttemptNo > 1 {
			result.Status = "retry"
			result.ErrorMsg = status.ErrorMsg
		}
	case "delivered":
		result.Status = "delivered"
	case "expired":
		result.Status = "expired"
	default:
		result.Status = "done"
	}
	return result, nil
}

func (s *Service) state(requestID string) *requestState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.requests[requestID]
	if ok {
		return state
	}
	state = &requestState{views: make(map[string]view)}
	s.requests[requestID] = state
	time.AfterFunc(s.timeout, func() {
		s.mu.Lock()
		if s.requests[requestID] == state {
			delete(s.requests, requestID)
		}
		s.mu.Unlock()
	})
	return state
}

func (s *Service) viewLocked(state *requestState, token string) (view, error) {
	view, ok := state.views[token]
	if !ok || !time.Now().Before(view.expires) {
		if ok {
			delete(state.views, token)
		}
		return view, ErrViewToken
	}
	return view, nil
}

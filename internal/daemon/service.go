package daemon

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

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

// viewGrace keeps a view token usable briefly past the session deadline so the
// phone can still poll the final status.
const (
	viewGrace    = 10 * time.Second
	closedGrace  = 10 * time.Second
	stateOverrun = 30 * time.Second
)

type requestState struct {
	mu            sync.Mutex
	authRequest   *auth.Request
	views         map[string]view
	closed        bool
	closedOutcome string
	closedError   string
	cleanup       *time.Timer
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
	service := &Service{
		sessions: sessions,
		auth:     authService,
		pairs:    pairs,
		devices:  devices,
		timeout:  timeout,
		limiter:  newFailureLimiter(maxFailures),
		requests: make(map[string]*requestState),
	}
	sessions.SetOnClosed(service.onSessionClosed)
	return service
}

// onSessionClosed records how a session ended and schedules removal of its page state.
func (s *Service) onSessionClosed(requestID, outcome, errorMsg string) {
	s.mu.Lock()
	state := s.requests[requestID]
	s.mu.Unlock()
	if state == nil {
		return
	}
	state.mu.Lock()
	state.closed, state.closedOutcome, state.closedError = true, outcome, errorMsg
	s.scheduleCleanupLocked(requestID, state, closedGrace)
	state.mu.Unlock()
}

// scheduleCleanupLocked requires state.mu.
func (s *Service) scheduleCleanupLocked(requestID string, state *requestState, after time.Duration) {
	if state.cleanup != nil {
		state.cleanup.Stop()
	}
	state.cleanup = time.AfterFunc(after, func() {
		s.mu.Lock()
		if s.requests[requestID] == state {
			delete(s.requests, requestID)
		}
		s.mu.Unlock()
	})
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
	state := s.getOrCreateState(requestID, status.ExpiresAt)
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
	state := s.lookupState(requestID)
	if state == nil {
		return authResult{}, ErrAuthentication
	}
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
	state.views[token] = view{deviceID: device.DeviceID, expires: status.ExpiresAt.Add(viewGrace)}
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

// activeView resolves an active request and validates its view token. Unknown,
// ended or unseen requests yield ErrNotFound (generic 404); bad tokens ErrViewToken.
func (s *Service) activeView(requestID, token string) (*requestState, view, error) {
	status, err := s.sessions.Status(requestID)
	if err != nil || (status.State != "pending" && status.State != "delivered") {
		return nil, view{}, ErrNotFound
	}
	state := s.lookupState(requestID)
	if state == nil {
		return nil, view{}, ErrNotFound
	}
	state.mu.Lock()
	v, err := s.viewLocked(requestID, state, token, status)
	if err != nil {
		state.mu.Unlock()
		return nil, view{}, err
	}
	return state, v, nil
}

func (s *Service) submit(requestID, token string, payload submitPayload) error {
	state, view, err := s.activeView(requestID, token)
	if err != nil {
		return err
	}
	defer state.mu.Unlock()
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
		PIN      json.RawMessage `json:"pin"`
		Approved bool            `json:"approved"`
	}
	if err := json.Unmarshal(plaintext, &approval); err != nil {
		return errors.New("invalid encrypted approval")
	}
	defer pmcrypto.Zero(approval.PIN)
	pin, err := decodeJSONStringBytes(approval.PIN)
	if err != nil {
		return errors.New("invalid encrypted approval")
	}
	defer pmcrypto.Zero(pin)
	request, err := s.sessions.Request(requestID)
	if err != nil {
		return err
	}
	if request.Mode == "confirm" {
		if !approval.Approved || len(pin) != 0 {
			return errors.New("invalid confirmation payload")
		}
	} else if approval.Approved {
		return errors.New("invalid PIN payload")
	}
	return s.sessions.Deliver(requestID, payload.AttemptNo, pin)
}

// decodeJSONStringBytes decodes a JSON string token into bytes without creating a Go string.
func decodeJSONStringBytes(raw []byte) ([]byte, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, errors.New("pin must be a string")
	}
	in := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(in) {
			return nil, errors.New("bad escape")
		}
		switch in[i] {
		case '"', '\\', '/':
			out = append(out, in[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, err := hex4(in, i+1)
			if err != nil {
				return nil, err
			}
			i += 4
			if utf16.IsSurrogate(r) && i+6 < len(in) && in[i+1] == '\\' && in[i+2] == 'u' {
				if low, err := hex4(in, i+3); err == nil {
					if combined := utf16.DecodeRune(r, low); combined != utf8.RuneError {
						r = combined
						i += 6
					}
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return nil, errors.New("bad escape")
		}
	}
	return out, nil
}

func hex4(in []byte, at int) (rune, error) {
	if at+4 > len(in) {
		return 0, errors.New("bad unicode escape")
	}
	value, err := strconv.ParseUint(string(in[at:at+4]), 16, 32)
	if err != nil {
		return 0, errors.New("bad unicode escape")
	}
	return rune(value), nil
}

func (s *Service) reject(requestID, token string, attempt int) error {
	state, _, err := s.activeView(requestID, token)
	if err != nil {
		return err
	}
	defer state.mu.Unlock()
	return s.sessions.Reject(requestID, attempt)
}

func (s *Service) status(requestID, token string) (statusResult, error) {
	state := s.lookupState(requestID)
	if state == nil {
		return statusResult{}, ErrNotFound
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	status, err := s.sessions.Status(requestID)
	if errors.Is(err, ipc.ErrNotFound) {
		// Session ended: the token only needs to be unexpired, and it dies once the result is read.
		v, ok := state.views[token]
		if !ok || !time.Now().Before(v.expires) {
			return statusResult{}, ErrViewToken
		}
		delete(state.views, token)
		if state.closedOutcome == "failed" {
			return statusResult{Status: "failed", ErrorMsg: state.closedError}, nil
		}
		return statusResult{Status: "done"}, nil
	}
	if err != nil {
		return statusResult{}, err
	}
	if _, err := s.viewLocked(requestID, state, token, status); err != nil {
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

// getOrCreateState is only for requests already confirmed active.
func (s *Service) getOrCreateState(requestID string, expiresAt time.Time) *requestState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.requests[requestID]; ok {
		return state
	}
	state := &requestState{views: make(map[string]view)}
	s.requests[requestID] = state
	state.mu.Lock()
	s.scheduleCleanupLocked(requestID, state, time.Until(expiresAt)+stateOverrun)
	state.mu.Unlock()
	return state
}

// lookupState never allocates, so unknown IDs cannot grow server state.
func (s *Service) lookupState(requestID string) *requestState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[requestID]
}

// viewLocked checks a view token. A retry pushes the session deadline out, so
// the token and state cleanup timer follow it (plus a short grace).
func (s *Service) viewLocked(requestID string, state *requestState, token string, status ipc.SessionStatus) (view, error) {
	v, ok := state.views[token]
	if !ok {
		return v, ErrViewToken
	}
	if deadline := status.ExpiresAt.Add(viewGrace); deadline.After(v.expires) {
		v.expires = deadline
		state.views[token] = v
		s.scheduleCleanupLocked(requestID, state, time.Until(status.ExpiresAt)+stateOverrun)
	}
	if !time.Now().Before(v.expires) {
		delete(state.views, token)
		return v, ErrViewToken
	}
	return v, nil
}

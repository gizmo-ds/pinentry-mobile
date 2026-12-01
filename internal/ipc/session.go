package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrNotFound  = errors.New("session not found")
	ErrConflict  = errors.New("session attempt is not pending")
	ErrForbidden = errors.New("forbidden")
)

type Manager struct {
	mu       sync.Mutex
	sessions map[string]*approvalSession
	timeout  time.Duration
	onClosed func(id, outcome, errorMsg string)
}

type approvalSession struct {
	request   CreateRequest
	attempt   int
	state     string
	result    WaitResult
	ready     chan struct{}
	timer     *time.Timer
	expiresAt time.Time
	ownerUID  uint32
	hasOwner  bool
	consumed  bool
}

func NewManager(timeout time.Duration) *Manager {
	return &Manager{sessions: make(map[string]*approvalSession), timeout: timeout}
}

// SetOnClosed registers a callback run (without the manager lock) after a session is closed.
func (m *Manager) SetOnClosed(fn func(id, outcome, errorMsg string)) {
	m.mu.Lock()
	m.onClosed = fn
	m.mu.Unlock()
}

func (m *Manager) Create(req CreateRequest) (Session, error) {
	return m.create(nil, req)
}

func (m *Manager) CreateForUID(uid uint32, req CreateRequest) (Session, error) {
	return m.create(&uid, req)
}

func (m *Manager) create(uid *uint32, req CreateRequest) (Session, error) {
	if req.Type != "gpg" && req.Type != "ssh" {
		return Session{}, errors.New("type must be gpg or ssh")
	}
	if req.Mode != "pin" && req.Mode != "confirm" {
		return Session{}, errors.New("mode must be pin or confirm")
	}
	if req.CreatedAt.IsZero() {
		req.CreatedAt = time.Now().UTC()
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Session{}, fmt.Errorf("generate session id: %w", err)
	}
	s := &approvalSession{
		request:   req,
		attempt:   1,
		state:     "pending",
		ready:     make(chan struct{}),
		expiresAt: time.Now().Add(m.timeout),
	}
	if uid != nil {
		s.ownerUID, s.hasOwner = *uid, true
	}
	id := hex.EncodeToString(raw[:])
	m.mu.Lock()
	m.sessions[id] = s
	s.timer = time.AfterFunc(m.timeout, func() { m.expire(id, s, 1) })
	m.mu.Unlock()
	return Session{ID: id, AttemptNo: s.attempt}, nil
}

func (m *Manager) Wait(ctx context.Context, id string, attempt int) (WaitResult, error) {
	return m.wait(ctx, nil, id, attempt)
}

func (m *Manager) WaitForUID(ctx context.Context, uid uint32, id string, attempt int) (WaitResult, error) {
	return m.wait(ctx, &uid, id, attempt)
}

// wait delivers each attempt's result exactly once; a second wait gets ErrConflict.
func (m *Manager) wait(ctx context.Context, uid *uint32, id string, attempt int) (WaitResult, error) {
	m.mu.Lock()
	s, err := m.getAttemptLocked(id, attempt)
	if err == nil {
		err = s.authorizeLocked(uid)
	}
	if err == nil && s.consumed {
		err = ErrConflict
	}
	if err != nil {
		m.mu.Unlock()
		return WaitResult{}, err
	}
	ready := s.ready
	m.mu.Unlock()

	select {
	case <-ready:
		m.mu.Lock()
		defer m.mu.Unlock()
		if s.consumed {
			return WaitResult{}, ErrConflict
		}
		s.consumed = true
		result := s.result
		result.PIN = append([]byte(nil), s.result.PIN...)
		zero(s.result.PIN)
		s.result.PIN = nil
		return result, nil
	case <-ctx.Done():
		return WaitResult{}, ctx.Err()
	}
}

func (s *approvalSession) authorizeLocked(uid *uint32) error {
	if uid != nil && s.hasOwner && s.ownerUID != *uid {
		return ErrForbidden
	}
	return nil
}

func (m *Manager) Deliver(id string, attempt int, pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.getAttemptLocked(id, attempt)
	if err != nil {
		return err
	}
	if s.state != "pending" {
		return ErrConflict
	}
	s.timer.Stop()
	s.state = "delivered"
	s.result = WaitResult{Status: StatusApproved, AttemptNo: attempt, PIN: append([]byte(nil), pin...)}
	close(s.ready)
	return nil
}

func (m *Manager) Reject(id string, attempt int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.getAttemptLocked(id, attempt)
	if err != nil {
		return err
	}
	if s.state != "pending" {
		return ErrConflict
	}
	s.timer.Stop()
	s.state = StatusRejected
	s.result = WaitResult{Status: StatusRejected, AttemptNo: attempt}
	close(s.ready)
	return nil
}

func (m *Manager) Retry(id string, attempt int, errorMsg string) (Session, error) {
	return m.retry(nil, id, attempt, errorMsg)
}

func (m *Manager) RetryForUID(uid uint32, id string, attempt int, errorMsg string) (Session, error) {
	return m.retry(&uid, id, attempt, errorMsg)
}

func (m *Manager) retry(uid *uint32, id string, attempt int, errorMsg string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.getAttemptLocked(id, attempt)
	if err != nil {
		return Session{}, err
	}
	if err := s.authorizeLocked(uid); err != nil {
		return Session{}, err
	}
	if s.state != "delivered" {
		return Session{}, ErrConflict
	}
	zero(s.result.PIN)
	s.result = WaitResult{}
	s.attempt++
	s.state = "pending"
	s.consumed = false
	s.request.ErrorMsg = errorMsg
	s.ready = make(chan struct{})
	s.expiresAt = time.Now().Add(m.timeout)
	attempt = s.attempt
	s.timer = time.AfterFunc(m.timeout, func() { m.expire(id, s, attempt) })
	return Session{ID: id, AttemptNo: attempt}, nil
}

func (m *Manager) Close(id string) error {
	return m.close(nil, id, "", "")
}

// CloseForUID closes a session on behalf of its owner, recording outcome (done, failed, cancelled).
func (m *Manager) CloseForUID(uid uint32, id, outcome, errorMsg string) error {
	return m.close(&uid, id, outcome, errorMsg)
}

func (m *Manager) close(uid *uint32, id, outcome, errorMsg string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	if err := s.authorizeLocked(uid); err != nil {
		m.mu.Unlock()
		return err
	}
	delete(m.sessions, id)
	s.timer.Stop()
	zero(s.result.PIN)
	if s.state == "pending" || s.state == "delivered" {
		wasPending := s.state == "pending"
		s.state = StatusClosed
		s.result = WaitResult{Status: StatusClosed, AttemptNo: s.attempt}
		if wasPending {
			close(s.ready)
		}
	}
	callback := m.onClosed
	m.mu.Unlock()
	if outcome == "" {
		outcome = "done"
	}
	if callback != nil {
		callback(id, outcome, errorMsg)
	}
	return nil
}

func (m *Manager) Request(id string) (CreateRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return CreateRequest{}, ErrNotFound
	}
	return s.request, nil
}

func (m *Manager) Status(id string) (SessionStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return SessionStatus{}, ErrNotFound
	}
	return SessionStatus{State: s.state, AttemptNo: s.attempt, ErrorMsg: s.request.ErrorMsg, ExpiresAt: s.expiresAt}, nil
}

func (m *Manager) getAttemptLocked(id string, attempt int) (*approvalSession, error) {
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	if attempt != s.attempt {
		return nil, fmt.Errorf("%w: attempt %d is not current", ErrConflict, attempt)
	}
	return s, nil
}

func (m *Manager) expire(id string, expected *approvalSession, attempt int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s != expected || s.attempt != attempt || s.state != "pending" {
		return
	}
	s.state = StatusExpired
	s.result = WaitResult{Status: StatusExpired, AttemptNo: s.attempt}
	close(s.ready)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

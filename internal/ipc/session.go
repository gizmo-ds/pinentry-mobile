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
	ErrNotFound = errors.New("session not found")
	ErrConflict = errors.New("session attempt is not pending")
)

type Manager struct {
	mu       sync.Mutex
	sessions map[string]*approvalSession
	timeout  time.Duration
}

type approvalSession struct {
	request   CreateRequest
	attempt   int
	state     string
	result    WaitResult
	ready     chan struct{}
	timer     *time.Timer
	expiresAt time.Time
}

func NewManager(timeout time.Duration) *Manager {
	return &Manager{sessions: make(map[string]*approvalSession), timeout: timeout}
}

func (m *Manager) Create(req CreateRequest) (Session, error) {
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
	id := hex.EncodeToString(raw[:])
	m.mu.Lock()
	m.sessions[id] = s
	s.timer = time.AfterFunc(m.timeout, func() { m.expire(id, s, 1) })
	m.mu.Unlock()
	return Session{ID: id, AttemptNo: s.attempt}, nil
}

func (m *Manager) Wait(ctx context.Context, id string, attempt int) (WaitResult, error) {
	m.mu.Lock()
	s, err := m.getAttemptLocked(id, attempt)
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
		result := s.result
		result.PIN = append([]byte(nil), s.result.PIN...)
		zero(s.result.PIN)
		s.result.PIN = nil
		return result, nil
	case <-ctx.Done():
		return WaitResult{}, ctx.Err()
	}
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
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.getAttemptLocked(id, attempt)
	if err != nil {
		return Session{}, err
	}
	if s.state != "delivered" {
		return Session{}, ErrConflict
	}
	zero(s.result.PIN)
	s.result = WaitResult{}
	s.attempt++
	s.state = "pending"
	s.request.ErrorMsg = errorMsg
	s.ready = make(chan struct{})
	s.expiresAt = time.Now().Add(m.timeout)
	attempt = s.attempt
	s.timer = time.AfterFunc(m.timeout, func() { m.expire(id, s, attempt) })
	return Session{ID: id, AttemptNo: attempt}, nil
}

func (m *Manager) Close(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return ErrNotFound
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

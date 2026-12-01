package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

type Server struct {
	socketPath         string
	listener           net.Listener
	http               *http.Server
	closeOnce          sync.Once
	deviceCount        func() int
	openPair           func(string) (PairTicket, error)
	sessionCreated     func(Session)
	daemonUID          uint32
	allowedUIDs        []uint32
	listDevices        func() ([]DeviceSummary, error)
	revokeDevice       func(string) error
	testNotify         func(context.Context) error
	publicBaseURL      string
	notifierConfigured bool
}

func Listen(socketPath, socketGroup, version string, manager *Manager, options ...ServerOption) (*Server, error) {
	if err := prepareSocket(socketPath); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", socketPath, err)
	}
	cleanup := func() {
		listener.Close()
		os.Remove(socketPath)
	}
	if socketGroup != "" {
		group, err := user.LookupGroup(socketGroup)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("lookup socket group: %w", err)
		}
		gid, err := strconv.Atoi(group.Gid)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("parse socket group: %w", err)
		}
		if err := os.Chown(socketPath, -1, gid); err != nil {
			cleanup()
			return nil, fmt.Errorf("set socket group (ensure the daemon user belongs to group %q): %w", socketGroup, err)
		}
	}
	mode := os.FileMode(0o600)
	if socketGroup != "" {
		mode = 0o660
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		cleanup()
		return nil, fmt.Errorf("set socket permissions: %w", err)
	}

	s := &Server{socketPath: socketPath, listener: listener, daemonUID: uint32(os.Geteuid())}
	for _, option := range options {
		option(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ipc/health", s.guard(s.canHealth, func(w http.ResponseWriter, _ *http.Request, _ uint32) {
		health := Health{Version: version, Running: true, PublicBaseURL: s.publicBaseURL, NotifierConfigured: s.notifierConfigured}
		if s.deviceCount != nil {
			health.DeviceCount = s.deviceCount()
		}
		writeJSON(w, http.StatusOK, health)
	}))
	mux.HandleFunc("POST /ipc/admin/pair", s.guard(s.canAdmin, func(w http.ResponseWriter, r *http.Request, _ uint32) {
		if s.openPair == nil {
			http.NotFound(w, r)
			return
		}
		var req PairRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, errors.New("device name is required"))
			return
		}
		ticket, err := s.openPair(req.Name)
		if err != nil {
			writeError(w, http.StatusConflict, errors.New("pairing window unavailable"))
			return
		}
		writeJSON(w, http.StatusCreated, ticket)
	}))
	mux.HandleFunc("GET /ipc/admin/devices", s.guard(s.canAdmin, func(w http.ResponseWriter, r *http.Request, _ uint32) {
		if s.listDevices == nil {
			http.NotFound(w, r)
			return
		}
		devices, err := s.listDevices()
		if err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("list devices failed"))
			return
		}
		if devices == nil {
			devices = []DeviceSummary{}
		}
		writeJSON(w, http.StatusOK, devices)
	}))
	mux.HandleFunc("DELETE /ipc/admin/devices/{id}", s.guard(s.canAdmin, func(w http.ResponseWriter, r *http.Request, _ uint32) {
		if s.revokeDevice == nil {
			http.NotFound(w, r)
			return
		}
		if err := s.revokeDevice(r.PathValue("id")); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, errors.New("revoke device failed"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /ipc/admin/test-notify", s.guard(s.canAdmin, func(w http.ResponseWriter, r *http.Request, _ uint32) {
		if s.testNotify == nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("notifier is not configured"))
			return
		}
		if err := s.testNotify(r.Context()); err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	mux.HandleFunc("POST /ipc/sessions", s.guard(s.canClient, func(w http.ResponseWriter, r *http.Request, uid uint32) {
		var req CreateRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		created, err := manager.CreateForUID(uid, req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if s.sessionCreated != nil {
			s.sessionCreated(created)
		}
		writeJSON(w, http.StatusCreated, created)
	}))
	mux.HandleFunc("POST /ipc/sessions/{id}/wait", s.guard(s.canClient, func(w http.ResponseWriter, r *http.Request, uid uint32) {
		var req WaitRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		id := r.PathValue("id")
		result, err := manager.WaitForUID(r.Context(), uid, id, req.AttemptNo)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			manager.CloseForUID(uid, id, "cancelled", "")
			return
		}
		if err != nil {
			writeSessionError(w, err)
			return
		}
		defer zero(result.PIN)
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("POST /ipc/sessions/{id}/retry", s.guard(s.canClient, func(w http.ResponseWriter, r *http.Request, uid uint32) {
		var req RetryRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		session, err := manager.RetryForUID(uid, r.PathValue("id"), req.AttemptNo, req.ErrorMsg)
		if err != nil {
			writeSessionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, session)
	}))
	mux.HandleFunc("DELETE /ipc/sessions/{id}", s.guard(s.canClient, func(w http.ResponseWriter, r *http.Request, uid uint32) {
		query := r.URL.Query()
		if err := manager.CloseForUID(uid, r.PathValue("id"), query.Get("outcome"), query.Get("error_msg")); err != nil {
			writeSessionError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.http = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ConnContext:       func(ctx context.Context, conn net.Conn) context.Context { return withPeerUID(ctx, conn) },
	}
	return s, nil
}

func (s *Server) isAllowedClient(uid uint32) bool {
	if len(s.allowedUIDs) == 0 {
		return uid == s.daemonUID
	}
	return slices.Contains(s.allowedUIDs, uid)
}

func (s *Server) canAdmin(uid uint32) bool  { return uid == s.daemonUID || uid == 0 }
func (s *Server) canClient(uid uint32) bool { return s.isAllowedClient(uid) }
func (s *Server) canHealth(uid uint32) bool { return s.isAllowedClient(uid) || s.canAdmin(uid) }

// guard authorizes the kernel-reported peer UID before running a handler.
func (s *Server) guard(allowed func(uint32) bool, next func(http.ResponseWriter, *http.Request, uint32)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := peerUIDFromContext(r.Context())
		if !ok || !allowed(uid) {
			writeError(w, http.StatusForbidden, ErrForbidden)
			return
		}
		next(w, r, uid)
	}
}

func (s *Server) Serve() error {
	err := s.http.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.http.Close()
		os.Remove(s.socketPath)
	})
	return err
}

func prepareSocket(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("socket path must be absolute")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket %s", path)
		}
		conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return fmt.Errorf("daemon is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create socket directory: %w", err)
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid JSON request"))
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, errors.New("request must contain one JSON object"))
		return false
	}
	return true
}

func writeSessionError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, ErrNotFound) {
		status = http.StatusNotFound
	} else if errors.Is(err, ErrForbidden) {
		status = http.StatusForbidden
	} else if errors.Is(err, ErrConflict) {
		status = http.StatusConflict
	}
	writeError(w, status, err)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

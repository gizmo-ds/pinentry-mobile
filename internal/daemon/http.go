package daemon

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/web"
)

type pairBeginRequest struct {
	PairID       string `json:"pair_id"`
	CredentialID string `json:"credential_id,omitempty"`
}

type pairFinishRequest struct {
	PairID        string            `json:"pair_id"`
	Registration  json.RawMessage   `json:"registration"`
	Assertion     json.RawMessage   `json:"assertion"`
	EncryptedKPRF pmcrypto.Envelope `json:"encrypted_k_prf"`
}

type rejectPayload struct {
	AttemptNo int `json:"attempt_no"`
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("GET /pair", s.limited(s.pairPage))
	mux.HandleFunc("POST /api/pair/begin", s.limited(s.pairBegin))
	mux.HandleFunc("POST /api/pair/finish", s.limited(s.pairFinish))
	mux.HandleFunc("GET /r/{id}", s.limited(s.requestPage))
	mux.HandleFunc("POST /api/req/{id}/auth/finish", s.limited(s.requestAuthFinish))
	mux.HandleFunc("POST /api/req/{id}/submit", s.limited(s.requestSubmit))
	mux.HandleFunc("POST /api/req/{id}/reject", s.limited(s.requestReject))
	mux.HandleFunc("GET /api/req/{id}/status", s.limited(s.requestStatus))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s *Service) pairPage(w http.ResponseWriter, r *http.Request) {
	pairID := r.URL.Query().Get("id")
	if !s.pairs.Active(pairID) {
		http.NotFound(w, r)
		return
	}
	boot, _ := json.Marshal(map[string]string{"pair_id": pairID})
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'")
	writeHTML(w, r, web.Pair(boot))
}

func (s *Service) pairBegin(w http.ResponseWriter, r *http.Request) {
	if !s.pairs.HasActive() {
		http.NotFound(w, r)
		return
	}
	var input pairBeginRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	var credentialID []byte
	if input.CredentialID != "" {
		var err error
		credentialID, err = base64.RawURLEncoding.DecodeString(input.CredentialID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid credential_id")
			return
		}
	}
	begin, err := s.pairs.Begin(input.PairID, credentialID)
	if errors.Is(err, ErrPairNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not begin pairing")
		return
	}
	writeJSON(w, http.StatusOK, begin)
}

func (s *Service) pairFinish(w http.ResponseWriter, r *http.Request) {
	if !s.pairs.HasActive() {
		http.NotFound(w, r)
		return
	}
	var input pairFinishRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	if err := s.pairs.Finish(input.PairID, input.Registration, input.Assertion, input.EncryptedKPRF); err != nil {
		if errors.Is(err, ErrPairNotFound) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, auth.ErrPRFResults) {
			writeError(w, http.StatusBadRequest, "prf.results is not allowed")
			return
		}
		writeError(w, http.StatusBadRequest, "pairing verification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "paired"})
}

func (s *Service) requestPage(w http.ResponseWriter, r *http.Request) {
	request, sessionStatus, err := s.beginRequest(r.PathValue("id"))
	if errors.Is(err, auth.ErrNoDevices) {
		writeError(w, http.StatusServiceUnavailable, "no paired devices")
		return
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	boot, _ := json.Marshal(map[string]any{
		"request_id": r.PathValue("id"),
		"assertion":  request.Options,
		"expires_at": sessionStatus.ExpiresAt,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'")
	writeHTML(w, r, web.Approve(boot))
}

func (s *Service) requestAuthFinish(w http.ResponseWriter, r *http.Request) {
	assertion, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err != nil || len(assertion) == 0 {
		writeError(w, http.StatusBadRequest, "invalid assertion")
		return
	}
	result, err := s.finishAuthentication(r.PathValue("id"), assertion)
	if errors.Is(err, ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, auth.ErrPRFResults) {
		writeError(w, http.StatusBadRequest, "prf.results is not allowed")
		return
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, "authentication failed")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) requestSubmit(w http.ResponseWriter, r *http.Request) {
	var payload submitPayload
	if !decodeJSON(w, r, &payload) {
		return
	}
	err := s.submit(r.PathValue("id"), viewToken(r), payload)
	writeApprovalError(w, r, err, "submission failed")
}

func (s *Service) requestReject(w http.ResponseWriter, r *http.Request) {
	var payload rejectPayload
	if !decodeJSON(w, r, &payload) {
		return
	}
	err := s.reject(r.PathValue("id"), viewToken(r), payload.AttemptNo)
	writeApprovalError(w, r, err, "rejection failed")
}

func (s *Service) requestStatus(w http.ResponseWriter, r *http.Request) {
	result, err := s.status(r.PathValue("id"), viewToken(r))
	if errors.Is(err, ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or expired view token")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func writeApprovalError(w http.ResponseWriter, r *http.Request, err error, message string) {
	if err == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	if errors.Is(err, ipc.ErrNotFound) || errors.Is(err, ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, ipc.ErrConflict) {
		writeError(w, http.StatusConflict, "approval attempt was already consumed")
		return
	}
	if errors.Is(err, ErrViewToken) {
		writeError(w, http.StatusUnauthorized, "invalid or expired view token")
		return
	}
	writeError(w, http.StatusBadRequest, message)
}

func (s *Service) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := clientIP(r)
		if !s.limiter.allow(key) {
			writeError(w, http.StatusTooManyRequests, "too many authentication failures")
			return
		}
		recorder := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next(recorder, r)
		if recorder.status >= 400 && recorder.status < 500 && recorder.status != http.StatusTooManyRequests {
			s.limiter.fail(key)
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(data []byte) (int, error) {
	return w.ResponseWriter.Write(data)
}

// clientIP attributes a request to a client. Proxy headers are trusted only when
// the TCP peer is loopback, i.e. a local tunnel daemon such as cloudflared.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if forwarded := net.ParseIP(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); forwarded != nil {
			return forwarded.String()
		}
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if forwarded := net.ParseIP(strings.TrimSpace(parts[i])); forwarded != nil {
				return forwarded.String()
			}
		}
	}
	return host
}

func viewToken(r *http.Request) string {
	return r.Header.Get("X-View-Token")
}

func writeHTML(w http.ResponseWriter, r *http.Request, page string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		io.WriteString(writer, page)
		writer.Close()
		return
	}
	io.WriteString(w, page)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request must contain one JSON object")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

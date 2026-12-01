package daemon

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/gizmo-ds/pinentry-mobile/internal/testutil/softauth"
	"github.com/go-webauthn/webauthn/protocol"
)

type testDaemon struct {
	service       *Service
	server        *httptest.Server
	devices       *store.Store
	authenticator *softauth.Authenticator
	kprf          []byte
}

type bootData struct {
	RequestID string                       `json:"request_id"`
	Assertion protocol.CredentialAssertion `json:"assertion"`
}

func newTestDaemon(t *testing.T, timeout time.Duration, maxFailures int) *testDaemon {
	t.Helper()
	devices := store.New(filepath.Join(t.TempDir(), "devices.json"))
	authService, err := auth.New("example.com", "Pinentry Mobile", []string{"https://pin.example.com"}, true, devices)
	if err != nil {
		t.Fatal(err)
	}
	pairs, err := NewPairManager(authService, "https://pin.example.com", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sessions := ipc.NewManager(timeout)
	service := NewService(sessions, authService, pairs, devices, timeout, maxFailures)
	server := httptest.NewServer(service.Handler())
	authenticator, err := softauth.New("example.com", "https://pin.example.com", []byte("pinentry-mobile-v1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.Close()
		service.Close()
	})
	return &testDaemon{service: service, server: server, devices: devices, authenticator: authenticator, kprf: bytes.Repeat([]byte{3}, 32)}
}

func TestPairHTTPAndPRFResultsRejection(t *testing.T) {
	daemon := newTestDaemon(t, 2*time.Second, 10)
	status, _ := request(t, http.MethodGet, daemon.server.URL+"/pair?id=missing", nil, "")
	if status != http.StatusNotFound {
		t.Fatalf("default /pair status = %d, want 404", status)
	}
	ticket := pairThroughHTTP(t, daemon)
	status, _ = request(t, http.MethodGet, daemon.server.URL+"/pair?id="+ticket.PairID, nil, "")
	if status != http.StatusNotFound {
		t.Fatalf("paired /pair status = %d, want 404", status)
	}
	devices, err := daemon.devices.List()
	if err != nil || len(devices) != 1 || !bytes.Equal(devices[0].KPRF, daemon.kprf) {
		t.Fatalf("paired devices = %+v, %v", devices, err)
	}
}

func TestEncryptedApprovalConcurrencyAndRetry(t *testing.T) {
	daemon := newTestDaemon(t, 2*time.Second, 1000)
	pairThroughHTTP(t, daemon)
	devices, _ := daemon.devices.List()
	deviceID := devices[0].DeviceID
	sessionA, err := daemon.service.sessions.Create(ipc.CreateRequest{Type: "gpg", Mode: "pin", VerifiedInfo: ipc.VerifiedInfo{Description: "context-A"}})
	if err != nil {
		t.Fatal(err)
	}
	sessionB, err := daemon.service.sessions.Create(ipc.CreateRequest{Type: "ssh", Mode: "pin", VerifiedInfo: ipc.VerifiedInfo{Description: "context-B"}})
	if err != nil {
		t.Fatal(err)
	}

	pageA, bootA := getBoot(t, daemon, sessionA.ID)
	if bytes.Contains(pageA, []byte("context-A")) {
		t.Fatal("unauthenticated page leaked operation context")
	}
	authA, assertionA := authenticateRequest(t, daemon, sessionA.ID, bootA)
	if authA.DeviceID != deviceID {
		t.Fatalf("auth device ID = %q, want %q", authA.DeviceID, deviceID)
	}
	assertContext(t, daemon, sessionA.ID, deviceID, authA, "context-A")
	status, _ := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionA.ID+"/auth/finish", assertionA, "")
	if status != http.StatusUnauthorized {
		t.Fatalf("assertion replay status = %d, want 401", status)
	}

	_, bootB := getBoot(t, daemon, sessionB.ID)
	authB, _ := authenticateRequest(t, daemon, sessionB.ID, bootB)
	assertContext(t, daemon, sessionB.ID, deviceID, authB, "context-B")
	payloadA := encryptedApproval(t, daemon, sessionA.ID, deviceID, 1, `{"pin":"pin-A"}`)
	payloadB := encryptedApproval(t, daemon, sessionB.ID, deviceID, 1, `{"pin":"pin-B"}`)
	status, _ = request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionA.ID+"/submit", payloadA, authB.ViewToken)
	if status != http.StatusUnauthorized {
		t.Fatalf("cross-request token status = %d, want 401", status)
	}
	status, _ = request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionB.ID+"/submit", payloadB, authA.ViewToken)
	if status != http.StatusUnauthorized {
		t.Fatalf("reverse cross-request token status = %d, want 401", status)
	}

	statuses := concurrentSubmits(daemon.server.URL+"/api/req/"+sessionA.ID+"/submit", payloadA, authA.ViewToken, 8)
	succeeded, conflicted := 0, 0
	for _, got := range statuses {
		if got == http.StatusOK {
			succeeded++
		} else if got == http.StatusConflict {
			conflicted++
		}
	}
	if succeeded != 1 || conflicted != 7 {
		t.Fatalf("concurrent submissions: success=%d conflict=%d, all=%v", succeeded, conflicted, statuses)
	}
	resultA, err := daemon.service.sessions.Wait(t.Context(), sessionA.ID, 1)
	if err != nil || resultA.Status != ipc.StatusApproved || string(resultA.PIN) != "pin-A" {
		t.Fatalf("request A wait = %+v, %v", resultA, err)
	}
	status, body := request(t, http.MethodGet, daemon.server.URL+"/api/req/"+sessionA.ID+"/status", nil, authA.ViewToken)
	if status != http.StatusOK || !strings.Contains(string(body), `"delivered"`) {
		t.Fatalf("delivered status = %d: %s", status, body)
	}
	if _, err := daemon.service.sessions.Retry(sessionA.ID, 1, "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	status, body = request(t, http.MethodGet, daemon.server.URL+"/api/req/"+sessionA.ID+"/status", nil, authA.ViewToken)
	if status != http.StatusOK || !strings.Contains(string(body), `"retry"`) || !strings.Contains(string(body), "Bad passphrase") {
		t.Fatalf("retry status = %d: %s", status, body)
	}
	status, _ = request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionA.ID+"/submit", payloadA, authA.ViewToken)
	if status != http.StatusConflict {
		t.Fatalf("old attempt ciphertext status = %d, want 409", status)
	}
	payloadA2 := encryptedApproval(t, daemon, sessionA.ID, deviceID, 2, `{"pin":"pin-A-2"}`)
	status, body = request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionA.ID+"/submit", payloadA2, authA.ViewToken)
	if status != http.StatusOK {
		t.Fatalf("retry submission = %d: %s", status, body)
	}
	resultA, err = daemon.service.sessions.Wait(t.Context(), sessionA.ID, 2)
	if err != nil || string(resultA.PIN) != "pin-A-2" {
		t.Fatalf("retry wait = %+v, %v", resultA, err)
	}
	if err := daemon.service.sessions.Close(sessionA.ID); err != nil {
		t.Fatal(err)
	}
	status, body = request(t, http.MethodGet, daemon.server.URL+"/api/req/"+sessionA.ID+"/status", nil, authA.ViewToken)
	if status != http.StatusOK || !strings.Contains(string(body), `"done"`) {
		t.Fatalf("done status = %d: %s", status, body)
	}

	status, body = request(t, http.MethodPost, daemon.server.URL+"/api/req/"+sessionB.ID+"/reject", []byte(`{"attempt_no":1}`), authB.ViewToken)
	if status != http.StatusOK {
		t.Fatalf("reject B = %d: %s", status, body)
	}
	resultB, err := daemon.service.sessions.Wait(t.Context(), sessionB.ID, 1)
	if err != nil || resultB.Status != ipc.StatusRejected {
		t.Fatalf("request B wait = %+v, %v", resultB, err)
	}
}

func TestEncryptedConfirmation(t *testing.T) {
	daemon := newTestDaemon(t, time.Second, 10)
	pairThroughHTTP(t, daemon)
	devices, _ := daemon.devices.List()
	session, err := daemon.service.sessions.Create(ipc.CreateRequest{Type: "ssh", Mode: "confirm"})
	if err != nil {
		t.Fatal(err)
	}
	_, boot := getBoot(t, daemon, session.ID)
	authenticated, _ := authenticateRequest(t, daemon, session.ID, boot)
	invalid := encryptedApproval(t, daemon, session.ID, devices[0].DeviceID, 1, `{"pin":"not-a-confirmation"}`)
	status, _ := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+session.ID+"/submit", invalid, authenticated.ViewToken)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid confirmation payload status = %d, want 400", status)
	}
	payload := encryptedApproval(t, daemon, session.ID, devices[0].DeviceID, 1, `{"approved":true}`)
	status, body := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+session.ID+"/submit", payload, authenticated.ViewToken)
	if status != http.StatusOK {
		t.Fatalf("confirmation submission = %d: %s", status, body)
	}
	result, err := daemon.service.sessions.Wait(t.Context(), session.ID, 1)
	if err != nil || result.Status != ipc.StatusApproved || len(result.PIN) != 0 {
		t.Fatalf("confirmation wait = %+v, %v", result, err)
	}
}

func TestWriteHTMLGzip(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/r/test", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	response := httptest.NewRecorder()
	writeHTML(response, req, "<!doctype html><title>test</title>")
	if response.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("HTML response was not gzipped")
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := io.ReadAll(reader)
	if err != nil || string(plaintext) != "<!doctype html><title>test</title>" {
		t.Fatalf("gzip HTML = %q, %v", plaintext, err)
	}
}

func TestFailureRateLimit(t *testing.T) {
	daemon := newTestDaemon(t, time.Second, 2)
	for i, want := range []int{http.StatusNotFound, http.StatusNotFound, http.StatusTooManyRequests} {
		status, _ := request(t, http.MethodPost, daemon.server.URL+"/api/pair/begin", []byte(`{"pair_id":"wrong"}`), "")
		if status != want {
			t.Fatalf("request %d status = %d, want %d", i+1, status, want)
		}
	}
}

func TestExpiredRequestPageIsGeneric404(t *testing.T) {
	daemon := newTestDaemon(t, 20*time.Millisecond, 10)
	session, err := daemon.service.sessions.Create(ipc.CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	status, body := request(t, http.MethodGet, daemon.server.URL+"/r/"+session.ID, nil, "")
	if status != http.StatusNotFound || !strings.Contains(string(body), "404 page not found") {
		t.Fatalf("expired /r = %d %q", status, body)
	}
}

func pairThroughHTTP(t *testing.T, daemon *testDaemon) PairTicket {
	t.Helper()
	ticket, err := daemon.service.pairs.Open("Test Phone")
	if err != nil {
		t.Fatal(err)
	}
	pairURL, _ := url.Parse(ticket.URL)
	status, page := request(t, http.MethodGet, daemon.server.URL+"/pair?id="+ticket.PairID, nil, "")
	if status != http.StatusOK || bytes.Contains(page, []byte(pairURL.Fragment)) {
		t.Fatalf("pair page = %d, fragment leaked: %v", status, bytes.Contains(page, []byte(pairURL.Fragment)))
	}
	status, body := request(t, http.MethodPost, daemon.server.URL+"/api/pair/begin", []byte(`{"pair_id":"`+ticket.PairID+`"}`), "")
	if status != http.StatusOK {
		t.Fatalf("pair begin = %d: %s", status, body)
	}
	var begin PairBegin
	if err := json.Unmarshal(body, &begin); err != nil {
		t.Fatal(err)
	}
	registration, err := daemon.authenticator.Register(begin.Creation.Response.Challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(pairBeginRequest{PairID: ticket.PairID, CredentialID: base64.RawURLEncoding.EncodeToString(daemon.authenticator.CredentialID())})
	status, body = request(t, http.MethodPost, daemon.server.URL+"/api/pair/begin", input, "")
	if status != http.StatusOK {
		t.Fatalf("pair assertion begin = %d: %s", status, body)
	}
	if err := json.Unmarshal(body, &begin); err != nil {
		t.Fatal(err)
	}
	assertion, err := daemon.authenticator.Assert(begin.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(pairURL.Fragment)
	envelope, err := pmcrypto.Encrypt(key, pmcrypto.PairAAD(ticket.PairID), daemon.kprf)
	if err != nil {
		t.Fatal(err)
	}
	finish := pairFinishRequest{PairID: ticket.PairID, Registration: registration, Assertion: assertion, EncryptedKPRF: envelope}
	malicious := finish
	malicious.Assertion = addPRFResults(t, assertion)
	input, _ = json.Marshal(malicious)
	status, _ = request(t, http.MethodPost, daemon.server.URL+"/api/pair/finish", input, "")
	if status != http.StatusBadRequest {
		t.Fatalf("pair finish with prf.results = %d, want 400", status)
	}
	input, _ = json.Marshal(finish)
	status, body = request(t, http.MethodPost, daemon.server.URL+"/api/pair/finish", input, "")
	if status != http.StatusOK {
		t.Fatalf("pair finish = %d: %s", status, body)
	}
	return ticket
}

func getBoot(t *testing.T, daemon *testDaemon, requestID string) ([]byte, bootData) {
	t.Helper()
	status, body := request(t, http.MethodGet, daemon.server.URL+"/r/"+requestID, nil, "")
	if status != http.StatusOK {
		t.Fatalf("GET /r = %d: %s", status, body)
	}
	start := bytes.Index(body, []byte(`<script id="boot" type="application/json">`)) + len(`<script id="boot" type="application/json">`)
	end := bytes.Index(body[start:], []byte("</script>")) + start
	var boot bootData
	if err := json.Unmarshal(body[start:end], &boot); err != nil {
		t.Fatal(err)
	}
	return body, boot
}

func authenticateRequest(t *testing.T, daemon *testDaemon, requestID string, boot bootData) (authResult, []byte) {
	t.Helper()
	assertion, err := daemon.authenticator.Assert(boot.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	status, _ := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+requestID+"/auth/finish", addPRFResults(t, assertion), "")
	if status != http.StatusBadRequest {
		t.Fatalf("auth finish with prf.results = %d, want 400", status)
	}
	status, body := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+requestID+"/auth/finish", assertion, "")
	if status != http.StatusOK {
		t.Fatalf("auth finish = %d: %s", status, body)
	}
	var result authResult
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	return result, assertion
}

func assertContext(t *testing.T, daemon *testDaemon, requestID, deviceID string, result authResult, description string) {
	t.Helper()
	key, err := pmcrypto.DeriveKey(daemon.kprf, requestID, pmcrypto.ContextInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer pmcrypto.Zero(key)
	plaintext, err := pmcrypto.Decrypt(key, pmcrypto.ContextAAD(requestID, deviceID), result.EncryptedContext)
	if err != nil {
		t.Fatal(err)
	}
	var request ipc.CreateRequest
	if err := json.Unmarshal(plaintext, &request); err != nil || request.VerifiedInfo.Description != description || request.CreatedAt.IsZero() {
		t.Fatalf("context = %s, %v", plaintext, err)
	}
}

func encryptedApproval(t *testing.T, daemon *testDaemon, requestID, deviceID string, attempt int, payload string) []byte {
	t.Helper()
	key, err := pmcrypto.DeriveKey(daemon.kprf, requestID, pmcrypto.PINInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer pmcrypto.Zero(key)
	envelope, err := pmcrypto.Encrypt(key, pmcrypto.PINAAD(requestID, deviceID, attempt), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(submitPayload{AttemptNo: attempt, EncryptedPayload: envelope})
	return body
}

func addPRFResults(t *testing.T, assertion []byte) []byte {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(assertion, &value); err != nil {
		t.Fatal(err)
	}
	value["clientExtensionResults"] = map[string]any{"prf": map[string]any{"results": map[string]any{"first": "must-not-leak"}}}
	result, _ := json.Marshal(value)
	return result
}

func request(t *testing.T, method, target string, body []byte, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-View-Token", token)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, data
}

func concurrentSubmits(target string, body []byte, token string, count int) []int {
	statuses := make(chan int, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-View-Token", token)
			response, err := http.DefaultClient.Do(req)
			if err != nil {
				statuses <- 0
				return
			}
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	var result []int
	for status := range statuses {
		result = append(result, status)
	}
	return result
}

func TestClosedPairingRoutesReturn404EvenForMalformedBodies(t *testing.T) {
	daemon := newTestDaemon(t, time.Second, 10)
	for _, path := range []string{"/api/pair/begin", "/api/pair/finish"} {
		status, _ := request(t, http.MethodPost, daemon.server.URL+path, []byte("{not json"), "")
		if status != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, status)
		}
	}
}

func TestUnknownRequestIDsReturn404WithoutAllocatingState(t *testing.T) {
	daemon := newTestDaemon(t, time.Second, 100)
	base := daemon.server.URL + "/api/req/unknown-id"
	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPost, "/submit", []byte(`{"attempt_no":1,"encrypted_payload":{"iv":"AA","ciphertext":"AA"}}`)},
		{http.MethodPost, "/reject", []byte(`{"attempt_no":1}`)},
		{http.MethodGet, "/status", nil},
	} {
		status, _ := request(t, tc.method, base+tc.path, tc.body, "token")
		if status != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", tc.path, status)
		}
	}
	daemon.service.mu.Lock()
	defer daemon.service.mu.Unlock()
	if len(daemon.service.requests) != 0 {
		t.Fatalf("unknown IDs created %d request states", len(daemon.service.requests))
	}
}

func TestRetryKeepsViewTokenUsableAfterOriginalDeadline(t *testing.T) {
	daemon := newTestDaemon(t, 400*time.Millisecond, 10)
	pairThroughHTTP(t, daemon)
	devices, _ := daemon.devices.List()
	deviceID := devices[0].DeviceID
	session, err := daemon.service.sessions.Create(ipc.CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	_, boot := getBoot(t, daemon, session.ID)
	authenticated, _ := authenticateRequest(t, daemon, session.ID, boot)
	time.Sleep(300 * time.Millisecond)
	first := encryptedApproval(t, daemon, session.ID, deviceID, 1, `{"pin":"wrong"}`)
	if status, body := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+session.ID+"/submit", first, authenticated.ViewToken); status != http.StatusOK {
		t.Fatalf("first submit = %d: %s", status, body)
	}
	if _, err := daemon.service.sessions.Retry(session.ID, 1, "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	// Past the first attempt's original deadline (400 ms + grace not yet consumed by retry).
	time.Sleep(200 * time.Millisecond)
	second := encryptedApproval(t, daemon, session.ID, deviceID, 2, `{"pin":"right"}`)
	if status, body := request(t, http.MethodPost, daemon.server.URL+"/api/req/"+session.ID+"/submit", second, authenticated.ViewToken); status != http.StatusOK {
		t.Fatalf("retry submit = %d: %s", status, body)
	}
}

func TestFailedOutcomeAndTokenDestroyedAfterFinalStatus(t *testing.T) {
	daemon := newTestDaemon(t, 2*time.Second, 10)
	pairThroughHTTP(t, daemon)
	session, _ := daemon.service.sessions.CreateForUID(0, ipc.CreateRequest{Type: "gpg", Mode: "pin"})
	_, boot := getBoot(t, daemon, session.ID)
	authenticated, _ := authenticateRequest(t, daemon, session.ID, boot)
	if err := daemon.service.sessions.CloseForUID(0, session.ID, "failed", "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	status, body := request(t, http.MethodGet, daemon.server.URL+"/api/req/"+session.ID+"/status", nil, authenticated.ViewToken)
	if status != http.StatusOK || !strings.Contains(string(body), `"failed"`) || !strings.Contains(string(body), "Bad passphrase") {
		t.Fatalf("final status = %d: %s", status, body)
	}
	if status, _ = request(t, http.MethodGet, daemon.server.URL+"/api/req/"+session.ID+"/status", nil, authenticated.ViewToken); status != http.StatusUnauthorized {
		t.Fatalf("token reuse status = %d, want 401", status)
	}
}

func TestRateLimitNotResetBySuccessAndHonorsLoopbackProxyHeaders(t *testing.T) {
	daemon := newTestDaemon(t, time.Second, 2)
	post := func(ip string) int {
		req, _ := http.NewRequest(http.MethodPost, daemon.server.URL+"/api/pair/begin", strings.NewReader(`{"pair_id":"x"}`))
		req.Header.Set("CF-Connecting-IP", ip)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	post("198.51.100.1")
	post("198.51.100.1")
	if status := post("198.51.100.1"); status != http.StatusTooManyRequests {
		t.Fatalf("third request = %d, want 429", status)
	}
	if status := post("198.51.100.2"); status != http.StatusNotFound {
		t.Fatalf("other client = %d, want 404", status)
	}
	// A successful request must not clear the first client's failure count.
	if status, _ := request(t, http.MethodGet, daemon.server.URL+"/healthz", nil, ""); status != http.StatusOK {
		t.Fatal("healthz failed")
	}
	if status := post("198.51.100.1"); status != http.StatusTooManyRequests {
		t.Fatalf("after success = %d, want 429", status)
	}
}

func TestClientIPIgnoresProxyHeadersFromRemotePeers(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:4000"
	req.Header.Set("CF-Connecting-IP", "198.51.100.1")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("remote peer IP = %q", got)
	}
	req.RemoteAddr = "127.0.0.1:4000"
	req.Header.Del("CF-Connecting-IP")
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 198.51.100.7")
	if got := clientIP(req); got != "198.51.100.7" {
		t.Fatalf("loopback XFF IP = %q", got)
	}
}

func TestDecodeJSONStringBytes(t *testing.T) {
	for raw, want := range map[string]string{
		`"abc"`:                "abc",
		`"a\"b\\c\/d"`:         `a"b\c/d`,
		`"line\nrow\t"`:        "line\nrow\t",
		`"\u00e9\ud83d\ude00"`: "é😀",
		`null`:                 "",
	} {
		got, err := decodeJSONStringBytes([]byte(raw))
		if err != nil || string(got) != want {
			t.Fatalf("decode %s = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := decodeJSONStringBytes([]byte(`"bad\q"`)); err == nil {
		t.Fatal("expected bad escape to fail")
	}
}

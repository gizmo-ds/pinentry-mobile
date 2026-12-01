package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pmcrypto "github.com/gizmo-ds/pinentry-mobile/internal/crypto"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/testutil/softauth"
	"github.com/go-webauthn/webauthn/protocol"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestNotificationFailureLogExcludesSensitiveData(t *testing.T) {
	called := make(chan struct{}, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer endpoint.Close()
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	configPath := filepath.Join(t.TempDir(), "daemon.toml")
	contents := fmt.Sprintf(`[server]
listen = "127.0.0.1:0"
socket_path = %q
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
[notifier]
provider = "ntfy"
[notifier.ntfy]
server = %q
topic = "audit-topic"
token = "local-secret-token"
`, socket, filepath.Join(t.TempDir(), "devices.json"), endpoint.URL)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var logs lockedBuffer
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, []string{"--config", configPath}, &logs) }()
	client := ipc.NewClient(socket)
	defer client.CloseIdleConnections()
	waitDaemonHealth(t, client)
	_, err := client.CreateSession(context.Background(), ipc.CreateRequest{
		Type: "gpg", Mode: "pin", VaultKeyID: "vault-secret",
		VerifiedInfo: ipc.VerifiedInfo{Description: "pin-should-not-leak"},
	})
	if err != nil {
		t.Fatal(err)
	}
	<-called
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	output := logs.String()
	if !strings.Contains(output, "notification failed") {
		t.Fatalf("missing notification error: %q", output)
	}
	for _, secret := range []string{"pin-should-not-leak", "vault-secret", "local-secret-token", "audit-topic", "super-secret-kprf"} {
		if strings.Contains(output, secret) {
			t.Fatalf("log contains sensitive marker %q: %q", secret, output)
		}
	}
}

func TestEndToEndLogsExcludeSecretsAndTransportTopic(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	configPath := filepath.Join(t.TempDir(), "daemon.toml")
	devicesPath := filepath.Join(t.TempDir(), "devices.json")
	const (
		secretTopic   = "audit-secret-ntfy-topic-xyz"
		secretToken   = "audit-secret-ntfy-token-xyz"
		secretPIN     = "audit-secret-passphrase-987"
		secretKeygrip = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		secretDesc    = "audit-secret-description"
		secretVault   = "audit-vault-secret"
	)
	contents := fmt.Sprintf(`[server]
listen = "127.0.0.1:0"
socket_path = %q
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
[security]
request_timeout_sec = 5
pair_timeout_sec = 10
[notifier]
provider = "ntfy"
[notifier.ntfy]
server = "http://127.0.0.1:1"
topic = %q
token = %q
`, socket, devicesPath, secretTopic, secretToken)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var logs lockedBuffer
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, []string{"--config", configPath}, &logs) }()

	client := ipc.NewClient(socket)
	defer client.CloseIdleConnections()
	waitDaemonHealth(t, client)
	baseURL := waitDaemonPublicURL(t, &logs)

	// 1. Pair via real admin IPC + real public HTTP.
	ticket, err := client.OpenPair(context.Background(), "Audit Phone")
	if err != nil {
		t.Fatal(err)
	}
	pairURL, err := url.Parse(ticket.URL)
	if err != nil {
		t.Fatal(err)
	}
	kPair, err := base64.RawURLEncoding.DecodeString(pairURL.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	kPRF := bytes.Repeat([]byte{0x42}, 32)
	authenticator, err := softauth.New("example.com", "https://pin.example.com", []byte("pinentry-mobile-v1"))
	if err != nil {
		t.Fatal(err)
	}
	var beginResp struct {
		Creation  *protocol.CredentialCreation  `json:"creation"`
		Assertion *protocol.CredentialAssertion `json:"assertion"`
	}
	httpJSON(t, http.MethodPost, baseURL+"/api/pair/begin", map[string]string{"pair_id": ticket.PairID}, "", &beginResp)
	registration, err := authenticator.Register(beginResp.Creation.Response.Challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	httpJSON(t, http.MethodPost, baseURL+"/api/pair/begin", map[string]string{
		"pair_id":       ticket.PairID,
		"credential_id": base64.RawURLEncoding.EncodeToString(authenticator.CredentialID()),
	}, "", &beginResp)
	pairAssertion, err := authenticator.Assert(beginResp.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	encKPRF, err := pmcrypto.Encrypt(kPair, pmcrypto.PairAAD(ticket.PairID), kPRF)
	if err != nil {
		t.Fatal(err)
	}
	httpJSON(t, http.MethodPost, baseURL+"/api/pair/finish", map[string]any{
		"pair_id":         ticket.PairID,
		"registration":    json.RawMessage(registration),
		"assertion":       json.RawMessage(pairAssertion),
		"encrypted_k_prf": encKPRF,
	}, "", nil)

	// 2. Create session (triggers unreachable ntfy notification error).
	session, err := client.CreateSession(context.Background(), ipc.CreateRequest{
		Type:         "gpg",
		Mode:         "pin",
		VaultKeyID:   secretVault,
		VerifiedInfo: ipc.VerifiedInfo{Description: secretDesc, Keygrip: secretKeygrip},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Authenticate and submit encrypted PIN over public HTTP.
	pageBytes := httpGet(t, baseURL+"/r/"+session.ID)
	start := bytes.Index(pageBytes, []byte(`<script id="boot" type="application/json">`)) + len(`<script id="boot" type="application/json">`)
	end := bytes.Index(pageBytes[start:], []byte("</script>")) + start
	var boot struct {
		Assertion protocol.CredentialAssertion `json:"assertion"`
	}
	if err := json.Unmarshal(pageBytes[start:end], &boot); err != nil {
		t.Fatal(err)
	}
	reqAssertion, err := authenticator.Assert(boot.Assertion.Response.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	var authResp struct {
		ViewToken string `json:"view_token"`
		DeviceID  string `json:"device_id"`
	}
	httpRawJSON(t, http.MethodPost, baseURL+"/api/req/"+session.ID+"/auth/finish", reqAssertion, "", &authResp)

	pinKey, err := pmcrypto.DeriveKey(kPRF, session.ID, pmcrypto.PINInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer pmcrypto.Zero(pinKey)
	pinJSON, _ := json.Marshal(map[string]string{"pin": secretPIN})
	encPIN, err := pmcrypto.Encrypt(pinKey, pmcrypto.PINAAD(session.ID, authResp.DeviceID, 1), pinJSON)
	if err != nil {
		t.Fatal(err)
	}
	httpJSON(t, http.MethodPost, baseURL+"/api/req/"+session.ID+"/submit", map[string]any{
		"attempt_no":        1,
		"encrypted_payload": encPIN,
	}, authResp.ViewToken, nil)

	// 4. Consume PIN via IPC WaitSession.
	waitRes, err := client.WaitSession(context.Background(), session.ID, 1)
	if err != nil || string(waitRes.PIN) != secretPIN {
		t.Fatalf("WaitSession = %+v, %v", waitRes, err)
	}

	// Wait briefly for async notification failure log to flush, then shut down.
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "notification failed") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for notification failure log: %q", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	output := logs.String()
	for _, secret := range []string{
		secretPIN,
		secretKeygrip,
		secretTopic,
		secretToken,
		secretDesc,
		secretVault,
		authResp.ViewToken,
		pairURL.Fragment,
		string(kPRF),
		base64.StdEncoding.EncodeToString(kPRF),
		base64.RawURLEncoding.EncodeToString(kPRF),
		hex.EncodeToString(kPRF),
	} {
		if secret != "" && strings.Contains(output, secret) {
			t.Fatalf("daemon log leaked sensitive value %q:\n%s", secret, output)
		}
	}
}

func waitDaemonHealth(t *testing.T, client *ipc.Client) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := client.Health(context.Background()); err == nil {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitDaemonPublicURL(t *testing.T, logs *lockedBuffer) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		out := logs.String()
		if idx := strings.Index(out, " and "); idx >= 0 {
			line := out[idx+5:]
			if nl := strings.IndexByte(line, '\n'); nl >= 0 {
				return "http://" + strings.TrimSpace(line[:nl])
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon listen address not logged: %q", out)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func httpGet(t *testing.T, target string) []byte {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, %v: %s", target, resp.StatusCode, err, data)
	}
	return data
}

func httpJSON(t *testing.T, method, target string, body any, token string, out any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	httpRawJSON(t, method, target, raw, token, out)
}

func httpRawJSON(t *testing.T, method, target string, raw []byte, token string, out any) {
	t.Helper()
	req, err := http.NewRequest(method, target, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-View-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("%s %s = %d: %s", method, target, resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatal(err)
		}
	}
}

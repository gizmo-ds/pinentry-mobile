package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"testing"
)

func TestRoundTripAndAttemptBinding(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	requestID := "0123456789abcdef0123456789abcdef"
	key, err := DeriveKey(master, requestID, PINInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer Zero(key)
	envelope, err := Encrypt(key, PINAAD(requestID, "device-a", 1), []byte(`{"pin":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Decrypt(key, PINAAD(requestID, "device-a", 1), envelope)
	if err != nil || string(plaintext) != `{"pin":"secret"}` {
		t.Fatalf("round trip = %q, %v", plaintext, err)
	}
	if _, err := Decrypt(key, PINAAD(requestID, "device-a", 2), envelope); err == nil {
		t.Fatal("ciphertext from attempt 1 authenticated for attempt 2")
	}
	if _, err := Decrypt(key, PINAAD("different-request", "device-a", 1), envelope); err == nil {
		t.Fatal("ciphertext authenticated for a different request")
	}
}

func TestNodeWebCryptoInteroperability(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	master := []byte("0123456789abcdef0123456789abcdef")
	requestID := "0123456789abcdef0123456789abcdef"
	deviceID := "device-a"
	contextKey, err := DeriveKey(master, requestID, ContextInfo)
	if err != nil {
		t.Fatal(err)
	}
	contextPlaintext := []byte(`{"mode":"pin","description":"sign test"}`)
	contextEnvelope, err := Encrypt(contextKey, ContextAAD(requestID, deviceID), contextPlaintext)
	Zero(contextKey)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]any{
		"master":    base64.RawURLEncoding.EncodeToString(master),
		"requestID": requestID,
		"deviceID":  deviceID,
		"context":   contextEnvelope,
		"expected":  string(contextPlaintext),
	})
	if err != nil {
		t.Fatal(err)
	}
	script := `
const { webcrypto } = require('crypto');
const fs = require('fs');
const enc = new TextEncoder();
const dec = new TextDecoder();
const decode = s => Uint8Array.from(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
const encode = b => Buffer.from(b).toString('base64url');
async function derive(master, requestID, info) {
  const material = await webcrypto.subtle.importKey('raw', decode(master), 'HKDF', false, ['deriveKey']);
  return webcrypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: enc.encode(requestID), info: enc.encode(info)}, material, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
(async () => {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const contextKey = await derive(input.master, input.requestID, 'pinentry-ctx-v1');
  const context = await webcrypto.subtle.decrypt({name: 'AES-GCM', iv: decode(input.context.iv), additionalData: enc.encode(input.requestID + ':' + input.deviceID + ':ctx')}, contextKey, decode(input.context.ciphertext));
  if (dec.decode(context) !== input.expected) throw new Error('Go context mismatch');
  const pinKey = await derive(input.master, input.requestID, 'pinentry-pin-v1');
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const payload = enc.encode(JSON.stringify({pin: 'web-crypto-secret'}));
  const ciphertext = await webcrypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: enc.encode(input.requestID + ':' + input.deviceID + ':pin:2')}, pinKey, payload);
  console.log(JSON.stringify({iv: encode(iv), ciphertext: encode(ciphertext)}));
})().catch(err => { console.error(err); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node Web Crypto: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	var response Envelope
	if err := json.Unmarshal(output, &response); err != nil {
		t.Fatal(err)
	}
	pinKey, err := DeriveKey(master, requestID, PINInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer Zero(pinKey)
	plaintext, err := Decrypt(pinKey, PINAAD(requestID, deviceID, 2), response)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		PIN string `json:"pin"`
	}
	if err := json.Unmarshal(plaintext, &payload); err != nil || payload.PIN != "web-crypto-secret" {
		t.Fatalf("browser payload = %s, %v", plaintext, err)
	}
}

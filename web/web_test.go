package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gizmo-ds/pinentry-mobile/web/internal/minify"
)

func TestDistMatchesSource(t *testing.T) {
	for name, embedded := range map[string]string{
		"pair.html":    pairPage,
		"approve.html": approvePage,
	} {
		src, err := os.ReadFile(filepath.Join("src", name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := minify.HTML(string(src))
		if err != nil {
			t.Fatal(err)
		}
		if embedded != got {
			t.Fatalf("web/dist/%s is out of date; run 'go generate ./web'", name)
		}
	}
}

func TestPairPageIsInteractiveAndSelfContained(t *testing.T) {
	page := Pair([]byte(`{"pair_id":"pair-test"}`))
	for _, expected := range []string{"Create Passkey", "navigator.credentials.create", "navigator.credentials.get", "history.replaceState", "encrypted_k_prf", "parseCreationOptionsFromJSON", "parseRequestOptionsFromJSON", "pair-test"} {
		if !strings.Contains(page, expected) {
			t.Fatalf("pair page is missing %q", expected)
		}
	}
	for _, forbidden := range []string{"<script src", "stylesheet", "__PM_BOOT__", "JSON.stringify(credential)", "JSON.stringify(proof)"} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("pair page contains %q", forbidden)
		}
	}
	if size := gzipSize(t, page); size >= 5*1024 {
		t.Fatalf("pair page gzip size = %d, want < 5 KB", size)
	}
}

func TestApprovePageMeetsWeakNetworkBudget(t *testing.T) {
	page := Approve([]byte(`{"request_id":"request-test","expires_at":"2026-12-01T12:00:00Z"}`))
	for _, expected := range []string{"Verify Passkey", "autocomplete=\"off\"", "autocorrect=\"off\"", "autocapitalize=\"off\"", "spellcheck=\"false\"", "Reject", "navigator.credentials.get", "parseRequestOptionsFromJSON", "pinentry-ctx-v1", "pinentry-pin-v1", `"retry"`, "request-test"} {
		if !strings.Contains(page, expected) {
			t.Fatalf("approval page is missing %q", expected)
		}
	}
	for _, expected := range []string{`<template id="pinTpl">`, `id="pinSlot"`, `"gpg"`, `"failed"`} {
		if !strings.Contains(page, expected) {
			t.Fatalf("approval page is missing %q", expected)
		}
	}
	if before, _, _ := strings.Cut(page, `<template id="pinTpl">`); strings.Contains(before, `id="pin"`) {
		t.Fatal("password input must only exist inside the template, not in the confirm-mode DOM")
	}
	for _, forbidden := range []string{"<script src", "stylesheet", "localStorage", "__PM_BOOT__", "JSON.stringify(proof)"} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("approval page contains %q", forbidden)
		}
	}
	if size := gzipSize(t, page); size >= 5*1024 {
		t.Fatalf("approval page gzip size = %d, want < 5 KB", size)
	} else {
		t.Logf("approval page gzip size = %d bytes", size)
	}
}

func gzipSize(t *testing.T, page string) int {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(writer, page); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Len()
}

func TestApprovePageStaysUnderBudgetWithTwoCredentials(t *testing.T) {
	credential := strings.Repeat("A", 86)
	boot := `{"request_id":"` + strings.Repeat("f", 32) + `","expires_at":"2026-12-01T12:00:00.123456789Z","assertion":{"publicKey":{"challenge":"` + strings.Repeat("c", 43) +
		`","timeout":300000,"rpId":"pin.example.com","allowCredentials":[{"type":"public-key","id":"` + credential + `"},{"type":"public-key","id":"` + credential + `"}],"userVerification":"required","extensions":{"prf":{"evalByCredential":{"` +
		credential + `":{"first":"` + strings.Repeat("s", 43) + `"},"` + strings.Repeat("B", 86) + `":{"first":"` + strings.Repeat("t", 43) + `"}}}}}}}`
	if size := gzipSize(t, Approve([]byte(boot))); size >= 5*1024 {
		t.Fatalf("approval page gzip size with two credentials = %d, want < 5 KB", size)
	} else {
		t.Logf("two-credential gzip size = %d bytes", size)
	}
}

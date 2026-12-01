package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestPairPageIsInteractiveAndSelfContained(t *testing.T) {
	page := Pair([]byte(`{"pair_id":"pair-test"}`))
	for _, expected := range []string{"创建 Passkey 并配对", "navigator.credentials.create", "navigator.credentials.get", "history.replaceState", "encrypted_k_prf", "pair-test"} {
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
	for _, expected := range []string{"验证 Passkey", "autocomplete=\"off\"", "autocorrect=\"off\"", "autocapitalize=\"off\"", "spellcheck=\"false\"", "拒绝操作", "navigator.credentials.get", "pinentry-ctx-v1", "pinentry-pin-v1", "status==='retry'", "request-test"} {
		if !strings.Contains(page, expected) {
			t.Fatalf("approval page is missing %q", expected)
		}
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

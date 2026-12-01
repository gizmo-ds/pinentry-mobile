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

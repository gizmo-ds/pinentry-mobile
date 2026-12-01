package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorCommandReportsFailures(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.toml")
	code := execute(context.Background(), "pinentry-mobile", []string{"doctor", "--config", missing}, nil, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "[FAIL] Config & Privilege Separation") || !strings.Contains(stdout.String(), "Desktop Routing Preview") {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "diagnostics failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

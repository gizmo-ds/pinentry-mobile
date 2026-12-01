package deploy

import (
	"os"
	"strings"
	"testing"
)

func TestUserUnitPreservesHostUserNamespace(t *testing.T) {
	data, err := os.ReadFile("pinentry-mobile-user.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, directive := range []string{"PrivateTmp=", "ProtectSystem=", "ProtectKernelTunables=", "ProtectControlGroups="} {
		if strings.Contains(string(data), directive) {
			t.Fatalf("user unit contains %s, which can enable PrivateUsers and break SO_PEERCRED executable checks", directive)
		}
	}
}

func TestSystemUnitRetainsHardening(t *testing.T) {
	data, err := os.ReadFile("pinentry-mobile.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"User=pinentry-mobile", "ProtectHome=yes", "ProtectSystem=strict", "NoNewPrivileges=yes", "RuntimeDirectory=pinentry-mobile", "StateDirectory=pinentry-mobile", "SystemCallFilter=~capset"} {
		if !strings.Contains(string(data), expected) {
			t.Fatalf("system unit is missing %s", expected)
		}
	}
}

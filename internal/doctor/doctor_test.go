package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

func TestConfigAndDaemonChecks(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "daemon.sock")
	devicesPath := filepath.Join(dir, "devices.json")
	devices := store.New(devicesPath)
	if err := devices.Add(store.Device{
		DeviceID: "device-a", Name: "Test Phone", CredentialID: []byte("credential"), PublicKey: []byte("public"),
		PRFSalt: bytes.Repeat([]byte{1}, 32), KPRF: bytes.Repeat([]byte{2}, 32),
		CreatedAt: time.Now().UTC(), PRFEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	server, err := ipc.Listen(socket, "", "test", "mobile", ipc.NewManager(time.Second), ipc.WithDeviceCount(func() int { return 1 }))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	configPath := filepath.Join(dir, "config.toml")
	contents := fmt.Sprintf(`[server]
socket_path = %q
rp_id = "example.com"
rp_origins = ["https://pin.example.com"]
public_base_url = "https://pin.example.com"
[storage]
devices_file = %q
`, socket, devicesPath)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runner{opts: Options{ConfigPath: configPath}, cfg: config.Default()}
	r.checkConfig()
	r.checkDaemon(context.Background())
	report := r.report
	if report.Failed() || len(report.Checks) != 2 || report.Checks[0].Status != Pass || report.Checks[1].Status != Pass {
		t.Fatalf("report = %+v", report)
	}
	var output bytes.Buffer
	report.Print(&output)
	if !bytes.Contains(output.Bytes(), []byte("[PASS] 配置、权限与设备")) || !bytes.Contains(output.Bytes(), []byte("1 台有效 PRF 设备")) {
		t.Fatalf("output = %s", output.String())
	}
}

func TestOriginValidation(t *testing.T) {
	for _, valid := range []string{"https://example.com", "https://pin.example.com"} {
		if err := sameRootHTTPS(valid, "example.com"); err != nil {
			t.Fatalf("valid origin %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"http://pin.example.com", "https://example.org", "not-a-url"} {
		if err := sameRootHTTPS(invalid, "example.com"); err == nil {
			t.Fatalf("invalid origin %q passed", invalid)
		}
	}
}

func TestPeerResetHint(t *testing.T) {
	// 无 socket_group 时不触发
	if peerResetHint("", fmt.Errorf("connection reset by peer")) {
		t.Fatal("should not hint when socket_group is empty")
	}
	// 有组但错误不匹配时不触发
	if peerResetHint("shim", fmt.Errorf("connection refused")) {
		t.Fatal("should not hint when error lacks 'reset by peer'")
	}
	// 有组且错误匹配时触发
	if !peerResetHint("shim", fmt.Errorf("read tcp: connection reset by peer")) {
		t.Fatal("should hint when socket_group is set and error contains 'reset by peer'")
	}
}

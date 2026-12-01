package doctor

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

func TestFullIsolatedReport(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "daemon.sock")
	devicesPath := filepath.Join(dir, "devices.json")
	devices := store.New(devicesPath)
	if err := devices.Add(store.Device{
		DeviceID: "device-a", Name: "Test Phone", CredentialID: []byte("credential"), PublicKey: []byte("public"),
		PRFSalt: []byte("11111111111111111111111111111111"), KPRF: []byte("22222222222222222222222222222222"),
		CreatedAt: time.Now().UTC(), PRFEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	ipcServer, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second), ipc.WithDeviceCount(func() int { return 1 }))
	if err != nil {
		t.Fatal(err)
	}
	go ipcServer.Serve()
	defer ipcServer.Close()

	public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			io.WriteString(w, "ok")
		}
	}))
	defer public.Close()
	publicURL := strings.Replace(public.URL, "127.0.0.1", "example.com", 1)
	daemonPath := filepath.Join(dir, "daemon.toml")
	daemonContents := fmt.Sprintf(`[server]
socket_path = %q
rp_id = "example.com"
rp_origins = [%q]
public_base_url = %q
[storage]
devices_file = %q
[notifier]
provider = "ntfy"
`, socket, publicURL, publicURL, devicesPath)
	if err := os.WriteFile(daemonPath, []byte(daemonContents), 0o600); err != nil {
		t.Fatal(err)
	}
	clientPath := filepath.Join(dir, "client.toml")
	if err := os.WriteFile(clientPath, []byte(fmt.Sprintf("[ipc]\nsocket_path = %q\n[routing]\nmode = \"mobile\"\n", socket)), 0o600); err != nil {
		t.Fatal(err)
	}

	home := filepath.Join(dir, "gnupg")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	executable, _ := os.Executable()
	agentConfig := fmt.Sprintf("pinentry-program %s\nignore-cache-for-signing\n", executable)
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte(agentConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNUPGHOME", home)
	launch := exec.Command("gpgconf", "--homedir", home, "--launch", "gpg-agent")
	launch.Env = os.Environ()
	if output, err := launch.CombinedOutput(); err != nil {
		t.Fatalf("launch GPG agent: %v\n%s", err, output)
	}
	t.Cleanup(func() { exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run() })

	sshSocket := filepath.Join(dir, "agent.sock")
	t.Setenv("SSH_ASKPASS", executable)
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	t.Setenv("SSH_AUTH_SOCK", sshSocket)
	sshAgent := exec.Command("ssh-agent", "-D", "-a", sshSocket)
	sshAgent.Env = os.Environ()
	if err := sshAgent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshAgent.Process.Kill(); sshAgent.Wait() })
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(sshSocket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SSH agent did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	push := &recordingNotifier{}
	publicClient := public.Client()
	transport := publicClient.Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, public.Listener.Addr().String())
	}
	publicClient.Transport = transport
	report := Run(context.Background(), Options{
		ClientConfigPath: clientPath, DaemonConfigPath: daemonPath, HTTPClient: publicClient, Notifier: push, TestNotify: true,
	})
	if report.Failed() || len(report.Checks) != 6 {
		t.Fatalf("full report = %+v", report)
	}
	for i, name := range []string{"Config & Privilege Separation", "Daemon & UDS", "GPG & Signing Cache", "SSH & ssh-add -c", "Desktop Routing Preview", "Public Endpoint & Notifications"} {
		if report.Checks[i].Name != name {
			t.Fatalf("check %d = %q, want %q", i, report.Checks[i].Name, name)
		}
	}
	if report.Checks[4].Status != Pass || report.Checks[5].Status != Pass || !push.event.Test {
		t.Fatalf("routing/endpoint/notify = %+v %+v %+v", report.Checks[4], report.Checks[5], push.event)
	}
	if report.Checks[3].Status != Pass && report.Checks[3].Status != Warn {
		t.Fatalf("SSH check = %+v", report.Checks[3])
	}
	var output strings.Builder
	report.Print(&output)
	if strings.Contains(output.String(), "22222222222222222222222222222222") {
		t.Fatal("doctor output leaked K_prf")
	}
}

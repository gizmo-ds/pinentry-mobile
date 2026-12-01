package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGPGCheckWithIsolatedAgent(t *testing.T) {
	home := filepath.Join(t.TempDir(), "gnupg")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	executable, _ := os.Executable()
	contents := fmt.Sprintf("pinentry-program %s\nignore-cache-for-signing\nallow-loopback-pinentry\n", executable)
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNUPGHOME", home)
	command := exec.Command("gpgconf", "--homedir", home, "--launch", "gpg-agent")
	command.Env = os.Environ()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("launch isolated gpg-agent: %v\n%s", err, output)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent")
		cmd.Run()
	})
	r := &runner{}
	r.checkGPG(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Pass {
		t.Fatalf("GPG report = %+v", r.report.Checks)
	}
}

func TestSSHCheckWithIsolatedAgent(t *testing.T) {
	executable, _ := os.Executable()
	socket := filepath.Join(t.TempDir(), "agent.sock")
	t.Setenv("SSH_ASKPASS", executable)
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	t.Setenv("SSH_AUTH_SOCK", socket)
	agent := exec.Command("ssh-agent", "-D", "-a", socket)
	agent.Env = os.Environ()
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait() })
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-agent did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r := &runner{}
	r.checkSSH(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Warn {
		t.Fatalf("SSH report = %+v", r.report.Checks)
	}
	if !strings.Contains(r.report.Checks[0].Detail, strconv.Itoa(agent.Process.Pid)) || !strings.Contains(r.report.Checks[0].Detail, "未核实") {
		t.Fatalf("SSH report did not identify peer and limitation: %+v", r.report.Checks[0])
	}
}

func TestOpenSSHVersion(t *testing.T) {
	if !openSSHAtLeast84("OpenSSH_8.4p1") || !openSSHAtLeast84("OpenSSH_10.6p1, OpenSSL 4.0") {
		t.Fatal("supported OpenSSH version rejected")
	}
	if openSSHAtLeast84("OpenSSH_8.3p1") || openSSHAtLeast84("unknown") {
		t.Fatal("unsupported OpenSSH version accepted")
	}
}

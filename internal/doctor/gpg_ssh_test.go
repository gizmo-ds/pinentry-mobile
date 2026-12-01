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
	if !strings.Contains(r.report.Checks[0].Detail, strconv.Itoa(agent.Process.Pid)) || !strings.Contains(r.report.Checks[0].Detail, "unverified") {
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

func TestGPGConfOptionEnabledParsing(t *testing.T) {
	listed := []byte("ignore-cache-for-signing:8:0:desc:0:0::::\nother:8:0:desc:0:0::::1\n")
	if gpgConfOptionEnabled(listed, "ignore-cache-for-signing") {
		t.Fatal("a listed but unset option must not count as enabled")
	}
	enabled := []byte("ignore-cache-for-signing:8:0:desc:0:0::::1\n")
	if !gpgConfOptionEnabled(enabled, "ignore-cache-for-signing") || gpgConfOptionEnabled(enabled, "missing") {
		t.Fatal("enabled option parsing is wrong")
	}
}

func TestGPGConfOptionEnabledAgainstRealGpgconf(t *testing.T) {
	if _, err := exec.LookPath("gpgconf"); err != nil {
		t.Skip("gpgconf is not installed")
	}
	list := func(config string) []byte {
		home := filepath.Join(t.TempDir(), "gnupg")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if config != "" {
			if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		output, err := exec.Command("gpgconf", "--homedir", home, "--list-options", "gpg-agent").Output()
		if err != nil {
			t.Fatal(err)
		}
		return output
	}
	if gpgConfOptionEnabled(list(""), "ignore-cache-for-signing") {
		t.Fatal("empty GNUPGHOME reported the option as enabled")
	}
	if !gpgConfOptionEnabled(list("ignore-cache-for-signing\n"), "ignore-cache-for-signing") {
		t.Fatal("configured option was not reported as enabled")
	}
}

package askpass

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

const (
	helperSocketEnv = "PINENTRY_MOBILE_TEST_SOCKET"
	helperFileEnv   = "PINENTRY_MOBILE_TEST_SESSION_FILE"
	helperSSHEnv    = "PINENTRY_MOBILE_TEST_SSH_HELPER"
)

type notifyingSSHClient struct {
	*ipc.Client
	sessionFile string
}

func (c notifyingSSHClient) CreateSession(ctx context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	session, err := c.Client.CreateSession(ctx, req)
	if err == nil {
		err = os.WriteFile(c.sessionFile, []byte(session.ID), 0o600)
	}
	return session, err
}

func TestSSHAskpassHelper(t *testing.T) {
	if os.Getenv(helperSSHEnv) != "1" {
		return
	}
	separator := 0
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i + 1
			break
		}
	}
	client := notifyingSSHClient{Client: ipc.NewClient(os.Getenv(helperSocketEnv)), sessionFile: os.Getenv(helperFileEnv)}
	err := Run(context.Background(), os.Args[separator:], os.Getenv("SSH_ASKPASS_PROMPT"), client, os.Stdout)
	client.CloseIdleConnections()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestSSHAddConfirmThroughUDS(t *testing.T) {
	sshAgent, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("ssh-agent is not installed")
	}
	sshAdd, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skip("ssh-add is not installed")
	}
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	sessionFile := filepath.Join(t.TempDir(), "session-id")
	wrapper := filepath.Join(t.TempDir(), "askpass-helper")
	script := fmt.Sprintf("#!/bin/sh\nexport %s=%q\nexport %s=%q\nexport %s=1\nexec %q -test.run=TestSSHAskpassHelper -- \"$@\"\n", helperSocketEnv, socket, helperFileEnv, sessionFile, helperSSHEnv, executable)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	manager := ipc.NewManager(10 * time.Second)
	server, err := ipc.Listen(socket, "", "test", "mobile", manager)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })

	key := filepath.Join(t.TempDir(), "id_ed25519")
	command := exec.Command(sshKeygen, "-q", "-t", "ed25519", "-N", "", "-C", "m1-test", "-f", key)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generate SSH key: %v\n%s", err, output)
	}
	agentSocket := filepath.Join(t.TempDir(), "agent.sock")
	agent := exec.Command(sshAgent, "-D", "-a", agentSocket)
	agent.Env = append(os.Environ(), "SSH_ASKPASS="+wrapper, "SSH_ASKPASS_REQUIRE=force")
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		agent.Process.Kill()
		agent.Wait()
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(agentSocket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-agent did not create its socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	agentEnv := append(os.Environ(), "SSH_AUTH_SOCK="+agentSocket, "SSH_ASKPASS="+wrapper, "SSH_ASKPASS_REQUIRE=force")
	command = exec.Command(sshAdd, "-c", key)
	command.Env = agentEnv
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add -c: %v\n%s", err, output)
	}

	message := []byte("pinentry mobile M1 SSH confirmation\n")
	input := filepath.Join(t.TempDir(), "message.txt")
	if err := os.WriteFile(input, message, 0o600); err != nil {
		t.Fatal(err)
	}
	approved := make(chan error, 1)
	go func() { approved <- approveSSHSession(manager, sessionFile) }()
	command = exec.Command(sshKeygen, "-Y", "sign", "-f", key+".pub", "-n", "m1-test", "-O", "hashalg=sha512", input)
	command.Env = agentEnv
	output, signErr := command.CombinedOutput()
	approveErr := <-approved
	if approveErr != nil {
		t.Fatal(approveErr)
	}
	if signErr != nil {
		t.Fatalf("agent signature: %v\n%s", signErr, output)
	}

	publicKey, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(allowedSigners, append([]byte("m1-test@example "), publicKey...), 0o600); err != nil {
		t.Fatal(err)
	}
	command = exec.Command(sshKeygen, "-Y", "verify", "-f", allowedSigners, "-I", "m1-test@example", "-n", "m1-test", "-s", input+".sig")
	command.Stdin = bytes.NewReader(message)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("verify signature: %v\n%s", err, output)
	}
}

func approveSSHSession(manager *ipc.Manager, sessionFile string) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(sessionFile)
		if err == nil && len(data) > 0 {
			return manager.Deliver(strings.TrimSpace(string(data)), 1, nil)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for SSH session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

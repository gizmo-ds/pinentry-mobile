package pinentry

import (
	"bytes"
	"context"
	"encoding/json"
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
	helperGPGEnv    = "PINENTRY_MOBILE_TEST_GPG_HELPER"
)

type notifyingGPGClient struct {
	*ipc.Client
	sessionFile string
}

func (c notifyingGPGClient) CreateSession(ctx context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	session, err := c.Client.CreateSession(ctx, req)
	if err == nil {
		proc, _ := json.Marshal(req.BestEffortProc)
		err = os.WriteFile(c.sessionFile+".proc", proc, 0o600)
	}
	if err == nil {
		err = os.WriteFile(c.sessionFile, []byte(session.ID), 0o600)
	}
	return session, err
}

func TestGPGAssuanHelper(t *testing.T) {
	if os.Getenv(helperGPGEnv) != "1" {
		return
	}
	client := notifyingGPGClient{Client: ipc.NewClient(os.Getenv(helperSocketEnv)), sessionFile: os.Getenv(helperFileEnv)}
	// The local fallback does not exist: reaching it would fail the signature, proving mobile routing.
	err := RunWithFallback(context.Background(), os.Stdin, os.Stdout, client, "/nonexistent/local-pinentry")
	client.CloseIdleConnections()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestGPGClearSignThroughUDS(t *testing.T) {
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not installed")
	}
	home := filepath.Join(t.TempDir(), "gnupg")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GNUPGHOME="+home)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	sessionFile := filepath.Join(t.TempDir(), "session-id")
	wrapper := filepath.Join(t.TempDir(), "pinentry-helper")
	script := fmt.Sprintf("#!/bin/sh\nexport %s=%q\nexport %s=%q\nexport %s=1\nexec %q -test.run=TestGPGAssuanHelper --\n", helperSocketEnv, socket, helperFileEnv, sessionFile, helperGPGEnv, executable)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	agentConfig := fmt.Sprintf("pinentry-program %s\nignore-cache-for-signing\nallow-loopback-pinentry\n", wrapper)
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte(agentConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--kill", "gpg-agent")
		cmd.Env = env
		cmd.Run()
	})

	manager := ipc.NewManager(10 * time.Second)
	server, err := ipc.Listen(socket, "", "test", manager)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })

	command := exec.Command(gpg, "--batch", "--pinentry-mode", "loopback", "--passphrase", "m1-test-passphrase", "--quick-generate-key", "M1 Test", "ed25519", "sign", "never")
	command.Env = env
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generate test key: %v\n%s", err, output)
	}
	input := filepath.Join(t.TempDir(), "message.txt")
	if err := os.WriteFile(input, []byte("pinentry mobile M1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		os.Remove(sessionFile)
		os.Remove(sessionFile + ".proc")
		approved := make(chan error, 1)
		go func() { approved <- approveGPGSession(manager, sessionFile) }()
		signature := filepath.Join(t.TempDir(), "message.asc")
		command = exec.Command(gpg, "--batch", "--no-tty", "--yes", "--local-user", "M1 Test", "--output", signature, "--clearsign", input)
		// gpg-agent was started earlier without this variable; only gpg itself carries it.
		command.Env = append(append([]string(nil), env...), "PINENTRY_MOBILE_FORCE=1")
		var stderr bytes.Buffer
		command.Stderr = &stderr
		runErr := command.Run()
		approveErr := <-approved
		if approveErr != nil {
			t.Fatal(approveErr)
		}
		if runErr != nil {
			t.Fatalf("clearsign attempt %d: %v\n%s", attempt, runErr, stderr.String())
		}
		if data, err := os.ReadFile(signature); err != nil || !bytes.Contains(data, []byte("BEGIN PGP SIGNED MESSAGE")) {
			t.Fatalf("clearsign attempt %d did not produce a signature: %v", attempt, err)
		}
		var proc ipc.ProcInfo
		if data, err := os.ReadFile(sessionFile + ".proc"); err != nil || json.Unmarshal(data, &proc) != nil || proc.PID <= 0 || !strings.Contains(proc.Command, "gpg") {
			t.Fatalf("attempt %d best-effort process = %+v, %v", attempt, proc, err)
		}
	}
}

func approveGPGSession(manager *ipc.Manager, sessionFile string) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(sessionFile)
		if err == nil && len(data) > 0 {
			return manager.Deliver(strings.TrimSpace(string(data)), 1, []byte("m1-test-passphrase"))
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for GPG session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

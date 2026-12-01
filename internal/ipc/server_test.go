package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixSocketSessionRoundTrip(t *testing.T) {
	server, manager := startTestServer(t)
	client := NewClient(server.socketPath)
	ctx := context.Background()

	health, err := client.Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !health.Running || health.Version != "test" {
		t.Fatalf("unexpected health: %+v", health)
	}
	info, err := os.Stat(server.socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", info.Mode().Perm())
	}

	created, err := client.CreateSession(ctx, CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Deliver(created.ID, 1, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	result, err := client.WaitSession(ctx, created.ID, 1)
	if err != nil || result.Status != StatusApproved || string(result.PIN) != "secret" {
		t.Fatalf("first wait = %+v, %v", result, err)
	}
	next, err := client.RetrySession(ctx, created.ID, 1, "Bad passphrase")
	if err != nil || next.AttemptNo != 2 {
		t.Fatalf("retry = %+v, %v", next, err)
	}
	if err := manager.Deliver(created.ID, 2, []byte("correct")); err != nil {
		t.Fatal(err)
	}
	result, err = client.WaitSession(ctx, created.ID, 2)
	if err != nil || string(result.PIN) != "correct" || result.AttemptNo != 2 {
		t.Fatalf("retry wait = %+v, %v", result, err)
	}
	if err := client.CloseSession(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WaitSession(ctx, created.ID, 2); err == nil {
		t.Fatal("expected closed session wait to fail")
	}
}

func TestPairAndDeviceCountOverUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	openedName := ""
	server, err := Listen(path, "", "test", NewManager(time.Second),
		WithDeviceCount(func() int { return 2 }),
		WithPairOpener(func(name string) (PairTicket, error) {
			openedName = name
			return PairTicket{PairID: "pair-a", URL: "https://pin.example.com/pair?id=pair-a#secret"}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	client := NewClient(path)
	health, err := client.Health(context.Background())
	if err != nil || health.DeviceCount != 2 {
		t.Fatalf("health = %+v, %v", health, err)
	}
	ticket, err := client.OpenPair(context.Background(), "Test Phone")
	if err != nil || ticket.PairID != "pair-a" || openedName != "Test Phone" {
		t.Fatalf("pair ticket = %+v, name = %q, %v", ticket, openedName, err)
	}
}

func TestSessionCreatedHookDoesNotRunOnRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	manager := NewManager(time.Second)
	created := make(chan string, 2)
	server, err := Listen(path, "", "test", manager, WithSessionCreated(func(session Session) {
		created <- session.ID
	}))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	client := NewClient(path)
	session, err := client.CreateSession(context.Background(), CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	if id := <-created; id != session.ID {
		t.Fatalf("created ID = %q, want %q", id, session.ID)
	}
	if err := manager.Deliver(session.ID, 1, []byte("wrong")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WaitSession(context.Background(), session.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RetrySession(context.Background(), session.ID, 1, "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-created:
		t.Fatalf("retry unexpectedly notified for %s", id)
	default:
	}
}

func TestListenReplacesOnlyStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()

	manager := NewManager(time.Second)
	server, err := Listen(path, "", "test", manager)
	if err != nil {
		t.Fatalf("listen on stale socket: %v", err)
	}
	go server.Serve()
	defer server.Close()
	if _, err := Listen(path, "", "test", manager); err == nil {
		t.Fatal("expected active socket to be rejected")
	}
	client := NewClient(path)
	if _, err := client.Health(context.Background()); err != nil {
		t.Fatalf("active daemon was disrupted: %v", err)
	}
}

func TestListenRefusesNonSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	if err := os.WriteFile(path, []byte("do not remove"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, "", "test", NewManager(time.Second)); err == nil {
		t.Fatal("expected non-socket path to fail")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "do not remove" {
		t.Fatalf("non-socket file was changed: %q, %v", data, err)
	}
}

func startAuthServer(t *testing.T, manager *Manager, options ...ServerOption) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := Listen(path, "", "test", manager, options...)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })
	return NewClient(path)
}

func adminOptions() []ServerOption {
	return []ServerOption{
		WithPairOpener(func(string) (PairTicket, error) { return PairTicket{PairID: "p"}, nil }),
		WithDeviceManager(func() ([]DeviceSummary, error) { return nil, nil }, func(string) error { return nil }),
		WithTestNotifier(func(context.Context) error { return nil }),
	}
}

func assertAdminRoutes(t *testing.T, client *Client, wantAllowed bool) {
	t.Helper()
	ctx := context.Background()
	_, pairErr := client.OpenPair(ctx, "phone")
	_, listErr := client.ListDevices(ctx)
	revokeErr := client.RevokeDevice(ctx, "d")
	notifyErr := client.TestNotify(ctx)
	for name, err := range map[string]error{"pair": pairErr, "list": listErr, "revoke": revokeErr, "notify": notifyErr} {
		if wantAllowed && err != nil {
			t.Fatalf("admin %s denied: %v", name, err)
		}
		if !wantAllowed && !errors.Is(err, ErrForbidden) {
			t.Fatalf("admin %s error = %v, want forbidden", name, err)
		}
	}
}

func TestAllowedClientUIDCannotUseAdminRoutes(t *testing.T) {
	uid := uint32(os.Getuid())
	options := append(adminOptions(), WithDaemonUID(uid+1), WithAllowedClientUIDs([]uint32{uid}))
	client := startAuthServer(t, NewManager(time.Second), options...)
	if _, err := client.Health(context.Background()); err != nil {
		t.Fatalf("allowed UID health: %v", err)
	}
	if _, err := client.CreateSession(context.Background(), CreateRequest{Type: "gpg", Mode: "pin"}); err != nil {
		t.Fatalf("allowed UID session: %v", err)
	}
	assertAdminRoutes(t, client, false)
}

func TestUnlistedUIDIsForbiddenEverywhere(t *testing.T) {
	uid := uint32(os.Getuid())
	options := append(adminOptions(), WithDaemonUID(uid+1), WithAllowedClientUIDs([]uint32{uid + 2}))
	client := startAuthServer(t, NewManager(time.Second), options...)
	if _, err := client.Health(context.Background()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("health error = %v, want forbidden", err)
	}
	if _, err := client.CreateSession(context.Background(), CreateRequest{Type: "gpg", Mode: "pin"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("session error = %v, want forbidden", err)
	}
	assertAdminRoutes(t, client, false)
}

func TestDaemonUIDCanAdministerAndDefaultsToSameUIDClient(t *testing.T) {
	client := startAuthServer(t, NewManager(time.Second), adminOptions()...)
	assertAdminRoutes(t, client, true)
	if _, err := client.CreateSession(context.Background(), CreateRequest{Type: "gpg", Mode: "pin"}); err != nil {
		t.Fatalf("daemon-UID session: %v", err)
	}
}

func TestRootIsAdminButNotImplicitClient(t *testing.T) {
	s := &Server{daemonUID: 1001, allowedUIDs: []uint32{1000}}
	if !s.canAdmin(0) || !s.canAdmin(1001) || s.canAdmin(1000) {
		t.Fatal("admin allowlist is wrong")
	}
	if s.canClient(0) || !s.canClient(1000) || s.canClient(1001) {
		t.Fatal("client allowlist is wrong")
	}
	if !s.canHealth(0) || !s.canHealth(1000) || !s.canHealth(1001) || s.canHealth(5) {
		t.Fatal("health allowlist is wrong")
	}
}

func TestSessionsAreBoundToCreatingUID(t *testing.T) {
	manager := NewManager(time.Second)
	client := startAuthServer(t, manager)
	other, err := manager.CreateForUID(uint32(os.Getuid())+1, CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.WaitSession(ctx, other.ID, 1); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wait error = %v, want forbidden", err)
	}
	if _, err := client.RetrySession(ctx, other.ID, 1, "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("retry error = %v, want forbidden", err)
	}
	if err := client.CloseSession(ctx, other.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("close error = %v, want forbidden", err)
	}
	if _, err := manager.Status(other.ID); err != nil {
		t.Fatalf("session was removed by another UID: %v", err)
	}
}

func startTestServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	manager := NewManager(time.Second)
	server, err := Listen(filepath.Join(t.TempDir(), "daemon.sock"), "", "test", manager)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })
	return server, manager
}

package pinentry

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type approvingIPCClient struct {
	*ipc.Client
	manager *ipc.Manager
	pins    [][]byte
}

func (c *approvingIPCClient) CreateSession(ctx context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	session, err := c.Client.CreateSession(ctx, req)
	if err != nil {
		return session, err
	}
	if err := c.manager.Deliver(session.ID, session.AttemptNo, c.pins[0]); err != nil {
		return ipc.Session{}, err
	}
	c.pins = c.pins[1:]
	return session, nil
}

func (c *approvingIPCClient) RetrySession(ctx context.Context, id string, attempt int, message string) (ipc.Session, error) {
	session, err := c.Client.RetrySession(ctx, id, attempt, message)
	if err != nil {
		return session, err
	}
	if err := c.manager.Deliver(session.ID, session.AttemptNo, c.pins[0]); err != nil {
		return ipc.Session{}, err
	}
	c.pins = c.pins[1:]
	return session, nil
}

func TestAssuanApprovalAndRetryOverUDS(t *testing.T) {
	manager := ipc.NewManager(time.Second)
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := ipc.Listen(socket, "", "test", "mobile", manager)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	client := &approvingIPCClient{
		Client:  ipc.NewClient(socket),
		manager: manager,
		pins:    [][]byte{[]byte("wrong"), []byte("right")},
	}
	defer client.CloseIdleConnections()

	input := strings.NewReader("GETPIN\nSETERROR Bad%20passphrase\nGETPIN\nBYE\n")
	var output bytes.Buffer
	if err := Run(context.Background(), input, &output, client); err != nil {
		t.Fatal(err)
	}
	want := "OK Pleased to meet you\nD wrong\nOK\nOK\nD right\nOK\nOK closing connection\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
}

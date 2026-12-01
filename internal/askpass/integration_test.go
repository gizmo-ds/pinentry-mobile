package askpass

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type approvingIPCClient struct {
	*ipc.Client
	manager *ipc.Manager
}

func (c approvingIPCClient) CreateSession(ctx context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	session, err := c.Client.CreateSession(ctx, req)
	if err != nil {
		return session, err
	}
	if err := c.manager.Deliver(session.ID, session.AttemptNo, []byte("ssh-test-pin")); err != nil {
		return ipc.Session{}, err
	}
	return session, nil
}

func TestAskpassApprovalOverUDS(t *testing.T) {
	manager := ipc.NewManager(time.Second)
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := ipc.Listen(socket, "", "test", "mobile", manager)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	client := approvingIPCClient{Client: ipc.NewClient(socket), manager: manager}
	defer client.CloseIdleConnections()

	var output bytes.Buffer
	if err := Run(context.Background(), []string{"Allow use of key test?"}, "confirm", client, &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "yes\n" {
		t.Fatalf("output = %q", output.String())
	}
}

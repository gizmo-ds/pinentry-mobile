package askpass

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type fakeClient struct {
	created []ipc.CreateRequest
	result  ipc.WaitResult
	closes  int
}

func (f *fakeClient) CreateSession(_ context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	f.created = append(f.created, req)
	return ipc.Session{ID: "ssh-session", AttemptNo: 1}, nil
}

func (f *fakeClient) WaitSession(context.Context, string, int) (ipc.WaitResult, error) {
	return f.result, nil
}

func (f *fakeClient) CloseSession(context.Context, string) error {
	f.closes++
	return nil
}

func TestConfirmApproved(t *testing.T) {
	client := &fakeClient{result: ipc.WaitResult{Status: ipc.StatusApproved}}
	var output bytes.Buffer
	if err := Run(context.Background(), []string{"Allow use of key test?"}, "confirm", client, &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "yes\n" {
		t.Fatalf("output = %q", output.String())
	}
	if len(client.created) != 1 || client.created[0].Type != "ssh" || client.created[0].Mode != "confirm" {
		t.Fatalf("created sessions = %+v", client.created)
	}
	if client.closes != 1 {
		t.Fatalf("close calls = %d", client.closes)
	}
}

func TestPINApproved(t *testing.T) {
	client := &fakeClient{result: ipc.WaitResult{Status: ipc.StatusApproved, PIN: []byte("passphrase")}}
	var output bytes.Buffer
	if err := Run(context.Background(), []string{"Enter passphrase for key:"}, "", client, &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "passphrase\n" {
		t.Fatalf("output = %q", output.String())
	}
	if len(client.created) != 1 || client.created[0].Mode != "pin" {
		t.Fatalf("created sessions = %+v", client.created)
	}
}

func TestRejectedHasNoOutput(t *testing.T) {
	client := &fakeClient{result: ipc.WaitResult{Status: ipc.StatusRejected}}
	var output bytes.Buffer
	if err := Run(context.Background(), []string{"Allow key?"}, "confirm", client, &output); !errors.Is(err, ErrRejected) {
		t.Fatalf("error = %v, want ErrRejected", err)
	}
	if output.Len() != 0 || client.closes != 1 {
		t.Fatalf("output = %q, closes = %d", output.String(), client.closes)
	}
}

func TestInformationPromptDoesNotContactDaemon(t *testing.T) {
	client := &fakeClient{}
	var output bytes.Buffer
	if err := Run(context.Background(), []string{"notice"}, "none", client, &output); err != nil {
		t.Fatal(err)
	}
	if len(client.created) != 0 || output.Len() != 0 {
		t.Fatalf("created = %d, output = %q", len(client.created), output.String())
	}
}

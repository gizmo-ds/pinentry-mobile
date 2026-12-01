package pinentry

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

type fakeClient struct {
	creates []ipc.CreateRequest
	waits   []int
	results []ipc.WaitResult
	retries []ipc.RetryRequest
	closes  int
}

func (f *fakeClient) CreateSession(_ context.Context, req ipc.CreateRequest) (ipc.Session, error) {
	f.creates = append(f.creates, req)
	return ipc.Session{ID: "session", AttemptNo: 1}, nil
}

func (f *fakeClient) WaitSession(_ context.Context, _ string, attempt int) (ipc.WaitResult, error) {
	f.waits = append(f.waits, attempt)
	if len(f.results) == 0 {
		return ipc.WaitResult{Status: ipc.StatusRejected, AttemptNo: attempt}, nil
	}
	result := f.results[0]
	f.results = f.results[1:]
	result.AttemptNo = attempt
	return result, nil
}

func (f *fakeClient) RetrySession(_ context.Context, id string, attempt int, message string) (ipc.Session, error) {
	f.retries = append(f.retries, ipc.RetryRequest{AttemptNo: attempt, ErrorMsg: message})
	return ipc.Session{ID: id, AttemptNo: attempt + 1}, nil
}

func (f *fakeClient) CloseSession(context.Context, string) error {
	f.closes++
	return nil
}

func TestEscapePIN(t *testing.T) {
	if got := EscapePIN([]byte("a%b\r\n")); got != "a%25b%0D%0A" {
		t.Fatalf("escaped PIN = %q", got)
	}
	if got := decode("A%20B+C"); got != "A B+C" {
		t.Fatalf("decoded value = %q", got)
	}
}

func TestAssuanPINRetryAndOwner(t *testing.T) {
	client := &fakeClient{results: []ipc.WaitResult{
		{Status: ipc.StatusApproved, PIN: []byte("bad%pin\n")},
		{Status: ipc.StatusApproved, PIN: []byte("correct")},
	}}
	keygrip := strings.Repeat("ab", 20)
	input := fmt.Sprintf("OPTION owner=%d 1000 host\nSETDESC Sign%%20file\nSETPROMPT Passphrase\nSETTITLE GPG\nSETKEYINFO n/%s\nGETPIN\nSETERROR Bad%%20passphrase\nGETPIN\nBYE\n", os.Getpid(), keygrip)
	var output bytes.Buffer
	if err := Run(context.Background(), strings.NewReader(input), &output, client); err != nil {
		t.Fatal(err)
	}

	want := "OK Pleased to meet you\n" +
		"OK\nOK\nOK\nOK\nOK\n" +
		"D " + EscapePIN([]byte("bad%pin\n")) + "\nOK\n" +
		"OK\n" +
		"D correct\nOK\n" +
		"OK closing connection\n"
	if output.String() != want {
		t.Fatalf("Assuan output:\n%q\nwant:\n%q", output.String(), want)
	}
	if len(client.creates) != 1 || len(client.retries) != 1 || client.retries[0].AttemptNo != 1 || client.retries[0].ErrorMsg != "Bad passphrase" {
		t.Fatalf("unexpected session calls: creates=%+v retries=%+v", client.creates, client.retries)
	}
	if len(client.waits) != 2 || client.waits[0] != 1 || client.waits[1] != 2 {
		t.Fatalf("wait attempts = %v", client.waits)
	}
	created := client.creates[0]
	if created.Mode != "pin" || created.VerifiedInfo.Description != "Sign file" || created.VerifiedInfo.Keygrip != keygrip {
		t.Fatalf("verified info = %+v", created)
	}
	if created.BestEffortProc.PID != os.Getpid() || created.BestEffortProc.Command == "" || created.BestEffortProc.Directory == "" {
		t.Fatalf("process info = %+v", created.BestEffortProc)
	}
	if client.closes != 1 {
		t.Fatalf("close calls = %d, want 1", client.closes)
	}
}

func TestAssuanRejection(t *testing.T) {
	client := &fakeClient{results: []ipc.WaitResult{{Status: ipc.StatusRejected}}}
	var output bytes.Buffer
	if err := Run(context.Background(), strings.NewReader("GETPIN\nBYE\n"), &output, client); err != nil {
		t.Fatal(err)
	}
	want := "OK Pleased to meet you\n" + cancelled + "OK closing connection\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
	if client.closes != 1 {
		t.Fatalf("close calls = %d, want 1", client.closes)
	}
}

func TestAssuanConfirm(t *testing.T) {
	client := &fakeClient{results: []ipc.WaitResult{{Status: ipc.StatusApproved}}}
	var output bytes.Buffer
	if err := Run(context.Background(), strings.NewReader("CONFIRM\nBYE\n"), &output, client); err != nil {
		t.Fatal(err)
	}
	want := "OK Pleased to meet you\nOK\nOK closing connection\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
	if len(client.creates) != 1 || client.creates[0].Mode != "confirm" {
		t.Fatalf("create requests = %+v", client.creates)
	}
}

func TestSetErrorFollowedByByeDoesNotRetry(t *testing.T) {
	client := &fakeClient{results: []ipc.WaitResult{{Status: ipc.StatusApproved, PIN: []byte("wrong")}}}
	var output bytes.Buffer
	input := "GETPIN\nSETERROR Bad%20passphrase\nBYE\n"
	if err := Run(context.Background(), strings.NewReader(input), &output, client); err != nil {
		t.Fatal(err)
	}
	if len(client.retries) != 0 {
		t.Fatalf("unexpected retries: %+v", client.retries)
	}
	if client.closes != 1 {
		t.Fatalf("close calls = %d, want 1", client.closes)
	}
}

package ipc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionDeliverWaitAndRetry(t *testing.T) {
	m := NewManager(time.Second)
	created, err := m.Create(CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(created.ID)

	waiting := make(chan WaitResult, 1)
	go func() {
		result, _ := m.Wait(context.Background(), created.ID, created.AttemptNo)
		waiting <- result
	}()
	if err := m.Deliver(created.ID, 1, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if result := <-waiting; result.Status != StatusApproved || string(result.PIN) != "first" {
		t.Fatalf("unexpected first result: %+v", result)
	}
	if retained := m.sessions[created.ID].result.PIN; retained != nil {
		t.Fatal("daemon retained a PIN copy after delivery")
	}

	next, err := m.Retry(created.ID, 1, "Bad passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if next.AttemptNo != 2 {
		t.Fatalf("attempt = %d, want 2", next.AttemptNo)
	}
	status, err := m.Status(created.ID)
	if err != nil || status.State != "pending" || status.AttemptNo != 2 || status.ErrorMsg != "Bad passphrase" {
		t.Fatalf("retry status = %+v, %v", status, err)
	}
	request, err := m.Request(created.ID)
	if err != nil || request.Type != "gpg" || request.ErrorMsg != "Bad passphrase" {
		t.Fatalf("request metadata = %+v, %v", request, err)
	}
	if err := m.Deliver(created.ID, 1, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale delivery error = %v", err)
	}
	go func() {
		result, _ := m.Wait(context.Background(), created.ID, next.AttemptNo)
		waiting <- result
	}()
	if err := m.Deliver(created.ID, 2, []byte("second")); err != nil {
		t.Fatal(err)
	}
	if result := <-waiting; result.Status != StatusApproved || string(result.PIN) != "second" || result.AttemptNo != 2 {
		t.Fatalf("unexpected retry result: %+v", result)
	}
	if m.sessions[created.ID].request.ErrorMsg != "Bad passphrase" {
		t.Fatal("retry error was not retained")
	}
}

func TestSessionAllowsOnlyOneDeliveryPerAttempt(t *testing.T) {
	m := NewManager(time.Second)
	created, err := m.Create(CreateRequest{Type: "ssh", Mode: "confirm"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(created.ID)

	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m.Deliver(created.ID, 1, nil) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("successful deliveries = %d, want 1", successes.Load())
	}
	result, err := m.Wait(context.Background(), created.ID, 1)
	if err != nil || result.Status != StatusApproved {
		t.Fatalf("wait = %+v, %v", result, err)
	}
}

func TestSessionRejectAndExpiration(t *testing.T) {
	m := NewManager(20 * time.Millisecond)
	rejected, err := m.Create(CreateRequest{Type: "ssh", Mode: "confirm"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(rejected.ID)
	if err := m.Reject(rejected.ID, 1); err != nil {
		t.Fatal(err)
	}
	result, err := m.Wait(context.Background(), rejected.ID, 1)
	if err != nil || result.Status != StatusRejected {
		t.Fatalf("reject wait = %+v, %v", result, err)
	}
	if err := m.Deliver(rejected.ID, 1, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("delivery after rejection = %v", err)
	}

	expired, err := m.Create(CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(expired.ID)
	result, err = m.Wait(context.Background(), expired.ID, 1)
	if err != nil || result.Status != StatusExpired {
		t.Fatalf("expiration wait = %+v, %v", result, err)
	}
}

func TestSessionCloseInterruptsWait(t *testing.T) {
	m := NewManager(time.Hour)
	created, err := m.Create(CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan WaitResult, 1)
	go func() {
		got, _ := m.Wait(context.Background(), created.ID, 1)
		result <- got
	}()
	time.Sleep(10 * time.Millisecond)
	if err := m.Close(created.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.Status != StatusClosed {
			t.Fatalf("status = %q, want closed", got.Status)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not interrupt wait")
	}
}

func TestWaitConsumesEachAttemptOnce(t *testing.T) {
	m := NewManager(time.Second)
	created, err := m.Create(CreateRequest{Type: "gpg", Mode: "pin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Deliver(created.ID, 1, []byte("pin")); err != nil {
		t.Fatal(err)
	}
	if result, err := m.Wait(context.Background(), created.ID, 1); err != nil || string(result.PIN) != "pin" {
		t.Fatalf("first wait = %+v, %v", result, err)
	}
	if _, err := m.Wait(context.Background(), created.ID, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("second wait error = %v, want conflict", err)
	}
	if _, err := m.Retry(created.ID, 1, "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := m.Deliver(created.ID, 2, []byte("pin2")); err != nil {
		t.Fatal(err)
	}
	if result, err := m.Wait(context.Background(), created.ID, 2); err != nil || string(result.PIN) != "pin2" {
		t.Fatalf("retry wait = %+v, %v", result, err)
	}
}

func TestCloseReportsOutcome(t *testing.T) {
	m := NewManager(time.Second)
	got := make(chan [3]string, 1)
	m.SetOnClosed(func(id, outcome, msg string) { got <- [3]string{id, outcome, msg} })
	created, _ := m.CreateForUID(7, CreateRequest{Type: "gpg", Mode: "pin"})
	if err := m.CloseForUID(8, created.ID, "failed", "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("foreign close = %v", err)
	}
	if err := m.CloseForUID(7, created.ID, "failed", "Bad passphrase"); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r != [3]string{created.ID, "failed", "Bad passphrase"} {
		t.Fatalf("closed callback = %v", r)
	}
}

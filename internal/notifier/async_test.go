package notifier

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type testNotifier struct {
	calls atomic.Int32
}

func (n *testNotifier) Name() string { return "test" }

func (n *testNotifier) Send(context.Context, Event) error {
	n.calls.Add(1)
	return nil
}

func TestAsyncCloseDrainsAndStopsNotifications(t *testing.T) {
	notifier := &testNotifier{}
	async := NewAsync(notifier, nil)
	async.Notify(Event{RequestID: "one"})
	async.Close()
	if calls := notifier.calls.Load(); calls != 1 {
		t.Fatalf("calls after Close = %d, want 1", calls)
	}
	async.Notify(Event{RequestID: "two"})
	time.Sleep(10 * time.Millisecond)
	if calls := notifier.calls.Load(); calls != 1 {
		t.Fatalf("notification after Close was sent: %d calls", calls)
	}
	async.Close()
}

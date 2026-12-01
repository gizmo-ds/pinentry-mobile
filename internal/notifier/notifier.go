package notifier

import "context"

type Event struct {
	RequestID  string
	ApproveURL string
	ExpiresIn  int
	Test       bool
}

type Notifier interface {
	Name() string
	Send(ctx context.Context, event Event) error
}

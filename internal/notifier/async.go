package notifier

import (
	"context"
	"sync"
	"time"
)

type Async struct {
	notifier Notifier
	onError  func(error)
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
}

func NewAsync(notifier Notifier, onError func(error)) *Async {
	ctx, cancel := context.WithCancel(context.Background())
	return &Async{notifier: notifier, onError: onError, ctx: ctx, cancel: cancel}
}

func (a *Async) Notify(event Event) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.wg.Add(1)
	a.mu.Unlock()
	go func() {
		defer a.wg.Done()
		ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
		defer cancel()
		if err := a.notifier.Send(ctx, event); err != nil && a.onError != nil {
			a.onError(err)
		}
	}()
}

func (a *Async) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	a.cancel()
	a.mu.Unlock()
	a.wg.Wait()
}

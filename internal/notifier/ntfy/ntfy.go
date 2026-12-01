package ntfy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
)

type Config struct {
	Server   string
	Topic    string
	Token    string
	Username string
	Password string
}

type Notifier struct {
	config Config
	client *http.Client
}

func New(config Config) *Notifier {
	return &Notifier{config: config, client: &http.Client{Timeout: 10 * time.Second}}
}

func (n *Notifier) Name() string {
	return "ntfy"
}

func (n *Notifier) Send(ctx context.Context, event notifier.Event) error {
	if n.config.Server == "" || n.config.Topic == "" || event.ApproveURL == "" {
		return errors.New("ntfy server, topic, and approval URL are required")
	}
	endpoint := strings.TrimRight(n.config.Server, "/") + "/" + url.PathEscape(n.config.Topic)
	body := "Pinentry approval is waiting. Open the link on your phone."
	title := "Pinentry Approval Required"
	if event.Test {
		body = "Pinentry Mobile diagnostic test."
		title = "Pinentry Mobile Test"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return errors.New("build ntfy request: invalid server or topic")
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "lock")
	req.Header.Set("Click", event.ApproveURL)
	if n.config.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.config.Token)
	} else if n.config.Username != "" {
		req.SetBasicAuth(n.config.Username, n.config.Password)
	}
	response, err := n.client.Do(req)
	if err != nil {
		// Never wrap err: *url.Error embeds the full URL, including the secret topic.
		return fmt.Errorf("send ntfy notification: %s", transportCategory(err))
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned %s", response.Status)
	}
	return nil
}

func transportCategory(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	}
	return "transport error"
}

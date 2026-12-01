package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
)

type Client struct {
	http *http.Client
}

func NewClient(socketPath string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{http: &http.Client{Transport: transport}}
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	var health Health
	err := c.do(ctx, http.MethodGet, "/ipc/health", nil, &health)
	return health, err
}

func (c *Client) OpenPair(ctx context.Context, name string) (PairTicket, error) {
	var ticket PairTicket
	err := c.do(ctx, http.MethodPost, "/ipc/admin/pair", PairRequest{Name: name}, &ticket)
	return ticket, err
}

func (c *Client) CreateSession(ctx context.Context, req CreateRequest) (Session, error) {
	var session Session
	err := c.do(ctx, http.MethodPost, "/ipc/sessions", req, &session)
	return session, err
}

func (c *Client) WaitSession(ctx context.Context, id string, attempt int) (WaitResult, error) {
	var result WaitResult
	err := c.do(ctx, http.MethodPost, "/ipc/sessions/"+url.PathEscape(id)+"/wait", WaitRequest{AttemptNo: attempt}, &result)
	return result, err
}

func (c *Client) RetrySession(ctx context.Context, id string, attempt int, errorMsg string) (Session, error) {
	var session Session
	req := RetryRequest{AttemptNo: attempt, ErrorMsg: errorMsg}
	err := c.do(ctx, http.MethodPost, "/ipc/sessions/"+url.PathEscape(id)+"/retry", req, &session)
	return session, err
}

func (c *Client) CloseSession(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/ipc/sessions/"+url.PathEscape(id), nil, nil)
}

// CloseSessionWithOutcome closes a session recording done, failed, or cancelled.
func (c *Client) CloseSessionWithOutcome(ctx context.Context, id, outcome, errorMsg string) error {
	query := url.Values{"outcome": {outcome}, "error_msg": {errorMsg}}
	return c.do(ctx, http.MethodDelete, "/ipc/sessions/"+url.PathEscape(id)+"?"+query.Encode(), nil, nil)
}

func (c *Client) ListDevices(ctx context.Context) ([]DeviceSummary, error) {
	var devices []DeviceSummary
	err := c.do(ctx, http.MethodGet, "/ipc/admin/devices", nil, &devices)
	return devices, err
}

func (c *Client) RevokeDevice(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/ipc/admin/devices/"+url.PathEscape(id), nil, nil)
}

func (c *Client) TestNotify(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/ipc/admin/test-notify", nil, nil)
}

func (c *Client) CloseIdleConnections() {
	c.http.CloseIdleConnections()
}

func (c *Client) do(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, body)
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&failure)
		if failure.Error == "" {
			failure.Error = resp.Status
		}
		switch resp.StatusCode {
		case http.StatusForbidden:
			return fmt.Errorf("%w: %s", ErrForbidden, failure.Error)
		case http.StatusNotFound:
			return fmt.Errorf("%w: %s", ErrNotFound, failure.Error)
		}
		return errors.New(failure.Error)
	}
	if output == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(output); err != nil {
		return fmt.Errorf("decode IPC response: %w", err)
	}
	return nil
}

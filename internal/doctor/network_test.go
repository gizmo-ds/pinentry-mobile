package doctor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
)

type recordingNotifier struct {
	event notifier.Event
}

func (n *recordingNotifier) Name() string { return "test" }
func (n *recordingNotifier) Send(_ context.Context, event notifier.Event) error {
	n.event = event
	return nil
}

func TestRoutingEndpointAndTestNotification(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			io.WriteString(w, "ok")
		}
	}))
	defer server.Close()
	push := &recordingNotifier{}
	cfg := config.Default()
	cfg.Server.PublicBaseURL = server.URL
	cfg.Routing.Mode = "mobile"
	r := runner{opts: Options{HTTPClient: server.Client(), Notifier: push, TestNotify: true}, cfg: cfg}
	r.checkRouting(context.Background())
	r.checkEndpoint(context.Background())
	if len(r.report.Checks) != 2 || r.report.Checks[0].Status != Pass || r.report.Checks[1].Status != Pass {
		t.Fatalf("report = %+v", r.report.Checks)
	}
	if !push.event.Test || push.event.RequestID != "doctor-test" {
		t.Fatalf("test event = %+v", push.event)
	}
}

func TestEndpointRedirectWarnsAboutGateway(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer server.Close()
	cfg := config.Default()
	cfg.Server.PublicBaseURL = server.URL
	r := runner{opts: Options{HTTPClient: server.Client()}, cfg: cfg}
	r.checkEndpoint(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Warn {
		t.Fatalf("redirect report = %+v", r.report.Checks)
	}
}

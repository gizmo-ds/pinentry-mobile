package doctor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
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
	daemon := config.DefaultDaemon()
	daemon.Server.PublicBaseURL = server.URL
	client := config.DefaultClient()
	client.Routing.Mode = "mobile"
	r := runner{opts: Options{HTTPClient: server.Client(), Notifier: push, TestNotify: true}, client: client, daemon: daemon, hasDaemon: true, probed: true}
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
	daemon := config.DefaultDaemon()
	daemon.Server.PublicBaseURL = server.URL
	r := runner{opts: Options{HTTPClient: server.Client()}, client: config.DefaultClient(), daemon: daemon, hasDaemon: true, probed: true}
	r.checkEndpoint(context.Background())
	if len(r.report.Checks) != 1 || r.report.Checks[0].Status != Warn {
		t.Fatalf("redirect report = %+v", r.report.Checks)
	}
}

func TestTestNotifyThroughAdminIPC(t *testing.T) {
	public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer public.Close()
	uid := uint32(os.Getuid())
	for name, tc := range map[string]struct {
		daemonUID uint32
		want      Status
		fix       string
	}{
		"service account": {daemonUID: uid, want: Pass},
		"daily user":      {daemonUID: uid + 1, want: Fail, fix: "sudo -u pinentry-mobile"},
	} {
		sent := false
		socket := filepath.Join(t.TempDir(), "daemon.sock")
		server, err := ipc.Listen(socket, "", "test", ipc.NewManager(time.Second),
			ipc.WithDaemonUID(tc.daemonUID), ipc.WithAllowedClientUIDs([]uint32{uid}),
			ipc.WithHealthMetadata(public.URL, true),
			ipc.WithTestNotifier(func(context.Context) error { sent = true; return nil }))
		if err != nil {
			t.Fatal(err)
		}
		go server.Serve()
		r := runner{opts: Options{SocketPath: socket, TestNotify: true, HTTPClient: public.Client()}, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
		r.checkEndpoint(context.Background())
		server.Close()
		check := r.report.Checks[0]
		if check.Status != tc.want || !strings.Contains(check.Fix, tc.fix) || sent != (tc.want == Pass) {
			t.Fatalf("%s: check = %+v, sent = %v", name, check, sent)
		}
	}
}

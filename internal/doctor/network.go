package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gizmo-ds/pinentry-mobile/internal/desktop"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
)

func (r *runner) checkRouting(ctx context.Context) {
	active := desktop.Active(ctx)
	mobile := desktop.UseMobile(ctx, r.client.Routing.Mode, os.Getenv)
	route := "local native prompt"
	if mobile {
		route = "mobile approval"
	}
	ssh := "unset"
	if os.Getenv("SSH_CONNECTION") != "" {
		ssh = "set"
	}
	r.add("Desktop Routing Preview", Pass, fmt.Sprintf("mode=%s; WAYLAND_DISPLAY=%q; SSH_CONNECTION=%s; desktop_active=%v; route=[%s]", r.client.Routing.Mode, os.Getenv("WAYLAND_DISPLAY"), ssh, active, route), "")
}

func (r *runner) checkEndpoint(ctx context.Context) {
	r.probe(ctx)
	base := r.health.PublicBaseURL
	if r.hasDaemon {
		base = r.daemon.Server.PublicBaseURL
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		r.add("Public Endpoint & Notifications", Fail, "public_base_url is unavailable", "Set HTTPS public_base_url in daemon.toml and ensure the daemon is running")
		return
	}
	client := *r.opts.HTTPClient
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	if err != nil {
		r.add("Public Endpoint & Notifications", Fail, err.Error(), "Check public_base_url")
		return
	}
	response, err := client.Do(req)
	status := Pass
	details := []string{}
	fix := ""
	if err != nil {
		status = Fail
		details = append(details, "healthz failed: "+err.Error())
		fix = "Check HTTPS tunnel and daemon public listener"
	} else {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		response.Body.Close()
		switch {
		case response.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok":
			details = append(details, "healthz returned ok")
		case response.StatusCode == http.StatusMovedPermanently || response.StatusCode == http.StatusFound:
			status = Warn
			details = append(details, "healthz redirected, possibly by an Access gateway")
			fix = "Bypass Access authentication for /healthz or check tunnel settings"
		default:
			status = Fail
			details = append(details, fmt.Sprintf("healthz status=%d", response.StatusCode))
			fix = "Check that the tunnel routes to pinentry-mobile"
		}
	}
	configured := r.health.NotifierConfigured
	if r.hasDaemon {
		configured = r.daemon.Notifier.Provider != ""
	}
	switch {
	case r.opts.TestNotify && r.opts.Notifier != nil:
		event := notifier.Event{RequestID: "doctor-test", ApproveURL: base + "/healthz", Test: true}
		if err := r.opts.Notifier.Send(ctx, event); err != nil {
			status = Fail
			details = append(details, "test notification failed: "+err.Error())
			fix = "Check ntfy server/topic/token"
		} else {
			details = append(details, "test notification sent")
		}
	case r.opts.TestNotify:
		// Sending needs the daemon's secrets, so it goes through the admin-only IPC route.
		err := ipc.NewClient(r.socketPath).TestNotify(ctx)
		switch {
		case err == nil:
			details = append(details, "test notification sent")
		case errors.Is(err, ipc.ErrForbidden):
			status = Fail
			details = append(details, "test notification requires admin privileges (service account or root)")
			fix = "sudo -u pinentry-mobile pinentry-mobile doctor --test-notify"
		default:
			status = Fail
			details = append(details, "test notification failed: "+err.Error())
			fix = "Check ntfy server/topic/token"
		}
	case configured:
		details = append(details, "notifier configured (test not sent)")
	default:
		details = append(details, "notifier not configured")
	}
	r.add("Public Endpoint & Notifications", status, strings.Join(details, "; "), fix)
}

package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

type Status string

const (
	Pass Status = "PASS"
	Warn Status = "WARN"
	Fail Status = "FAIL"
)

type Check struct {
	Name   string
	Status Status
	Detail string
	Fix    string
}

type Report struct {
	Checks []Check
}

type Options struct {
	ClientConfigPath string
	DaemonConfigPath string
	SocketPath       string
	TestNotify       bool
	Notifier         notifier.Notifier
	HTTPClient       *http.Client
}

type runner struct {
	opts   Options
	report Report
	client config.ClientConfig
	daemon config.DaemonConfig
	// hasDaemon is false when daemon.toml is unreadable (UID separation), which is normal for a daily user.
	hasDaemon    bool
	isolated     bool
	clientSource string
	daemonSource string
	socketPath   string
	probed       bool
	health       ipc.Health
	healthErr    error
	deviceCount  int
}

func Run(ctx context.Context, opts Options) Report {
	r := &runner{opts: opts, client: config.DefaultClient(), daemon: config.DefaultDaemon()}
	if r.opts.HTTPClient == nil {
		r.opts.HTTPClient = &http.Client{Timeout: 3 * time.Second}
	}
	r.checkConfig(ctx)
	r.checkDaemon(ctx)
	r.checkGPG(ctx)
	r.checkSSH(ctx)
	r.checkRouting(ctx)
	r.checkEndpoint(ctx)
	return r.report
}

func (r Report) Failed() bool {
	for _, check := range r.Checks {
		if check.Status == Fail {
			return true
		}
	}
	return false
}

func (r Report) Print(output io.Writer) {
	r.print(output, supportsColor(output))
}

func (r Report) print(output io.Writer, color bool) {
	paint := func(code, text string) string {
		if !color {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	fmt.Fprintln(output, paint("1", "Pinentry Mobile Doctor"))
	fmt.Fprintln(output)

	var passed, warned, failed int
	for _, check := range r.Checks {
		badge := fmt.Sprintf("[%s]", check.Status)
		switch check.Status {
		case Pass:
			passed++
			badge = paint("1;32", badge)
		case Warn:
			warned++
			badge = paint("1;33", badge)
		case Fail:
			failed++
			badge = paint("1;31", badge)
		}
		fmt.Fprintf(output, "%s %s\n", badge, paint("1", check.Name))
		for _, part := range strings.Split(check.Detail, "; ") {
			if part = strings.TrimSpace(part); part != "" {
				fmt.Fprintf(output, "       %s\n", part)
			}
		}
		if check.Fix != "" {
			fmt.Fprintf(output, "       %s %s\n", paint("1;36", "Fix:"), check.Fix)
		}
		fmt.Fprintln(output)
	}

	warnLabel := "warnings"
	if warned == 1 {
		warnLabel = "warning"
	}
	pText := fmt.Sprintf("%d passed", passed)
	if passed > 0 {
		pText = paint("32", pText)
	}
	wText := fmt.Sprintf("%d %s", warned, warnLabel)
	if warned > 0 {
		wText = paint("33", wText)
	}
	fText := fmt.Sprintf("%d failed", failed)
	if failed > 0 {
		fText = paint("31", fText)
	}
	fmt.Fprintf(output, "%s %s, %s, %s\n", paint("1", "Summary:"), pText, wText, fText)
}

func supportsColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func (r *runner) add(name string, status Status, detail, fix string) {
	r.report.Checks = append(r.report.Checks, Check{Name: name, Status: status, Detail: detail, Fix: fix})
}

const configCheck = "Config & Privilege Separation"

// probe calls /ipc/health once and shares the result between checks.
func (r *runner) probe(ctx context.Context) {
	if r.probed {
		return
	}
	r.probed = true
	socketPath, err := config.ResolveClientSocketPath(r.opts.SocketPath, r.client.IPC.SocketPath, r.clientSource)
	if err != nil {
		r.healthErr = err
		return
	}
	r.socketPath = socketPath
	requestCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r.health, r.healthErr = ipc.NewClient(socketPath).Health(requestCtx)
}

func (r *runner) systemLevel() bool {
	return r.daemonSource == config.SystemDaemonPath || r.clientSource == config.SystemClientPath || r.socketPath == config.SystemSocketPath
}

func (r *runner) checkConfig(ctx context.Context) {
	client, clientSource, err := config.LoadClient(r.opts.ClientConfigPath)
	if err != nil {
		r.add(configCheck, Fail, err.Error(), "Fix client.toml and re-run doctor")
		return
	}
	r.client, r.clientSource = client, clientSource
	daemon, daemonSource, err := config.LoadDaemon(r.opts.DaemonConfigPath)
	switch {
	case err == nil:
		r.daemon, r.daemonSource, r.hasDaemon = daemon, daemonSource, true
	case errors.Is(err, fs.ErrPermission) && r.opts.DaemonConfigPath == "":
		r.isolated = true
	default:
		r.add(configCheck, Fail, err.Error(), "Fix daemon.toml and re-run doctor")
		return
	}
	if r.hasDaemon {
		if info, err := os.Stat(daemonSource); err == nil && info.Mode().Perm()&0o077 != 0 {
			r.add(configCheck, Fail, fmt.Sprintf("%s has mode %o, want 0600", daemonSource, info.Mode().Perm()), "chmod 600 "+daemonSource)
			return
		}
		if originErr := validateOrigins(daemon.Server); originErr != nil {
			r.add(configCheck, Fail, originErr.Error(), "Use HTTPS URLs under rp_id for rp_origins and public_base_url")
			return
		}
		devicesPath, err := store.ResolvePath(daemon.Storage.DevicesFile, daemonSource)
		if err != nil {
			r.add(configCheck, Fail, err.Error(), "Set an absolute path for storage.devices_file")
			return
		}
		devices, err := store.New(devicesPath).List()
		switch {
		case errors.Is(err, fs.ErrPermission):
			r.isolated = true
		case err != nil:
			r.add(configCheck, Fail, fmt.Sprintf("%s: %v", devicesPath, err), "chmod 600 "+devicesPath)
			return
		default:
			for _, device := range devices {
				if device.PRFEnabled && len(device.KPRF) == 32 && len(device.PRFSalt) == 32 {
					r.deviceCount++
				}
			}
			r.reportDevices(fmt.Sprintf("%s; %d valid PRF device(s); devices=%s", r.modeName(), r.deviceCount, devicesPath))
			return
		}
	}
	// Daemon-private state is out of reach for this UID; ask the daemon instead.
	r.probe(ctx)
	if r.healthErr != nil {
		r.add(configCheck, Warn, "client.toml ok; daemon.toml/devices store unreadable by this user as expected, device count requires /ipc/health", "Resolve the Daemon & UDS check below")
		return
	}
	r.deviceCount = r.health.DeviceCount
	r.reportDevices(fmt.Sprintf("isolated service account (daemon.toml unreadable as expected); daemon reports %d device(s)", r.deviceCount))
}

func (r *runner) modeName() string {
	if r.daemonSource == config.SystemDaemonPath {
		return "system-wide service account"
	}
	return "user mode"
}

func (r *runner) reportDevices(detail string) {
	if r.deviceCount == 0 {
		r.add(configCheck, Fail, detail+"; no paired devices", "sudo -u pinentry-mobile pinentry-mobile pair --name \"My Phone\" (omit sudo in user mode)")
		return
	}
	r.add(configCheck, Pass, detail, "")
}

func validateOrigins(server config.Server) error {
	if server.RPID == "" {
		return fmt.Errorf("server.rp_id is empty")
	}
	for _, value := range server.RPOrigins {
		if err := sameRootHTTPS(value, server.RPID); err != nil {
			return err
		}
	}
	return sameRootHTTPS(server.PublicBaseURL, server.RPID)
}

func sameRootHTTPS(value, rpID string) error {
	parsed, err := configURLParse(value)
	if err != nil {
		return err
	}
	host := parsed.Hostname()
	if host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return fmt.Errorf("%s is not under rp_id %s", value, rpID)
	}
	return nil
}

func configURLParse(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("%q must be a valid HTTPS URL", value)
	}
	return parsed, nil
}

func (r *runner) checkDaemon(ctx context.Context) {
	r.probe(ctx)
	if r.socketPath == "" {
		r.add("Daemon & UDS", Fail, r.healthErr.Error(), "Set --socket or PINENTRY_MOBILE_SOCK")
		return
	}
	info, err := os.Stat(r.socketPath)
	if err != nil {
		r.add("Daemon & UDS", Fail, fmt.Sprintf("socket unavailable: %v", err), r.systemctlFix("restart"))
		return
	}
	if info.Mode()&os.ModeSocket == 0 || (info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o660) {
		r.add("Daemon & UDS", Fail, fmt.Sprintf("socket mode is %o, want 0600 or 0660", info.Mode().Perm()), "chmod 600 "+r.socketPath)
		return
	}
	if errors.Is(r.healthErr, ipc.ErrForbidden) {
		r.add("Daemon & UDS", Fail, fmt.Sprintf("daemon rejected UID %d (SO_PEERCRED allowlist)", os.Getuid()),
			fmt.Sprintf("Add %d to [server] allowed_client_uids in daemon.toml and restart the daemon", os.Getuid()))
		return
	}
	if r.healthErr != nil {
		r.add("Daemon & UDS", Fail, fmt.Sprintf("IPC health failed: %v", r.healthErr), r.systemctlFix("restart"))
		return
	}
	state := "unknown"
	args := []string{"is-active", "pinentry-mobile"}
	if !r.systemLevel() {
		args = []string{"--user", "is-active", "pinentry-mobile"}
	}
	if output, err := exec.CommandContext(ctx, "systemctl", args...).Output(); err == nil {
		state = strings.TrimSpace(string(output))
	}
	r.add("Daemon & UDS", Pass, fmt.Sprintf("%s ok; %d device(s); systemd=%s", filepath.Base(r.socketPath), r.health.DeviceCount, state), "")
}

func (r *runner) systemctlFix(action string) string {
	if r.systemLevel() {
		return "sudo systemctl " + action + " pinentry-mobile"
	}
	return "systemctl --user " + action + " pinentry-mobile"
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/askpass"
	"github.com/gizmo-ds/pinentry-mobile/internal/auth"
	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/daemon"
	"github.com/gizmo-ds/pinentry-mobile/internal/desktop"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
	"github.com/gizmo-ds/pinentry-mobile/internal/pinentry"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

const version = "dev"

type commonOptions struct {
	configPath string
	socketPath string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(execute(ctx, os.Args[0], os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func execute(ctx context.Context, argv0 string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	command := "pinentry"
	if filepath.Base(argv0) == "askpass-mobile" {
		command = "askpass"
	} else if len(args) > 0 {
		switch args[0] {
		case "daemon", "pinentry", "askpass", "pair", "devices", "doctor":
			command = args[0]
			args = args[1:]
		case "help", "--help", "-h":
			printUsage(stderr)
			return 0
		default:
			if !strings.HasPrefix(args[0], "-") {
				fmt.Fprintf(stderr, "unknown command %q\n", args[0])
				printUsage(stderr)
				return 2
			}
		}
	}

	var err error
	switch command {
	case "daemon":
		err = runDaemon(ctx, args, stderr)
	case "pinentry":
		err = runPinentry(ctx, args, stdin, stdout, stderr)
	case "askpass":
		err = runAskpass(ctx, args, stdout, stderr)
	case "pair":
		err = runPair(ctx, args, stdout, stderr)
	case "devices":
		err = runDevices(ctx, args, stdout, stderr)
	case "doctor":
		err = runDoctor(ctx, args, stdout, stderr)
	}
	if errors.Is(err, askpass.ErrRejected) {
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "pinentry-mobile: %v\n", err)
		return 1
	}
	return 0
}

func runDaemon(ctx context.Context, args []string, stderr io.Writer) error {
	opts, rest, err := parseCommon("daemon", args, stderr)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("daemon takes no positional arguments")
	}
	cfg, sourcePath, err := config.LoadDaemon(opts.configPath)
	if err != nil {
		return err
	}
	socketPath, err := config.ResolveDaemonSocketPath(opts.socketPath, cfg.Server.SocketPath, sourcePath)
	if err != nil {
		return err
	}
	devicesPath, err := store.ResolvePath(cfg.Storage.DevicesFile, sourcePath)
	if err != nil {
		return err
	}
	devices := store.New(devicesPath)
	authService, err := auth.New(cfg.Server.RPID, cfg.Server.RPName, cfg.Server.RPOrigins, cfg.Security.RequirePRF, devices)
	if err != nil {
		return err
	}
	pairTimeout := time.Duration(cfg.Security.PairTimeoutSec) * time.Second
	pairs, err := daemon.NewPairManager(authService, cfg.Server.PublicBaseURL, pairTimeout)
	if err != nil {
		return err
	}
	requestTimeout := time.Duration(cfg.Security.RequestTimeoutSec) * time.Second
	manager := ipc.NewManager(requestTimeout)
	service := daemon.NewService(manager, authService, pairs, devices, requestTimeout, cfg.Security.MaxAuthFailuresPerMin)
	defer service.Close()
	push, err := buildNotifier(cfg.Notifier)
	if err != nil {
		return err
	}
	baseURL := strings.TrimRight(cfg.Server.PublicBaseURL, "/")
	options := []ipc.ServerOption{
		ipc.WithAllowedClientUIDs(cfg.Server.AllowedClientUIDs),
		ipc.WithHealthMetadata(baseURL, push != nil),
		ipc.WithDeviceCount(func() int {
			list, err := devices.List()
			if err != nil {
				return 0
			}
			return len(list)
		}),
		ipc.WithDeviceManager(func() ([]ipc.DeviceSummary, error) {
			list, err := devices.List()
			summaries := make([]ipc.DeviceSummary, 0, len(list))
			for _, device := range list {
				summaries = append(summaries, ipc.DeviceSummary{DeviceID: device.DeviceID, Name: device.Name, CreatedAt: device.CreatedAt})
			}
			return summaries, err
		}, devices.Revoke),
		ipc.WithPairOpener(func(name string) (ipc.PairTicket, error) {
			ticket, err := pairs.Open(name)
			return ipc.PairTicket{PairID: ticket.PairID, URL: ticket.URL, ExpiresAt: ticket.ExpiresAt}, err
		}),
	}
	if push != nil {
		async := notifier.NewAsync(push, func(err error) {
			fmt.Fprintf(stderr, "notification failed: %v\n", err)
		})
		defer async.Close()
		options = append(options,
			ipc.WithTestNotifier(func(ctx context.Context) error {
				return push.Send(ctx, notifier.Event{RequestID: "doctor-test", ApproveURL: baseURL + "/healthz", Test: true})
			}),
			ipc.WithSessionCreated(func(session ipc.Session) {
				async.Notify(notifier.Event{
					RequestID:  session.ID,
					ApproveURL: baseURL + "/r/" + session.ID,
					ExpiresIn:  int(requestTimeout.Seconds()),
				})
			}))
	}
	server, err := ipc.Listen(socketPath, cfg.Server.SocketGroup, version, manager, options...)
	if err != nil {
		return err
	}
	defer server.Close()
	listener, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return err
	}
	publicServer := &http.Server{Handler: service.Handler(), ReadHeaderTimeout: 5 * time.Second}
	defer publicServer.Close()
	fmt.Fprintf(stderr, "pinentry-mobile daemon listening on %s and %s\n", socketPath, listener.Addr())

	serveResult := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		serveResult <- server.Serve()
	}()
	go func() {
		defer wg.Done()
		err := publicServer.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveResult <- err
	}()
	var serveErr error
	select {
	case <-ctx.Done():
	case err := <-serveResult:
		serveErr = err
	}
	server.Close()
	publicServer.Close()
	service.Close()
	wg.Wait()
	return serveErr
}

func runPinentry(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	opts, rest, err := parsePinentry(args, stderr)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("pinentry takes no positional arguments")
	}
	cfg, sourcePath, err := config.LoadClient(opts.configPath)
	if err != nil {
		return err
	}
	if cfg.Routing.Mode == "local" {
		return execNative(cfg.Routing.LocalPinentry, nil)
	}
	mobile := desktop.UseMobile(ctx, cfg.Routing.Mode, os.Getenv)
	socketPath, err := config.ResolveClientSocketPath(opts.socketPath, cfg.IPC.SocketPath, sourcePath)
	if err != nil {
		if mobile {
			return err
		}
		return execNative(cfg.Routing.LocalPinentry, nil)
	}
	client := ipc.NewClient(socketPath)
	defer client.CloseIdleConnections()
	if !mobile {
		// gpg-agent may have been started without the caller's FORCE/SSH variables, so the
		// owner process is inspected once Assuan reveals it.
		return pinentry.RunWithFallback(ctx, stdin, stdout, client, cfg.Routing.LocalPinentry)
	}
	return pinentry.Run(ctx, stdin, stdout, client)
}

func runAskpass(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if os.Getenv("SSH_ASKPASS_PROMPT") == "none" {
		fmt.Fprintln(stderr, "pinentry-mobile: ignoring informational SSH askpass prompt (SSH_ASKPASS_PROMPT=none)")
		return nil
	}
	opts, rest, err := parseCommon("askpass", args, stderr)
	if err != nil {
		return err
	}
	cfg, sourcePath, err := config.LoadClient(opts.configPath)
	if err != nil {
		return err
	}
	if !desktop.UseMobile(ctx, cfg.Routing.Mode, os.Getenv) {
		return execNative(cfg.Routing.LocalAskpass, rest)
	}
	socketPath, err := config.ResolveClientSocketPath(opts.socketPath, cfg.IPC.SocketPath, sourcePath)
	if err != nil {
		return err
	}
	client := ipc.NewClient(socketPath)
	defer client.CloseIdleConnections()
	return askpass.Run(ctx, rest, os.Getenv("SSH_ASKPASS_PROMPT"), client, stdout)
}

func parseCommon(name string, args []string, stderr io.Writer) (commonOptions, []string, error) {
	var opts commonOptions
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.configPath, "config", "", "path to the role config (client.toml for shims, daemon.toml for daemon/pair/devices)")
	flags.StringVar(&opts.socketPath, "socket", "", "path to daemon Unix socket")
	if err := flags.Parse(args); err != nil {
		return opts, nil, err
	}
	return opts, flags.Args(), nil
}

func parsePinentry(args []string, stderr io.Writer) (commonOptions, []string, error) {
	var opts commonOptions
	var ignored string
	flags := flag.NewFlagSet("pinentry", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.configPath, "config", "", "path to the role config (client.toml for shims, daemon.toml for daemon/pair/devices)")
	flags.StringVar(&opts.socketPath, "socket", "", "path to daemon Unix socket")
	for _, name := range []string{"display", "ttyname", "ttytype", "lc-ctype", "lc-messages", "owner"} {
		flags.StringVar(&ignored, name, "", "standard pinentry option")
	}
	if err := flags.Parse(args); err != nil {
		return opts, nil, err
	}
	return opts, flags.Args(), nil
}

func execNative(path string, args []string) error {
	resolved, err := exec.LookPath(path)
	if err != nil {
		return fmt.Errorf("find native helper: %w", err)
	}
	if err := syscall.Exec(resolved, append([]string{resolved}, args...), os.Environ()); err != nil {
		return fmt.Errorf("exec native helper: %w", err)
	}
	return nil
}

func printUsage(output io.Writer) {
	fmt.Fprintln(output, "usage: pinentry-mobile <daemon|pinentry|askpass|pair|devices|doctor> [--config PATH] [--socket PATH]")
}

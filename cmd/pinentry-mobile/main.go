package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/askpass"
	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/desktop"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/pinentry"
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
		case "daemon", "pinentry", "askpass":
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
	cfg, sourcePath, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	socketPath, err := config.ResolveSocketPath(opts.socketPath, cfg.Server.SocketPath, sourcePath)
	if err != nil {
		return err
	}
	manager := ipc.NewManager(time.Duration(cfg.Security.RequestTimeoutSec) * time.Second)
	server, err := ipc.Listen(socketPath, cfg.Server.SocketGroup, version, cfg.Routing.Mode, manager)
	if err != nil {
		return err
	}
	defer server.Close()
	fmt.Fprintf(stderr, "pinentry-mobile daemon listening on %s\n", socketPath)
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve() }()
	select {
	case <-ctx.Done():
		server.Close()
		<-serveResult
		return nil
	case err := <-serveResult:
		return err
	}
}

func runPinentry(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	opts, rest, err := parseCommon("pinentry", args, stderr)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("pinentry takes no positional arguments")
	}
	cfg, sourcePath, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	if !desktop.UseMobile(ctx, cfg.Routing.Mode, os.Getenv) {
		return execNative(cfg.Routing.LocalPinentry, nil)
	}
	socketPath, err := config.ResolveSocketPath(opts.socketPath, cfg.Server.SocketPath, sourcePath)
	if err != nil {
		return err
	}
	client := ipc.NewClient(socketPath)
	defer client.CloseIdleConnections()
	return pinentry.Run(ctx, stdin, stdout, client)
}

func runAskpass(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if os.Getenv("SSH_ASKPASS_PROMPT") == "none" {
		return nil
	}
	opts, rest, err := parseCommon("askpass", args, stderr)
	if err != nil {
		return err
	}
	cfg, sourcePath, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	if !desktop.UseMobile(ctx, cfg.Routing.Mode, os.Getenv) {
		return execNative(cfg.Routing.LocalAskpass, rest)
	}
	socketPath, err := config.ResolveSocketPath(opts.socketPath, cfg.Server.SocketPath, sourcePath)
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
	flags.StringVar(&opts.configPath, "config", "", "path to config.toml")
	flags.StringVar(&opts.socketPath, "socket", "", "path to daemon Unix socket")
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
	fmt.Fprintln(output, "usage: pinentry-mobile <daemon|pinentry|askpass> [--config PATH] [--socket PATH]")
}

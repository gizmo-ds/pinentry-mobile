package main

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/doctor"
)

var errDiagnosticsFailed = errors.New("diagnostics failed")

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var common commonOptions
	var testNotify bool
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&common.configPath, "config", "", "path to config.toml")
	flags.StringVar(&common.socketPath, "socket", "", "path to daemon Unix socket")
	flags.BoolVar(&testNotify, "test-notify", false, "send a diagnostic notification")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if len(flags.Args()) != 0 {
		return errors.New("doctor takes no positional arguments")
	}
	opts := doctor.Options{ConfigPath: common.configPath, SocketPath: common.socketPath, TestNotify: testNotify}
	if cfg, _, err := config.Load(common.configPath); err == nil {
		opts.Notifier, _ = buildNotifier(cfg.Notifier)
	}
	report := doctor.Run(ctx, opts)
	report.Print(stdout)
	if report.Failed() {
		return errDiagnosticsFailed
	}
	return nil
}

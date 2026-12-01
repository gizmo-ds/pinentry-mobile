package main

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/gizmo-ds/pinentry-mobile/internal/doctor"
)

var errDiagnosticsFailed = errors.New("diagnostics failed")

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var opts doctor.Options
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.ClientConfigPath, "config", "", "path to client.toml")
	flags.StringVar(&opts.DaemonConfigPath, "daemon-config", "", "path to daemon.toml (optional; unreadable under UID separation)")
	flags.StringVar(&opts.SocketPath, "socket", "", "path to daemon Unix socket")
	flags.BoolVar(&opts.TestNotify, "test-notify", false, "send a diagnostic notification (service account or root only)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if len(flags.Args()) != 0 {
		return errors.New("doctor takes no positional arguments")
	}
	report := doctor.Run(ctx, opts)
	report.Print(stdout)
	if report.Failed() {
		return errDiagnosticsFailed
	}
	return nil
}

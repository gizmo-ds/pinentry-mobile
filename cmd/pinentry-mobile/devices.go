package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/skip2/go-qrcode"
)

// adminClient dials the daemon socket for administrative commands. daemon.toml is
// unreadable to non-service users, so they fall back to client.toml and let the
// daemon answer 403 rather than failing on file permissions.
func adminClient(opts commonOptions) (*ipc.Client, error) {
	cfg, source, err := config.LoadDaemon(opts.configPath)
	var socketPath string
	switch {
	case err == nil:
		socketPath, err = config.ResolveDaemonSocketPath(opts.socketPath, cfg.Server.SocketPath, source)
	case errors.Is(err, fs.ErrPermission) && opts.configPath == "":
		clientCfg, clientSource, clientErr := config.LoadClient("")
		if clientErr != nil {
			return nil, clientErr
		}
		socketPath, err = config.ResolveClientSocketPath(opts.socketPath, clientCfg.IPC.SocketPath, clientSource)
	}
	if err != nil {
		return nil, err
	}
	return ipc.NewClient(socketPath), nil
}

func adminError(err error) error {
	if errors.Is(err, ipc.ErrForbidden) {
		return fmt.Errorf("%w; administrative commands must run as the service account (sudo -u pinentry-mobile pinentry-mobile ...)", err)
	}
	return err
}

func runPair(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var opts commonOptions
	var name string
	flags := flag.NewFlagSet("pair", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.configPath, "config", "", "path to daemon.toml")
	flags.StringVar(&opts.socketPath, "socket", "", "path to daemon Unix socket")
	flags.StringVar(&name, "name", "", "device name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if name == "" || len(flags.Args()) != 0 {
		return errors.New("pair requires --name and takes no positional arguments")
	}
	client, err := adminClient(opts)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ticket, err := client.OpenPair(ctx, name)
	if err != nil {
		return fmt.Errorf("open pairing window: %w", adminError(err))
	}
	qr, err := qrcode.New(ticket.URL, qrcode.Medium)
	if err != nil {
		return err
	}
	if err := renderQR(stdout, qr, detectImageProtocol(stdout, os.Getenv)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nPairing URL: %s\nExpires: %s\n", ticket.URL, ticket.ExpiresAt.Format(time.RFC3339))
	return nil
}

func runDevices(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: devices list | revoke <device_id>")
	}
	action := args[0]
	var flagArgs []string
	if action == "revoke" {
		if len(args) < 2 {
			return errors.New("devices revoke requires a device ID")
		}
		flagArgs = args[2:]
	} else {
		flagArgs = args[1:]
	}
	opts, rest, err := parseCommon("devices "+action, flagArgs, stderr)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("unexpected devices arguments")
	}
	client, err := adminClient(opts)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	switch action {
	case "list":
		list, err := client.ListDevices(ctx)
		if err != nil {
			return adminError(err)
		}
		for _, device := range list {
			fmt.Fprintf(stdout, "%s\t%s\t%s\n", device.DeviceID, device.Name, device.CreatedAt.Format(time.RFC3339))
		}
		return nil
	case "revoke":
		id := args[1]
		if err := client.RevokeDevice(ctx, id); err != nil {
			return adminError(err)
		}
		fmt.Fprintf(stdout, "revoked %s\n", id)
		return nil
	default:
		return errors.New("unknown devices action")
	}
}

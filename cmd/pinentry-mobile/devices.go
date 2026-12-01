package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
	"github.com/skip2/go-qrcode"
)

func runPair(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var opts commonOptions
	var name string
	flags := flag.NewFlagSet("pair", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.configPath, "config", "", "path to config.toml")
	flags.StringVar(&opts.socketPath, "socket", "", "path to daemon Unix socket")
	flags.StringVar(&name, "name", "", "device name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if name == "" || len(flags.Args()) != 0 {
		return errors.New("pair requires --name and takes no positional arguments")
	}
	cfg, sourcePath, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	socketPath, err := config.ResolveSocketPath(opts.socketPath, cfg.Server.SocketPath, sourcePath)
	if err != nil {
		return err
	}
	client := ipc.NewClient(socketPath)
	defer client.CloseIdleConnections()
	ticket, err := client.OpenPair(ctx, name)
	if err != nil {
		return fmt.Errorf("open pairing window: %w", err)
	}
	qr, err := qrcode.New(ticket.URL, qrcode.Medium)
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, qr.ToSmallString(false))
	fmt.Fprintf(stdout, "\nPairing URL: %s\nExpires: %s\n", ticket.URL, ticket.ExpiresAt.Format(time.RFC3339))
	return nil
}

func runDevices(args []string, stdout, stderr io.Writer) error {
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
	cfg, sourcePath, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	path, err := store.ResolvePath(cfg.Storage.DevicesFile, sourcePath)
	if err != nil {
		return err
	}
	devices := store.New(path)
	switch action {
	case "list":
		list, err := devices.List()
		if err != nil {
			return err
		}
		for _, device := range list {
			fmt.Fprintf(stdout, "%s\t%s\t%s\n", device.DeviceID, device.Name, device.CreatedAt.Format(time.RFC3339))
		}
		return nil
	case "revoke":
		id := args[1]
		if err := devices.Revoke(id); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked %s\n", id)
		return nil
	default:
		return errors.New("unknown devices action")
	}
}

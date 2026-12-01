package main

import (
	"errors"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier/ntfy"
)

func buildNotifier(cfg config.Notifier) (notifier.Notifier, error) {
	switch cfg.Provider {
	case "":
		return nil, nil
	case "ntfy":
		if cfg.Ntfy.Topic == "" {
			return nil, errors.New("notifier.ntfy.topic is required")
		}
		return ntfy.New(ntfy.Config{
			Server: cfg.Ntfy.Server, Topic: cfg.Ntfy.Topic, Token: cfg.Ntfy.Token,
			Username: cfg.Ntfy.Username, Password: cfg.Ntfy.Password,
		}), nil
	default:
		return nil, errors.New("unsupported notifier provider")
	}
}

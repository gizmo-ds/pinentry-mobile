package askpass

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

var ErrRejected = errors.New("operation rejected")

type SessionClient interface {
	CreateSession(context.Context, ipc.CreateRequest) (ipc.Session, error)
	WaitSession(context.Context, string, int) (ipc.WaitResult, error)
	CloseSession(context.Context, string) error
}

func Run(ctx context.Context, args []string, promptType string, client SessionClient, output io.Writer) error {
	if promptType == "none" {
		return nil
	}
	mode := "pin"
	if promptType == "confirm" {
		mode = "confirm"
	} else if promptType != "" {
		return fmt.Errorf("unsupported SSH_ASKPASS_PROMPT %q", promptType)
	}
	prompt := strings.Join(args, " ")
	created, err := client.CreateSession(ctx, ipc.CreateRequest{
		Type:         "ssh",
		Mode:         mode,
		VerifiedInfo: ipc.VerifiedInfo{Description: prompt},
	})
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		client.CloseSession(closeCtx, created.ID)
	}()
	result, err := client.WaitSession(ctx, created.ID, created.AttemptNo)
	if err != nil {
		return fmt.Errorf("wait for approval: %w", err)
	}
	if result.Status != ipc.StatusApproved {
		return ErrRejected
	}
	if mode == "confirm" {
		_, err = io.WriteString(output, "yes\n")
		return err
	}
	defer zero(result.PIN)
	if _, err := output.Write(result.PIN); err != nil {
		return err
	}
	_, err = io.WriteString(output, "\n")
	return err
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

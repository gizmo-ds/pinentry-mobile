package pinentry

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/procinfo"
)

const cancelled = "ERR 83886179 Operation cancelled\n"

type SessionClient interface {
	CreateSession(context.Context, ipc.CreateRequest) (ipc.Session, error)
	WaitSession(context.Context, string, int) (ipc.WaitResult, error)
	RetrySession(context.Context, string, int, string) (ipc.Session, error)
	CloseSession(context.Context, string) error
}

type protocol struct {
	client    SessionClient
	verified  ipc.VerifiedInfo
	process   ipc.ProcInfo
	session   ipc.Session
	delivered bool
	errorMsg  string
	hasError  bool
}

func Run(ctx context.Context, input io.Reader, output io.Writer, client SessionClient) error {
	writer := bufio.NewWriter(output)
	if err := writeLine(writer, "OK Pleased to meet you\n"); err != nil {
		return err
	}
	p := &protocol{client: client}
	defer p.closeSession()

	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		command, args, _ := strings.Cut(line, " ")
		stop, err := p.handle(ctx, writer, command, args)
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read Assuan input: %w", err)
	}
	return nil
}

func (p *protocol) handle(ctx context.Context, writer *bufio.Writer, command, args string) (bool, error) {
	switch command {
	case "OPTION":
		p.handleOption(args)
	case "SETDESC":
		p.verified.Description = decode(args)
	case "SETPROMPT":
		p.verified.Prompt = decode(args)
	case "SETTITLE":
		p.verified.Title = decode(args)
	case "SETKEYINFO":
		p.setKeyInfo(decode(args))
	case "SETERROR":
		p.errorMsg = decode(args)
		p.hasError = true
	case "SETQUALITYBAR", "SETOK", "SETCANCEL", "RESET", "NOP":
	case "GETPIN":
		return false, p.getPIN(ctx, writer)
	case "CONFIRM":
		return false, p.confirm(ctx, writer)
	case "BYE":
		p.closeSession()
		return true, writeLine(writer, "OK closing connection\n")
	default:
		return false, writeLine(writer, "ERR 113 Unknown command\n")
	}
	return false, writeLine(writer, "OK\n")
}

func (p *protocol) handleOption(args string) {
	for _, field := range strings.Fields(args) {
		if !strings.HasPrefix(field, "owner=") {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimPrefix(field, "owner="))
		if err == nil && pid > 0 {
			p.process = procinfo.Read(pid)
		}
		return
	}
}

func (p *protocol) setKeyInfo(value string) {
	p.verified.KeyInfo = value
	p.verified.Keygrip = ""
	parts := strings.Split(value, "/")
	candidate := parts[len(parts)-1]
	if len(candidate) == 40 {
		if _, err := hex.DecodeString(candidate); err == nil {
			p.verified.Keygrip = candidate
		}
	}
}

func (p *protocol) getPIN(ctx context.Context, writer *bufio.Writer) error {
	if p.session.ID != "" && p.delivered {
		if p.hasError {
			retried, err := p.client.RetrySession(ctx, p.session.ID, p.session.AttemptNo, p.errorMsg)
			if err != nil {
				writeLine(writer, cancelled)
				return fmt.Errorf("retry session: %w", err)
			}
			p.session = retried
			p.delivered = false
		} else {
			p.closeSession()
		}
	}
	if p.session.ID == "" {
		if err := p.createSession(ctx, "pin"); err != nil {
			writeLine(writer, cancelled)
			return err
		}
	}
	result, err := p.client.WaitSession(ctx, p.session.ID, p.session.AttemptNo)
	if err != nil {
		writeLine(writer, cancelled)
		return fmt.Errorf("wait for PIN: %w", err)
	}
	p.hasError = false
	p.errorMsg = ""
	if result.Status != ipc.StatusApproved {
		writeLine(writer, cancelled)
		p.closeSession()
		return nil
	}
	p.delivered = true
	defer zero(result.PIN)
	if err := writeLine(writer, "D "+EscapePIN(result.PIN)+"\nOK\n"); err != nil {
		return err
	}
	return nil
}

func (p *protocol) confirm(ctx context.Context, writer *bufio.Writer) error {
	p.closeSession()
	if err := p.createSession(ctx, "confirm"); err != nil {
		writeLine(writer, cancelled)
		return err
	}
	result, err := p.client.WaitSession(ctx, p.session.ID, p.session.AttemptNo)
	if err != nil {
		writeLine(writer, cancelled)
		return fmt.Errorf("wait for confirmation: %w", err)
	}
	p.delivered = true
	if result.Status != ipc.StatusApproved {
		writeLine(writer, cancelled)
		p.closeSession()
		return nil
	}
	return writeLine(writer, "OK\n")
}

func (p *protocol) createSession(ctx context.Context, mode string) error {
	created, err := p.client.CreateSession(ctx, ipc.CreateRequest{
		Type:           "gpg",
		Mode:           mode,
		VerifiedInfo:   p.verified,
		BestEffortProc: p.process,
		ErrorMsg:       p.errorMsg,
	})
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	p.session = created
	p.delivered = false
	return nil
}

func (p *protocol) closeSession() {
	if p.session.ID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.client.CloseSession(ctx, p.session.ID)
	p.session = ipc.Session{}
	p.delivered = false
}

func writeLine(writer *bufio.Writer, line string) error {
	if _, err := writer.WriteString(line); err != nil {
		return err
	}
	return writer.Flush()
}

func EscapePIN(pin []byte) string {
	var escaped strings.Builder
	for _, b := range pin {
		switch b {
		case '%':
			escaped.WriteString("%25")
		case '\r':
			escaped.WriteString("%0D")
		case '\n':
			escaped.WriteString("%0A")
		default:
			escaped.WriteByte(b)
		}
	}
	return escaped.String()
}

func decode(value string) string {
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return value
	}
	return decoded
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

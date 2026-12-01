package pinentry

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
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

type outcomeCloser interface {
	CloseSessionWithOutcome(ctx context.Context, id, outcome, errorMsg string) error
}

type protocol struct {
	client            SessionClient
	raw               io.Writer
	verified          ipc.VerifiedInfo
	process           ipc.ProcInfo
	ownerForcesMobile bool
	session           ipc.Session
	delivered         bool
	errorMsg          string
	hasError          bool
}

type inputLine struct {
	text string
	err  error
}

// readLines feeds Assuan lines through a channel so callers can also select on
// context cancellation while blocked on input.
func readLines(input io.Reader) <-chan inputLine {
	lines := make(chan inputLine)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		for scanner.Scan() {
			lines <- inputLine{text: strings.TrimSuffix(scanner.Text(), "\r")}
		}
		if err := scanner.Err(); err != nil {
			lines <- inputLine{err: fmt.Errorf("read Assuan input: %w", err)}
		}
	}()
	return lines
}

func Run(ctx context.Context, input io.Reader, output io.Writer, client SessionClient) error {
	return run(ctx, input, output, client, "")
}

// RunWithFallback behaves like Run but, at the first GETPIN/CONFIRM, hands the
// session to localPinentry unless the owning client process asked for the phone
// (PINENTRY_MOBILE_FORCE=1 or SSH_CONNECTION in its environment).
func RunWithFallback(ctx context.Context, input io.Reader, output io.Writer, client SessionClient, localPinentry string) error {
	return run(ctx, input, output, client, localPinentry)
}

func run(ctx context.Context, input io.Reader, output io.Writer, client SessionClient, localPinentry string) error {
	writer := bufio.NewWriter(output)
	if err := writeLine(writer, "OK Pleased to meet you\n"); err != nil {
		return err
	}
	p := &protocol{client: client, raw: output}
	defer p.closeSession()

	lines := readLines(input)
	var setup []string
	for {
		var line inputLine
		var open bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case line, open = <-lines:
		}
		if !open {
			return nil
		}
		if line.err != nil {
			return line.err
		}
		command, args, _ := strings.Cut(line.text, " ")
		if localPinentry != "" && (command == "GETPIN" || command == "CONFIRM") && !p.ownerForcesMobile {
			return proxyLocal(ctx, lines, output, localPinentry, setup, line.text)
		}
		if localPinentry != "" && isSetupCommand(command) {
			setup = append(setup, line.text)
		}
		stop, err := p.handle(ctx, writer, command, args)
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
}

func isSetupCommand(command string) bool {
	switch command {
	case "OPTION", "SETDESC", "SETPROMPT", "SETTITLE", "SETKEYINFO", "SETERROR", "SETQUALITYBAR", "SETOK", "SETCANCEL", "RESET":
		return true
	}
	return false
}

// proxyLocal runs the native pinentry, replays the buffered setup lines, then relays the rest of the session.
func proxyLocal(ctx context.Context, lines <-chan inputLine, output io.Writer, program string, setup []string, trigger string) error {
	cmd := exec.CommandContext(ctx, program)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start local pinentry: %w", err)
	}
	reader := bufio.NewReader(stdout)
	if _, err := reader.ReadString('\n'); err != nil {
		return fmt.Errorf("read local pinentry greeting: %w", err)
	}
	for _, line := range setup {
		if _, err := io.WriteString(stdin, line+"\n"); err != nil {
			return err
		}
		if _, err := reader.ReadString('\n'); err != nil {
			return fmt.Errorf("replay setup to local pinentry: %w", err)
		}
	}
	if _, err := io.WriteString(stdin, trigger+"\n"); err != nil {
		return err
	}
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(output, reader)
		copied <- err
	}()
	for {
		select {
		case <-ctx.Done():
			stdin.Close()
			cmd.Wait()
			return ctx.Err()
		case err := <-copied:
			stdin.Close()
			cmd.Wait()
			return err
		case line, open := <-lines:
			if !open || line.err != nil {
				stdin.Close()
				<-copied
				cmd.Wait()
				return line.err
			}
			if _, err := io.WriteString(stdin, line.text+"\n"); err != nil {
				<-copied
				cmd.Wait()
				return nil
			}
		}
	}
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
	case "SETQUALITYBAR", "SETOK", "SETCANCEL", "NOP":
	case "RESET":
		p.verified, p.errorMsg, p.hasError = ipc.VerifiedInfo{}, "", false
	case "GETINFO":
		return false, p.getInfo(writer, strings.TrimSpace(args))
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

func (p *protocol) getInfo(writer *bufio.Writer, what string) error {
	switch what {
	case "pid":
		return writeLine(writer, "D "+strconv.Itoa(os.Getpid())+"\nOK\n")
	case "flavor":
		return writeLine(writer, "D mobile\nOK\n")
	case "version":
		return writeLine(writer, "D 1.0\nOK\n")
	}
	return writeLine(writer, "ERR 113 Unknown command\n")
}

// handleOption accepts both "owner=<pid>/<uid> <host>" (GnuPG) and "owner=<pid> <uid> <host>".
func (p *protocol) handleOption(args string) {
	for _, field := range strings.Fields(args) {
		value, ok := strings.CutPrefix(field, "owner=")
		if !ok {
			continue
		}
		pidText, _, _ := strings.Cut(value, "/")
		if pid, err := strconv.Atoi(pidText); err == nil && pid > 0 {
			p.process = procinfo.Read(pid)
			env := procinfo.LookupEnv(pid, "PINENTRY_MOBILE_FORCE", "SSH_CONNECTION")
			p.ownerForcesMobile = env["PINENTRY_MOBILE_FORCE"] == "1" || env["SSH_CONNECTION"] != ""
		}
		return
	}
}

func (p *protocol) setKeyInfo(value string) {
	p.verified.KeyInfo = ""
	p.verified.Keygrip = ""
	if value = strings.TrimSpace(value); value == "" || value == "--clear" {
		return
	}
	p.verified.KeyInfo = value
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
	// Written straight to the raw output so no buffered plaintext copy lingers in a bufio.Writer.
	line := append([]byte("D "), EscapePINBytes(result.PIN)...)
	line = append(line, "\nOK\n"...)
	defer zero(line)
	_, err = p.raw.Write(line)
	return err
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
	if closer, ok := p.client.(outcomeCloser); ok && p.hasError {
		closer.CloseSessionWithOutcome(ctx, p.session.ID, "failed", p.errorMsg)
	} else {
		p.client.CloseSession(ctx, p.session.ID)
	}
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
	escaped := EscapePINBytes(pin)
	defer zero(escaped)
	return string(escaped)
}

// EscapePINBytes applies Assuan percent-escaping to %, CR and LF.
func EscapePINBytes(pin []byte) []byte {
	escaped := make([]byte, 0, len(pin)+8)
	for _, b := range pin {
		switch b {
		case '%':
			escaped = append(escaped, "%25"...)
		case '\r':
			escaped = append(escaped, "%0D"...)
		case '\n':
			escaped = append(escaped, "%0A"...)
		default:
			escaped = append(escaped, b)
		}
	}
	return escaped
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

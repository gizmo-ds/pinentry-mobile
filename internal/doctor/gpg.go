package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const gpgCheck = "GPG & Signing Cache"

func (r *runner) checkGPG(ctx context.Context) {
	home := os.Getenv("GNUPGHOME")
	if home == "" {
		base, err := os.UserHomeDir()
		if err != nil {
			r.add(gpgCheck, Fail, err.Error(), "Set GNUPGHOME")
			return
		}
		home = filepath.Join(base, ".gnupg")
	}
	path := filepath.Join(home, "gpg-agent.conf")
	data, err := os.ReadFile(path)
	if err != nil {
		r.add(gpgCheck, Fail, fmt.Sprintf("failed to read %s: %v", path, err), "Configure pinentry-program and ignore-cache-for-signing")
		return
	}
	var pinentry string
	ignoreCache := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "pinentry-program ") {
			pinentry = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "pinentry-program")), "\"")
		}
		if line == "ignore-cache-for-signing" {
			ignoreCache = true
		}
	}
	if pinentry == "" || !ignoreCache {
		r.add(gpgCheck, Fail, "missing pinentry-program or ignore-cache-for-signing", "Edit "+path+" then run: gpgconf --kill gpg-agent")
		return
	}
	executable, _ := os.Executable()
	expected, expectedErr := filepath.EvalSymlinks(executable)
	actual, actualErr := filepath.EvalSymlinks(pinentry)
	if expectedErr != nil || actualErr != nil || expected != actual {
		r.add(gpgCheck, Fail, "pinentry-program does not point to this binary: "+pinentry, "Set pinentry-program to "+executable)
		return
	}
	env := append(os.Environ(), "GNUPGHOME="+home, "LC_ALL=C")
	options := exec.CommandContext(ctx, "gpgconf", "--homedir", home, "--list-options", "gpg-agent")
	options.Env = env
	output, err := options.Output()
	if err != nil || !gpgConfOptionEnabled(output, "ignore-cache-for-signing") {
		r.add(gpgCheck, Fail, "gpgconf reports ignore-cache-for-signing is not enabled", "Ensure gpg-agent.conf contains ignore-cache-for-signing, then run: gpgconf --kill gpg-agent")
		return
	}
	pidOutput := exec.CommandContext(ctx, "gpg-connect-agent", "--no-autostart", "GETINFO pid", "/bye")
	pidOutput.Env = env
	pidData, err := pidOutput.Output()
	pid, pidErr := parseAgentPID(pidData)
	if err != nil || pidErr != nil {
		r.add(gpgCheck, Fail, "unable to get running gpg-agent PID", "GNUPGHOME="+home+" gpgconf --kill gpg-agent")
		return
	}
	if !processStartedAfterConfig(pid, path) {
		r.add(gpgCheck, Fail, fmt.Sprintf("gpg-agent PID %d started before gpg-agent.conf was modified", pid), "GNUPGHOME="+home+" gpgconf --kill gpg-agent")
		return
	}
	r.add(gpgCheck, Pass, fmt.Sprintf("pinentry=%s; ignore-cache-for-signing enabled; agent PID %d started after config update", pinentry, pid), "")
}

// gpgConfOptionEnabled reads the "current value" field (index 9) of a
// `gpgconf --list-options` line; the option name alone is always listed.
func gpgConfOptionEnabled(output []byte, name string) bool {
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) > 9 && fields[0] == name {
			return fields[9] != "" && fields[9] != "0"
		}
	}
	return false
}

func parseAgentPID(data []byte) (int, error) {
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "D ") {
			return strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "D ")))
		}
	}
	return 0, fmt.Errorf("agent PID not found")
}

func processStartedAfterConfig(pid int, configPath string) bool {
	info, err := os.Stat(configPath)
	if err != nil {
		return false
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "etimes=").Output()
	if err != nil {
		return false
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil {
		return false
	}
	return seconds <= int(time.Since(info.ModTime()).Seconds())+1
}

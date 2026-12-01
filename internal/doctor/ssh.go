package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const sshCheck = "SSH & ssh-add -c"

func (r *runner) checkSSH(ctx context.Context) {
	askpass := os.Getenv("SSH_ASKPASS")
	if askpass == "" || os.Getenv("SSH_ASKPASS_REQUIRE") != "force" {
		r.add(sshCheck, Fail, "SSH_ASKPASS or SSH_ASKPASS_REQUIRE=force is not set in this shell", "export SSH_ASKPASS=/usr/local/bin/askpass-mobile SSH_ASKPASS_REQUIRE=force")
		return
	}
	if info, err := os.Stat(askpass); err != nil || info.Mode()&0o111 == 0 {
		r.add(sshCheck, Fail, "SSH_ASKPASS is not executable: "+askpass, "Fix SSH_ASKPASS path and permissions")
		return
	}
	versionOutput, err := exec.CommandContext(ctx, "ssh", "-V").CombinedOutput()
	if err != nil || !openSSHAtLeast84(string(versionOutput)) {
		r.add(sshCheck, Fail, "OpenSSH 8.4+ required: "+strings.TrimSpace(string(versionOutput)), "Upgrade OpenSSH")
		return
	}
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		r.add(sshCheck, Fail, "SSH_AUTH_SOCK is not set", "Start native ssh-agent and export SSH_AUTH_SOCK")
		return
	}
	pid, err := socketPID(socket)
	if err != nil {
		r.add(sshCheck, Fail, fmt.Sprintf("failed to locate agent: %v", err), "Ensure SSH_AUTH_SOCK points to native ssh-agent")
		return
	}
	cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	command := strings.ToLower(string(cmdline))
	if strings.Contains(command, "gcr-ssh-agent") || strings.Contains(command, "gnome-keyring") || !strings.Contains(filepath.Base(strings.Split(command, "\x00")[0]), "ssh-agent") {
		r.add(sshCheck, Fail, fmt.Sprintf("PID %d is not native ssh-agent: %q", pid, strings.ReplaceAll(string(cmdline), "\x00", " ")), "Use /usr/bin/ssh-agent instead of GNOME Keyring / gcr")
		return
	}
	environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		r.add(sshCheck, Warn, fmt.Sprintf("native ssh-agent peer PID %d found, but /proc environ is unreadable (SSH_ASKPASS unverified): %v", pid, err), "Verify with a real `ssh-add -c` sign; permission denial alone does not indicate misconfiguration")
		return
	}
	if !hasEnv(environ, "SSH_ASKPASS", askpass) || !hasEnv(environ, "SSH_ASKPASS_REQUIRE", "force") {
		r.add(sshCheck, Fail, fmt.Sprintf("ssh-agent PID %d is missing SSH_ASKPASS/force", pid), "Add Environment= overrides to ssh-agent systemd unit and run: systemctl --user restart ssh-agent")
		return
	}
	r.add(sshCheck, Pass, fmt.Sprintf("%s; native ssh-agent PID %d has askpass env", strings.TrimSpace(string(versionOutput)), pid), "")
}

func openSSHAtLeast84(version string) bool {
	start := strings.Index(version, "OpenSSH_")
	if start < 0 {
		return false
	}
	fields := strings.Fields(version[start:])
	if len(fields) == 0 {
		return false
	}
	numbers := strings.TrimPrefix(fields[0], "OpenSSH_")
	var major, minor int
	if _, err := fmt.Sscanf(numbers, "%d.%d", &major, &minor); err != nil {
		return false
	}
	return major > 8 || major == 8 && minor >= 4
}

func socketPID(socket string) (int, error) {
	connection, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return 0, err
	}
	defer connection.Close()
	unixConn, ok := connection.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("SSH socket is not Unix")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credentials *syscall.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, controlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if controlErr != nil || credentials == nil || credentials.Pid <= 0 {
		return 0, fmt.Errorf("SSH peer credentials unavailable: %v", controlErr)
	}
	return int(credentials.Pid), nil
}

func hasEnv(data []byte, key, value string) bool {
	prefix := key + "="
	for _, entry := range strings.Split(string(data), "\x00") {
		if entry == prefix+value {
			return true
		}
	}
	return false
}

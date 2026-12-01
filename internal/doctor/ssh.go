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

func (r *runner) checkSSH(ctx context.Context) {
	askpass := os.Getenv("SSH_ASKPASS")
	if askpass == "" || os.Getenv("SSH_ASKPASS_REQUIRE") != "force" {
		r.add("SSH 与 ssh-add -c", Fail, "当前 Shell 缺少 SSH_ASKPASS 或 SSH_ASKPASS_REQUIRE=force", "export SSH_ASKPASS=/usr/local/bin/askpass-mobile SSH_ASKPASS_REQUIRE=force")
		return
	}
	if info, err := os.Stat(askpass); err != nil || info.Mode()&0o111 == 0 {
		r.add("SSH 与 ssh-add -c", Fail, "SSH_ASKPASS 不可执行: "+askpass, "修复 SSH_ASKPASS 路径及执行权限")
		return
	}
	versionOutput, err := exec.CommandContext(ctx, "ssh", "-V").CombinedOutput()
	if err != nil || !openSSHAtLeast84(string(versionOutput)) {
		r.add("SSH 与 ssh-add -c", Fail, "需要 OpenSSH 8.4+: "+strings.TrimSpace(string(versionOutput)), "升级 OpenSSH")
		return
	}
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		r.add("SSH 与 ssh-add -c", Fail, "SSH_AUTH_SOCK 未设置", "启动原生 ssh-agent 并设置 SSH_AUTH_SOCK")
		return
	}
	pid, err := socketPID(socket)
	if err != nil {
		r.add("SSH 与 ssh-add -c", Fail, fmt.Sprintf("无法定位 agent: %v", err), "确认 SSH_AUTH_SOCK 指向原生 ssh-agent")
		return
	}
	cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	command := strings.ToLower(string(cmdline))
	if strings.Contains(command, "gcr-ssh-agent") || strings.Contains(command, "gnome-keyring") || !strings.Contains(filepath.Base(strings.Split(command, "\x00")[0]), "ssh-agent") {
		r.add("SSH 与 ssh-add -c", Fail, fmt.Sprintf("PID %d 不是原生 ssh-agent: %q", pid, strings.ReplaceAll(string(cmdline), "\x00", " ")), "改用 /usr/bin/ssh-agent，避免 GNOME Keyring/gcr 接管")
		return
	}
	environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		r.add("SSH 与 ssh-add -c", Warn, fmt.Sprintf("原生 ssh-agent peer PID %d 已识别，但 /proc 环境不可读，SSH_ASKPASS 未核实: %v", pid, err), "完成一次 ssh-add -c 行为验证；不要仅凭权限拒绝推断配置错误")
		return
	}
	if !hasEnv(environ, "SSH_ASKPASS", askpass) || !hasEnv(environ, "SSH_ASKPASS_REQUIRE", "force") {
		r.add("SSH 与 ssh-add -c", Fail, fmt.Sprintf("ssh-agent PID %d 自身缺少 SSH_ASKPASS/force", pid), "在 ssh-agent systemd override 中注入环境并执行 systemctl --user restart ssh-agent")
		return
	}
	r.add("SSH 与 ssh-add -c", Pass, fmt.Sprintf("%s；原生 ssh-agent PID %d 已继承 askpass 环境", strings.TrimSpace(string(versionOutput)), pid), "")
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

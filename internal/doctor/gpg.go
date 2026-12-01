package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (r *runner) checkGPG(ctx context.Context) {
	home := os.Getenv("GNUPGHOME")
	if home == "" {
		base, err := os.UserHomeDir()
		if err != nil {
			r.add("GPG 链路与签名缓存", Fail, err.Error(), "设置 GNUPGHOME")
			return
		}
		home = filepath.Join(base, ".gnupg")
	}
	path := filepath.Join(home, "gpg-agent.conf")
	data, err := os.ReadFile(path)
	if err != nil {
		r.add("GPG 链路与签名缓存", Fail, fmt.Sprintf("读取 %s 失败: %v", path, err), "配置 pinentry-program 与 ignore-cache-for-signing")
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
		r.add("GPG 链路与签名缓存", Fail, "缺少 pinentry-program 或 ignore-cache-for-signing", "编辑 "+path+" 后执行 gpgconf --kill gpg-agent")
		return
	}
	executable, _ := os.Executable()
	expected, expectedErr := filepath.EvalSymlinks(executable)
	actual, actualErr := filepath.EvalSymlinks(pinentry)
	if expectedErr != nil || actualErr != nil || expected != actual {
		r.add("GPG 链路与签名缓存", Fail, "pinentry-program 未指向当前 pinentry-mobile: "+pinentry, "将 pinentry-program 改为 "+executable)
		return
	}
	env := append(os.Environ(), "GNUPGHOME="+home, "LC_ALL=C")
	options := exec.CommandContext(ctx, "gpgconf", "--homedir", home, "--list-options", "gpg-agent")
	options.Env = env
	output, err := options.Output()
	if err != nil || !bytes.Contains(output, []byte("ignore-cache-for-signing")) {
		r.add("GPG 链路与签名缓存", Fail, "运行中的 GPG 不支持 ignore-cache-for-signing", "升级 GnuPG 并重启 gpg-agent")
		return
	}
	pidOutput := exec.CommandContext(ctx, "gpg-connect-agent", "--no-autostart", "GETINFO pid", "/bye")
	pidOutput.Env = env
	pidData, err := pidOutput.Output()
	pid, pidErr := parseAgentPID(pidData)
	if err != nil || pidErr != nil {
		r.add("GPG 链路与签名缓存", Fail, "无法取得运行中的 gpg-agent PID", "GNUPGHOME="+home+" gpgconf --kill gpg-agent")
		return
	}
	if !processStartedAfterConfig(pid, path) {
		r.add("GPG 链路与签名缓存", Fail, fmt.Sprintf("gpg-agent PID %d 可能早于配置修改", pid), "GNUPGHOME="+home+" gpgconf --kill gpg-agent")
		return
	}
	r.add("GPG 链路与签名缓存", Pass, fmt.Sprintf("pinentry=%s；ignore-cache-for-signing 已配置；agent PID %d 在配置修改后启动", pinentry, pid), "")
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

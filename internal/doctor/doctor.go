package doctor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gizmo-ds/pinentry-mobile/internal/config"
	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
	"github.com/gizmo-ds/pinentry-mobile/internal/store"
)

type Status string

const (
	Pass Status = "PASS"
	Warn Status = "WARN"
	Fail Status = "FAIL"
)

type Check struct {
	Name   string
	Status Status
	Detail string
	Fix    string
}

type Report struct {
	Checks []Check
}

type Options struct {
	ConfigPath string
	SocketPath string
	TestNotify bool
	Notifier   notifier.Notifier
	HTTPClient *http.Client
}

type runner struct {
	opts        Options
	report      Report
	cfg         config.Config
	sourcePath  string
	socketPath  string
	deviceCount int
}

func Run(ctx context.Context, opts Options) Report {
	r := &runner{opts: opts, cfg: config.Default()}
	if r.opts.HTTPClient == nil {
		r.opts.HTTPClient = &http.Client{Timeout: 3 * time.Second}
	}
	r.checkConfig()
	r.checkDaemon(ctx)
	r.checkGPG(ctx)
	r.checkSSH(ctx)
	r.checkRouting(ctx)
	r.checkEndpoint(ctx)
	return r.report
}

func (r Report) Failed() bool {
	for _, check := range r.Checks {
		if check.Status == Fail {
			return true
		}
	}
	return false
}

func (r Report) Print(output io.Writer) {
	for _, check := range r.Checks {
		fmt.Fprintf(output, "[%s] %s\n  %s\n", check.Status, check.Name, check.Detail)
		if check.Fix != "" {
			fmt.Fprintf(output, "  Fix: %s\n", check.Fix)
		}
	}
}

func (r *runner) add(name string, status Status, detail, fix string) {
	r.report.Checks = append(r.report.Checks, Check{Name: name, Status: status, Detail: detail, Fix: fix})
}

func (r *runner) checkConfig() {
	cfg, source, err := config.Load(r.opts.ConfigPath)
	if err != nil {
		r.add("配置、权限与设备", Fail, err.Error(), "修复 config.toml 后重新运行 doctor")
		return
	}
	r.cfg, r.sourcePath = cfg, source
	originErr := validateOrigins(cfg.Server)
	devicesPath, err := store.ResolvePath(cfg.Storage.DevicesFile, source)
	if err != nil {
		r.add("配置、权限与设备", Fail, err.Error(), "设置绝对路径 storage.devices_file")
		return
	}
	devices, err := store.New(devicesPath).List()
	if err != nil {
		r.add("配置、权限与设备", Fail, fmt.Sprintf("%s: %v", devicesPath, err), "chmod 600 "+devicesPath)
		return
	}
	for _, device := range devices {
		if device.PRFEnabled && len(device.KPRF) == 32 && len(device.PRFSalt) == 32 {
			r.deviceCount++
		}
	}
	mode := "用户态"
	if source == config.SystemPath {
		mode = "专用账号/系统级"
	}
	detail := fmt.Sprintf("%s；%d 台有效 PRF 设备；devices=%s", mode, r.deviceCount, devicesPath)
	if originErr != nil {
		r.add("配置、权限与设备", Fail, originErr.Error(), "让 rp_origins 和 public_base_url 使用 rp_id 同根域的 HTTPS 地址")
		return
	}
	if r.deviceCount == 0 {
		r.add("配置、权限与设备", Fail, detail+"；尚未配对", "pinentry-mobile pair --name \"My Phone\"")
		return
	}
	r.add("配置、权限与设备", Pass, detail, "")
}

func validateOrigins(server config.Server) error {
	if server.RPID == "" {
		return fmt.Errorf("server.rp_id 为空")
	}
	for _, value := range server.RPOrigins {
		if err := sameRootHTTPS(value, server.RPID); err != nil {
			return err
		}
	}
	return sameRootHTTPS(server.PublicBaseURL, server.RPID)
}

func sameRootHTTPS(value, rpID string) error {
	parsed, err := configURLParse(value)
	if err != nil {
		return err
	}
	host := parsed.Hostname()
	if host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return fmt.Errorf("%s 不属于 rp_id %s", value, rpID)
	}
	return nil
}

func configURLParse(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("%q 必须是有效 HTTPS URL", value)
	}
	return parsed, nil
}

func (r *runner) checkDaemon(ctx context.Context) {
	socketPath, err := config.ResolveSocketPath(r.opts.SocketPath, r.cfg.Server.SocketPath, r.sourcePath)
	if err != nil {
		r.add("Daemon 与 UDS", Fail, err.Error(), "设置 --socket 或 PINENTRY_MOBILE_SOCK")
		return
	}
	r.socketPath = socketPath
	info, err := os.Stat(socketPath)
	if err != nil {
		r.add("Daemon 与 UDS", Fail, fmt.Sprintf("Socket 不可用: %v", err), r.systemctlFix("restart"))
		return
	}
	if info.Mode()&os.ModeSocket == 0 || (info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o660) {
		r.add("Daemon 与 UDS", Fail, fmt.Sprintf("Socket 权限为 %o，应为 0600/0660", info.Mode().Perm()), "chmod 600 "+socketPath)
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	health, err := ipc.NewClient(socketPath).Health(requestCtx)
	if err != nil {
		detail := fmt.Sprintf("IPC health 失败: %v", err)
		fix := r.systemctlFix("restart")
		if peerResetHint(r.cfg.Server.SocketGroup, err) {
			detail += "；跨 UID 客户端可能无法完成 /proc/<pid>/exe 校验"
			fix = "使用已验证的同 UID 用户态部署；跨 UID 需要新的不削弱身份的认证方案，重启无效"
		}
		r.add("Daemon 与 UDS", Fail, detail, fix)
		return
	}
	state := "unknown"
	command := "systemctl"
	args := []string{"is-active", "pinentry-mobile"}
	if r.sourcePath != config.SystemPath {
		args = []string{"--user", "is-active", "pinentry-mobile"}
	}
	if output, err := exec.CommandContext(ctx, command, args...).Output(); err == nil {
		state = strings.TrimSpace(string(output))
	}
	r.add("Daemon 与 UDS", Pass, fmt.Sprintf("%s 响应正常；%d 台设备；systemd=%s", filepath.Base(socketPath), health.DeviceCount, state), "")
}

func peerResetHint(socketGroup string, err error) bool {
	return socketGroup != "" && err != nil && strings.Contains(err.Error(), "reset by peer")
}

func (r *runner) systemctlFix(action string) string {
	if r.sourcePath == config.SystemPath {
		return "sudo systemctl " + action + " pinentry-mobile"
	}
	return "systemctl --user " + action + " pinentry-mobile"
}

package doctor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gizmo-ds/pinentry-mobile/internal/desktop"
	"github.com/gizmo-ds/pinentry-mobile/internal/notifier"
)

func (r *runner) checkRouting(ctx context.Context) {
	active := desktop.Active(ctx)
	mobile := desktop.UseMobile(ctx, r.cfg.Routing.Mode, os.Getenv)
	route := "本机弹窗"
	if mobile {
		route = "手机审批"
	}
	ssh := "未设置"
	if os.Getenv("SSH_CONNECTION") != "" {
		ssh = "已设置"
	}
	r.add("Fedora 分流预演", Pass, fmt.Sprintf("mode=%s；WAYLAND_DISPLAY=%q；SSH_CONNECTION=%s；桌面活跃=%v；此刻走【%s】", r.cfg.Routing.Mode, os.Getenv("WAYLAND_DISPLAY"), ssh, active, route), "")
}

func (r *runner) checkEndpoint(ctx context.Context) {
	base := strings.TrimRight(r.cfg.Server.PublicBaseURL, "/")
	if base == "" {
		r.add("入口与推送", Fail, "public_base_url 为空", "配置 HTTPS public_base_url")
		return
	}
	client := *r.opts.HTTPClient
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	if err != nil {
		r.add("入口与推送", Fail, err.Error(), "检查 public_base_url")
		return
	}
	response, err := client.Do(req)
	status := Pass
	details := []string{}
	fix := ""
	if err != nil {
		status = Fail
		details = append(details, "healthz 失败: "+err.Error())
		fix = "检查 HTTPS 隧道和 Daemon 公网监听"
	} else {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		response.Body.Close()
		switch {
		case response.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok":
			details = append(details, "healthz 返回 ok")
		case response.StatusCode == http.StatusMovedPermanently || response.StatusCode == http.StatusFound:
			status = Warn
			details = append(details, "healthz 命中重定向，可能是 Access 网关")
			fix = "为 /healthz 配置隧道认证豁免或检查 Access"
		default:
			status = Fail
			details = append(details, fmt.Sprintf("healthz 状态=%d", response.StatusCode))
			fix = "检查隧道目标是否指向 pinentry-mobile"
		}
	}
	if r.opts.Notifier == nil {
		if r.opts.TestNotify || r.cfg.Notifier.Provider != "" {
			status = Fail
			details = append(details, "Notifier 不可用")
			fix = "检查 notifier provider 与 ntfy 配置"
		} else {
			details = append(details, "未配置通知")
		}
	} else if r.opts.TestNotify {
		event := notifier.Event{RequestID: "doctor-test", ApproveURL: base + "/healthz", Test: true}
		if err := r.opts.Notifier.Send(ctx, event); err != nil {
			status = Fail
			details = append(details, "测试通知失败: "+err.Error())
			fix = "检查 ntfy server/topic/token"
		} else {
			details = append(details, "测试通知已发送")
		}
	} else {
		details = append(details, "Notifier 已配置；未发送测试")
	}
	r.add("入口与推送", status, strings.Join(details, "；"), fix)
}

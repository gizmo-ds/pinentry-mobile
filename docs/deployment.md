# Fedora 部署与验收

## 构建与暂存安装

需要 Fedora、Go 1.27.4 或兼容工具链。构建不依赖 C 库或运行时前端资源：

```bash
make build
make test
make install DESTDIR="$(mktemp -d)"
```

暂存树包含：

```text
/usr/local/bin/pinentry-mobile
/usr/local/bin/askpass-mobile -> pinentry-mobile
/usr/local/lib/systemd/system/pinentry-mobile.service
/usr/local/lib/systemd/user/pinentry-mobile.service
```

确认无误后才安装到当前系统：

```bash
sudo make install
```

复制 `deploy/config.example.toml` 并修改域名、Origin、ntfy topic 和认证信息。`rp_origins`、`public_base_url` 必须是 `rp_id` 同根域的 HTTPS 地址。

## 方式 A：专用低权限账号（需同 UID 客户端）

**限制**：Daemon 通过 `SO_PEERCRED` 和 `/proc/<pid>/exe` 校验客户端可执行路径。Linux 内核 ptrace 权限限制导致不同 UID 进程间无法读取 `/proc/<pid>/exe`，连接会被拒绝并记录 "connection reset by peer"。若需专用账号隔离，所有 `pinentry-mobile` 进程（daemon/shim）必须运行在同一 UID 下（如都在 `pinentry-mobile` 账号），或使用方式 B 的用户态部署。跨 UID 组成员访问不可在当前架构安全实现。

```bash
sudo useradd --system --no-create-home --shell /sbin/nologin pinentry-mobile
sudo install -d -m 0700 -o pinentry-mobile -g pinentry-mobile /var/lib/pinentry-mobile
sudo install -d -m 0755 -o root -g root /etc/pinentry-mobile
sudo install -m 0600 -o pinentry-mobile -g pinentry-mobile deploy/config.example.toml /etc/pinentry-mobile/config.toml
```

编辑 `/etc/pinentry-mobile/config.toml`，设置：

```toml
[server]
socket_path = "/run/pinentry-mobile/daemon.sock"
socket_group = ""  # 保持空；0660 组权限可连接 Socket，但跨 UID 客户端仍被应用层对端校验拒绝
```

启动系统服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pinentry-mobile
# 若 doctor 因跨 UID 失败，改用方式 B
sudo -u pinentry-mobile pinentry-mobile doctor
```

配对和设备管理使用 Daemon 身份，避免日常账号读取 `K_prf`：

```bash
sudo -u pinentry-mobile pinentry-mobile pair --name "Pixel 8"
sudo -u pinentry-mobile pinentry-mobile devices list
sudo -u pinentry-mobile pinentry-mobile devices revoke <device_id>
```

**若 `pinentry-mobile doctor` 提示跨 UID 限制**，当前架构无法在不削弱认证的前提下绕过。生产可用方案：使用方式 B（用户态，同 UID），或在专用账号下运行所有相关进程。

Runtime 目录使用 0755 仅用于遍历；实际 UDS 由 `socket_group` 和 0660 限制。设备文件与目录不放在该 Runtime 目录。系统单元额外禁止 `capset`，避免 systemd 262 在沙盒初始化时尝试保留 `CAP_SYS_ADMIN`；Daemon 不需要修改进程 capability。

## 方式 B：用户态服务（Fedora 45 实测可用）

```bash
install -d -m 0700 ~/.config/pinentry-mobile
install -m 0600 deploy/config.example.toml ~/.config/pinentry-mobile/config.toml
systemctl --user daemon-reload
systemctl --user enable --now pinentry-mobile
pinentry-mobile pair --name "iPhone"
pinentry-mobile doctor
```

默认文件位置：

- 配置：`~/.config/pinentry-mobile/config.toml`
- 设备：`~/.local/share/pinentry-mobile/devices.json`（0600）
- UDS：`$XDG_RUNTIME_DIR/pinentry-mobile/daemon.sock`（0600）

用户级 systemd 在启用 `PrivateTmp`、`ProtectSystem`、`ProtectKernelTunables` 或 `ProtectControlGroups` 时可能隐式创建 user namespace，导致 Daemon 无法读取同 UID 客户端的 `/proc/<pid>/exe`。为保持 `SO_PEERCRED` 对端校验，用户单元不使用这些指令；需要完整文件系统沙盒时优先使用系统级专用账号单元（方式 A，需所有进程同 UID）。

## GPG 与 SSH 正常入口

`~/.gnupg/gpg-agent.conf`：

```ini
pinentry-program /usr/local/bin/pinentry-mobile
ignore-cache-for-signing
default-cache-ttl 300
max-cache-ttl 600
```

修改后重启对应 agent：

```bash
gpgconf --kill gpg-agent
```

`ssh-agent` 必须在**自身进程环境**中获得 Askpass 配置。用户 systemd override 示例：

```ini
# ~/.config/systemd/user/ssh-agent.service.d/pinentry-mobile.conf
[Service]
Environment=SSH_ASKPASS=/usr/local/bin/askpass-mobile
Environment=SSH_ASKPASS_REQUIRE=force
```

然后执行：

```bash
systemctl --user daemon-reload
systemctl --user restart ssh-agent
export SSH_ASKPASS=/usr/local/bin/askpass-mobile
export SSH_ASKPASS_REQUIRE=force
```

确认 `SSH_AUTH_SOCK` 指向原生 `ssh-agent`，而不是 GNOME Keyring 或 `gcr-ssh-agent`。对需要每次确认的 Git 主机禁用 `ControlPersist`。

## Doctor 与日志

```bash
pinentry-mobile doctor
pinentry-mobile doctor --test-notify  # 仅显式执行时发送诊断通知
```

Doctor 依次检查配置/设备、Daemon/UDS、GPG、SSH、分流和公网入口。Fedora 的 OpenSSH `ssh-agent` 可能因 non-dumpable 保护而禁止同 UID 读取 `/proc/<pid>/environ`；此时 Doctor 返回 **WARN/未核实**，不会把权限限制误报为错误配置。使用真实 `ssh-add -c` 行为测试补足该证据。

**跨 UID 场景**：当 `socket_group` 配置非空且 Daemon IPC 失败并包含 "reset by peer" 时，Doctor 会提示客户端可能因 `/proc/<pid>/exe` 校验失败被拒绝，建议使用同 UID 部署或重新设计认证方案。

Daemon 不记录 HTTP Body、口令或设备密钥。可用 `journalctl --user -u pinentry-mobile` 或系统日志检查，但不要把真实设备文件或通知 token 粘贴到报告中。

## 真机验收路径

1. 配置 HTTPS 隧道，确认 `https://<域名>/healthz` 返回 `ok`。
2. 分别在 Pixel 8（Chrome + Google 密码管理器）和 iPhone（Safari + Apple 密码）执行 `pair`。
3. 每台设备连续完成多次配对/审批，确认 PRF 稳定；不要选择 Bitwarden 作为不完整 PRF 的替代。
4. 执行 `pinentry-mobile doctor --test-notify`，确认通知点击直接打开系统浏览器。
5. 连续两次执行 `PINENTRY_MOBILE_FORCE=1 git commit -S`；两次都应收到独立通知。
6. 第一次故意输错口令，确认同一页面原地重试且不新增通知；输入正确口令后完成签名。
7. 使用 `ssh-add -c` 的密钥执行签名或 Git 操作，分别验证允许和拒绝。
8. 在蜂窝弱网下验证首屏与 PRF，并测试 90 秒超时、锁屏、切应用和清缓存后的回退。

L7 HTTPS 隧道仍能主动篡改下发的 HTML/JS。HKDF/AES-GCM 防被动窃听、日志泄露和重放，不能消除该主动信任边界；需要排除隧道商时，使用 Tailscale/WireGuard 或四层 TCP 透传并由 Fedora 本机终结 HTTPS。

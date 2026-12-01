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

确认无误后安装到当前系统：

```bash
sudo make install
```

v1.7 将配置拆分为敏感的 `daemon.toml`（`0600`，仅 Daemon 运行账号可读）和非敏感的 `client.toml`（`0644`，日常用户 Shim 可读）：

- [服务端配置模板](../deploy/daemon.example.toml)
- [客户端配置模板](../deploy/client.example.toml)

修改 `daemon.toml` 中的 `rp_id`、`rp_origins`、`public_base_url`、`allowed_client_uids` 与 ntfy 配置。`rp_origins`、`public_base_url` 必须是 `rp_id` 同根域的 HTTPS 地址。

## 方式 A：专用低权限账号与 UID 分权（推荐）

Daemon 通过 Linux `SO_PEERCRED` 读取内核态对端 **UID**，实现管理/审批分权：

- **管理接口**（`pair`、`devices list|revoke`、`doctor --test-notify`）：仅允许服务账号 `pinentry-mobile`（或 `root`），日常用户调用返回 `403`。
- **审批接口**（GPG/SSH Shim 与 `/ipc/health`）：仅允许 `daemon.toml` 中 `allowed_client_uids` 列表内的日常用户 UID。

```bash
sudo useradd --system --no-create-home --shell /sbin/nologin pinentry-mobile
# 让无特权的 Daemon 能把 Socket 属组设为你的日常用户组并启用 0660
sudo usermod -aG "$(id -gn)" pinentry-mobile
sudo install -d -m 0700 -o pinentry-mobile -g pinentry-mobile /var/lib/pinentry-mobile
sudo install -d -m 0755 -o root -g root /etc/pinentry-mobile
sudo install -m 0600 -o pinentry-mobile -g pinentry-mobile deploy/daemon.example.toml /etc/pinentry-mobile/daemon.toml
sudo install -m 0644 -o root -g root deploy/client.example.toml /etc/pinentry-mobile/client.toml
```

编辑 `/etc/pinentry-mobile/daemon.toml`：

```toml
[server]
socket_path = "/run/pinentry-mobile/daemon.sock"
socket_group = "yourgroup"        # 替换为 $(id -gn)
allowed_client_uids = [1000]      # 替换为 $(id -u)
```

编辑 `/etc/pinentry-mobile/client.toml`：

```toml
[ipc]
socket_path = "/run/pinentry-mobile/daemon.sock"

[routing]
mode = "auto"
```

启动系统服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pinentry-mobile
```

配对、设备管理与 `--test-notify` 必须以服务账号身份执行：

```bash
sudo -u pinentry-mobile pinentry-mobile pair --name "Pixel 8"
sudo -u pinentry-mobile pinentry-mobile devices list
sudo -u pinentry-mobile pinentry-mobile devices revoke <device_id>
sudo -u pinentry-mobile pinentry-mobile doctor --test-notify
```

### 方式 A 权限矩阵与验收

| 角色 / 路径 | 预期权限 / 行为 |
| :--- | :--- |
| `/etc/pinentry-mobile/daemon.toml` | `0600`，归 `pinentry-mobile:pinentry-mobile` |
| `/var/lib/pinentry-mobile/devices.json` | `0600`，归 `pinentry-mobile:pinentry-mobile` |
| `/etc/pinentry-mobile/client.toml` | `0644`，归 `root:root` |
| `/run/pinentry-mobile/daemon.sock` | `0660`，属组 `<yourgroup>` |
| 日常用户执行 `pinentry-mobile doctor` | `[PASS]`，从 `/ipc/health` 读取设备数 |
| 日常用户执行 `pinentry-mobile pair` / `devices list` / `doctor --test-notify` | 返回 `403 forbidden` |
| 未授权 UID（不在 `allowed_client_uids`） | `/ipc/health` 与 `/ipc/sessions/*` 均返回 `403` |

Runtime 目录使用 `0755` 仅用于遍历；实际 UDS 由 `socket_group` 和 `0660` 限制。设备文件与目录不放在该 Runtime 目录。系统单元额外禁止 `capset`，避免 systemd 262 在沙盒初始化时尝试保留 `CAP_SYS_ADMIN`；Daemon 不需要修改进程 capability。

## 方式 B：用户态服务（轻量调试）

```bash
install -d -m 0700 ~/.config/pinentry-mobile
install -m 0600 deploy/daemon.example.toml ~/.config/pinentry-mobile/daemon.toml
install -m 0644 deploy/client.example.toml ~/.config/pinentry-mobile/client.toml
systemctl --user daemon-reload
systemctl --user enable --now pinentry-mobile
pinentry-mobile pair --name "iPhone"
pinentry-mobile doctor
```

默认文件位置：

- 服务端配置：`~/.config/pinentry-mobile/daemon.toml`（`0600`）
- 客户端配置：`~/.config/pinentry-mobile/client.toml`（`0644`）
- 设备：`~/.local/share/pinentry-mobile/devices.json`（`0600`）
- UDS：`$XDG_RUNTIME_DIR/pinentry-mobile/daemon.sock`（`0600`）

## 从旧版单文件 `config.toml` 迁移

v1.7 起配置解析器严格拒绝未知字段（混放字段会直接报错）。升级时按以下对应关系拆分原 `config.toml`：

1. 将 `[server]`（移除旧版仅用于路径的混合假定，按需添加 `allowed_client_uids`）、`[storage]`、`[security]`、`[notifier]`、`[notifier.ntfy]` 放入 `daemon.toml`（权限 `0600`）。
2. 将 `[routing]` 放入 `client.toml`（权限 `0644`），并新增 `[ipc]` 节配置 `socket_path`（留空则自动探测系统级 → 用户级 Socket）。
3. 删除或归档旧 `config.toml`。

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
sudo -u pinentry-mobile pinentry-mobile doctor --test-notify  # 方式 A 需服务账号执行
```

Doctor 依次检查配置/权限分权、Daemon/UDS、GPG、SSH、分流和公网入口。

- **日常用户在方式 A 下运行 `doctor`**：`daemon.toml` 与 `devices.json` 按设计不可读，Doctor 会自动通过 `/ipc/health` 核实设备数与公网地址；若出现 `403`，请检查 `daemon.toml` 的 `[server] allowed_client_uids` 是否包含当前 UID。
- **`--test-notify` 权限**：测试通知通过管理 IPC（`/ipc/admin/test-notify`）触发，日常用户执行会得到 `403` 提示。
- **SSH `ssh-agent` 检测**：Fedora 的 OpenSSH `ssh-agent` 可能因 non-dumpable 保护而禁止同 UID 读取 `/proc/<pid>/environ`；此时 Doctor 返回 **WARN/未核实**，使用真实 `ssh-add -c` 行为测试补足该证据。

Daemon 不记录 HTTP Body、口令、Keygrip、topic、token 或设备密钥。可用 `journalctl --user -u pinentry-mobile` 或系统日志检查，但不要把真实设备文件或通知 token 粘贴到报告中。

## 真机验收路径

1. 配置 HTTPS 隧道，确认 `https://<域名>/healthz` 返回 `ok`。
2. 分别在 Pixel 8（Chrome + Google 密码管理器）和 iPhone（Safari + Apple 密码）执行 `pair`。
3. 每台设备连续完成多次配对/审批，确认 PRF 稳定；不要选择 Bitwarden 作为不完整 PRF 的替代。
4. 以服务账号执行 `pinentry-mobile doctor --test-notify`，确认通知点击直接打开系统浏览器。
5. 连续两次执行 `PINENTRY_MOBILE_FORCE=1 git commit -S`；两次都应收到独立通知。
6. 第一次故意输错口令，确认同一页面原地重试且不新增通知；输入正确口令后完成签名。
7. 使用 `ssh-add -c` 的密钥执行签名或 Git 操作，分别验证允许和拒绝。
8. 在蜂窝弱网下验证首屏与 PRF，并测试 90 秒超时、锁屏、切应用和清缓存后的回退。

L7 HTTPS 隧道仍能主动篡改下发的 HTML/JS。HKDF/AES-GCM 防被动窃听、日志泄露和重放，不能消除该主动信任边界；需要排除隧道商时，使用 Tailscale/WireGuard 或四层 TCP 透传并由 Fedora 本机终结 HTTPS。

# pinentry-mobile

面向 Fedora 的 GPG Pinentry 与 SSH Askpass 手机审批网关。使用 WebAuthn PRF、HKDF-SHA256 和 AES-256-GCM，提供单文件弱网审批页与 ntfy 通知。

## 快速开始

```bash
make build
make test
make install DESTDIR="$(mktemp -d)"
```

正常入口：

```text
pinentry-mobile daemon
pinentry-mobile pair --name "Pixel 8"
pinentry-mobile devices list
pinentry-mobile devices revoke <device_id>
pinentry-mobile doctor [--test-notify]
pinentry-mobile pinentry
pinentry-mobile askpass
```

- [Fedora 部署、GPG/SSH 配置与真机验收](docs/deployment.md)
- 配置模板：[服务端 daemon.toml](deploy/daemon.example.toml) · [客户端 client.toml](deploy/client.example.toml)
- 许可证：[MIT](LICENSE)

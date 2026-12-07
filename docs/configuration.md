# 配置与部署

此文档说明 Trojan-RS 的构建、配置和运行。返回[项目首页](../README.md)。

## 构建与运行

```bash
cargo build --release
./target/release/trojan-rs -c server.toml
```

运行配置使用 TOML。生成完整示例：

```bash
./target/release/trojan-rs --generate-config server.toml
```

部署前可校验配置、证书与 REALITY 密钥；此模式不会监听端口或请求 ACME 证书：

```bash
./target/release/trojan-rs --config-file server.toml --check-config
```

常用命令行参数仅用于选择配置、日志与生成 REALITY 密钥：

```text
-c, --config-file <FILE>
--generate-config <FILE>
--generate-reality-keypair
--check-config
--log-level <trace|debug|info|warn|error>
```

## 配置

`[server]` 定义共享的资源限制；`[server.grpc]` 定义 HTTP/2 入站（gRPC 与 NaiveProxy）共享限制，`[server.acme]` 为可选的内置 ACME 设置。每个 `[[inbounds]]` 必须设置自己的 `protocol` 和 `password`。`trojan`、`shadowsocks` 与 `naiveproxy` 的 `password` 是普通密码；`vless` 和 `vmess` 的 `password` 必须是 UUID。`listen` 是 Socket 地址数组，因此 `0.0.0.0:PORT` 与 `[::]:PORT` 可以同时监听同一端口的 IPv4 和 IPv6。

完整配置示例见 [README](../README.md#配置示例)。

`protocol` 必须为 `trojan`、`vless`、`vmess`、`shadowsocks` 或 `naiveproxy`；`transport` 可取：`tcp`、`websocket`、`grpc`。`ws_host`、`ws_path` 只用于 WebSocket；`grpc_service_name` 只用于 gRPC。`unix_path` 为 Unix Domain Socket 路径；它可以与 `listen` 同时配置，但不能用于 REALITY 或 NaiveProxy。

WebSocket 入口必须配置 `ws_host` 和 `ws_path`，请求的 Host 和路径必须分别与其完全一致，包括 Host 的大小写及端口。

## 热加载配置

在 Unix 平台，向进程发送 `SIGHUP` 可热加载同一个配置文件：

```bash
systemctl kill --signal=HUP trojan-rs
```

也可在 systemd 单元的 `[Service]` 中加入 `ExecReload=/bin/kill -HUP $MAINPID`，之后使用 `systemctl reload trojan-rs`。新配置会先完整解析和验证；验证失败会保留当前运行配置。成功后旧入口停止接收新连接、由新入口接管，已建立的连接保持运行直至自行结束；共享连接限制会在不忽略已有连接计数的前提下更新。`[server.outbound]` 会同步替换并用于后续目标连接。`[log]` 的日志等级在进程启动时初始化，修改它需要重启。更改 `[server.acme]` 的内容需要重启进程，以避免重复运行证书续期任务；Windows 不支持 `SIGHUP`，需重启服务。

## 协议与传输细节

Shadowsocks 可使用 `tcp`、`websocket`、`grpc` 传输，也可组合 TLS、ACME 或 REALITY；其加密流位于这些外层之内。入口必须配置 `shadowsocks_method`，可选值为 `none`、`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。后三者使用标准 Shadowsocks AEAD TCP 格式；`none` 不提供加密或有效认证，不建议用于公网。普通裸 `ss://` 客户端只能连接原生 TCP Shadowsocks；使用外层传输时，客户端必须配置相同的封装。

NaiveProxy 只需设置 `protocol = "naiveproxy"`，其 HTTP/2 CONNECT 载体由协议本身确定，不需要 `transport` 字段。入口的 `username` 与 `password` 分别对应客户端的用户名与密码，且必须启用 `tls` 或 `acme = true`。服务端使用标准 HTTP Basic `Proxy-Authorization` 验证，只通过 ALPN 提供 HTTP/2 CONNECT；当客户端发送 `padding` 请求头时，服务端会以随机长度的 `padding` 响应头确认协商，并按 NaiveProxy 规范对双向前八个数据块加入随机填充。

VLESS 支持 TCP 与标准 UDP。VLESS UDP 使用请求头中的单一目标地址和 `u16` 长度分包。

VLESS 原生 TCP 入口可显式设置 `flow = "xtls-rprx-vision"` 并使用 TLS 1.3、ACME 或 REALITY。客户端必须使用相同的 flow；不设置 flow 的入口接受普通 VLESS 客户端。Vision UDP 使用 Mux/XUDP，不能使用原生 VLESS UDP 命令。

Trojan 和 VLESS 原生 TCP 入口可设置 `flow = "xtls-rprx-direct"` 使用旧版 XTLS Direct，搭配 `tls` 证书或 `acme = true`。同一入口不能同时使用 REALITY，但其他入口可独立使用 REALITY。该模式需要支持旧版 `security = "xtls"` 的客户端（例如 Xray 1.7.5）；新版 Xray 已移除旧 XTLS。Trojan UDP 使用普通 TLS 承载，不启用直通；旧版 VLESS Direct 客户端不支持原生 UDP 或 Mux。

VLESS 和 VMess 支持 Mux.Cool 复用 TCP 与 UDP 子连接，每条 Mux 主连接最多 128 个子连接。XUDP 支持在同一会话内切换 UDP 目标并携带响应源地址；暂不支持通过 GlobalID 在主连接重建后复用原有 UDP 端口。也支持 V2Fly 的 packetaddr Stream 和 Packet 编码。

VMess 默认支持 Xray 的 AEAD（`alterId = 0`）认证方式；为兼容旧版非 AEAD 客户端，可在 VMess 入口设置 `vmess_alter_id`（1–256）。设置为非零值后，该入口仍会接受 AEAD 新客户端，同时也接受 `alterId` 相同的旧客户端。两种方式均使用 `aes-128-gcm` 或 `chacha20-poly1305` 数据加密，可与 TCP、WebSocket、gRPC、TLS 或 REALITY 组合。VMess UDP 使用请求头中的单一目标地址和每个 VMess 数据分块一个 UDP 包。


入口只能在 `tls`、`acme = true`、`reality` 三种 TLS 方式中选择一种。`acme = true` 必须配合 `[server.acme]`；所有选用 ACME 的入口共享同一账户和证书。ACME 只能用于 TCP 监听，不能用于 `unix_path`。

## REALITY 密钥

生成 X25519 密钥对：

```bash
./target/release/trojan-rs --generate-reality-keypair
```

## 证书

TLS、WebSocket 与 gRPC 接受 PEM 或 DER 编码的 X.509 证书和 PKCS#8、PKCS#1、SEC1 私钥；格式会自动识别。PEM 证书文件可直接包含完整链。若使用单独的中间证书文件（尤其是 DER），配置 `cert_chain`：

```toml
tls = { cert = "/etc/trojan-rs/cert.der", key = "/etc/trojan-rs/key.der", cert_chain = ["/etc/trojan-rs/intermediate.der"] }
```

静态证书更新后重启 Trojan-RS 以载入新文件。不支持 `.p12/.pfx`、JKS 或加密私钥。

## ACME

内置 ACME 自动申请和续期 Let's Encrypt 证书，所有启用 `acme = true` 的入口共用一份证书。请持久化 `cache_dir` 并给服务账户读写权限。重启时会读取缓存，证书进入续期窗口后才重新申请。续期成功后，新建 TLS 连接会使用新证书。

默认使用 TLS-ALPN-01。验证时，域名的公网 TCP 443 必须能将 TLS 握手直通启用了 ACME 的入口。

**Cloudflare 代理域名**可以在源站使用 DNS-01。添加 `[server.acme.cloudflare]` 后，验证通过 DNS 的 TXT 记录完成，可以保持橙云开启，源站的 ACME 入口也可以监听 8443 等其他端口。示例中的 Zone ID 应替换为托管该域名的 Cloudflare 区域 ID。

```toml
[server.acme]
domain = "tunnel.example.com"
email = "admin@example.com"
cache_dir = "/var/lib/trojan-rs/acme"
staging = false

[server.acme.cloudflare]
zone_id = "0123456789abcdef0123456789abcdef"
api_token = "your-cloudflare-api-token"
```

在 Cloudflare 创建仅对目标区域有 **Zone / DNS / Edit** 权限的 API Token，将其填入 `api_token`。保存配置并重启服务即可生效。

如果使用环境变量，省略 `api_token` 即可从 `CF_API_TOKEN` 读取，也可以通过 `api_token_env` 指定变量名。填写 `api_token` 时优先使用配置文件中的值。

服务需要能通过 HTTPS 访问 Let's Encrypt、Cloudflare API 和 `cloudflare-dns.com`。签发时会新增 `_acme-challenge` TXT 记录，确认解析后提交验证，并按记录 ID 清理。单个 `domain` 也可使用通配符，如 `"*.example.com"`。首次部署可先设置 `staging = true` 测试，再改为 `false` 并重启。测试环境和生产环境各自缓存账户与证书。

## 协议支持

- Trojan、VLESS、VMess、Shadowsocks 与 NaiveProxy
- TCP CONNECT
- Trojan、VLESS 与 VMess UDP，以及 VLESS/VMess 的 Mux.Cool、XUDP 和 packetaddr
- IPv4、IPv6 与域名目标
- TCP、WebSocket、gRPC、REALITY 和 NaiveProxy HTTP/2 入口

## 许可证

查看 [LICENSE](../LICENSE)。

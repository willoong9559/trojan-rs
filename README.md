# Trojan-RS

Rust 实现的多协议代理服务端，支持 TCP、WebSocket、gRPC、REALITY 与 NaiveProxy HTTP/2 CONNECT。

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

```toml
[server]
# 所有入口共享这些限制。
max_connections = 1024
max_tls_handshakes = 64
max_connections_per_ip = 32
# 若使用 TCP 或 WebSocket 等非复用传输，请考虑提高为：
# max_connections = 4096
# max_tls_handshakes = 128 # 同时进行的 TLS / REALITY 握手，不是连接总上限。
# max_connections_per_ip = 128
# 收到 SIGTERM 或 Ctrl-C 后，等待已有连接结束的最长秒数。
shutdown_timeout_secs = 30

# 默认拒绝访问回环、私网、链路本地、组播及未指定地址。
[server.outbound]
block_private_addresses = true
# allow_cidrs = ["10.0.0.0/8"] # 显式放行私网或启用 CIDR 白名单。
# deny_cidrs = ["203.0.113.0/24"]
# allow_domains = ["example.com"] # 匹配该域名及其子域名。
# deny_domains = ["metadata.internal"]
# allow_ports = [80, 443]
# deny_ports = [25]

# 所有 HTTP/2（gRPC 与 NaiveProxy）入口共享这些限制。
[server.grpc]
max_concurrent_streams = 128
max_read_buffer_bytes = 65536 # 未消费的 HTTP/2 DATA 缓冲上限。
max_inbound_hunk_bytes = 4194304 # 入站单条 gRPC Hunk payload 上限（4 MiB）。
max_send_queue_bytes = 131072

# 内置 ACME：只由 acme = true 的入口使用。
[server.acme]
domain = "tunnel.example.com"
email = "admin@example.com"
cache_dir = "/var/lib/trojan-rs/acme"
staging = false

# 1. 原生 Trojan TCP over 内置 ACME TLS
[[inbounds]]
tag = "trojan-tcp"
listen = ["0.0.0.0:443", "[::]:443"]
transport = "tcp"
protocol = "trojan"
password = "tcp-strong-password"
acme = true

# 2. Trojan WebSocket over 内置 ACME TLS
[[inbounds]]
tag = "trojan-ws"
listen = ["0.0.0.0:8443", "[::]:8443"]
transport = "websocket"
protocol = "trojan"
password = "ws-strong-password"
ws_host = "tunnel.example.com"
ws_path = "/trojan"
acme = true

# 3. VLESS gRPC over TLS
[[inbounds]]
tag = "vless-grpc"
listen = ["0.0.0.0:9443", "[::]:9443"]
transport = "grpc"
grpc_service_name = "GunService"
protocol = "vless"
password = "01234567-89ab-cdef-0123-456789abcdef"
tls = { cert = "/etc/trojan-rs/cert.pem", key = "/etc/trojan-rs/key.pem" }

# 4. VMess TCP over TLS
[[inbounds]]
tag = "vmess-tcp"
listen = ["0.0.0.0:10443", "[::]:10443"]
transport = "tcp"
protocol = "vmess"
password = "01234567-89ab-cdef-0123-456789abcdef"
# 旧版非 AEAD VMess 客户端才需要设置；省略或设为 0 时仅接受 AEAD。
# vmess_alter_id = 64
tls = { cert = "/etc/trojan-rs/cert.pem", key = "/etc/trojan-rs/key.pem" }

# 5. Trojan gRPC over REALITY
[[inbounds]]
tag = "trojan-reality-grpc"
listen = ["0.0.0.0:10443", "[::]:10443"]
transport = "grpc"
protocol = "trojan"
grpc_service_name = "RealityService"
password = "reality-strong-password"
reality = { dest = "www.example.com:443", private_key = "base64url-x25519-private-key", short_ids = ["0123456789abcdef"], max_time_diff_ms = 60000 }

# 6. Unix Domain Socket（仅本机进程可连接）
[[inbounds]]
tag = "trojan-uds"
unix_path = "/run/trojan-rs/trojan.sock"
transport = "websocket"
protocol = "trojan"
password = "uds-strong-password"
ws_host = "localhost"
ws_path = "/trojan-uds"

# 7. Shadowsocks TCP（标准 AEAD；也可设为 "none"）
[[inbounds]]
tag = "shadowsocks-tcp"
listen = ["0.0.0.0:8388", "[::]:8388"]
transport = "tcp"
protocol = "shadowsocks"
password = "ss-strong-password"
shadowsocks_method = "chacha20-ietf-poly1305"

# 8. NaiveProxy HTTP/2 CONNECT over TLS
[[inbounds]]
tag = "naiveproxy-h2"
listen = ["0.0.0.0:4433", "[::]:4433"]
protocol = "naiveproxy"
username = "proxy-user"
password = "proxy-strong-password"
tls = { cert = "/etc/trojan-rs/cert.pem", key = "/etc/trojan-rs/key.pem" }

[log]
level = "info"
```

`protocol` 必须为 `trojan`、`vless`、`vmess`、`shadowsocks` 或 `naiveproxy`；`transport` 可取：`tcp`、`websocket`、`grpc`。`ws_host`、`ws_path` 只用于 WebSocket；`grpc_service_name` 只用于 gRPC。`unix_path` 为 Unix Domain Socket 路径；它可以与 `listen` 同时配置，但不能用于 REALITY 或 NaiveProxy。

WebSocket 入口必须配置 `ws_host` 和 `ws_path`，请求的 Host 和路径必须分别与其完全一致，包括 Host 的大小写及端口。

## 热加载配置

在 Unix 平台，向进程发送 `SIGHUP` 可热加载同一个配置文件：

```bash
systemctl kill --signal=HUP trojan-rs
```

也可在 systemd 单元的 `[Service]` 中加入 `ExecReload=/bin/kill -HUP $MAINPID`，之后使用 `systemctl reload trojan-rs`。新配置会先完整解析和验证；验证失败会保留当前运行配置。成功后旧入口停止接收新连接、由新入口接管，已建立的连接保持运行直至自行结束；共享连接限制会在不忽略已有连接计数的前提下更新。`[server.outbound]` 会同步替换并用于后续目标连接。`[log]` 的日志等级在进程启动时初始化，修改它需要重启。更改 `[server.acme]` 的内容需要重启进程，以避免重复运行证书续期任务；Windows 不支持 `SIGHUP`，需重启服务。

Shadowsocks 可使用 `tcp`、`websocket`、`grpc` 传输，也可组合 TLS、ACME 或 REALITY；其加密流位于这些外层之内。入口必须配置 `shadowsocks_method`，可选值为 `none`、`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。后三者使用标准 Shadowsocks AEAD TCP 格式；`none` 不提供加密或有效认证，不建议用于公网。普通裸 `ss://` 客户端只能连接原生 TCP Shadowsocks；使用外层传输时，客户端必须配置相同的封装。

NaiveProxy 只需设置 `protocol = "naiveproxy"`，其 HTTP/2 CONNECT 载体由协议本身确定，不需要 `transport` 字段。入口的 `username` 与 `password` 分别对应客户端的用户名与密码，且必须启用 `tls` 或 `acme = true`。服务端使用标准 HTTP Basic `Proxy-Authorization` 验证，只通过 ALPN 提供 HTTP/2 CONNECT；当客户端发送 `padding` 请求头时，服务端会以随机长度的 `padding` 响应头确认协商，并按 NaiveProxy 规范对双向前八个数据块加入随机填充。

VLESS 支持 TCP 与标准 UDP。VLESS UDP 使用请求头中的单一目标地址和 `u16` 长度分包。

VLESS 原生 TCP 入口可显式设置 `flow = "xtls-rprx-vision"` 并使用 TLS 1.3、ACME 或 REALITY。客户端必须使用相同的 flow；不设置 flow 的入口接受普通 VLESS 客户端。Vision UDP 使用 Mux/XUDP，不能使用原生 VLESS UDP 命令。

```toml
[[inbounds]]
tag = "vless-vision"
listen = ["0.0.0.0:11443", "[::]:11443"]
protocol = "vless"
transport = "tcp"
flow = "xtls-rprx-vision"
password = "01234567-89ab-cdef-0123-456789abcdef"
tls = { cert = "/etc/trojan-rs/cert.pem", key = "/etc/trojan-rs/key.pem" }
```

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

内置 ACME 使用 Let's Encrypt 的 TLS-ALPN-01 挑战，会自动创建账户、签发、续期并在进程内更新证书，不依赖 acme.sh。`domain` 必须解析到本机；该域名的 TCP `443` 必须由设置了 `acme = true` 的入口监听并可从公网访问。`cache_dir` 必须持久化保存，首次验证时可将 `staging = true`，确认成功后改回 `false` 并重启服务以签发正式证书。

## 协议支持

- Trojan、VLESS 与 VMess
- TCP CONNECT
- Trojan UDP ASSOCIATE 与标准 VLESS UDP（均为 UDP over TCP）
- IPv4、IPv6 与域名目标
- TCP、WebSocket、gRPC、REALITY 入口

## 许可证

查看 [LICENSE](LICENSE)。

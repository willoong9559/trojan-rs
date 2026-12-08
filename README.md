# Trojan-RS

Rust 实现的多协议代理服务端，支持 Trojan、VLESS、VMess、Shadowsocks 和 NaiveProxy。传输方式包括 TCP、WebSocket 和 gRPC，并支持 TLS、REALITY、内置 ACME，以及 VLESS Vision。

## 构建

```bash
cargo build --release
```

针对构建机器的 CPU 优化：

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

优化后的程序可能无法在不支持相同 CPU 指令集的机器上运行。

常用命令行参数仅用于选择配置、日志与生成 REALITY 密钥：

```text
-c, --config-file <FILE>
--generate-config <FILE>
--generate-reality-keypair
--check-config
--log-level <trace|debug|info|warn|error>
```

## 配置示例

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
max_send_queue_bytes = 131072 # 每个 gRPC 流最多暂存一条 Hunk 的有效载荷（8 KiB），较小的配置值可进一步限制缓冲。

# 内置 ACME：只由 acme = true 的入口使用。
[server.acme]
domain = "tunnel.example.com"
email = "admin@example.com"
cache_dir = "/var/lib/trojan-rs/acme"
staging = false
# 使用 Cloudflare DNS-01 时取消以下三行注释，填入 Zone ID 和 API Token。
# [server.acme.cloudflare]
# zone_id = "0123456789abcdef0123456789abcdef"
# api_token = "your-cloudflare-api-token"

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
listen = ["0.0.0.0:11443", "[::]:11443"]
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

# 9. VLESS Vision over TLS
[[inbounds]]
tag = "vless-vision"
listen = ["0.0.0.0:12443", "[::]:12443"]
protocol = "vless"
transport = "tcp"
flow = "xtls-rprx-vision"
password = "01234567-89ab-cdef-0123-456789abcdef"
tls = { cert = "/etc/trojan-rs/cert.pem", key = "/etc/trojan-rs/key.pem" }

# 10. Trojan 旧版 XTLS Direct over 内置 ACME
[[inbounds]]
tag = "trojan-direct"
listen = ["0.0.0.0:13443", "[::]:13443"]
protocol = "trojan"
transport = "tcp"
flow = "xtls-rprx-direct"
password = "direct-strong-password"
acme = true

[log]
level = "info"
```

配置细节和使用注意事项见[配置与部署](docs/configuration.md)。

## 文档

- [配置与部署](docs/configuration.md)：入口协议和传输、证书与 ACME、REALITY 密钥以及热加载说明。
- [代码结构](docs/architecture.md)：模块职责与主要连接处理流程。

## 许可证

查看 [LICENSE](LICENSE)。

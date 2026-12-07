# 代码结构

本文介绍 Trojan-RS 的源码组织和主要调用路径。部署和配置说明见[配置与部署](configuration.md)，配置示例见[项目首页](../README.md)。

## 顶层目录

| 路径 | 内容 |
| --- | --- |
| `src/` | 服务端源码和基准程序。 |
| `docs/` | 配置、部署与代码结构文档。 |
| `bench/`、`scripts/` | 性能测试配置和辅助脚本。 |
| `vendor/lightws/` | 仓库内使用的 WebSocket 依赖。 |
| `vendor/rustls-reality/` | 用于 REALITY 和旧版 XTLS Direct 的 rustls fork；普通 TLS 另用上游 rustls。 |
| `.github/workflows/` | 构建和持续集成配置。 |

## 启动、监听与配置

- `src/main.rs` 初始化 TLS 加密提供程序和日志，加载配置，执行 `--check-config`，并启动服务。
- `src/config.rs` 定义 TOML 配置、默认值、验证和入口展开。
- `src/runtime.rs` 管理进程信号、服务运行、配置热加载和退出。重载前先验证配置；替换监听器失败时尝试恢复旧配置。
- `src/server.rs` 创建入口及其协议、传输和安全状态，运行监听循环，并在连接建立后选择握手与传输处理方式。
- `src/listener.rs` 封装 TCP 和 Unix 监听器、连接流以及 IPv6 `v6-only` 绑定。Unix socket 相关代码按平台编译。
- `src/connection_limits.rs` 管理所有入口共享的连接数、每 IP 连接数和并发 TLS 握手限制。配额随连接或握手许可释放；热加载更新限制时保留已有计数。
- `src/outbound.rs` 实现目标地址、域名和端口的出站策略；新配置生效后，后续目标连接使用更新后的策略。

## 协议与转发

- `src/handlers/` 负责协议分发及认证后的请求处理：`trojan.rs` 处理 Trojan 请求，`vless.rs` 和 `vmess.rs` 分别处理 VLESS、VMess；`mod.rs` 放共享分发、旧版 Direct 和 gRPC 收尾逻辑。
- `src/vless.rs` 负责 VLESS 请求与附加字段解析；`src/vmess.rs` 负责 VMess 认证、请求头和数据分块处理。
- `src/shadowsocks.rs` 处理 Shadowsocks TCP 数据流；NaiveProxy 的 HTTP/2 CONNECT 处理位于 `src/naiveproxy/`。
- `src/udp.rs` 处理 Trojan、VLESS 和 VMess 的 UDP 转发；`src/mux.rs` 处理 Mux.Cool 和 XUDP，`src/packetaddr.rs` 处理 packetaddr 编码及转发。
- `src/socks5.rs` 定义目标地址解析和编码；`src/connection.rs` 负责共享目标拨号及 TCP 转发入口，`src/relay.rs` 负责双向复制和空闲超时。

## 传输与安全

- `src/ws.rs` 处理 WebSocket 升级和数据流适配，底层使用 `vendor/lightws/`。
- `src/grpc/codec.rs`、`connection.rs` 和 `transport.rs` 分别处理 gRPC 消息编解码、HTTP/2 连接和流适配。`src/naiveproxy/` 有独立的 HTTP/2 CONNECT 连接和传输实现。
- `src/tls.rs` 加载普通 TLS 证书及密钥；`src/acme.rs` 为入口提供 ACME 证书并处理 TLS-ALPN-01 验证。`src/acme/` 负责 DNS-01 签发、续期与 Cloudflare TXT 记录管理。
- `src/reality.rs` 实现 REALITY 握手与连接流；`src/vision.rs`、`src/vision_tls.rs` 实现 Vision 数据处理和 TLS 直通切换。
- `src/legacy_direct.rs` 处理旧版 XTLS Direct 流；`src/record_io.rs` 提供按 TLS record 读取的适配，供相关 TLS 数据路径使用。

## 一条连接如何经过代码

1. `main.rs` 加载配置并调用 `runtime.rs`；`runtime.rs` 使用 `server.rs` 构建各入口。
2. `listener.rs` 接收连接，`connection_limits.rs` 获取连接和必要的握手配额；`server.rs` 执行配置指定的 TLS、ACME 或 REALITY 握手。
3. `server.rs` 根据入口选择 TCP、WebSocket、gRPC 或 NaiveProxy 处理。Trojan、VLESS、VMess 和 Shadowsocks 的连接进入各自协议处理路径。
4. 协议处理器验证请求后，将 TCP 目标交给 `connection.rs` / `relay.rs`，或将 UDP、Mux 和 packetaddr 请求交给对应模块。出站连接应用 `outbound.rs` 的策略。
5. 连接结束时释放配额；服务收到退出信号时按配置等待活动连接结束。详细重载行为和配置限制见[配置与部署](configuration.md#热加载配置)。

## 测试

单元测试位于对应源码模块中。运行项目测试：

```bash
cargo test
```

部分测试会在本机创建 TCP、UDP 或 Unix socket，需要运行环境允许绑定本地地址。`src/bin/trojan_bench.rs` 及 `scripts/` 提供基准测试辅助程序；性能与客户端兼容性仍需要结合具体场景联调。

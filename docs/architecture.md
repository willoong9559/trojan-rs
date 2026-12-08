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

## 入站代理协议

- `src/handlers/mod.rs` 分发协议请求，并处理旧版 Direct 分发与 gRPC 流收尾。
- Trojan 请求由 `src/handlers/trojan.rs` 处理。
- VLESS 的请求头和附加字段由 `src/vless.rs` 解析，请求由 `src/handlers/vless.rs` 处理。
- VMess 的认证、请求头和数据分块由 `src/vmess.rs` 处理，请求由 `src/handlers/vmess.rs` 分发。
- `src/shadowsocks.rs` 处理 Shadowsocks TCP 数据流。
- NaiveProxy 自带 HTTP/2 CONNECT 实现。`src/naiveproxy/connection.rs` 处理 CONNECT 请求、认证和填充协商，`src/naiveproxy/transport.rs` 读写隧道数据和填充记录。

## WebSocket 与 gRPC 传输

- `src/ws.rs` 使用 `vendor/lightws/` 完成 WebSocket 升级，并将 WebSocket 消息适配为字节流。
- `src/grpc/connection.rs` 管理 HTTP/2 连接和请求流，`src/grpc/codec.rs` 编解码 gRPC Hunk，`src/grpc/transport.rs` 将请求流适配为支持流控的双向字节流。

## 目标连接与转发

- `src/socks5.rs` 解析和编码协议共用的目标地址。`src/outbound.rs` 按地址、域名和端口检查出站策略。
- `src/connection.rs` 提供目标拨号和 TCP 转发入口，`src/relay.rs` 负责双向复制和空闲超时。
- `src/udp.rs` 处理 Trojan、VLESS 和 VMess 的 UDP 转发。
- `src/mux.rs` 处理 Mux.Cool 子会话和 XUDP，`src/packetaddr.rs` 处理带地址的数据报编码与转发。

## TLS、REALITY 与证书

- `src/tls.rs` 加载静态 TLS 证书和私钥。
- `src/acme.rs` 向入口提供自动签发的证书，并处理 TLS-ALPN-01 验证。`src/acme/dns.rs` 管理 DNS-01 签发与续期，`src/acme/cloudflare.rs` 管理验证所需的 TXT 记录。
- `src/reality.rs` 实现 REALITY 握手与连接流。

## XTLS 流控

- `src/vision.rs` 和 `src/vision_tls.rs` 处理 Vision 数据流及 TLS 直通切换。
- `src/legacy_direct.rs` 处理旧版 XTLS Direct 流。`src/record_io.rs` 提供按 TLS 记录读取数据的适配器。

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

部分测试会在本机创建 TCP、UDP 或 Unix socket，需要运行环境允许绑定本地地址。`src/bin/trojan_bench.rs` 及 `scripts/` 提供基准测试辅助程序。

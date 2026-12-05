mod acme;
mod config;
mod connection;
mod connection_limits;
mod grpc;
mod handlers;
mod legacy_direct;
mod listener;
mod logger;
mod mux;
mod naiveproxy;
mod outbound;
mod packetaddr;
mod reality;
mod record_io;
mod relay;
mod runtime;
mod server;
mod shadowsocks;
mod socks5;
mod tls;
mod udp;
mod utils;
mod vision;
mod vision_tls;
mod vless;
mod vmess;
mod ws;

#[cfg(test)]
use connection_limits::{ConnectionLimitError, ConnectionLimits};
#[cfg(test)]
use handlers::vmess::accept_vmess_with_timeout;
#[cfg(test)]
use listener::Listener;
use logger::log;
use server::validate_config_for_startup;
#[cfg(test)]
use server::{build_server, build_servers};

use anyhow::{anyhow, Result};
#[cfg(test)]
use bytes::Bytes;
#[cfg(test)]
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("failed to install the Rustls AWS-LC crypto provider"))?;

    let log_level = logger::get_log_level_from_args();
    logger::init_logger(log_level);

    let config = config::ServerConfig::load()?;
    outbound::initialize(config.outbound_policy.build()?)?;

    if config.check_config {
        let inbound_count = validate_config_for_startup(&config)?;
        log::info!(inbounds = inbound_count, "Configuration is valid");
        return Ok(());
    }

    runtime::run_servers(config).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::trojan::{process_grpc_trojan, TrojanCmd};
    use crate::server::TransportMode;
    use bytes::{BufMut, BytesMut};
    use h2::client;
    use http::Request;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::AsyncWriteExt;
    use tokio::time::{timeout, Duration};

    #[test]
    fn connection_limits_enforce_total_per_ip_and_tls_handshake_limits() {
        let limits = ConnectionLimits::new(2, 1, 1);
        let first_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let second_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        let first_connection = limits
            .try_acquire_connection(Some(first_ip))
            .expect("first connection should be accepted");
        assert!(matches!(
            limits.try_acquire_connection(Some(first_ip)),
            Err(ConnectionLimitError::PerIp(ip)) if ip == first_ip
        ));

        let second_connection = limits
            .try_acquire_connection(Some(second_ip))
            .expect("second IP should be accepted");
        assert!(matches!(
            limits.try_acquire_connection(None),
            Err(ConnectionLimitError::Total)
        ));

        drop(first_connection);
        let replacement_connection = limits
            .try_acquire_connection(Some(first_ip))
            .expect("per-IP slot should be released when a connection closes");
        drop(replacement_connection);
        drop(second_connection);

        let handshake = limits
            .try_acquire_tls_handshake()
            .expect("first TLS handshake should be accepted");
        assert!(limits.try_acquire_tls_handshake().is_none());
        drop(handshake);
        assert!(limits.try_acquire_tls_handshake().is_some());
    }

    #[test]
    fn reloaded_connection_limits_keep_active_connections_accounted_for() {
        let limits = ConnectionLimits::new(2, 2, 2);
        let first = limits
            .try_acquire_connection(None)
            .expect("first connection should be accepted");
        let second = limits
            .try_acquire_connection(None)
            .expect("second connection should be accepted");

        limits.update(1, 1, 1);
        assert!(matches!(
            limits.try_acquire_connection(None),
            Err(ConnectionLimitError::Total)
        ));

        drop(first);
        assert!(matches!(
            limits.try_acquire_connection(None),
            Err(ConnectionLimitError::Total)
        ));

        drop(second);
        assert!(limits.try_acquire_connection(None).is_ok());
    }

    #[tokio::test]
    async fn incomplete_vmess_request_times_out() {
        let (server_io, _client_io) = tokio::io::duplex(16);
        let result =
            accept_vmess_with_timeout(server_io, [0_u8; 16], None, Duration::from_millis(1)).await;

        assert!(matches!(
            result,
            Err(error) if error.to_string().contains("Timed out waiting for VMess request header")
        ));
    }

    #[tokio::test]
    async fn multiple_inbounds_bind_independent_listeners_with_shared_limits() {
        let mut config = toml::from_str::<config::TomlConfig>(
            r#"
                [server]
                max_connections = 7
            "#,
        )
        .unwrap()
        .to_server_config();
        config.inbounds = vec![
            config::InboundSettings {
                tag: Some("first".to_string()),
                listen: vec!["127.0.0.1:0".to_string()],
                transport: config::InboundTransport::Tcp,
                protocol: config::InboundProtocol::Trojan,
                password: "test-password".to_string(),
                flow: None,
                username: None,
                shadowsocks_method: None,
                vmess_alter_id: 0,
                unix_path: None,
                ws_host: None,
                ws_path: None,
                grpc_service_name: None,
                tls: None,
                acme: false,
                reality: None,
            },
            config::InboundSettings {
                tag: Some("second".to_string()),
                listen: vec!["127.0.0.1:0".to_string()],
                transport: config::InboundTransport::Grpc,
                protocol: config::InboundProtocol::Trojan,
                password: "test-password".to_string(),
                flow: None,
                username: None,
                shadowsocks_method: None,
                vmess_alter_id: 0,
                unix_path: None,
                ws_host: None,
                ws_path: None,
                grpc_service_name: Some("GunService".to_string()),
                tls: None,
                acme: false,
                reality: None,
            },
        ];

        let servers = build_servers(config).await.unwrap();
        assert_eq!(servers.len(), 2);
        assert!(matches!(servers[0].listener, Some(Listener::Tcp(_))));
        assert!(matches!(servers[1].listener, Some(Listener::Tcp(_))));
        assert_eq!(servers[0].inbound_tag.as_deref(), Some("first"));
        assert_eq!(servers[1].inbound_tag.as_deref(), Some("second"));
        assert!(matches!(servers[1].transport_mode, TransportMode::Grpc));
        assert!(Arc::ptr_eq(
            &servers[0].connection_limits.active_connections,
            &servers[1].connection_limits.active_connections,
        ));
    }

    #[tokio::test]
    async fn grpc_password_failure_sends_ok_trailers() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let password = [0x11; 56];

        let server_task = tokio::spawn({
            async move {
                let conn = grpc::GrpcH2cConnection::new(server_io)
                    .await
                    .expect("server handshake should succeed");
                conn.run(move |transport| async move {
                    process_grpc_trojan(password, transport, "127.0.0.1:12345".to_string()).await
                })
                .await
            }
        });

        let (mut send_request, client_conn) = client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .expect("client handshake should succeed");
        let client_conn_task = tokio::spawn(async move {
            let _ = client_conn.await;
        });

        let request = Request::builder()
            .method("POST")
            .uri("/Tun")
            .body(())
            .expect("request should be valid");
        let (response_future, mut request_stream) = send_request
            .send_request(request, false)
            .expect("request send should succeed");

        request_stream
            .send_data(
                encode_test_grpc_message(&wrong_password_connect_request()),
                true,
            )
            .expect("request body should send");

        let response = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");
        let mut body = response.into_body();
        let trailers = timeout(Duration::from_secs(3), body.trailers())
            .await
            .expect("trailers timeout")
            .expect("trailers future failed")
            .expect("expected grpc trailers");

        assert_eq!(trailers.get("grpc-status").unwrap(), "0");

        drop(send_request);
        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn test_unix_domain_socket_bind_and_connect() {
        let unix_path = format!("/tmp/test_trojan_rs_uds_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&unix_path);

        let config = config::ServerConfig {
            host: "127.0.0.1".to_string(),
            port: "35537".to_string(),
            password: "test_password".to_string(),
            protocol: config::InboundProtocol::Trojan,
            enable_ws: false,
            enable_grpc: false,
            enable_naiveproxy: false,
            enable_vision: false,
            enable_direct: false,
            naive_username: None,
            ws_host: None,
            ws_path: None,
            grpc_service_name: None,
            vmess_alter_id: 0,
            shadowsocks_method: None,
            grpc_max_concurrent_streams: 7,
            grpc_max_read_buffer_bytes: 64 * 1024,
            grpc_max_inbound_hunk_bytes: 8 * 1024,
            grpc_max_send_queue_bytes: 16 * 1024,
            max_connections: 10,
            max_tls_handshakes: 2,
            max_connections_per_ip: 3,
            outbound_policy: outbound::OutboundPolicySettings::default(),
            shutdown_timeout_secs: 30,
            cert: None,
            key: None,
            cert_chain: Vec::new(),
            acme: None,
            use_acme: false,
            enable_reality: false,
            reality_dest: None,
            reality_private_key: None,
            reality_short_ids: Vec::new(),
            reality_max_time_diff_ms: None,
            config_file: None,
            check_config: false,
            generate_config: None,
            generate_reality_keypair: false,
            log_level: None,
            unix_path: Some(unix_path.clone()),
            inbounds: Vec::new(),
            listen_addr: None,
            inbound_tag: None,
        };

        let server = build_server(config).await.expect("failed to build server");
        assert_eq!(server.grpc_limits.max_concurrent_streams, 7);
        assert_eq!(server.grpc_limits.max_read_buffer_bytes, 64 * 1024);
        assert_eq!(server.grpc_limits.max_inbound_hunk_bytes, 8 * 1024);
        assert_eq!(server.grpc_limits.max_send_queue_bytes, 16 * 1024);
        let server_run_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        // Give the server a small moment to bind/start
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client_stream_res: std::io::Result<tokio::net::UnixStream> =
            tokio::net::UnixStream::connect(&unix_path).await;
        assert!(
            client_stream_res.is_ok(),
            "Failed to connect to Unix Domain Socket: {:?}",
            client_stream_res.err()
        );
        let mut client_stream = client_stream_res.unwrap();

        // Write an invalid request (to trigger a response or end of connection)
        let mut invalid_req = Vec::new();
        invalid_req.extend_from_slice(&[0x11; 56]);
        invalid_req.extend_from_slice(b"\r\n");
        invalid_req.push(TrojanCmd::Connect as u8);
        invalid_req.push(1);
        invalid_req.extend_from_slice(&[127, 0, 0, 1]);
        invalid_req.extend_from_slice(&80u16.to_be_bytes());
        invalid_req.extend_from_slice(b"\r\n");

        let write_res: std::io::Result<()> = client_stream.write_all(&invalid_req).await;
        assert!(write_res.is_ok());

        // Wait a bit, clean up task
        tokio::time::sleep(Duration::from_millis(100)).await;
        server_run_task.abort();
        let _ = std::fs::remove_file(&unix_path);
    }

    fn wrong_password_connect_request() -> Vec<u8> {
        let mut request = Vec::new();
        request.extend_from_slice(&[0x22; 56]);
        request.extend_from_slice(b"\r\n");
        request.push(TrojanCmd::Connect as u8);
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(&80u16.to_be_bytes());
        request.extend_from_slice(b"\r\n");
        request
    }

    fn encode_test_grpc_message(payload: &[u8]) -> Bytes {
        let mut proto_header = BytesMut::with_capacity(10);
        proto_header.put_u8(0x0A);
        encode_test_varint(payload.len() as u64, &mut proto_header);

        let grpc_payload_len = (proto_header.len() + payload.len()) as u32;
        let mut frame = BytesMut::with_capacity(5 + proto_header.len() + payload.len());
        frame.put_u8(0x00);
        frame.put_u32(grpc_payload_len);
        frame.extend_from_slice(&proto_header);
        frame.extend_from_slice(payload);
        frame.freeze()
    }

    fn encode_test_varint(mut value: u64, buf: &mut BytesMut) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            buf.put_u8(byte);
            if value == 0 {
                break;
            }
        }
    }
}

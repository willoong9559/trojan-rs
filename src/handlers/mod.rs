pub(crate) mod trojan;
pub(crate) mod vless;
pub(crate) mod vmess;

use self::trojan::{process_grpc_trojan, process_trojan, read_trojan_request, TrojanCmd};
use self::vless::{process_grpc_vless, process_vless, read_vless_request};
use self::vmess::{process_grpc_vmess, process_vmess};
use crate::connection::handle_connect;
use crate::server::{Server, TransportMode};
use crate::vless as vless_protocol;
use crate::{config, legacy_direct, logger::log, shadowsocks, socks5, udp};
use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

const BUF_SIZE: usize = 32 * 1024;
const REQUEST_HEADER_TIMEOUT_SECS: u64 = 15;

pub(crate) async fn handle_connection<S>(
    server: Arc<Server>,
    stream: S,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match server.protocol {
        config::InboundProtocol::Trojan => process_trojan(server, stream, peer_addr).await,
        config::InboundProtocol::Vless => process_vless(server, stream, peer_addr).await,
        config::InboundProtocol::Vmess => process_vmess(server, stream, peer_addr).await,
        config::InboundProtocol::Shadowsocks => {
            let cipher = server
                .shadowsocks_cipher
                .clone()
                .ok_or_else(|| anyhow!("Shadowsocks inbound has no configured cipher"))?;
            shadowsocks::handle_connection(cipher, stream, peer_addr).await
        }
        config::InboundProtocol::Naiveproxy => {
            Err(anyhow!("NaiveProxy must use its HTTP/2 CONNECT transport"))
        }
    }
}

fn is_packetaddr(addr: &socks5::Address, magic: &str) -> bool {
    matches!(addr, socks5::Address::Domain(host, 0) if host.eq_ignore_ascii_case(magic))
}

pub(crate) async fn process_legacy_direct<S>(
    server: Arc<Server>,
    mut stream: legacy_direct::LegacyDirectTlsStream<S>,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match server.protocol {
        config::InboundProtocol::Trojan => {
            let request = read_trojan_request(&mut stream).await?;
            if request.password != server.password {
                log_incorrect_credential(server.protocol, server.transport_mode, &peer_addr);
                return Err(anyhow!("Incorrect password"));
            }
            log::authentication(&peer_addr, true);
            match request.cmd {
                TrojanCmd::Direct => {
                    stream.enable_direct();
                    handle_connect(&mut stream, request.addr, request.payload, peer_addr).await
                }
                TrojanCmd::UdpAssociate => {
                    udp::handle_udp_associate(stream, request.addr, request.payload, peer_addr)
                        .await
                }
                TrojanCmd::Connect => Err(anyhow!("Trojan inbound requires xtls-rprx-direct")),
            }
        }
        config::InboundProtocol::Vless => {
            let request = read_vless_request(&mut stream).await?;
            if Some(request.user_id) != server.vless_user_id {
                log_incorrect_credential(server.protocol, server.transport_mode, &peer_addr);
                return Err(anyhow!("Incorrect VLESS UUID"));
            }
            if request.flow != vless_protocol::Flow::Direct
                || request.command != vless_protocol::Command::Tcp
            {
                return Err(anyhow!(
                    "legacy VLESS Direct requires TCP with xtls-rprx-direct"
                ));
            }
            log::authentication(&peer_addr, true);
            stream.write_all(&request.response_header()).await?;
            stream.enable_direct();
            handle_connect(&mut stream, request.addr, request.payload, peer_addr).await
        }
        _ => Err(anyhow!("unsupported protocol for legacy Direct")),
    }
}

pub(crate) async fn process_grpc_stream<S>(
    server: Arc<Server>,
    stream: S,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match server.protocol {
        config::InboundProtocol::Trojan => {
            process_grpc_trojan(server.password, stream, peer_addr).await
        }
        config::InboundProtocol::Vless => process_grpc_vless(server, stream, peer_addr).await,
        config::InboundProtocol::Vmess => process_grpc_vmess(server, stream, peer_addr).await,
        config::InboundProtocol::Shadowsocks => {
            let cipher = server
                .shadowsocks_cipher
                .clone()
                .ok_or_else(|| anyhow!("Shadowsocks inbound has no configured cipher"))?;
            shadowsocks::handle_connection(cipher, stream, peer_addr).await
        }
        config::InboundProtocol::Naiveproxy => Err(anyhow!("NaiveProxy cannot use gRPC transport")),
    }
}

async fn finish_grpc_stream<S>(stream: &mut S, result: Result<()>, peer_addr: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let shutdown_result = stream.shutdown().await;
    match (result, shutdown_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(e)) => Err(e.into()),
        (Err(original), Err(shutdown_error)) => {
            log::warn!(
                peer = %peer_addr,
                error = %shutdown_error,
                "Failed to send gRPC stream trailers after handler error"
            );
            Err(original)
        }
    }
}

fn log_incorrect_credential(
    protocol: config::InboundProtocol,
    transport_mode: TransportMode,
    peer_addr: &str,
) {
    let transport = match transport_mode {
        TransportMode::Tcp => "TCP",
        TransportMode::WebSocket => "WS",
        TransportMode::Grpc => "gRPC",
        TransportMode::NaiveProxy => "NaiveProxy",
    };
    log::authentication(peer_addr, false);
    let protocol = match protocol {
        config::InboundProtocol::Trojan => "Trojan",
        config::InboundProtocol::Vless => "VLESS",
        config::InboundProtocol::Vmess => "VMess",
        config::InboundProtocol::Shadowsocks => "Shadowsocks",
        config::InboundProtocol::Naiveproxy => "NaiveProxy",
    };
    log::warn!(peer = %peer_addr, protocol = protocol, transport = transport, "Incorrect credential");
}

// 连接检测与分发

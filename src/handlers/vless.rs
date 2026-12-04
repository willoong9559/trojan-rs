use crate::connection::handle_connect;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{finish_grpc_stream, is_packetaddr, log_incorrect_credential};
use super::{BUF_SIZE, REQUEST_HEADER_TIMEOUT_SECS};
use crate::server::{Server, TransportMode};
use crate::{log, mux, packetaddr, udp, vision, vless};

pub(crate) async fn process_vless<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    server: Arc<Server>,
    mut stream: S,
    peer_addr: String,
) -> Result<()> {
    let request = read_vless_request(&mut stream).await?;
    let user_id = server
        .vless_user_id
        .ok_or_else(|| anyhow!("VLESS inbound has no configured UUID"))?;
    if request.user_id != user_id {
        log_incorrect_credential(server.protocol, server.transport_mode, &peer_addr);
        return Err(anyhow!("Incorrect VLESS UUID"));
    }

    log::authentication(&peer_addr, true);
    if request.flow != vless::Flow::None {
        return Err(anyhow!("VLESS flow is not enabled for this inbound"));
    }
    stream.write_all(&request.response_header()).await?;
    match request.command {
        vless::Command::Tcp if is_packetaddr(&request.addr, packetaddr::STREAM_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Tcp => {
            handle_connect(&mut stream, request.addr, request.payload, peer_addr).await
        }
        vless::Command::Udp if is_packetaddr(&request.addr, packetaddr::PACKET_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Udp => {
            udp::handle_vless_udp_associate(stream, request.addr, request.payload, peer_addr).await
        }
        vless::Command::Mux => mux::handle(stream, request.payload, peer_addr).await,
    }
}

/// Handles native VLESS over a TLS transport capable of switching its read
/// side to the underlying connection after Vision's direct marker.
pub(crate) async fn process_vless_vision<S>(
    server: Arc<Server>,
    mut stream: S,
    peer_addr: String,
    tls13: bool,
) -> Result<()>
where
    S: vision::VisionSwitch + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = read_vless_request(&mut stream).await?;
    let user_id = server
        .vless_user_id
        .ok_or_else(|| anyhow!("VLESS inbound has no configured UUID"))?;
    if request.user_id != user_id {
        log_incorrect_credential(server.protocol, server.transport_mode, &peer_addr);
        return Err(anyhow!("Incorrect VLESS UUID"));
    }
    log::authentication(&peer_addr, true);

    if request.flow != vless::Flow::Vision {
        return Err(anyhow!("VLESS inbound requires xtls-rprx-vision flow"));
    }
    if request.flow == vless::Flow::Vision {
        if !tls13 {
            return Err(anyhow!("VLESS Vision requires TLS 1.3"));
        }
        if request.command == vless::Command::Udp {
            return Err(anyhow!("VLESS Vision does not support native UDP"));
        }
        stream.write_all(&request.response_header()).await?;
        let mut stream = vision::VisionStream::new(stream, user_id, request.payload);
        return match request.command {
            vless::Command::Tcp if is_packetaddr(&request.addr, packetaddr::STREAM_MAGIC) => {
                packetaddr::handle_stream(stream, Bytes::new(), peer_addr).await
            }
            vless::Command::Tcp => {
                handle_connect(&mut stream, request.addr, Bytes::new(), peer_addr).await
            }
            vless::Command::Mux => mux::handle_vision(stream, Bytes::new(), peer_addr).await,
            vless::Command::Udp => unreachable!(),
        };
    }

    stream.write_all(&request.response_header()).await?;
    match request.command {
        vless::Command::Tcp if is_packetaddr(&request.addr, packetaddr::STREAM_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Tcp => {
            handle_connect(&mut stream, request.addr, request.payload, peer_addr).await
        }
        vless::Command::Udp if is_packetaddr(&request.addr, packetaddr::PACKET_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Udp => {
            udp::handle_vless_udp_associate(stream, request.addr, request.payload, peer_addr).await
        }
        vless::Command::Mux => mux::handle(stream, request.payload, peer_addr).await,
    }
}

pub(crate) async fn process_grpc_vless<S>(
    server: Arc<Server>,
    mut stream: S,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = match read_vless_request(&mut stream).await {
        Ok(request) => request,
        Err(error) => return finish_grpc_stream(&mut stream, Err(error), &peer_addr).await,
    };
    let user_id = server
        .vless_user_id
        .ok_or_else(|| anyhow!("VLESS inbound has no configured UUID"))?;
    if request.user_id != user_id {
        log_incorrect_credential(server.protocol, TransportMode::Grpc, &peer_addr);
        return finish_grpc_stream(
            &mut stream,
            Err(anyhow!("Incorrect VLESS UUID")),
            &peer_addr,
        )
        .await;
    }

    log::authentication(&peer_addr, true);
    if request.flow != vless::Flow::None {
        return finish_grpc_stream(
            &mut stream,
            Err(anyhow!("VLESS Vision is not enabled for this inbound")),
            &peer_addr,
        )
        .await;
    }
    stream.write_all(&request.response_header()).await?;
    match request.command {
        vless::Command::Tcp if is_packetaddr(&request.addr, packetaddr::STREAM_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Tcp => {
            let result = handle_connect(
                &mut stream,
                request.addr,
                request.payload,
                peer_addr.clone(),
            )
            .await;
            finish_grpc_stream(&mut stream, result, &peer_addr).await
        }
        vless::Command::Udp if is_packetaddr(&request.addr, packetaddr::PACKET_MAGIC) => {
            packetaddr::handle_stream(stream, request.payload, peer_addr).await
        }
        vless::Command::Udp => {
            udp::handle_vless_udp_associate(stream, request.addr, request.payload, peer_addr).await
        }
        vless::Command::Mux => mux::handle(stream, request.payload, peer_addr).await,
    }
}

pub(crate) async fn read_vless_request<S>(stream: &mut S) -> Result<vless::Request>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(
        tokio::time::Duration::from_secs(REQUEST_HEADER_TIMEOUT_SECS),
        async {
            let mut read_buf = vec![0u8; BUF_SIZE];
            let mut server_buffer = Vec::with_capacity(BUF_SIZE);

            loop {
                if server_buffer.len() >= BUF_SIZE {
                    return Err(anyhow!("VLESS request exceeds maximum buffer size"));
                }
                let remaining = BUF_SIZE - server_buffer.len();
                let read_len = remaining.min(read_buf.len());
                let n = stream.read(&mut read_buf[..read_len]).await?;
                if n == 0 {
                    return Err(anyhow!(
                        "Connection closed before receiving complete VLESS request"
                    ));
                }
                server_buffer.extend_from_slice(&read_buf[..n]);
                if let Some((request, _consumed)) = vless::Request::decode(&server_buffer)? {
                    break Ok(request);
                }
            }
        },
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Timed out waiting for VLESS request header after {} seconds",
            REQUEST_HEADER_TIMEOUT_SECS
        )
    })?
}

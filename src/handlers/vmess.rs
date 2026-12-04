use crate::connection::handle_connect;
use std::{sync::Arc, time::Duration};

use super::{finish_grpc_stream, is_packetaddr, REQUEST_HEADER_TIMEOUT_SECS};
use crate::server::Server;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{logger::log, mux, packetaddr, udp, vmess};

pub(crate) async fn accept_vmess_with_timeout<S>(
    stream: S,
    user_id: [u8; 16],
    legacy_authenticator: Option<&vmess::LegacyAuthenticator>,
    timeout_duration: Duration,
) -> Result<vmess::Accepted<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(
        timeout_duration,
        vmess::accept(stream, user_id, legacy_authenticator),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Timed out waiting for VMess request header after {} seconds",
            timeout_duration.as_secs()
        )
    })?
}

async fn accept_vmess<S>(
    stream: S,
    user_id: [u8; 16],
    legacy_authenticator: Option<&vmess::LegacyAuthenticator>,
) -> Result<vmess::Accepted<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_vmess_with_timeout(
        stream,
        user_id,
        legacy_authenticator,
        Duration::from_secs(REQUEST_HEADER_TIMEOUT_SECS),
    )
    .await
}

pub(crate) async fn process_vmess<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    server: Arc<Server>,
    stream: S,
    peer_addr: String,
) -> Result<()> {
    let user_id = server
        .vmess_user_id
        .ok_or_else(|| anyhow!("VMess inbound has no configured UUID"))?;
    let mut accepted = accept_vmess(
        stream,
        user_id,
        server.vmess_legacy_authenticator.as_deref(),
    )
    .await?;
    log::authentication(&peer_addr, true);
    match accepted.request.command {
        vmess::Command::Tcp if is_packetaddr(&accepted.request.addr, packetaddr::STREAM_MAGIC) => {
            packetaddr::handle_stream(accepted.stream, Bytes::new(), peer_addr).await
        }
        vmess::Command::Tcp => {
            handle_connect(
                &mut accepted.stream,
                accepted.request.addr,
                Bytes::new(),
                peer_addr,
            )
            .await
        }
        vmess::Command::Udp if is_packetaddr(&accepted.request.addr, packetaddr::PACKET_MAGIC) => {
            packetaddr::handle_vmess_udp(accepted.stream, peer_addr).await
        }
        vmess::Command::Udp => {
            udp::handle_vmess_udp_associate(accepted.stream, accepted.request.addr, peer_addr).await
        }
        vmess::Command::Mux => mux::handle(accepted.stream, Bytes::new(), peer_addr).await,
    }
}

pub(crate) async fn process_grpc_vmess<S>(
    server: Arc<Server>,
    stream: S,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let user_id = server
        .vmess_user_id
        .ok_or_else(|| anyhow!("VMess inbound has no configured UUID"))?;
    let accepted = match accept_vmess(
        stream,
        user_id,
        server.vmess_legacy_authenticator.as_deref(),
    )
    .await
    {
        Ok(accepted) => accepted,
        Err(error) => return Err(error),
    };
    log::authentication(&peer_addr, true);
    match accepted.request.command {
        vmess::Command::Tcp if is_packetaddr(&accepted.request.addr, packetaddr::STREAM_MAGIC) => {
            packetaddr::handle_stream(accepted.stream, Bytes::new(), peer_addr).await
        }
        vmess::Command::Tcp => {
            let mut stream = accepted.stream;
            let result = handle_connect(
                &mut stream,
                accepted.request.addr,
                Bytes::new(),
                peer_addr.clone(),
            )
            .await;
            finish_grpc_stream(&mut stream, result, &peer_addr).await
        }
        vmess::Command::Udp if is_packetaddr(&accepted.request.addr, packetaddr::PACKET_MAGIC) => {
            packetaddr::handle_vmess_udp(accepted.stream, peer_addr).await
        }
        vmess::Command::Udp => {
            udp::handle_vmess_udp_associate(accepted.stream, accepted.request.addr, peer_addr).await
        }
        vmess::Command::Mux => mux::handle(accepted.stream, Bytes::new(), peer_addr).await,
    }
}

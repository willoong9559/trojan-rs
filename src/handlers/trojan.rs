use super::{finish_grpc_stream, log_incorrect_credential, BUF_SIZE, REQUEST_HEADER_TIMEOUT_SECS};
use crate::connection::handle_connect;
use crate::server::{Server, TransportMode};
use crate::{config, log, socks5, udp};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TrojanCmd {
    Connect = 1,
    UdpAssociate = 3,
    Direct = 0xf0,
}

#[derive(Debug)]
pub struct TrojanRequest {
    pub password: [u8; 56],
    pub cmd: TrojanCmd,
    pub addr: socks5::Address,
    pub payload: Bytes,
}

impl TrojanRequest {
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>> {
        // Minimum bytes required up to ATYP field: password(56) + CRLF(2) + cmd(1) + atyp(1)
        if buf.len() < 60 {
            return Ok(None);
        }

        let mut cursor = 0;

        let mut password = [0u8; 56];
        password.copy_from_slice(&buf[cursor..cursor + 56]);
        cursor += 56;

        if buf.len() < cursor + 2 {
            return Ok(None);
        }
        if buf[cursor] != b'\r' || buf[cursor + 1] != b'\n' {
            return Err(anyhow!("Invalid CRLF after password"));
        }
        cursor += 2;

        if buf.len() <= cursor {
            return Ok(None);
        }
        let cmd = match buf[cursor] {
            1 => TrojanCmd::Connect,
            3 => TrojanCmd::UdpAssociate,
            0xf0 => TrojanCmd::Direct,
            _ => return Err(anyhow!("Invalid command")),
        };
        cursor += 1;

        if buf.len() <= cursor {
            return Ok(None);
        }
        let atyp = buf[cursor];
        cursor += 1;

        let addr = match atyp {
            1 => {
                if buf.len() < cursor + 6 {
                    return Ok(None);
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&buf[cursor..cursor + 4]);
                cursor += 4;
                let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
                cursor += 2;
                socks5::Address::IPv4(ip, port)
            }
            3 => {
                if buf.len() <= cursor {
                    return Ok(None);
                }
                let domain_len = buf[cursor] as usize;
                cursor += 1;
                if buf.len() < cursor + domain_len + 2 {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&buf[cursor..cursor + domain_len])
                    .map_err(|e| anyhow!("Invalid UTF-8 domain: {}", e))?
                    .to_string();
                cursor += domain_len;
                let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
                cursor += 2;
                socks5::Address::Domain(domain, port)
            }
            4 => {
                if buf.len() < cursor + 18 {
                    return Ok(None);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&buf[cursor..cursor + 16]);
                cursor += 16;
                let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
                cursor += 2;
                socks5::Address::IPv6(ip, port)
            }
            _ => return Err(anyhow!("Invalid address type")),
        };

        if buf.len() < cursor + 2 {
            return Ok(None);
        }
        if buf[cursor] != b'\r' || buf[cursor + 1] != b'\n' {
            return Err(anyhow!("Invalid CRLF after address"));
        }
        cursor += 2;

        let payload = Bytes::copy_from_slice(&buf[cursor..]);

        Ok(Some((
            TrojanRequest {
                password,
                cmd,
                addr,
                payload,
            },
            cursor,
        )))
    }
}

pub(crate) async fn process_trojan<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    server: Arc<Server>,
    mut stream: S,
    peer_addr: String,
) -> Result<()> {
    let request = read_trojan_request(&mut stream).await?;

    // 验证密码
    if request.password != server.password {
        log_incorrect_credential(server.protocol, server.transport_mode, &peer_addr);
        return Err(anyhow!("Incorrect password"));
    }

    log::authentication(&peer_addr, true);

    match request.cmd {
        TrojanCmd::Direct => Err(anyhow!("XTLS Direct is not enabled for this inbound")),
        TrojanCmd::Connect => {
            handle_connect(&mut stream, request.addr, request.payload, peer_addr).await
        }
        TrojanCmd::UdpAssociate => {
            udp::handle_udp_associate(stream, request.addr, request.payload, peer_addr).await
        }
    }
}

pub(crate) async fn process_grpc_trojan<S>(
    password: [u8; 56],
    mut stream: S,
    peer_addr: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = match read_trojan_request(&mut stream).await {
        Ok(request) => request,
        Err(e) => return finish_grpc_stream(&mut stream, Err(e), &peer_addr).await,
    };

    if request.password != password {
        log_incorrect_credential(
            config::InboundProtocol::Trojan,
            TransportMode::Grpc,
            &peer_addr,
        );
        return finish_grpc_stream(&mut stream, Err(anyhow!("Incorrect password")), &peer_addr)
            .await;
    }

    log::authentication(&peer_addr, true);

    match request.cmd {
        TrojanCmd::Direct => {
            finish_grpc_stream(
                &mut stream,
                Err(anyhow!("XTLS Direct is not enabled for this inbound")),
                &peer_addr,
            )
            .await
        }
        TrojanCmd::Connect => {
            let result = handle_connect(
                &mut stream,
                request.addr,
                request.payload,
                peer_addr.clone(),
            )
            .await;
            finish_grpc_stream(&mut stream, result, &peer_addr).await
        }
        TrojanCmd::UdpAssociate => {
            udp::handle_udp_associate(stream, request.addr, request.payload, peer_addr).await
        }
    }
}

pub(crate) async fn read_trojan_request<S>(stream: &mut S) -> Result<TrojanRequest>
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
                    return Err(anyhow!("Trojan request exceeds maximum buffer size"));
                }

                let remaining = BUF_SIZE - server_buffer.len();
                let read_size = remaining.min(read_buf.len());
                let n = stream.read(&mut read_buf[..read_size]).await?;

                if n == 0 {
                    if server_buffer.is_empty() {
                        return Err(anyhow!("Connection closed before receiving request"));
                    }
                    return Err(anyhow!(
                        "Connection closed before receiving complete request"
                    ));
                }

                server_buffer.extend_from_slice(&read_buf[..n]);

                if let Some((request, _consumed)) = TrojanRequest::decode(&server_buffer)? {
                    break Ok(request);
                }
            }
        },
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Timed out waiting for Trojan request header after {} seconds",
            REQUEST_HEADER_TIMEOUT_SECS
        )
    })?
}

//! V2Fly packetaddr: one address and payload per UDP packet.
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
};

use crate::vmess;

pub const STREAM_MAGIC: &str = "st.packet-addr.v2fly.arpa";
pub const PACKET_MAGIC: &str = "sp.packet-addr.v2fly.arpa";
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DESTINATIONS: usize = 1024;

fn decode(packet: &[u8]) -> Result<(SocketAddr, &[u8])> {
    let (&kind, rest) = packet
        .split_first()
        .ok_or_else(|| anyhow!("empty packetaddr packet"))?;
    let (ip, offset) = match kind {
        1 if rest.len() >= 6 => (
            IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])),
            4,
        ),
        2 if rest.len() >= 18 => (
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&rest[..16])?)),
            16,
        ),
        _ => bail!("invalid packetaddr address"),
    };
    let port = u16::from_be_bytes([rest[offset], rest[offset + 1]]);
    Ok((SocketAddr::new(ip, port), &rest[offset + 2..]))
}

fn encode(addr: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
    let mut result = Vec::with_capacity(19 + data.len());
    match addr.ip() {
        IpAddr::V4(ip) => {
            result.push(1);
            result.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            result.push(2);
            result.extend_from_slice(&ip.octets());
        }
    }
    result.extend_from_slice(&addr.port().to_be_bytes());
    result.extend_from_slice(data);
    if result.len() > u16::MAX as usize {
        bail!("packetaddr packet too large");
    }
    Ok(result)
}

struct Relay {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    allowed: HashSet<SocketAddr>,
}

impl Relay {
    async fn new() -> Result<Self> {
        let v4 = UdpSocket::bind("0.0.0.0:0").await;
        let v6 = UdpSocket::bind("[::]:0").await;
        if v4.is_err() && v6.is_err() {
            bail!(
                "failed to bind either IPv4 or IPv6 UDP socket: IPv4: {}; IPv6: {}",
                v4.unwrap_err(),
                v6.unwrap_err()
            );
        }
        Ok(Self {
            v4: v4.ok(),
            v6: v6.ok(),
            allowed: HashSet::new(),
        })
    }

    async fn send(&mut self, packet: &[u8]) -> Result<()> {
        let (addr, payload) = decode(packet)?;
        crate::outbound::check_socket(addr)?;
        if self.allowed.len() >= MAX_DESTINATIONS && !self.allowed.contains(&addr) {
            bail!("packetaddr destination limit reached");
        }
        let socket = if addr.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        };
        let Some(socket) = socket else {
            return Ok(());
        };
        socket.send_to(payload, addr).await?;
        self.allowed.insert(addr);
        Ok(())
    }

    async fn recv(&self, buf4: &mut [u8], buf6: &mut [u8]) -> Result<(usize, SocketAddr, bool)> {
        match (&self.v4, &self.v6) {
            (Some(v4), Some(v6)) => Ok(tokio::select! {
                value = v4.recv_from(buf4) => { let (n, addr) = value?; (n, addr, false) },
                value = v6.recv_from(buf6) => { let (n, addr) = value?; (n, addr, true) }
            }),
            (Some(v4), None) => {
                let (n, addr) = v4.recv_from(buf4).await?;
                Ok((n, addr, false))
            }
            (None, Some(v6)) => {
                let (n, addr) = v6.recv_from(buf6).await?;
                Ok((n, addr, true))
            }
            (None, None) => Err(anyhow!("no UDP socket available")),
        }
    }
}

/// Both VLESS UDP and TCP stream packetaddr use a u16 packet length on the wire.
pub async fn handle_stream<S>(stream: S, initial: Bytes, _peer: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = std::io::Cursor::new(initial).chain(reader);
    let (tx, mut rx) = mpsc::channel::<Result<Option<Vec<u8>>>>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let packet = async {
                let mut header = [0; 2];
                if reader.read(&mut header[..1]).await? == 0 {
                    return Ok(None);
                }
                reader.read_exact(&mut header[1..]).await?;
                let size = u16::from_be_bytes(header) as usize;
                if size == 0 {
                    bail!("empty packetaddr segment");
                }
                let mut packet = vec![0; size];
                reader.read_exact(&mut packet).await?;
                Ok(Some(packet))
            }
            .await;
            let done = !matches!(&packet, Ok(Some(_)));
            if tx.send(packet).await.is_err() || done {
                break;
            }
        }
    });
    let mut relay = Relay::new().await?;
    let mut buf4 = vec![0; u16::MAX as usize];
    let mut buf6 = vec![0; u16::MAX as usize];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE_TIMEOUT) => break,
            packet = rx.recv() => match packet {
                Some(Ok(Some(packet))) => relay.send(&packet).await?,
                Some(Ok(None)) => break,
                Some(Err(e)) => return Err(e),
                None => break,
            },
            received = relay.recv(&mut buf4, &mut buf6) => {
                let (len, addr, is_v6) = received?;
                if !relay.allowed.contains(&addr) { continue; }
                let packet = encode(addr, if is_v6 { &buf6[..len] } else { &buf4[..len] })?;
                writer.write_u16(packet.len() as u16).await?;
                writer.write_all(&packet).await?;
                writer.flush().await?;
            }
        }
    }
    tasks.abort_all();
    writer.shutdown().await?;
    Ok(())
}

/// VMess UDP preserves packet boundaries in its encrypted records.
pub async fn handle_vmess_udp<S>(mut stream: vmess::Stream<S>, _peer: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut relay = Relay::new().await?;
    let mut buf4 = vec![0; u16::MAX as usize];
    let mut buf6 = vec![0; u16::MAX as usize];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE_TIMEOUT) => break,
            packet = stream.read_packet() => match packet? { Some(packet) => relay.send(&packet).await?, None => break },
            received = relay.recv(&mut buf4, &mut buf6) => {
                let (len, addr, is_v6) = received?;
                if !relay.allowed.contains(&addr) { continue; }
                let header_len = if is_v6 { 19 } else { 7 };
                if !vmess::udp_response_fits(len, header_len) { continue; }
                let packet = encode(addr, if is_v6 { &buf6[..len] } else { &buf4[..len] })?;
                stream.write_packet(&packet).await?;
            }
        }
    }
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip() {
        for address in ["127.0.0.1:53", "[2001:db8::1]:443"] {
            let addr: SocketAddr = address.parse().unwrap();
            let encoded = encode(addr, b"abc").unwrap();
            let (decoded, payload) = decode(&encoded).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(payload, b"abc");
        }
        assert!(decode(&[2, 1, 2]).is_err());
    }

    #[tokio::test]
    async fn relay_operates_with_only_one_address_family() {
        for ipv6 in [false, true] {
            let bind = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
            let Ok(socket) = UdpSocket::bind(bind).await else {
                if ipv6 {
                    continue;
                }
                panic!("IPv4 loopback unavailable");
            };
            let peer = UdpSocket::bind(bind).await.unwrap();
            let mut relay = Relay {
                v4: if ipv6 { None } else { Some(socket) },
                v6: None,
                allowed: HashSet::new(),
            };
            if ipv6 {
                relay.v6 = Some(UdpSocket::bind(bind).await.unwrap());
            }
            let unavailable: SocketAddr = if ipv6 { "127.0.0.1:9" } else { "[::1]:9" }
                .parse()
                .unwrap();
            relay
                .send(&encode(unavailable, b"ignored").unwrap())
                .await
                .unwrap();
            let addr = peer.local_addr().unwrap();
            relay
                .send(&encode(addr, b"request").unwrap())
                .await
                .unwrap();
            let mut buf = [0; 64];
            let (n, source) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"request");
            peer.send_to(b"response", source).await.unwrap();
            let mut buf4 = [0; 64];
            let mut buf6 = [0; 64];
            let (n, source, is_v6) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv(&mut buf4, &mut buf6))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(source, addr);
            assert_eq!(is_v6, ipv6);
            assert_eq!(if ipv6 { &buf6[..n] } else { &buf4[..n] }, b"response");
        }
    }

    #[tokio::test]
    async fn stream_preserves_initial_packet_and_supports_multiple_destinations() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let packet = encode(first_addr, b"one").unwrap();
        let mut initial = Vec::new();
        initial.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        initial.extend_from_slice(&packet);
        let (mut client, server) = tokio::io::duplex(4096);
        let relay = tokio::spawn(handle_stream(server, Bytes::from(initial), "test".into()));
        let mut buf = [0u8; 128];
        let (len, src) = tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"one");
        first.send_to(b"reply1", src).await.unwrap();
        let len = client.read_u16().await.unwrap() as usize;
        client.read_exact(&mut buf[..len]).await.unwrap();
        assert_eq!(decode(&buf[..len]).unwrap(), (first_addr, &b"reply1"[..]));
        let packet = encode(second_addr, b"two").unwrap();
        client.write_u16(packet.len() as u16).await.unwrap();
        client.write_all(&packet).await.unwrap();
        let (len, src) = tokio::time::timeout(Duration::from_secs(2), second.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"two");
        second.send_to(b"reply2", src).await.unwrap();
        let len = client.read_u16().await.unwrap() as usize;
        client.read_exact(&mut buf[..len]).await.unwrap();
        assert_eq!(decode(&buf[..len]).unwrap(), (second_addr, &b"reply2"[..]));
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

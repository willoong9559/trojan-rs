//! Mux.Cool multiplexed TCP and UDP sessions.
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
};

use crate::socks5::Address;

const MAX_SESSIONS: usize = 128;
const MAX_METADATA: usize = 512;
const DATA: u8 = 1;
const ERROR: u8 = 2;

struct Frame {
    id: u16,
    status: u8,
    target: Option<(u8, Address)>,
    data: Option<Bytes>,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>> {
    let mut len = [0; 2];
    if r.read(&mut len[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[1..]).await?;
    let n = u16::from_be_bytes(len) as usize;
    if !(4..=MAX_METADATA).contains(&n) {
        bail!("invalid mux metadata length");
    }
    let mut meta = vec![0; n];
    r.read_exact(&mut meta).await?;
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let options = meta[3];
    if options & !(DATA | ERROR) != 0 {
        bail!("unsupported mux options");
    }
    let target = if status == 1 || (status == 2 && n > 4) {
        if n < 8 {
            bail!("short mux target");
        }
        let network = meta[4];
        if network != 1 && network != 2 {
            bail!("unsupported mux network");
        }
        let port = u16::from_be_bytes([meta[5], meta[6]]);
        if status == 2 && network != 2 {
            bail!("mux Keep target must be UDP");
        }
        let valid_length =
            |base: usize| n == base || (status == 1 && network == 2 && n == base + 8);
        let addr = match meta[7] {
            1 if valid_length(12) => Address::IPv4(meta[8..12].try_into().unwrap(), port),
            3 if valid_length(24) => Address::IPv6(meta[8..24].try_into().unwrap(), port),
            2 if n >= 9 && meta[8] > 0 && valid_length(9 + meta[8] as usize) => Address::Domain(
                std::str::from_utf8(&meta[9..9 + meta[8] as usize])?.to_owned(),
                port,
            ),
            _ => bail!("invalid mux address"),
        };
        Some((network, addr))
    } else {
        if n != 4 {
            bail!("unsupported extended mux metadata");
        }
        None
    };
    let data = if options & DATA != 0 {
        let size = r.read_u16().await? as usize;
        let mut body = vec![0; size];
        r.read_exact(&mut body).await?;
        Some(Bytes::from(body))
    } else {
        None
    };
    Ok(Some(Frame {
        id,
        status,
        target,
        data,
    }))
}

fn output(id: u16, status: u8, error: bool, data: Option<&[u8]>) -> Bytes {
    let mut out = Vec::with_capacity(8 + data.map_or(0, |d| d.len()));
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(status);
    out.push(if data.is_some() {
        DATA
    } else if error {
        ERROR
    } else {
        0
    });
    if let Some(data) = data {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out.into()
}

fn output_udp(id: u16, source: SocketAddr, data: &[u8]) -> Bytes {
    let mut meta = Vec::with_capacity(24);
    meta.extend_from_slice(&id.to_be_bytes());
    meta.extend_from_slice(&[2, DATA, 2]);
    meta.extend_from_slice(&source.port().to_be_bytes());
    match source.ip() {
        std::net::IpAddr::V4(ip) => {
            meta.push(1);
            meta.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            meta.push(3);
            meta.extend_from_slice(&ip.octets());
        }
    }
    let mut out = Vec::with_capacity(4 + meta.len() + data.len());
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.into()
}

type Datagram = (Bytes, Option<Address>);

enum Event {
    Frame(Frame),
    Done(u16, u64),
    InputClosed,
}

/// Handles one authenticated mux connection. Each child is constrained by the
/// process outbound policy and all queues are bounded.
pub async fn handle<S>(stream: S, initial: Bytes, peer: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_inner(stream, initial, peer, false).await
}

pub async fn handle_vision<S>(stream: S, initial: Bytes, peer: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_inner(stream, initial, peer, true).await
}

async fn handle_inner<S>(stream: S, initial: Bytes, peer: String, udp_only: bool) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut read = std::io::Cursor::new(initial).chain(read);
    let (events_tx, mut events) = mpsc::channel::<Event>(64);
    let (out_tx, mut outgoing) = mpsc::channel::<Bytes>(64);
    let mut tasks = JoinSet::new();
    let input_tx = events_tx.clone();
    tasks.spawn(async move {
        loop {
            match read_frame(&mut read).await {
                Ok(Some(frame)) => {
                    if input_tx.send(Event::Frame(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = input_tx.send(Event::InputClosed).await;
                    break;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "mux input ended");
                    let _ = input_tx.send(Event::InputClosed).await;
                    break;
                }
            }
        }
    });
    let mut sessions: HashMap<u16, (u64, Option<mpsc::Sender<Datagram>>, Arc<AtomicBool>)> =
        HashMap::new();
    let mut generation = 0u64;
    loop {
        tokio::select! {
            frame = outgoing.recv() => match frame {
                Some(frame) => {
                    tokio::time::timeout(Duration::from_secs(30), async { write.write_all(&frame).await?; write.flush().await }).await??;
                }
                None => break,
            },
            event = events.recv() => match event {
                Some(Event::Frame(frame)) => match frame.status {
                    1 => {
                        if sessions.contains_key(&frame.id) || sessions.len() >= MAX_SESSIONS {
                            out_tx.try_send(output(frame.id, 3, true, None)).map_err(|_| anyhow!("mux output queue full"))?;
                            continue;
                        }
                        let (network, target) = frame.target.ok_or_else(|| anyhow!("mux target missing"))?;
                        if udp_only && network != 2 {
                            out_tx.try_send(output(frame.id, 3, true, None)).map_err(|_| anyhow!("mux output queue full"))?;
                            continue;
                        }
                        let (tx, rx) = mpsc::channel(32);
                        if let Some(data) = frame.data { tx.try_send((data, None))?; }
                        generation = generation.wrapping_add(1);
                        let current = generation;
                        let suppress_end = Arc::new(AtomicBool::new(false));
                        sessions.insert(frame.id, (current, Some(tx), suppress_end.clone()));
                        let done = events_tx.clone();
                        let output_tx = out_tx.clone();
                        let peer = peer.clone();
                        tasks.spawn(async move {
                            let result = run_session(frame.id, network, target, rx, output_tx.clone(), peer).await;
                            if !suppress_end.load(Ordering::Relaxed) {
                                let _ = output_tx.send(output(frame.id, 3, result.is_err(), None)).await;
                            }
                            let _ = done.send(Event::Done(frame.id, current)).await;
                        });
                    }
                    2 | 3 => {
                        if let Some((_, tx, suppress_end)) = sessions.get_mut(&frame.id) {
                            if let Some(data) = frame.data {
                                if tx.as_ref().is_some_and(|tx| tx.try_send((data, frame.target.map(|(_, addr)| addr))).is_err()) {
                                    suppress_end.store(true, Ordering::Relaxed);
                                    *tx = None;
                                    out_tx.try_send(output(frame.id, 3, true, None)).map_err(|_| anyhow!("mux output queue full"))?;
                                }
                            }
                            if frame.status == 3 { *tx = None; }
                        }
                    }
                    4 => {},
                    _ => bail!("unknown mux status"),
                },
                Some(Event::Done(id, current)) => { if sessions.get(&id).is_some_and(|(g, _, _)| *g == current) { sessions.remove(&id); } }
                Some(Event::InputClosed) | None => break,
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
    tasks.abort_all();
    write.shutdown().await?;
    Ok(())
}

async fn run_session(
    id: u16,
    network: u8,
    target: Address,
    mut input: mpsc::Receiver<Datagram>,
    output_tx: mpsc::Sender<Bytes>,
    peer: String,
) -> Result<()> {
    let addresses = target.resolve_socket_addrs().await?;
    if network == 1 {
        let (socket, _) = crate::connection::connect_first_available(&peer, &addresses).await?;
        let (mut reader, mut writer) = socket.into_split();
        let mut buf = vec![0; 16 * 1024];
        loop {
            tokio::select! {
                item = input.recv() => match item { Some((data, None)) => writer.write_all(&data).await?, Some((_, Some(_))) => bail!("dynamic UDP target on TCP session"), None => break },
                result = reader.read(&mut buf) => {
                    let n = result?; if n == 0 { break; }
                    output_tx.send(output(id, 2, false, Some(&buf[..n]))).await?;
                }
                _ = tokio::time::sleep(Duration::from_secs(300)) => break,
            }
        }
    } else {
        let remote = *addresses
            .first()
            .ok_or_else(|| anyhow!("mux UDP target has no address"))?;
        let socket4 = UdpSocket::bind("0.0.0.0:0").await.ok();
        let socket6 = UdpSocket::bind("[::]:0").await.ok();
        if socket4.is_none() && socket6.is_none() {
            bail!("cannot bind UDP sockets");
        }
        let mut allowed = HashSet::new();
        let mut buf4 = vec![0; 65535];
        let mut buf6 = vec![0; 65535];
        loop {
            tokio::select! {
                item = input.recv() => match item {
                    Some((data, target)) => {
                        let remote = match target { Some(target) => target.to_socket_addr().await?, None => remote };
                        if !allowed.contains(&remote) && allowed.len() >= 1024 { bail!("too many UDP targets"); }
                        let socket = match remote { SocketAddr::V4(_) => &socket4, SocketAddr::V6(_) => &socket6 };
                        socket.as_ref().ok_or_else(|| anyhow!("UDP address family unavailable"))?.send_to(&data, remote).await?;
                        allowed.insert(remote);
                    },
                    None => break,
                },
                result = recv_udp(&socket4, &mut buf4) => { let (n, from) = result?; if allowed.contains(&from) { output_tx.send(output_udp(id, from, &buf4[..n])).await?; } },
                result = recv_udp(&socket6, &mut buf6) => { let (n, from) = result?; if allowed.contains(&from) { output_tx.send(output_udp(id, from, &buf6[..n])).await?; } },
                _ = tokio::time::sleep(Duration::from_secs(60)) => break,
            }
        }
    }
    Ok(())
}

async fn recv_udp(
    socket: &Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_new_frame_and_payload() {
        let data = [
            0, 12, 0, 7, 1, 1, 1, 0, 80, 1, 127, 0, 0, 1, 0, 3, b'a', b'b', b'c',
        ];
        let frame = read_frame(&mut &data[..]).await.unwrap().unwrap();
        assert_eq!(frame.id, 7);
        assert_eq!(frame.target.unwrap().1.to_key(), "127.0.0.1:80");
        assert_eq!(frame.data.unwrap(), "abc");
    }

    #[tokio::test]
    async fn rejects_oversized_metadata() {
        assert!(read_frame(&mut &[2, 1][..]).await.is_err());
    }

    #[tokio::test]
    async fn accepts_udp_new_with_global_id() {
        let data = [
            0, 20, 0, 7, 1, 0, 2, 0, 53, 1, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let frame = read_frame(&mut &data[..]).await.unwrap().unwrap();
        assert_eq!(frame.target.unwrap().1.to_key(), "127.0.0.1:53");
    }

    #[tokio::test]
    async fn rejects_extended_metadata() {
        let data = [0, 5, 0, 7, 2, 0, 1];
        assert!(read_frame(&mut &data[..]).await.is_err());
    }

    #[tokio::test]
    async fn parses_xudp_keep_target_and_serializes_reply_source() {
        let data = [0, 12, 0, 7, 2, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 1, 42];
        let frame = read_frame(&mut &data[..]).await.unwrap().unwrap();
        assert_eq!(frame.target.unwrap().1.to_key(), "127.0.0.1:53");
        assert_eq!(frame.data.unwrap().as_ref(), &[42]);
        let reply = output_udp(7, "[::1]:53".parse().unwrap(), &[42]);
        let frame = read_frame(&mut &reply[..]).await.unwrap().unwrap();
        assert_eq!(frame.target.unwrap().1.to_key(), "[::1]:53");
        assert_eq!(frame.data.unwrap().as_ref(), &[42]);
    }

    #[tokio::test]
    async fn udp_session_routes_to_multiple_targets_and_reports_source() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unrelated = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let address = |addr: SocketAddr| match addr {
            SocketAddr::V4(addr) => Address::IPv4(addr.ip().octets(), addr.port()),
            SocketAddr::V6(addr) => Address::IPv6(addr.ip().octets(), addr.port()),
        };
        let (tx, rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_session(
            7,
            2,
            address(a_addr),
            rx,
            out_tx,
            "test".into(),
        ));
        tx.send((Bytes::from_static(b"first"), None)).await.unwrap();
        tx.send((Bytes::from_static(b"second"), Some(address(b_addr))))
            .await
            .unwrap();
        let mut buf = [0; 64];
        let (n, from_a) = tokio::time::timeout(Duration::from_secs(3), a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"first");
        unrelated.send_to(b"unexpected", from_a).await.unwrap();
        a.send_to(b"response-a", from_a).await.unwrap();
        let (n, from_b) = tokio::time::timeout(Duration::from_secs(3), b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"second");
        b.send_to(b"response-b", from_b).await.unwrap();
        let mut replies = HashMap::new();
        for _ in 0..2 {
            let encoded = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let frame = read_frame(&mut &encoded[..]).await.unwrap().unwrap();
            replies.insert(frame.target.unwrap().1.to_key(), frame.data.unwrap());
        }
        assert_eq!(
            replies[&a_addr.to_string()],
            Bytes::from_static(b"response-a")
        );
        assert_eq!(
            replies[&b_addr.to_string()],
            Bytes::from_static(b"response-b")
        );
        drop(tx);
        task.await.unwrap().unwrap();
    }
}

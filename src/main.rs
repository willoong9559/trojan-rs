mod acme;
mod config;
mod error;
mod grpc;
mod legacy_direct;
mod logger;
mod mux;
mod naiveproxy;
mod outbound;
mod packetaddr;
mod reality;
#[allow(dead_code)]
mod record_io;
mod relay;
mod shadowsocks;
mod socks5;
mod tls;
mod udp;
mod utils;
#[allow(dead_code)]
mod vision;
#[allow(dead_code)]
mod vision_tls;
mod vless;
mod vmess;
mod ws;

use logger::log;

use anyhow::{anyhow, Result};
use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const BUF_SIZE: usize = 32 * 1024;

pub enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

impl Listener {
    pub fn local_addr_string(&self) -> Result<String> {
        match self {
            Listener::Tcp(l) => Ok(l.local_addr()?.to_string()),
            #[cfg(unix)]
            Listener::Unix(l) => {
                let addr = l.local_addr()?;
                if let Some(path) = addr.as_pathname() {
                    Ok(path.to_string_lossy().into_owned())
                } else {
                    Ok("[unnamed unix socket]".to_string())
                }
            }
        }
    }

    pub async fn accept(&self) -> Result<(ConnectionStream, String, Option<IpAddr>)> {
        match self {
            Listener::Tcp(l) => {
                let (stream, addr) = l.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok((
                    ConnectionStream::Tcp(stream),
                    addr.to_string(),
                    Some(addr.ip()),
                ))
            }
            #[cfg(unix)]
            Listener::Unix(l) => {
                let (stream, addr) = l.accept().await?;
                let peer_addr = if let Some(path) = addr.as_pathname() {
                    format!("unix:{}", path.to_string_lossy())
                } else {
                    "unix:[unnamed]".to_string()
                };
                Ok((ConnectionStream::Unix(stream), peer_addr, None))
            }
        }
    }
}

/// Bind an explicitly configured inbound address. IPv6 listeners are made
/// v6-only so `[::]:PORT` can safely coexist with `0.0.0.0:PORT`.
fn bind_inbound_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(listener)?)
}

pub enum ConnectionStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for ConnectionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ConnectionStream::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            ConnectionStream::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnectionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ConnectionStream::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            ConnectionStream::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ConnectionStream::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            ConnectionStream::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ConnectionStream::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            ConnectionStream::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

const CONNECTION_TIMEOUT_SECS: u64 = 300;
const TCP_CONNECT_TIMEOUT_SECS: u64 = 10;
const HAPPY_EYEBALLS_STAGGER_MS: u64 = 250;
const REQUEST_HEADER_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone, Copy)]
pub enum TransportMode {
    Tcp,
    WebSocket,
    Grpc,
    NaiveProxy,
}

fn protocol_label(protocol: config::InboundProtocol) -> &'static str {
    match protocol {
        config::InboundProtocol::Trojan => "trojan",
        config::InboundProtocol::Vless => "vless",
        config::InboundProtocol::Vmess => "vmess",
        config::InboundProtocol::Shadowsocks => "shadowsocks",
        config::InboundProtocol::Naiveproxy => "naiveproxy",
    }
}

fn transport_label(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Tcp => "tcp",
        TransportMode::WebSocket => "websocket",
        TransportMode::Grpc => "grpc",
        TransportMode::NaiveProxy => "naiveproxy",
    }
}

pub struct Server {
    pub listener: Option<Listener>,
    pub password: [u8; 56],
    pub protocol: config::InboundProtocol,
    pub enable_vision: bool,
    pub enable_direct: bool,
    pub vless_user_id: Option<[u8; 16]>,
    pub vmess_user_id: Option<[u8; 16]>,
    pub vmess_legacy_authenticator: Option<Arc<vmess::LegacyAuthenticator>>,
    pub shadowsocks_cipher: Option<shadowsocks::Cipher>,
    pub naive_credentials: Option<naiveproxy::Credentials>,
    pub transport_mode: TransportMode,
    pub ws_host: Option<String>,
    pub ws_path: Option<String>,
    pub grpc_service_name: Option<String>,
    pub grpc_limits: grpc::GrpcLimits,
    connection_limits: ConnectionLimits,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub legacy_tls_config: Option<Arc<rustls_reality::ServerConfig>>,
    pub acme_tls: Option<acme::AcmeTls>,
    pub reality_acceptor: Option<reality::RealityAcceptor>,
    pub inbound_tag: Option<String>,
}

#[derive(Clone)]
struct ConnectionLimits {
    active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    settings: Arc<RwLock<ConnectionLimitSettings>>,
    per_ip_connections: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

#[derive(Clone, Copy)]
struct ConnectionLimitSettings {
    max_connections: usize,
    max_tls_handshakes: usize,
    per_ip_limit: usize,
}

struct ConnectionPermit {
    active_connections: Arc<AtomicUsize>,
    _ip: Option<IpConnectionPermit>,
}

struct TlsHandshakePermit {
    active_handshakes: Arc<AtomicUsize>,
}

struct IpConnectionPermit {
    ip: IpAddr,
    connections: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

#[derive(Debug)]
enum ConnectionLimitError {
    Total,
    PerIp(IpAddr),
}

impl ConnectionLimits {
    fn new(max_connections: usize, max_tls_handshakes: usize, per_ip_limit: usize) -> Self {
        Self {
            active_connections: Arc::new(AtomicUsize::new(0)),
            tls_handshakes: Arc::new(AtomicUsize::new(0)),
            settings: Arc::new(RwLock::new(ConnectionLimitSettings {
                max_connections,
                max_tls_handshakes,
                per_ip_limit,
            })),
            per_ip_connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn update(&self, max_connections: usize, max_tls_handshakes: usize, per_ip_limit: usize) {
        let mut settings = self
            .settings
            .write()
            .expect("connection limit settings lock poisoned");
        *settings = ConnectionLimitSettings {
            max_connections,
            max_tls_handshakes,
            per_ip_limit,
        };
    }

    fn settings(&self) -> ConnectionLimitSettings {
        *self
            .settings
            .read()
            .expect("connection limit settings lock poisoned")
    }

    fn try_acquire_connection(
        &self,
        peer_ip: Option<IpAddr>,
    ) -> std::result::Result<ConnectionPermit, ConnectionLimitError> {
        let settings = self.settings();
        if !try_acquire_counter(&self.active_connections, settings.max_connections) {
            return Err(ConnectionLimitError::Total);
        }

        let ip = match peer_ip {
            Some(ip) => {
                let mut connections = self
                    .per_ip_connections
                    .lock()
                    .expect("per-IP connection counter lock poisoned");
                let count = connections.entry(ip).or_default();
                if *count >= settings.per_ip_limit {
                    self.active_connections.fetch_sub(1, Ordering::Release);
                    return Err(ConnectionLimitError::PerIp(ip));
                }
                *count += 1;
                Some(IpConnectionPermit {
                    ip,
                    connections: Arc::clone(&self.per_ip_connections),
                })
            }
            None => None,
        };

        Ok(ConnectionPermit {
            active_connections: Arc::clone(&self.active_connections),
            _ip: ip,
        })
    }

    fn try_acquire_tls_handshake(&self) -> Option<TlsHandshakePermit> {
        let settings = self.settings();
        try_acquire_counter(&self.tls_handshakes, settings.max_tls_handshakes).then(|| {
            TlsHandshakePermit {
                active_handshakes: Arc::clone(&self.tls_handshakes),
            }
        })
    }

    fn active_connection_count(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }
}

fn try_acquire_counter(counter: &AtomicUsize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(value) => current = value,
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active_connections.fetch_sub(1, Ordering::Release);
    }
}

impl Drop for TlsHandshakePermit {
    fn drop(&mut self) {
        self.active_handshakes.fetch_sub(1, Ordering::Release);
    }
}

impl Drop for IpConnectionPermit {
    fn drop(&mut self) {
        let mut connections = self
            .connections
            .lock()
            .expect("per-IP connection counter lock poisoned");
        let count = connections
            .get_mut(&self.ip)
            .expect("per-IP connection counter missing");
        *count -= 1;
        if *count == 0 {
            connections.remove(&self.ip);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ErrorCode {
    Ok = 0,
    ErrRead = 1,
    ErrWrite = 2,
    ErrResolve = 3,
    MoreData = 4,
}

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

async fn handle_connection<S>(server: Arc<Server>, stream: S, peer_addr: String) -> Result<()>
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

async fn accept_vmess_with_timeout<S>(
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

fn is_packetaddr(addr: &socks5::Address, magic: &str) -> bool {
    matches!(addr, socks5::Address::Domain(host, 0) if host.eq_ignore_ascii_case(magic))
}

async fn process_vmess<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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

async fn process_trojan<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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

async fn process_legacy_direct<S>(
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
            if request.flow != vless::Flow::Direct || request.command != vless::Command::Tcp {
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

async fn process_vless<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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
async fn process_vless_vision<S>(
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

async fn process_grpc_stream<S>(server: Arc<Server>, stream: S, peer_addr: String) -> Result<()>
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

async fn process_grpc_vmess<S>(server: Arc<Server>, stream: S, peer_addr: String) -> Result<()>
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

async fn process_grpc_trojan<S>(password: [u8; 56], mut stream: S, peer_addr: String) -> Result<()>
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

async fn process_grpc_vless<S>(server: Arc<Server>, mut stream: S, peer_addr: String) -> Result<()>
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

async fn read_trojan_request<S>(stream: &mut S) -> Result<TrojanRequest>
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

async fn read_vless_request<S>(stream: &mut S) -> Result<vless::Request>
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

// 统一的 CONNECT 处理

async fn handle_connect<S: AsyncRead + AsyncWrite + Unpin>(
    client_stream: &mut S,
    target_addr: socks5::Address,
    initial_payload: Bytes,
    peer_addr: String,
) -> Result<()> {
    log::info!(peer = %peer_addr, "Connecting to target");

    let remote_addrs = target_addr.resolve_socket_addrs().await?;
    let (mut remote_stream, _remote_addr) =
        connect_first_available(&peer_addr, &remote_addrs).await?;
    log::info!(peer = %peer_addr, "Connected to remote server");

    if !initial_payload.is_empty() {
        remote_stream.write_all(&initial_payload).await?;
    }

    match relay::copy_bidirectional_with_idle_timeout(
        client_stream,
        remote_stream,
        CONNECTION_TIMEOUT_SECS,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            log::warn!(peer = %peer_addr, "Connection timeout due to inactivity");
        }
        Err(e) => {
            if is_benign_copy_error(&e) {
                log::info!(peer = %peer_addr, error = %e, "Connection closed by peer");
            } else {
                log::warn!(peer = %peer_addr, error = %e, "Copy bidirectional error");
            }
        }
    }

    Ok(())
}

pub(crate) async fn connect_first_available(
    peer_addr: &str,
    addrs: &[SocketAddr],
) -> Result<(TcpStream, SocketAddr)> {
    if addrs.is_empty() {
        return Err(anyhow!("No addresses to connect"));
    }

    let connect_timeout = Duration::from_secs(TCP_CONNECT_TIMEOUT_SECS);
    let stagger = Duration::from_millis(HAPPY_EYEBALLS_STAGGER_MS);
    let mut attempts = tokio::task::JoinSet::new();

    for (i, &addr) in addrs.iter().enumerate() {
        let delay = stagger * i as u32;
        attempts.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let result = tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await;
            (addr, result)
        });
    }

    let mut last_error: Option<anyhow::Error> = None;
    while let Some(join_result) = attempts.join_next().await {
        match join_result {
            Ok((addr, Ok(Ok(stream)))) => {
                attempts.abort_all();
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok((addr, Ok(Err(e)))) => {
                log::debug!(
                    peer = %peer_addr,
                    remote = %addr,
                    error = %e,
                    "TCP connect failed, waiting for other addresses"
                );
                last_error = Some(e.into());
            }
            Ok((addr, Err(_))) => {
                log::debug!(
                    peer = %peer_addr,
                    remote = %addr,
                    timeout_secs = TCP_CONNECT_TIMEOUT_SECS,
                    "TCP connect timeout, waiting for other addresses"
                );
                last_error = Some(anyhow!(
                    "TCP connect timeout after {} seconds to {}",
                    TCP_CONNECT_TIMEOUT_SECS,
                    addr
                ));
            }
            Err(e) => {
                if e.is_cancelled() {
                    continue;
                }
                last_error = Some(e.into());
            }
        }
    }

    if let Some(error) = &last_error {
        log::warn!(peer = %peer_addr, error = %error, "TCP connect failed for all resolved addresses");
    }
    Err(last_error.unwrap_or_else(|| anyhow!("All connect attempts failed")))
}

fn is_benign_copy_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof
    )
}

// 连接检测与分发
pub async fn accept_connection<S>(server: Arc<Server>, stream: S, peer_addr: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match server.transport_mode {
        TransportMode::NaiveProxy => {
            let credentials = server
                .naive_credentials
                .clone()
                .ok_or_else(|| anyhow!("NaiveProxy inbound has no configured credentials"))?;
            let peer_addr_for_log = peer_addr.clone();
            log::info!(peer = %peer_addr_for_log, "NaiveProxy HTTP/2 connection established, waiting for CONNECT streams");
            let conn = naiveproxy::NaiveProxyConnection::with_limits(
                stream,
                credentials,
                server.grpc_limits,
            )
            .await?;
            let result = conn
                .run(move |connect| {
                    let peer_addr = peer_addr.clone();
                    async move {
                        log::authentication(&peer_addr, true);
                        let mut transport = connect.transport;
                        handle_connect(&mut transport, connect.target, Bytes::new(), peer_addr)
                            .await
                    }
                })
                .await;
            match &result {
                Ok(()) => {
                    log::info!(peer = %peer_addr_for_log, "NaiveProxy HTTP/2 connection closed normally")
                }
                Err(error) => {
                    log::warn!(peer = %peer_addr_for_log, %error, "NaiveProxy HTTP/2 connection closed with error")
                }
            }
            result
        }
        TransportMode::Grpc => {
            let peer_addr_for_log = peer_addr.clone();
            log::info!(peer = %peer_addr_for_log, "gRPC connection established, waiting for streams");
            let grpc_conn = grpc::GrpcH2cConnection::with_service_name_and_limits(
                stream,
                server.grpc_service_name.clone(),
                server.grpc_limits,
            )
            .await?;
            let result = grpc_conn
                .run(move |transport| {
                    let server = Arc::clone(&server);
                    let peer_addr = peer_addr.clone();
                    async move { process_grpc_stream(server, transport, peer_addr).await }
                })
                .await;

            match &result {
                Ok(()) => {
                    log::info!(peer = %peer_addr_for_log, "gRPC connection closed normally");
                }
                Err(e) => {
                    log::warn!(peer = %peer_addr_for_log, error = %e, "gRPC connection closed with error");
                }
            }
            result
        }
        TransportMode::WebSocket => {
            let ws_transport = ws::accept_connection(
                stream,
                peer_addr.clone(),
                server.ws_host.clone(),
                server.ws_path.clone(),
            )
            .await?;
            handle_connection(server, ws_transport, peer_addr).await
        }
        TransportMode::Tcp => handle_connection(server, stream, peer_addr).await,
    }
}

impl Server {
    pub async fn run(self) -> Result<()> {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        self.run_with_shutdown(shutdown_rx).await
    }

    async fn run_with_shutdown(mut self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        let listener = self
            .listener
            .take()
            .expect("server listener is present before run");
        let addr = listener.local_addr_string()?;
        let server = Arc::new(self);
        let mode = match server.transport_mode {
            TransportMode::Tcp => "TCP",
            TransportMode::WebSocket => "WebSocket",
            TransportMode::Grpc => "gRPC",
            TransportMode::NaiveProxy => "NaiveProxy",
        };
        let tls_enabled = server.tls_acceptor.is_some()
            || server.legacy_tls_config.is_some()
            || server.acme_tls.is_some()
            || server.reality_acceptor.is_some();
        let inbound = server.inbound_tag.as_deref().unwrap_or("legacy").to_owned();
        let protocol = protocol_label(server.protocol);
        let transport = transport_label(server.transport_mode);
        let security = if server.reality_acceptor.is_some() {
            "reality"
        } else if server.acme_tls.is_some() {
            "acme"
        } else if server.tls_acceptor.is_some() || server.legacy_tls_config.is_some() {
            "tls"
        } else {
            "none"
        };

        log::info!(
            inbound, protocol, transport, security,
            address = %addr,
            mode = mode,
            tls = tls_enabled,
            "Server started"
        );

        loop {
            let accepted = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        log::info!(inbound = server.inbound_tag.as_deref().unwrap_or("legacy"), "Server stopped accepting new connections");
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, peer_addr, peer_ip)) => {
                    let connection_permit = match server
                        .connection_limits
                        .try_acquire_connection(peer_ip)
                    {
                        Ok(permit) => permit,
                        Err(ConnectionLimitError::Total) => {
                            log::warn!(peer = %peer_addr, "Connection rejected: total connection limit reached");
                            continue;
                        }
                        Err(ConnectionLimitError::PerIp(ip)) => {
                            log::warn!(peer = %peer_addr, ip = %ip, "Connection rejected: per-IP connection limit reached");
                            continue;
                        }
                    };

                    log::info!(peer = %peer_addr, inbound, protocol, transport, security, event = "new", "Connection");
                    let server_clone = Arc::clone(&server);
                    let inbound_for_log = inbound.clone();

                    tokio::spawn(async move {
                        let _connection_permit = connection_permit;
                        let result = if let Some(ref reality_acceptor) =
                            server_clone.reality_acceptor
                        {
                            let handshake_result = {
                                let _handshake_permit = match server_clone
                                    .connection_limits
                                    .try_acquire_tls_handshake()
                                {
                                    Some(permit) => permit,
                                    None => {
                                        log::warn!(peer = %peer_addr, "Connection rejected: TLS handshake limit reached");
                                        return;
                                    }
                                };
                                tokio::time::timeout(
                                    tokio::time::Duration::from_secs(30),
                                    reality_acceptor.accept(
                                        match stream {
                                            ConnectionStream::Tcp(stream) => stream,
                                            #[cfg(unix)]
                                            ConnectionStream::Unix(_) => return,
                                        },
                                        server_clone.enable_vision,
                                    ),
                                )
                                .await
                            };
                            match handshake_result {
                                Ok(Ok(reality::Accepted::Reality(stream))) => {
                                    log::info!(peer = %peer_addr, "REALITY handshake successful");
                                    if server_clone.enable_vision {
                                        process_vless_vision(
                                            server_clone,
                                            stream,
                                            peer_addr.clone(),
                                            true,
                                        )
                                        .await
                                    } else {
                                        accept_connection(server_clone, stream, peer_addr.clone())
                                            .await
                                    }
                                }
                                Ok(Ok(reality::Accepted::Fallback(mut client, mut target))) => {
                                    log::debug!(peer = %peer_addr, "REALITY client was forwarded to cover destination");
                                    tokio::io::copy_bidirectional(&mut client, &mut target)
                                        .await
                                        .map(|_| ())
                                        .map_err(Into::into)
                                }
                                Ok(Err(e)) => Err(e),
                                Err(_) => {
                                    Err(anyhow!("REALITY handshake timeout after 30 seconds"))
                                }
                            }
                        } else if server_clone.enable_direct {
                            if let Some(ref acme_tls) = server_clone.acme_tls {
                                let handshake = {
                                    let _permit = match server_clone
                                        .connection_limits
                                        .try_acquire_tls_handshake()
                                    {
                                        Some(permit) => permit,
                                        None => {
                                            log::warn!(peer = %peer_addr, "Connection rejected: TLS handshake limit reached");
                                            return;
                                        }
                                    };
                                    tokio::time::timeout(Duration::from_secs(30), async {
                                        match acme_tls.accept_legacy(stream).await? {
                                            Some((io, config)) => Ok(Some(
                                                legacy_direct::LegacyDirectTlsStream::accept(
                                                    io, config,
                                                )
                                                .await?,
                                            )),
                                            None => Ok(None),
                                        }
                                    })
                                    .await
                                };
                                match handshake {
                                    Ok(Ok(Some(stream))) => {
                                        process_legacy_direct(
                                            server_clone,
                                            stream,
                                            peer_addr.clone(),
                                        )
                                        .await
                                    }
                                    Ok(Ok(None)) => Ok(()),
                                    Ok(Err(error)) => Err(error),
                                    Err(_) => Err(anyhow!("legacy ACME TLS handshake timed out")),
                                }
                            } else {
                                let config = server_clone
                                    .legacy_tls_config
                                    .as_ref()
                                    .expect("legacy TLS config validated")
                                    .clone();
                                let handshake = {
                                    let _permit = match server_clone
                                        .connection_limits
                                        .try_acquire_tls_handshake()
                                    {
                                        Some(permit) => permit,
                                        None => {
                                            log::warn!(peer = %peer_addr, "Connection rejected: TLS handshake limit reached");
                                            return;
                                        }
                                    };
                                    tokio::time::timeout(
                                        Duration::from_secs(30),
                                        legacy_direct::LegacyDirectTlsStream::accept(
                                            stream, config,
                                        ),
                                    )
                                    .await
                                };
                                match handshake {
                                    Ok(Ok(stream)) => {
                                        process_legacy_direct(
                                            server_clone,
                                            stream,
                                            peer_addr.clone(),
                                        )
                                        .await
                                    }
                                    Ok(Err(error)) => Err(error.into()),
                                    Err(_) => Err(anyhow!("legacy TLS handshake timed out")),
                                }
                            }
                        } else if let Some(ref tls_acceptor) = server_clone.tls_acceptor {
                            const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
                            let handshake_result = {
                                let _handshake_permit = match server_clone
                                    .connection_limits
                                    .try_acquire_tls_handshake()
                                {
                                    Some(permit) => permit,
                                    None => {
                                        log::warn!(peer = %peer_addr, "Connection rejected: TLS handshake limit reached");
                                        return;
                                    }
                                };
                                tokio::time::timeout(
                                    tokio::time::Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
                                    tls_acceptor.accept(record_io::RecordIo::with_record_limit(
                                        stream,
                                        server_clone.enable_vision,
                                    )),
                                )
                                .await
                            };

                            match handshake_result {
                                Ok(Ok(tls_stream)) => {
                                    log::info!(peer = %peer_addr, "TLS handshake successful");
                                    if server_clone.enable_vision {
                                        let tls13 = tls_stream.get_ref().1.protocol_version()
                                            == Some(rustls::ProtocolVersion::TLSv1_3);
                                        process_vless_vision(
                                            server_clone,
                                            vision_tls::VisionTlsStream::new(tls_stream),
                                            peer_addr.clone(),
                                            tls13,
                                        )
                                        .await
                                    } else {
                                        accept_connection(
                                            server_clone,
                                            tls_stream,
                                            peer_addr.clone(),
                                        )
                                        .await
                                    }
                                }
                                Ok(Err(e)) => {
                                    log::error!(peer = %peer_addr, error = %e, "TLS handshake failed");
                                    Err(anyhow!("TLS handshake failed: {}", e))
                                }
                                Err(_) => {
                                    log::warn!(peer = %peer_addr, timeout_secs = TLS_HANDSHAKE_TIMEOUT_SECS, "TLS handshake timeout");
                                    Err(anyhow!(
                                        "TLS handshake timeout after {} seconds",
                                        TLS_HANDSHAKE_TIMEOUT_SECS
                                    ))
                                }
                            }
                        } else if let Some(ref acme_tls) = server_clone.acme_tls {
                            let handshake_result = {
                                let _handshake_permit = match server_clone
                                    .connection_limits
                                    .try_acquire_tls_handshake()
                                {
                                    Some(permit) => permit,
                                    None => {
                                        log::warn!(peer = %peer_addr, "Connection rejected: TLS handshake limit reached");
                                        return;
                                    }
                                };
                                acme_tls
                                    .accept(record_io::RecordIo::with_record_limit(
                                        stream,
                                        server_clone.enable_vision,
                                    ))
                                    .await
                            };

                            match handshake_result {
                                Ok(Some(tls_stream)) => {
                                    log::info!(peer = %peer_addr, "ACME TLS handshake successful");
                                    if server_clone.enable_vision {
                                        let tls13 = tls_stream.get_ref().1.protocol_version()
                                            == Some(rustls::ProtocolVersion::TLSv1_3);
                                        process_vless_vision(
                                            server_clone,
                                            vision_tls::VisionTlsStream::new(tls_stream),
                                            peer_addr.clone(),
                                            tls13,
                                        )
                                        .await
                                    } else {
                                        accept_connection(
                                            server_clone,
                                            tls_stream,
                                            peer_addr.clone(),
                                        )
                                        .await
                                    }
                                }
                                Ok(None) => {
                                    log::info!(peer = %peer_addr, "ACME TLS-ALPN-01 validation completed");
                                    Ok(())
                                }
                                Err(e) => {
                                    log::error!(peer = %peer_addr, error = %e, "ACME TLS handshake failed");
                                    Err(anyhow!("ACME TLS handshake failed: {e}"))
                                }
                            }
                        } else {
                            accept_connection(server_clone, stream, peer_addr.clone()).await
                        };

                        if let Err(e) = result {
                            log::error!(peer = %peer_addr, inbound = %inbound_for_log, protocol, transport, security, reason = %e, "Connection closed with error");
                        } else {
                            log::info!(peer = %peer_addr, inbound = %inbound_for_log, protocol, transport, security, event = "closed", reason = "completed", "Connection");
                        }
                    });
                }
                Err(e) => {
                    log::error!(error = %e, "Failed to accept connection");
                    break;
                }
            }
        }

        // `listener` is local rather than retained by connection tasks, so it
        // is dropped immediately after shutdown and the port is released.
        Ok(())
    }
}

pub async fn build_server(config: config::ServerConfig) -> Result<Server> {
    let acme_manager = if config.use_acme {
        let settings = config
            .acme_settings()?
            .ok_or_else(|| anyhow!("ACME inbound requires [server.acme]"))?;
        Some(acme::AcmeManager::new(&settings)?)
    } else {
        None
    };
    build_server_with_acme(config, acme_manager).await
}

async fn build_server_with_acme(
    config: config::ServerConfig,
    acme_manager: Option<acme::AcmeManager>,
) -> Result<Server> {
    let reality = config.reality_settings()?;
    if reality.is_some() && config.unix_path.is_some() {
        return Err(anyhow!("REALITY requires a TCP listener"));
    }
    if config.use_acme && config.unix_path.is_some() {
        return Err(anyhow!("ACME requires a TCP listener"));
    }
    if config.use_acme && acme_manager.is_none() {
        return Err(anyhow!("ACME inbound requires an ACME TLS resolver"));
    }
    let listener = if let Some(ref path) = config.unix_path {
        #[cfg(unix)]
        {
            if std::fs::metadata(path).is_ok() {
                log::info!("Removing existing Unix Domain Socket file at {}", path);
                let _ = std::fs::remove_file(path);
            }
            let unix_listener = tokio::net::UnixListener::bind(path)?;
            Listener::Unix(unix_listener)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(anyhow!(
                "Unix Domain Sockets are not supported on this platform"
            ));
        }
    } else if let Some(ref listen_addr) = config.listen_addr {
        Listener::Tcp(bind_inbound_tcp_listener(listen_addr.parse().map_err(
            |_| anyhow!("invalid inbound listen address {listen_addr:?}"),
        )?)?)
    } else {
        let addr: String = format!("{}:{}", config.host, config.port);
        let tcp_listener = TcpListener::bind(addr).await?;
        Listener::Tcp(tcp_listener)
    };

    let protocol = config.protocol;
    let (password, vless_user_id, vmess_user_id) = match protocol {
        config::InboundProtocol::Trojan => (utils::password_to_hex(&config.password), None, None),
        config::InboundProtocol::Vless => {
            ([0_u8; 56], Some(vless::parse_uuid(&config.password)?), None)
        }
        config::InboundProtocol::Vmess => {
            ([0_u8; 56], None, Some(vless::parse_uuid(&config.password)?))
        }
        config::InboundProtocol::Shadowsocks => ([0_u8; 56], None, None),
        config::InboundProtocol::Naiveproxy => ([0_u8; 56], None, None),
    };
    let shadowsocks_cipher = if protocol == config::InboundProtocol::Shadowsocks {
        Some(shadowsocks::Cipher::new(
            config
                .shadowsocks_method
                .as_deref()
                .ok_or_else(|| anyhow!("Shadowsocks requires shadowsocks_method"))?,
            &config.password,
        )?)
    } else {
        None
    };
    let naive_credentials = if protocol == config::InboundProtocol::Naiveproxy {
        Some(naiveproxy::Credentials {
            username: config
                .naive_username
                .clone()
                .ok_or_else(|| anyhow!("NaiveProxy requires naive_username"))?,
            password: config.password.clone(),
        })
    } else {
        None
    };
    let vmess_legacy_authenticator =
        vmess_user_id
            .filter(|_| config.vmess_alter_id > 0)
            .map(|user_id| {
                Arc::new(vmess::LegacyAuthenticator::new(
                    user_id,
                    config.vmess_alter_id,
                ))
            });
    let grpc_limits = config.grpc_limits()?;
    config.validate_connection_limits()?;
    let connection_limits = ConnectionLimits::new(
        config.max_connections,
        config.max_tls_handshakes,
        config.max_connections_per_ip,
    );
    let enable_ws = config.enable_ws;
    let enable_grpc = config.enable_grpc;
    let enable_naiveproxy = config.enable_naiveproxy;
    let transport_mode = if enable_naiveproxy {
        TransportMode::NaiveProxy
    } else if enable_grpc {
        TransportMode::Grpc
    } else if enable_ws {
        TransportMode::WebSocket
    } else {
        TransportMode::Tcp
    };

    let acme_tls = if config.use_acme {
        Some(
            acme_manager
                .as_ref()
                .expect("ACME manager validated above")
                .tls_for_transport(transport_mode),
        )
    } else {
        None
    };

    let legacy_tls_config = if config.enable_direct && !config.use_acme {
        Some(tls::load_legacy_tls_config(
            config
                .cert
                .as_deref()
                .ok_or_else(|| anyhow!("legacy Direct requires a certificate"))?,
            config
                .key
                .as_deref()
                .ok_or_else(|| anyhow!("legacy Direct requires a private key"))?,
            &config.cert_chain,
        )?)
    } else {
        None
    };
    let tls_acceptor = if reality.is_some() || config.use_acme || config.enable_direct {
        None
    } else {
        tls::get_tls_acceptor(config.cert, config.key, config.cert_chain, transport_mode)?
    };
    let reality_acceptor = reality.map(reality::RealityAcceptor::new).transpose()?;

    Ok(Server {
        listener: Some(listener),
        password,
        protocol,
        enable_vision: config.enable_vision,
        enable_direct: config.enable_direct,
        vless_user_id,
        vmess_user_id,
        vmess_legacy_authenticator,
        shadowsocks_cipher,
        naive_credentials,
        transport_mode,
        ws_host: config.ws_host,
        ws_path: config.ws_path,
        grpc_service_name: config.grpc_service_name,
        grpc_limits,
        connection_limits,
        tls_acceptor,
        legacy_tls_config,
        acme_tls,
        reality_acceptor,
        inbound_tag: config.inbound_tag,
    })
}

/// Build one runtime server per configured inbound. Connection limits are
/// shared so adding listeners cannot bypass the process-wide safety limits.
pub async fn build_servers(config: config::ServerConfig) -> Result<Vec<Server>> {
    Ok(build_servers_with_runtime(config, None, None).await?.0)
}

/// Builds a server generation, optionally reusing the ACME manager from the
/// preceding generation. Reuse keeps a successful ACME resolver alive across
/// listener reloads instead of starting duplicate renewal tasks.
async fn build_servers_with_runtime(
    config: config::ServerConfig,
    existing_acme_manager: Option<acme::AcmeManager>,
    existing_connection_limits: Option<ConnectionLimits>,
) -> Result<(Vec<Server>, Option<acme::AcmeManager>, ConnectionLimits)> {
    let inbound_configs = config.expand_inbounds()?;
    let shared_acme_manager = if inbound_configs.iter().any(|inbound| inbound.use_acme) {
        match existing_acme_manager {
            Some(manager) => Some(manager),
            None => {
                let settings = config
                    .acme_settings()?
                    .ok_or_else(|| anyhow!("ACME inbound requires [server.acme]"))?;
                Some(acme::AcmeManager::new(&settings)?)
            }
        }
    } else {
        existing_acme_manager
    };
    let shared_limits = existing_connection_limits.unwrap_or_else(|| {
        ConnectionLimits::new(
            config.max_connections,
            config.max_tls_handshakes,
            config.max_connections_per_ip,
        )
    });
    let mut servers = Vec::with_capacity(inbound_configs.len());
    for inbound_config in inbound_configs {
        let acme_manager = inbound_config
            .use_acme
            .then(|| shared_acme_manager.clone())
            .flatten();
        let mut server = build_server_with_acme(inbound_config, acme_manager).await?;
        server.connection_limits = shared_limits.clone();
        servers.push(server);
    }
    Ok((servers, shared_acme_manager, shared_limits))
}

fn transport_mode_for_config(config: &config::ServerConfig) -> TransportMode {
    if config.enable_naiveproxy {
        TransportMode::NaiveProxy
    } else if config.enable_grpc {
        TransportMode::Grpc
    } else if config.enable_ws {
        TransportMode::WebSocket
    } else {
        TransportMode::Tcp
    }
}

/// Validate every runtime inbound without binding sockets or initializing ACME.
fn validate_config_for_startup(config: &config::ServerConfig) -> Result<usize> {
    config.validate_connection_limits()?;
    let inbounds = config.expand_inbounds()?;
    for inbound in &inbounds {
        if let Some(reality) = inbound.reality_settings()? {
            reality::RealityAcceptor::new(reality)?;
        } else if !inbound.use_acme {
            tls::get_tls_acceptor(
                inbound.cert.clone(),
                inbound.key.clone(),
                inbound.cert_chain.clone(),
                transport_mode_for_config(inbound),
            )?;
        }
    }
    Ok(inbounds.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessSignal {
    Shutdown,
    Reload,
}

async fn wait_for_process_signal() -> Result<ProcessSignal> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                Ok(ProcessSignal::Shutdown)
            }
            _ = terminate.recv() => Ok(ProcessSignal::Shutdown),
            _ = hangup.recv() => Ok(ProcessSignal::Reload),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(ProcessSignal::Shutdown)
    }
}

async fn run_servers(mut config: config::ServerConfig) -> Result<()> {
    let config_path = config
        .config_file
        .clone()
        .ok_or_else(|| anyhow!("configuration reload requires a configuration file"))?;
    let mut acme_settings = None;
    let (mut servers, mut acme_manager, connection_limits) =
        build_servers_with_runtime(config.clone(), None, None).await?;
    if acme_manager.is_some() {
        acme_settings = config.acme_settings()?;
    }

    loop {
        let limits = servers
            .first()
            .map(|server| server.connection_limits.clone());
        let shutdown_timeout = Duration::from_secs(config.shutdown_timeout_secs);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_tasks = futures::future::try_join_all(
            servers
                .into_iter()
                .map(|server| server.run_with_shutdown(shutdown_rx.clone())),
        );
        tokio::pin!(server_tasks);

        let reload_config = loop {
            let signal = tokio::select! {
                result = &mut server_tasks => return result.map(|_| ()),
                signal = wait_for_process_signal() => signal?,
            };

            match signal {
                ProcessSignal::Shutdown => break None,
                ProcessSignal::Reload => match config::ServerConfig::load_from_file(&config_path)
                    .and_then(|candidate| {
                        validate_config_for_startup(&candidate)?;
                        candidate.outbound_policy.build()?;
                        Ok(candidate)
                    }) {
                    Ok(candidate) => {
                        if acme_manager.is_some() {
                            let candidate_acme = candidate.acme_settings()?;
                            if candidate_acme.as_ref() != acme_settings.as_ref() {
                                log::error!("Configuration reload rejected: changing [server.acme] requires a process restart");
                                continue;
                            }
                        }
                        break Some(candidate);
                    }
                    Err(error) => {
                        log::error!(error = %error, "Configuration reload rejected; keeping the current configuration");
                    }
                },
            }
        };

        let Some(candidate) = reload_config else {
            log::info!(
                timeout_secs = shutdown_timeout.as_secs(),
                "Shutdown signal received; waiting for active connections"
            );
            let _ = shutdown_tx.send(true);
            server_tasks.await?;
            if let Some(limits) = limits {
                let deadline = tokio::time::Instant::now() + shutdown_timeout;
                loop {
                    let active = limits.active_connection_count();
                    if active == 0 {
                        log::info!("All active connections closed");
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        log::warn!(
                            active_connections = active,
                            "Shutdown timeout reached; closing remaining connections"
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            return Ok(());
        };

        log::info!("Configuration reload accepted; replacing inbound listeners");
        let _ = shutdown_tx.send(true);
        server_tasks.await?;

        let candidate_policy = candidate.outbound_policy.build()?;
        match build_servers_with_runtime(
            candidate.clone(),
            acme_manager.clone(),
            Some(connection_limits.clone()),
        )
        .await
        {
            Ok((new_servers, new_acme_manager, _)) => {
                outbound::replace(candidate_policy)?;
                connection_limits.update(
                    candidate.max_connections,
                    candidate.max_tls_handshakes,
                    candidate.max_connections_per_ip,
                );
                if new_acme_manager.is_some() && acme_settings.is_none() {
                    acme_settings = candidate.acme_settings()?;
                }
                acme_manager = new_acme_manager;
                config = candidate;
                servers = new_servers;
                log::info!("Configuration reload completed");
            }
            Err(error) => {
                log::error!(error = %error, "Configuration reload failed after listeners stopped; restoring the previous configuration");
                let (restored_servers, restored_manager, _) = build_servers_with_runtime(
                    config.clone(),
                    acme_manager.clone(),
                    Some(connection_limits.clone()),
                )
                .await?;
                servers = restored_servers;
                acme_manager = restored_manager;
            }
        }
    }
}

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

    run_servers(config).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use h2::client;
    use http::Request;
    use std::net::{IpAddr, Ipv4Addr};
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

    #[test]
    fn peer_disconnect_errors_are_not_reported_as_relay_failures() {
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            assert!(is_benign_copy_error(&std::io::Error::from(kind)));
        }

        assert!(!is_benign_copy_error(&std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "gRPC stream flow-control capacity timed out",
        )));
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

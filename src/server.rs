use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::watch,
};
use tokio_rustls::TlsAcceptor;

use crate::connection::handle_connect;
use crate::connection_limits::{ConnectionLimitError, ConnectionLimits};
use crate::handlers::vless::process_vless_vision;
use crate::handlers::{handle_connection, process_grpc_stream, process_legacy_direct};
use crate::listener::{bind_inbound_tcp_listener, ConnectionStream, Listener};
use crate::logger::log;
use crate::{
    acme, config, grpc, legacy_direct, naiveproxy, reality, record_io, shadowsocks, tls, utils,
    vision_tls, vless, vmess, ws,
};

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
    pub(crate) connection_limits: ConnectionLimits,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub legacy_tls_config: Option<Arc<rustls_reality::ServerConfig>>,
    pub acme_tls: Option<acme::AcmeTls>,
    pub reality_acceptor: Option<reality::RealityAcceptor>,
    pub inbound_tag: Option<String>,
}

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
    #[cfg(test)]
    pub async fn run(self) -> Result<()> {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        self.run_with_shutdown(shutdown_rx).await
    }

    pub(crate) async fn run_with_shutdown(
        mut self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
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

#[cfg(test)]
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
#[cfg(test)]
pub async fn build_servers(config: config::ServerConfig) -> Result<Vec<Server>> {
    Ok(build_servers_with_runtime(config, None, None).await?.0)
}

/// Builds a server generation, optionally reusing the ACME manager from the
/// preceding generation. Reuse keeps a successful ACME resolver alive across
/// listener reloads instead of starting duplicate renewal tasks.
pub(crate) async fn build_servers_with_runtime(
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
pub(crate) fn validate_config_for_startup(config: &config::ServerConfig) -> Result<usize> {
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

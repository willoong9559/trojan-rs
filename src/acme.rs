mod cloudflare;
mod dns;

use anyhow::{Context, Result};
use futures::StreamExt;
use std::sync::Arc;
use std::time::Duration;
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;
use tokio_rustls_acme::{caches::DirCache, AcmeAcceptor, AcmeConfig};

use crate::config::AcmeSettings;
use crate::logger::log;
use crate::server::TransportMode;

const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
// Capture a complete ClientHello and any read-ahead without permitting an
// unauthenticated peer to grow an unbounded buffer.
const MAX_RECORDED_CLIENT_HELLO: usize = 128 * 1024;

/// A process-wide ACME account and certificate resolver shared by opted-in
/// inbounds. Each inbound obtains its own ALPN-specific TLS configuration.
#[derive(Clone)]
pub struct AcmeManager {
    acceptor: Option<AcmeAcceptor>,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
}

impl AcmeManager {
    pub fn new(settings: &AcmeSettings) -> Result<Self> {
        prepare_cache_dir(&settings.cache_dir)?;

        if let Some(cf) = &settings.cloudflare {
            return Ok(Self {
                acceptor: None,
                resolver: dns::start(settings, cf)?,
            });
        }

        let mut state = AcmeConfig::new([settings.domain.as_str()])
            .contact_push(format!("mailto:{}", settings.email))
            .cache(DirCache::new(std::path::PathBuf::from(&settings.cache_dir)))
            .directory_lets_encrypt(!settings.staging)
            .state();
        let acceptor = state.acceptor();
        let resolver = state.resolver();

        tokio::spawn(async move {
            while let Some(event) = state.next().await {
                match event {
                    Ok(event) => log::info!(event = ?event, "ACME certificate event"),
                    Err(error) => log::error!(error = ?error, "ACME certificate event failed"),
                }
            }
        });

        Ok(Self {
            acceptor: Some(acceptor),
            resolver,
        })
    }

    pub fn tls_for_transport(&self, transport_mode: TransportMode) -> AcmeTls {
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.resolver.clone());
        tls_config.alpn_protocols = match transport_mode {
            TransportMode::Grpc | TransportMode::Tcp => {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
            TransportMode::NaiveProxy => vec![b"h2".to_vec()],
            TransportMode::WebSocket => vec![b"http/1.1".to_vec()],
        };
        AcmeTls {
            acceptor: self.acceptor.clone(),
            tls_config: Arc::new(tls_config),
            resolver: self.resolver.clone(),
        }
    }
}

/// TLS handling for one ACME-enabled inbound.
#[derive(Clone)]
pub struct AcmeTls {
    acceptor: Option<AcmeAcceptor>,
    tls_config: Arc<rustls::ServerConfig>,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
}

impl AcmeTls {
    async fn client_hello<S>(
        &self,
        stream: S,
    ) -> io::Result<Option<tokio_rustls::StartHandshake<S>>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match &self.acceptor {
            Some(acceptor) => acceptor.accept(stream).await,
            None => tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream)
                .await
                .map(Some),
        }
    }

    /// Preserve ACME TLS-ALPN-01 handling while replaying ordinary
    /// ClientHello bytes into the separate legacy rustls implementation.
    pub async fn accept_legacy<S>(
        &self,
        stream: S,
    ) -> Result<Option<(ReplayIo<S>, Arc<rustls_reality::ServerConfig>)>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let start = tokio::time::timeout(
            Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
            self.client_hello(RecordingIo::new(stream)),
        )
        .await
        .context("TLS ClientHello timeout")??;
        let Some(start) = start else { return Ok(None) };
        let cert = self
            .resolver
            .resolve(start.client_hello())
            .context("ACME certificate is not available")?;
        let config = legacy_server_config(cert, self.tls_config.alpn_protocols.clone())?;
        Ok(Some((start.io.into_replay(), Arc::new(config))))
    }

    /// `None` means this connection was consumed by TLS-ALPN-01 validation.
    pub async fn accept<S>(&self, stream: S) -> Result<Option<TlsStream<S>>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let start_handshake = tokio::time::timeout(
            Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
            self.client_hello(stream),
        )
        .await
        .context("TLS ClientHello timeout")??;

        let Some(start_handshake) = start_handshake else {
            return Ok(None);
        };

        let stream = tokio::time::timeout(
            Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
            start_handshake.into_stream(Arc::clone(&self.tls_config)),
        )
        .await
        .context("TLS handshake timeout")??;
        Ok(Some(stream))
    }
}

#[derive(Debug)]
struct LegacySigningKey(Arc<dyn rustls::sign::SigningKey>);

impl rustls_reality::sign::SigningKey for LegacySigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls_reality::SignatureScheme],
    ) -> Option<Box<dyn rustls_reality::sign::Signer>> {
        let schemes: Vec<_> = offered
            .iter()
            .map(|scheme| rustls::SignatureScheme::from(u16::from(*scheme)))
            .collect();
        self.0
            .choose_scheme(&schemes)
            .map(|signer| Box::new(LegacySigner(signer)) as Box<dyn rustls_reality::sign::Signer>)
    }
    fn public_key(&self) -> Option<rustls_reality::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
    fn algorithm(&self) -> rustls_reality::SignatureAlgorithm {
        rustls_reality::SignatureAlgorithm::from(u8::from(self.0.algorithm()))
    }
}

#[derive(Debug)]
struct LegacySigner(Box<dyn rustls::sign::Signer>);

impl rustls_reality::sign::Signer for LegacySigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls_reality::Error> {
        self.0
            .sign(message)
            .map_err(|error| rustls_reality::Error::General(error.to_string()))
    }
    fn scheme(&self) -> rustls_reality::SignatureScheme {
        rustls_reality::SignatureScheme::from(u16::from(self.0.scheme()))
    }
}

fn legacy_server_config(
    source: Arc<rustls::sign::CertifiedKey>,
    alpn: Vec<Vec<u8>>,
) -> Result<rustls_reality::ServerConfig> {
    let key = Arc::new(LegacySigningKey(source.key.clone()));
    let mut cert = rustls_reality::sign::CertifiedKey::new(source.cert.clone(), key);
    cert.ocsp = source.ocsp.clone();
    let resolver = rustls_reality::sign::SingleCertAndKey::from(cert);
    let provider = rustls_reality::crypto::aws_lc_rs::default_provider();
    let mut config = rustls_reality::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = alpn;
    Ok(config)
}

struct RecordingIo<S> {
    inner: S,
    recorded: Vec<u8>,
}

impl<S> RecordingIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            recorded: Vec::new(),
        }
    }
    fn into_replay(self) -> ReplayIo<S> {
        ReplayIo {
            inner: self.inner,
            recorded: self.recorded.into(),
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let bytes = &buf.filled()[start..];
                if bytes.len() > MAX_RECORDED_CLIENT_HELLO.saturating_sub(self.recorded.len()) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ACME ClientHello exceeds recording limit",
                    )));
                }
                self.recorded.extend_from_slice(bytes);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct ReplayIo<S> {
    inner: S,
    recorded: bytes::Bytes,
    offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for ReplayIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.recorded.len() {
            let n = buf.remaining().min(self.recorded.len() - self.offset);
            buf.put_slice(&self.recorded[self.offset..self.offset + n]);
            self.offset += n;
            if self.offset == self.recorded.len() {
                self.recorded = bytes::Bytes::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReplayIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn prepare_cache_dir(path: &str) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod legacy_acme_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct RotatingResolver(Mutex<Arc<rustls::sign::CertifiedKey>>);

    impl rustls::server::ResolvesServerCert for RotatingResolver {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.lock().unwrap().clone())
        }
    }

    #[derive(Debug)]
    struct CountingResolver(Arc<rustls::sign::CertifiedKey>, AtomicUsize);

    impl rustls::server::ResolvesServerCert for CountingResolver {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            self.1.fetch_add(1, Ordering::Relaxed);
            Some(self.0.clone())
        }
    }

    #[tokio::test]
    async fn legacy_acme_challenge_does_not_use_regular_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (cert, cert_der) = make_certificate();
        let resolver = Arc::new(CountingResolver(cert, AtomicUsize::new(0)));
        // There is deliberately no active challenge certificate. A challenge
        // must go to the ACME resolver and fail, not use the normal resolver.
        let state = AcmeConfig::new(["localhost"]).state();
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acme = AcmeTls {
            acceptor: Some(state.acceptor()),
            tls_config: Arc::new(config),
            resolver: resolver.clone(),
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let (client_io, server_io) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move { acme.accept_legacy(server_io).await });
        let client = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect("localhost".try_into().unwrap(), client_io);
        let (server_result, client_result) = tokio::join!(server, client);
        assert!(
            server_result.unwrap().is_err(),
            "missing challenge cert must fail"
        );
        assert!(client_result.is_err());
        assert_eq!(
            resolver.1.load(Ordering::Relaxed),
            0,
            "challenge reached normal resolver"
        );
    }

    fn make_certificate() -> (
        Arc<rustls::sign::CertifiedKey>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            &provider,
        )
        .unwrap();
        (Arc::new(certified), cert.der().clone())
    }

    async fn drive_fork_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        mut io: S,
        config: Arc<rustls_reality::ServerConfig>,
    ) {
        let mut conn = rustls_reality::ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            while conn.wants_write() {
                let mut output = Vec::new();
                conn.write_tls(&mut output).unwrap();
                io.write_all(&output).await.unwrap();
            }
            if conn.wants_read() {
                let mut input = [0; 16384];
                let n = io.read(&mut input).await.unwrap();
                assert!(n > 0);
                conn.read_tls(&mut std::io::Cursor::new(&input[..n]))
                    .unwrap();
                conn.process_new_packets().unwrap();
            }
        }
        while conn.wants_write() {
            let mut output = Vec::new();
            conn.write_tls(&mut output).unwrap();
            io.write_all(&output).await.unwrap();
        }
    }

    #[tokio::test]
    async fn legacy_accept_uses_current_resolver_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (first, first_der) = make_certificate();
        let (second, second_der) = make_certificate();
        let resolver = Arc::new(RotatingResolver(Mutex::new(first)));
        let state = AcmeConfig::new(["localhost"]).state();
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acme = AcmeTls {
            acceptor: Some(state.acceptor()),
            tls_config: Arc::new(cfg),
            resolver: resolver.clone(),
        };
        for (next, cert) in [(None, first_der), (Some(second), second_der)] {
            if let Some(next) = next {
                *resolver.0.lock().unwrap() = next;
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let (client_io, server_io) = tokio::io::duplex(65536);
            let server_acme = acme.clone();
            let server = tokio::spawn(async move {
                let (io, config) = server_acme.accept_legacy(server_io).await.unwrap().unwrap();
                drive_fork_handshake(io, config).await;
            });
            let client = tokio_rustls::TlsConnector::from(Arc::new(client_config))
                .connect("localhost".try_into().unwrap(), client_io);
            let _client = tokio::time::timeout(Duration::from_secs(3), client)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn recording_replays_exact_prefix_before_unread_input() {
        let (io, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"hello123").await.unwrap();
        let mut recorder = RecordingIo::new(io);
        let mut first = [0; 5];
        recorder.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello");
        let mut replay = recorder.into_replay();
        let mut all = [0; 8];
        replay.read_exact(&mut all).await.unwrap();
        assert_eq!(&all, b"hello123");
        replay.write_all(b"ok").await.unwrap();
        let mut response = [0; 2];
        peer.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");
    }

    #[tokio::test]
    async fn translated_certificates_handshake_across_rustls_instances() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let _ = rustls_reality::crypto::aws_lc_rs::default_provider().install_default();
        // Two separate certificates model a renewed certificate being selected
        // for a later connection rather than pinning the first one.
        for _ in 0..2 {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let certified = rustls::sign::CertifiedKey::from_der(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                &provider,
            )
            .unwrap();
            let legacy = legacy_server_config(Arc::new(certified), vec![b"h2".to_vec()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let mut client_config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client_config.alpn_protocols = vec![b"h2".to_vec()];
            let (client_io, mut server_io) = tokio::io::duplex(65536);
            let server = tokio::spawn(async move {
                let mut conn = rustls_reality::ServerConnection::new(Arc::new(legacy)).unwrap();
                while conn.is_handshaking() {
                    while conn.wants_write() {
                        let mut output = Vec::new();
                        conn.write_tls(&mut output).unwrap();
                        server_io.write_all(&output).await.unwrap();
                    }
                    if conn.wants_read() {
                        let mut input = [0; 16384];
                        let n = server_io.read(&mut input).await.unwrap();
                        assert!(n > 0);
                        conn.read_tls(&mut io::Cursor::new(&input[..n])).unwrap();
                        conn.process_new_packets().unwrap();
                    }
                }
                while conn.wants_write() {
                    let mut output = Vec::new();
                    conn.write_tls(&mut output).unwrap();
                    server_io.write_all(&output).await.unwrap();
                }
            });
            let client = tokio_rustls::TlsConnector::from(Arc::new(client_config))
                .connect("localhost".try_into().unwrap(), client_io);
            let _client = tokio::time::timeout(Duration::from_secs(3), client)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn parsed_client_hello_can_be_replayed_into_fork() {
        use rustls::server::ResolvesServerCert;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let _ = rustls_reality::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let cert_key = rustls::sign::CertifiedKey::from_der(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            &provider,
        )
        .unwrap();
        let resolver = rustls::sign::SingleCertAndKey::from(cert_key);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let start = tokio_rustls::LazyConfigAcceptor::new(
                rustls::server::Acceptor::default(),
                RecordingIo::new(server_io),
            )
            .await
            .unwrap();
            let cert = resolver.resolve(start.client_hello()).unwrap();
            let config = legacy_server_config(cert, Vec::new()).unwrap();
            let mut replay = start.io.into_replay();
            let mut conn = rustls_reality::ServerConnection::new(Arc::new(config)).unwrap();
            while conn.is_handshaking() {
                while conn.wants_write() {
                    let mut output = Vec::new();
                    conn.write_tls(&mut output).unwrap();
                    replay.write_all(&output).await.unwrap();
                }
                if conn.wants_read() {
                    let mut input = [0; 16384];
                    let n = replay.read(&mut input).await.unwrap();
                    assert!(n > 0);
                    conn.read_tls(&mut io::Cursor::new(&input[..n])).unwrap();
                    conn.process_new_packets().unwrap();
                }
            }
            while conn.wants_write() {
                let mut output = Vec::new();
                conn.write_tls(&mut output).unwrap();
                replay.write_all(&output).await.unwrap();
            }
        });
        let client = tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect("localhost".try_into().unwrap(), client_io);
        let _client = tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}

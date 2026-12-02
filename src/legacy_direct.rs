//! Legacy XTLS Direct stream. This adapter is activated only after the proxy
//! request has been authenticated and selected the legacy direct flow.
use crate::record_io::RecordIo;
use rustls_reality::{
    legacy_xtls::{LegacyRead, LegacyWrite, WriteAction},
    ServerConfig, ServerConnection,
};
use std::{
    io::{self, BufRead, Read, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct LegacyDirectTlsStream<S> {
    io: RecordIo<S>,
    session: ServerConnection,
    need_flush: bool,
    active: bool,
    read_state: LegacyRead,
    write_state: LegacyWrite,
    read_chunk_remaining: usize,
    read_switch_pending: bool,
    direct_read: bool,
    direct_write: bool,
    write_switch_pending: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> LegacyDirectTlsStream<S> {
    pub async fn accept(io: S, config: Arc<ServerConfig>) -> io::Result<Self> {
        let session = ServerConnection::new(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut stream = Self {
            io: RecordIo::new(io),
            session,
            need_flush: false,
            active: false,
            read_state: LegacyRead::new(),
            write_state: LegacyWrite::new(),
            read_chunk_remaining: 0,
            read_switch_pending: false,
            direct_read: false,
            direct_write: false,
            write_switch_pending: false,
        };
        std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }

    /// Enable legacy Direct only after authenticating a Direct TCP request.
    pub fn enable_direct(&mut self) {
        self.active = true;
    }

    fn tls13(&self) -> bool {
        self.session.protocol_version() == Some(rustls_reality::ProtocolVersion::TLSv1_3)
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.session.wants_write() {
            let mut writer = PollWriter {
                io: &mut self.io,
                cx,
            };
            match self.session.write_tls(&mut writer) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => self.need_flush = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        if self.need_flush {
            std::task::ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.need_flush = false;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut reader = PollReader {
            io: &mut self.io,
            cx,
        };
        match self.session.read_tls(&mut reader) {
            Ok(0) => return Poll::Ready(Ok(false)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) => return Poll::Ready(Err(e)),
        }
        self.session
            .process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Poll::Ready(Ok(true))
    }
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.poll_flush_tls(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if !self.session.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            match self.poll_receive(cx) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    fn poll_finish_switch(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_switch_pending {
            std::task::ready!(self.poll_flush_tls(cx))?;
            self.write_switch_pending = false;
            self.direct_write = true;
            tracing::debug!("Legacy XTLS switched to direct write");
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for LegacyDirectTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_switch_pending && self.read_chunk_remaining == 0 {
                self.io.enable_direct_read()?;
                self.direct_read = true;
                self.read_switch_pending = false;
                tracing::debug!("Legacy XTLS switched to direct read");
            }
            let this = &mut *self;
            let tls13 =
                this.session.protocol_version() == Some(rustls_reality::ProtocolVersion::TLSv1_3);
            let mut reader = this.session.reader();
            match reader.fill_buf() {
                Ok(data) if !data.is_empty() => {
                    if this.read_chunk_remaining == 0 {
                        this.read_chunk_remaining = data.len();
                        if this.active && !this.direct_read {
                            this.read_switch_pending =
                                this.read_state.on_plaintext_record(data, tls13);
                            if this.read_state.is_disabled() {
                                this.active = false;
                            }
                        }
                    }
                    let n = out
                        .remaining()
                        .min(data.len())
                        .min(this.read_chunk_remaining);
                    out.put_slice(&data[..n]);
                    reader.consume(n);
                    this.read_chunk_remaining -= n;
                    return Poll::Ready(Ok(()));
                }
                Ok(_) if !this.direct_read => return Poll::Ready(Ok(())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if this.direct_read {
                return Pin::new(&mut this.io).poll_read(cx, out);
            }
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) | Poll::Pending => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
            match this.poll_receive(cx) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for LegacyDirectTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_finish_switch(cx))?;
        if self.direct_write {
            return Pin::new(self.io.get_mut()).poll_write(cx, data);
        }
        std::task::ready!(self.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &data[..data.len().min(16 * 1024)];
        let tls13 = self.tls13();
        let mut candidate = self.write_state.clone();
        let action = if self.active {
            candidate.observe_write(data, tls13)
        } else {
            WriteAction::Tls(data.len())
        };
        let prefix = match action {
            WriteAction::Tls(n) | WriteAction::TlsThenDirect(n) => n,
            WriteAction::Direct => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "direct switch was not flushed",
                )))
            }
        };
        let n = self.session.writer().write(&data[..prefix])?;
        if self.active {
            let action = if n == prefix {
                self.write_state = candidate;
                action
            } else {
                self.write_state.observe_write(&data[..n], tls13)
            };
            if self.write_state.is_disabled() {
                self.active = false;
            }
            if matches!(action, WriteAction::TlsThenDirect(_)) {
                self.write_switch_pending = true;
            }
        }
        match self.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ if n > 0 => Poll::Ready(Ok(n)),
            _ => Poll::Pending,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_finish_switch(cx))?;
        if self.direct_write {
            Pin::new(self.io.get_mut()).poll_flush(cx)
        } else {
            self.poll_flush_tls(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_finish_switch(cx))?;
        if !self.direct_write {
            self.session.send_close_notify();
            std::task::ready!(self.poll_flush_tls(cx))?;
        }
        Pin::new(self.io.get_mut()).poll_shutdown(cx)
    }
}

struct PollReader<'a, 'b, S> {
    io: &'a mut RecordIo<S>,
    cx: &'a mut Context<'b>,
}
impl<S: AsyncRead + Unpin> Read for PollReader<'_, '_, S> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let mut out = ReadBuf::new(data);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut out) {
            Poll::Ready(Ok(())) => Ok(out.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
struct PollWriter<'a, 'b, S> {
    io: &'a mut RecordIo<S>,
    cx: &'a mut Context<'b>,
}
impl<S: AsyncWrite + Unpin> Write for PollWriter<'_, '_, S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, data) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    async fn pair() -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        LegacyDirectTlsStream<tokio::io::DuplexStream>,
    ) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let _ = rustls_reality::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = rustls_reality::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls_reality::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (client, server) = tokio::join!(
            TlsConnector::from(Arc::new(client))
                .connect("localhost".try_into().unwrap(), client_io),
            LegacyDirectTlsStream::accept(server_io, Arc::new(server))
        );
        (client.unwrap(), server.unwrap())
    }

    #[tokio::test]
    async fn direct_read_keeps_first_inner_record_then_raw() {
        let (mut client, mut server) = pair().await;
        client.write_all(b"auth").await.unwrap();
        client.flush().await.unwrap();
        let mut auth = [0; 4];
        server.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"auth");
        server.enable_direct();
        let record = [23, 3, 3, 0, 4, 1, 2, 3, 4];
        client.write_all(&record).await.unwrap();
        client.flush().await.unwrap();
        client.get_mut().0.write_all(b"raw").await.unwrap();
        let mut received = [0; 12];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received[..9], &record);
        assert_eq!(&received[9..], b"raw");
    }

    #[tokio::test]
    async fn direct_read_ignores_already_partially_consumed_auth_record() {
        let (mut client, mut server) = pair().await;
        let fake = [23, 3, 3, 0, 1, 7];
        let mut request = b"auth".to_vec();
        request.extend_from_slice(&fake);
        client.write_all(&request).await.unwrap();
        client.flush().await.unwrap();
        let mut auth = [0; 4];
        server.read_exact(&mut auth).await.unwrap();
        server.enable_direct();
        let mut remaining = [0; 6];
        server.read_exact(&mut remaining).await.unwrap();
        assert_eq!(remaining, fake);
        assert!(!server.direct_read);
        let record = [23, 3, 3, 0, 4, 1, 2, 3, 4];
        client.write_all(&record[..7]).await.unwrap();
        client.flush().await.unwrap();
        client.write_all(&record[7..]).await.unwrap();
        client.flush().await.unwrap();
        client.get_mut().0.write_all(b"raw").await.unwrap();
        let mut output = [0; 12];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.read_exact(&mut output),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&output[..9], &record);
        assert_eq!(&output[9..], b"raw");
    }

    #[tokio::test]
    async fn direct_write_flushes_first_inner_record_then_raw() {
        let (mut client, mut server) = pair().await;
        server.enable_direct();
        let record = [23, 3, 3, 0, 4, 1, 2, 3, 4];
        server.write_all(&record).await.unwrap();
        server.flush().await.unwrap();
        let mut got = [0; 9];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, &record);
        server.write_all(b"raw").await.unwrap();
        server.flush().await.unwrap();
        let mut raw = [0; 3];
        client.get_mut().0.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw");
    }

    #[tokio::test]
    async fn read_probe_fallback_disables_both_directions() {
        let (mut client, mut server) = pair().await;
        server.enable_direct();
        for _ in 0..10 {
            client.write_all(b"hello").await.unwrap();
            client.flush().await.unwrap();
            let mut buf = [0; 5];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
        }
        assert!(!server.active);
        let record = [23, 3, 3, 0, 1, 7];
        server.write_all(&record).await.unwrap();
        server.flush().await.unwrap();
        let mut got = [0; 6];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, record);
        assert!(!server.direct_write);
    }

    #[tokio::test]
    async fn write_probe_fallback_disables_both_directions() {
        let (mut client, mut server) = pair().await;
        server.enable_direct();
        for _ in 0..10 {
            server.write_all(b"hello").await.unwrap();
            server.flush().await.unwrap();
            let mut buf = [0; 5];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
        }
        assert!(!server.active);
        let record = [23, 3, 3, 0, 1, 7];
        client.write_all(&record).await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0; 6];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, record);
        assert!(!server.direct_read);
    }
}

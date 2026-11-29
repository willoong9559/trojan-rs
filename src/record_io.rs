//! Prevents TLS reads from consuming bytes past the current record.
//!
//! Vision can change to raw TCP immediately after a TLS record. If a TLS
//! implementation reads beyond that record, the raw bytes become trapped in
//! its private deframer buffer. This adapter keeps those bytes on the socket.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct RecordIo<S> {
    inner: S,
    header: [u8; 5],
    header_read: usize,
    remaining: usize,
    direct: bool,
    limit_records: bool,
}

impl<S> RecordIo<S> {
    pub fn new(inner: S) -> Self {
        Self::with_record_limit(inner, true)
    }

    pub fn with_record_limit(inner: S, limit_records: bool) -> Self {
        Self {
            inner,
            header: [0; 5],
            header_read: 0,
            remaining: 0,
            direct: false,
            limit_records,
        }
    }

    /// Only switch after the entire current TLS record has been returned.
    pub fn enable_direct_read(&mut self) -> io::Result<()> {
        if !self.limit_records {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS record limiting was not enabled",
            ));
        }
        if self.header_read != 0 || self.remaining != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot switch in the middle of a TLS record",
            ));
        }
        self.direct = true;
        Ok(())
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.direct || !this.limit_records {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if this.header_read < 5 {
            let mut data = [0u8; 5];
            let len = (5 - this.header_read).min(buf.remaining());
            let mut read = ReadBuf::new(&mut data[..len]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let n = read.filled().len();
                    this.header[this.header_read..this.header_read + n]
                        .copy_from_slice(read.filled());
                    this.header_read += n;
                    buf.put_slice(read.filled());
                    if this.header_read == 5 {
                        this.remaining =
                            u16::from_be_bytes([this.header[3], this.header[4]]) as usize;
                        if this.remaining == 0 {
                            this.header_read = 0;
                        }
                    }
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        } else {
            let len = this.remaining.min(buf.remaining());
            let mut limited = buf.take(len);
            match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                Poll::Ready(Ok(())) => {
                    let n = limited.filled().len();
                    // `take` borrows the caller's unfilled area; mark it initialized.
                    unsafe {
                        buf.assume_init(n);
                    }
                    buf.advance(n);
                    this.remaining -= n;
                    if this.remaining == 0 {
                        this.header_read = 0;
                    }
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn raw_bytes_after_tls_record_are_not_read_ahead() {
        let (server, mut client) = tokio::io::duplex(128);
        client
            .write_all(&[23, 3, 3, 0, 3, 1, 2, 3, 9, 8, 7])
            .await
            .unwrap();
        let mut io = RecordIo::new(server);
        let mut record = [0; 8];
        io.read_exact(&mut record).await.unwrap();
        assert_eq!(record, [23, 3, 3, 0, 3, 1, 2, 3]);
        io.enable_direct_read().unwrap();
        let mut raw = [0; 3];
        io.read_exact(&mut raw).await.unwrap();
        assert_eq!(raw, [9, 8, 7]);
    }

    #[tokio::test]
    async fn partial_and_zero_length_records() {
        let (server, mut client) = tokio::io::duplex(128);
        client
            .write_all(&[23, 3, 3, 0, 0, 23, 3, 3, 0, 2, 4, 5])
            .await
            .unwrap();
        let mut io = RecordIo::new(server);
        let mut header = [0; 5];
        io.read_exact(&mut header).await.unwrap();
        io.read_exact(&mut header).await.unwrap();
        assert!(io.enable_direct_read().is_err());
        let mut body = [0; 2];
        io.read_exact(&mut body).await.unwrap();
        assert_eq!(body, [4, 5]);
        io.enable_direct_read().unwrap();
    }

    #[tokio::test]
    async fn disabled_record_limit_is_transparent_and_cannot_switch() {
        let (server, mut client) = tokio::io::duplex(128);
        client
            .write_all(&[23, 3, 3, 0, 1, 9, 42, 43])
            .await
            .unwrap();
        let mut io = RecordIo::with_record_limit(server, false);
        let mut all = [0; 8];
        let n = io.read(&mut all).await.unwrap();
        assert_eq!(n, 8);
        assert_eq!(all, [23, 3, 3, 0, 1, 9, 42, 43]);
        assert!(io.enable_direct_read().is_err());
    }

    #[tokio::test]
    async fn tls_plaintext_then_raw_on_same_socket() {
        use std::sync::Arc;
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let connector = TlsConnector::from(Arc::new(client));
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let (client, server) = tokio::join!(
            connector.connect("localhost".try_into().unwrap(), client_io),
            acceptor.accept(RecordIo::new(server_io)),
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        client.write_all(b"vision-direct-marker").await.unwrap();
        client.flush().await.unwrap();
        client.get_mut().0.write_all(b"raw-bytes").await.unwrap();
        let mut marker = [0; 20];
        server.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"vision-direct-marker");
        let io = server.get_mut().0;
        io.enable_direct_read().unwrap();
        let mut raw = [0; 9];
        io.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-bytes");
    }
}

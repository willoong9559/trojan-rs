//! Vision-aware TLS server stream.
use std::{
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;

use crate::{record_io::RecordIo, vision::VisionSwitch};

pub struct VisionTlsStream<S> {
    inner: TlsStream<RecordIo<S>>,
    direct_read: bool,
    direct_write: bool,
}

impl<S> VisionTlsStream<S> {
    pub fn new(inner: TlsStream<RecordIo<S>>) -> Self {
        Self {
            inner,
            direct_read: false,
            direct_write: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VisionSwitch for VisionTlsStream<S> {
    fn poll_switch_direct_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct_read {
            return Poll::Ready(Ok(()));
        }
        let (io, connection) = self.inner.get_mut();
        // The marker must be the last plaintext emitted by rustls. Never
        // silently discard extra data, even if a malicious peer sends it.
        let mut probe = [0u8; 1];
        match connection.reader().read(&mut probe) {
            Ok(0) => {}
            Ok(_) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "buffered TLS plaintext at Vision direct switch",
                )))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
        io.enable_direct_read()?;
        self.direct_read = true;
        Poll::Ready(Ok(()))
    }

    fn poll_switch_direct_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct_write {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.direct_write = true;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct_read {
            Pin::new(self.inner.get_mut().0).poll_read(cx, out)
        } else {
            Pin::new(&mut self.inner).poll_read(cx, out)
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.direct_write {
            Pin::new(self.inner.get_mut().0.get_mut()).poll_write(cx, data)
        } else {
            Pin::new(&mut self.inner).poll_write(cx, data)
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.direct_write {
            Pin::new(self.inner.get_mut().0.get_mut()).poll_flush(cx)
        } else {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.direct_write {
            Pin::new(self.inner.get_mut().0.get_mut()).poll_shutdown(cx)
        } else {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tls_plaintext_then_direct_raw_bytes() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = cert.der().clone();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config))
                .accept(RecordIo::new(server_io))
                .await
                .unwrap();
            let mut stream = VisionTlsStream::new(tls);
            let mut plain = [0u8; 6];
            stream.read_exact(&mut plain).await.unwrap();
            assert_eq!(&plain, b"marker");
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_switch_direct_read(cx))
                .await
                .unwrap();
            let mut raw = [0u8; 3];
            stream.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"raw");
            stream.write_all(b"reply").await.unwrap();
            stream.flush().await.unwrap();
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_switch_direct_write(cx))
                .await
                .unwrap();
            stream.write_all(b"server-raw").await.unwrap();
            stream.flush().await.unwrap();
        });
        let mut client = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_config))
            .connect("localhost".try_into().unwrap(), RecordIo::new(client_io))
            .await
            .unwrap();
        client.write_all(b"marker").await.unwrap();
        client.flush().await.unwrap();
        client
            .get_mut()
            .0
            .get_mut()
            .write_all(b"raw")
            .await
            .unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        let mut raw = [0; 10];
        client.get_mut().0.enable_direct_read().unwrap();
        client.get_mut().0.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"server-raw");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_switch_with_buffered_plaintext() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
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
        let (client, server) = tokio::join!(
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(client))
                .connect("localhost".try_into().unwrap(), client_io),
            tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server))
                .accept(RecordIo::new(server_io)),
        );
        let mut client = client.unwrap();
        let mut server = VisionTlsStream::new(server.unwrap());
        client.write_all(b"markerextra").await.unwrap();
        client.flush().await.unwrap();
        let mut marker = [0; 6];
        server.read_exact(&mut marker).await.unwrap();
        let error = std::future::poll_fn(|cx| Pin::new(&mut server).poll_switch_direct_read(cx))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

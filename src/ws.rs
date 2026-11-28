use anyhow::{anyhow, Result};
use lightws::{
    handshake::{derive_accept_key, HttpHeader, Request, Response},
    role::{RoleHelper, Server},
    stream::{Guarded, Stream},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

pub async fn accept_connection<S>(
    mut stream: S,
    _peer_addr: String,
    expected_host: Option<String>,
    expected_path: Option<String>,
) -> Result<WebSocketTransport<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = expected_host.ok_or_else(|| anyhow!("WebSocket host is required"))?;
    let path = expected_path.ok_or_else(|| anyhow!("WebSocket path is required"))?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        // Read only through the header terminator, preserving any first frame.
        let mut header = Vec::with_capacity(1024);
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() >= MAX_HANDSHAKE_BYTES {
                return Err(anyhow!("WebSocket handshake too large"));
            }
            header.push(stream.read_u8().await?);
        }
        let mut headers = HttpHeader::new_storage();
        let mut request = Request::new_storage(&mut headers);
        request
            .decode(&header)
            .map_err(|e| anyhow!("Invalid WebSocket handshake: {e}"))?;
        if request.host != host.as_bytes() {
            return Err(anyhow!("WebSocket host mismatch"));
        }
        if request.path != path.as_bytes() {
            return Err(anyhow!("WebSocket path mismatch"));
        }
        let accept = derive_accept_key(request.sec_key);
        let response = Response::new(&accept);
        let mut buf = [0u8; 1024];
        let len = response
            .encode(&mut buf)
            .map_err(|e| anyhow!("WebSocket response: {e}"))?;
        stream.write_all(&buf[..len]).await?;
        stream.flush().await?;
        Ok(WebSocketTransport {
            stream: Stream::new(stream, Server::new()).guard(),
            pending: Vec::new(),
            offset: 0,
        })
    })
    .await
    .map_err(|_| anyhow!("WebSocket HTTP Upgrade handshake timed out after 15 seconds"))?
}

pub struct WebSocketTransport<S> {
    stream: Stream<S, Server, Guarded>,
    pending: Vec<u8>,
    offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for WebSocketTransport<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.offset < self.pending.len() {
            let count = out.remaining().min(self.pending.len() - self.offset);
            out.put_slice(&self.pending[self.offset..self.offset + count]);
            self.offset += count;
            if self.offset == self.pending.len() {
                self.pending.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let mut buf = [0u8; 16 * 1024];
        let mut read = ReadBuf::new(&mut buf);
        match Pin::new(&mut self.stream).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let data = read.filled();
                let count = out.remaining().min(data.len());
                out.put_slice(&data[..count]);
                if count < data.len() {
                    self.pending.extend_from_slice(&data[count..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WebSocketTransport<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.stream).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{client_async, tungstenite::Message};

    #[tokio::test]
    async fn websocket_upgrade_and_binary_round_trip() {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut ws = accept_connection(
                server_io,
                "test".into(),
                Some("example.com".into()),
                Some("/ws".into()),
            )
            .await
            .unwrap();
            let mut data = [0; 5];
            ws.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
            ws.write_all(b"world").await.unwrap();
            ws.flush().await.unwrap();
        });
        let (mut client, _) = client_async("ws://example.com/ws", client_io)
            .await
            .unwrap();
        client.send(Message::Binary("hello".into())).await.unwrap();
        assert_eq!(
            client.next().await.unwrap().unwrap().into_data().as_ref(),
            b"world"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_host_and_path_must_match_exactly() {
        for (host, path) in [("Example.com", "/ws"), ("example.com", "/other")] {
            let (server_io, client_io) = tokio::io::duplex(65536);
            let server = tokio::spawn(accept_connection(
                server_io,
                "test".into(),
                Some("example.com".into()),
                Some("/ws".into()),
            ));
            let url = format!("ws://{host}{path}");
            assert!(client_async(url, client_io).await.is_err());
            assert!(server.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn websocket_large_frame_survives_small_reads() {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut ws = accept_connection(
                server_io,
                "test".into(),
                Some("example.com".into()),
                Some("/ws".into()),
            )
            .await
            .unwrap();
            let mut data = vec![0; 1024 * 1024];
            ws.read_exact(&mut data).await.unwrap();
            assert!(data.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        });
        let (mut client, _) = client_async("ws://example.com/ws", client_io)
            .await
            .unwrap();
        let data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        client.send(Message::Binary(data.into())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

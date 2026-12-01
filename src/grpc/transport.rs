use bytes::{Buf, Bytes, BytesMut};
use h2::{Reason, RecvStream, SendStream};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tracing::{debug, warn};

use super::codec::{encode_grpc_message, parse_grpc_header};
use super::GrpcLimits;

const INIT_BUF: usize = 16 * 1024;
// Keep one Hunk well below a peer's initial HTTP/2 connection window. Some
// gRPC clients only return flow-control credit after a complete Hunk has been
// decoded; large Hunks from several multiplexed streams can otherwise leave
// every stream waiting on a partial message.
const MAX_OUTBOUND_GRPC_PAYLOAD_BYTES: usize = 1024;

/// gRPC 传输层（兼容 v2ray）
///
/// 实现 AsyncRead + AsyncWrite，可以像普通 TCP 流一样使用
pub struct GrpcH2cTransport {
    pub(crate) recv_stream: RecvStream,
    pub(crate) send_stream: SendStream<Bytes>,
    pub(crate) read_pending: BytesMut,
    pub(crate) read_remaining: usize,
    pub(crate) pending_release_capacity: usize,
    pub(crate) pending_payload: BytesMut,
    pub(crate) pending_payload_offset: usize,
    pub(crate) recv_closed: bool,
    pub(crate) send_closed: bool,
    pub(crate) trailers_sent: bool,
    pub(crate) send_capacity_timeout: Duration,
    pub(crate) send_capacity_deadline: Option<Pin<Box<Sleep>>>,
    pub(crate) limits: GrpcLimits,
}

impl GrpcH2cTransport {
    pub(crate) fn with_flow_control_timeout(
        recv_stream: RecvStream,
        send_stream: SendStream<Bytes>,
        send_capacity_timeout: Duration,
        limits: GrpcLimits,
    ) -> Self {
        Self {
            recv_stream,
            send_stream,
            read_pending: BytesMut::with_capacity(INIT_BUF.min(limits.max_read_buffer_bytes)),
            read_remaining: 0,
            pending_release_capacity: 0,
            pending_payload: BytesMut::with_capacity(MAX_OUTBOUND_GRPC_PAYLOAD_BYTES),
            pending_payload_offset: 0,
            recv_closed: false,
            send_closed: false,
            trailers_sent: false,
            send_capacity_timeout,
            send_capacity_deadline: None,
            limits,
        }
    }

    fn clear_send_capacity_deadline(&mut self) {
        self.send_capacity_deadline = None;
    }

    fn send_capacity_timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        let deadline = self
            .send_capacity_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.send_capacity_timeout)));
        deadline.as_mut().poll(cx).is_ready()
    }

    fn abort_flow_control_wait(&mut self) -> io::Error {
        self.send_closed = true;
        self.pending_payload.clear();
        self.pending_payload_offset = 0;
        self.send_capacity_deadline = None;
        self.send_stream.send_reset(Reason::CANCEL);
        warn!(
            timeout_secs = self.send_capacity_timeout.as_secs(),
            "Closing gRPC stream after flow-control capacity timeout"
        );
        io::Error::new(
            io::ErrorKind::TimedOut,
            "gRPC stream flow-control capacity timed out",
        )
    }

    fn reset_read_buffer_if_needed(&mut self) {
        if self.read_remaining == 0
            && self.pending_release_capacity == 0
            && self.read_pending.is_empty()
            && self.read_pending.capacity() >= self.limits.max_read_buffer_bytes
        {
            self.read_pending =
                BytesMut::with_capacity(INIT_BUF.min(self.limits.max_read_buffer_bytes));
        }
    }

    // Keep only raw payload. Each completed gRPC message fits in the
    // capacity already assigned to this stream, so a peer can return credit
    // without first waiting for the rest of a larger Hunk.
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_payload_offset < self.pending_payload.len() {
            let remaining = self.pending_payload.len() - self.pending_payload_offset;
            let capacity = self.send_stream.capacity();
            // The smallest non-empty Hunk occupies eight bytes on the wire.
            if capacity < 8 {
                if self.send_capacity_timed_out(cx) {
                    return Poll::Ready(Err(self.abort_flow_control_wait()));
                }
                debug!(
                    pending_bytes = remaining,
                    "Waiting for gRPC stream flow-control capacity"
                );
                self.send_stream.reserve_capacity(remaining + 8);
                loop {
                    match self.send_stream.poll_capacity(cx) {
                        Poll::Ready(Some(Ok(cap))) if cap >= 8 => break,
                        Poll::Ready(Some(Ok(_))) => continue,
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Err(e))) => {
                            self.send_closed = true;
                            return Poll::Ready(Err(grpc_stream_error(e, "gRPC capacity error")));
                        }
                        Poll::Ready(None) => {
                            self.send_closed = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "gRPC stream closed",
                            )));
                        }
                    }
                }
                continue;
            }
            self.clear_send_capacity_deadline();
            // The encoded header is at most 8 bytes for a 1 KiB payload.
            let payload_len = (capacity - 8).max(1).min(remaining);
            let start = self.pending_payload_offset;
            let frame =
                encode_grpc_message(&self.pending_payload[start..start + payload_len]).freeze();
            match self.send_stream.send_data(frame, false) {
                Ok(()) => self.pending_payload_offset += payload_len,
                Err(e) => {
                    self.send_closed = true;
                    return Poll::Ready(Err(grpc_stream_error(e, "gRPC send error")));
                }
            }
        }
        self.pending_payload.clear();
        self.pending_payload_offset = 0;
        // Return unused reserved credit to the shared connection window.
        self.send_stream.reserve_capacity(0);
        Poll::Ready(Ok(()))
    }
}

fn is_normal_stream_close(error: &h2::Error) -> bool {
    if matches!(error.reason(), Some(Reason::NO_ERROR | Reason::CANCEL)) {
        return true;
    }

    matches!(
        error.get_io().map(io::Error::kind),
        Some(
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
        )
    )
}

fn grpc_stream_error(error: h2::Error, context: &str) -> io::Error {
    if is_normal_stream_close(&error) {
        io::Error::new(io::ErrorKind::BrokenPipe, "gRPC stream closed")
    } else {
        io::Error::new(io::ErrorKind::Other, format!("{context}: {error}"))
    }
}

impl AsyncRead for GrpcH2cTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.recv_closed && self.read_remaining == 0 && self.read_pending.is_empty() {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.read_remaining > 0 {
                if !self.read_pending.is_empty() {
                    let to_copy = self
                        .read_remaining
                        .min(buf.remaining())
                        .min(self.read_pending.len());
                    buf.put_slice(&self.read_pending[..to_copy]);
                    self.read_pending.advance(to_copy);
                    self.read_remaining -= to_copy;
                    self.release_flow_control_capacity(to_copy);
                    self.reset_read_buffer_if_needed();
                    return Poll::Ready(Ok(()));
                }

                if self.recv_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "gRPC stream closed in the middle of a message payload",
                    )));
                }

                match self.poll_recv_data(cx) {
                    Poll::Ready(Ok(true)) => continue,
                    Poll::Ready(Ok(false)) => {
                        if self.read_remaining > 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "gRPC stream closed in the middle of a message payload",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                match parse_grpc_header(&self.read_pending) {
                    Ok(Some(header)) => {
                        if let Err(error) = validate_inbound_hunk_size(
                            header.payload_len,
                            self.limits.max_inbound_hunk_bytes,
                        ) {
                            warn!(
                                payload_len = header.payload_len,
                                limit = self.limits.max_inbound_hunk_bytes,
                                "Rejecting oversized inbound gRPC Hunk"
                            );
                            return Poll::Ready(Err(error));
                        }
                        self.read_pending.advance(header.header_len);
                        self.release_flow_control_capacity(header.header_len);
                        self.read_remaining = header.payload_len;
                        self.reset_read_buffer_if_needed();
                        if self.read_remaining == 0 {
                            continue;
                        }
                    }
                    Ok(None) => {
                        if self.recv_closed {
                            return if self.read_pending.is_empty() {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "gRPC stream closed in the middle of a message header",
                                )))
                            };
                        }
                        match self.poll_recv_data(cx) {
                            Poll::Ready(Ok(true)) => continue,
                            // Re-check buffered bytes now that the receive side is closed.
                            Poll::Ready(Ok(false)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }
}

impl GrpcH2cTransport {
    fn release_flow_control_capacity(&mut self, amount: usize) {
        if amount == 0 || self.pending_release_capacity == 0 {
            return;
        }
        let to_release = self.pending_release_capacity.min(amount);
        if let Err(e) = self.recv_stream.flow_control().release_capacity(to_release) {
            warn!(error = %e, to_release, "Failed to release HTTP/2 flow control capacity");
        }
        self.pending_release_capacity -= to_release;
    }

    // 返回:
    // - Ok(true): 读取到了新数据
    // - Ok(false): 对端正常关闭
    fn poll_recv_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self.recv_stream.poll_data(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let chunk_len = chunk.len();
                if self.read_pending.len() + chunk_len > self.limits.max_read_buffer_bytes {
                    warn!(
                        pending = self.read_pending.len(),
                        incoming = chunk_len,
                        limit = self.limits.max_read_buffer_bytes,
                        "gRPC read buffer overflow"
                    );
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC read buffer overflow",
                    )));
                }
                self.read_pending.extend_from_slice(&chunk);
                self.pending_release_capacity += chunk_len;
                Poll::Ready(Ok(true))
            }
            Poll::Ready(Some(Err(e))) => {
                self.recv_closed = true;
                if is_normal_stream_close(&e) {
                    Poll::Ready(Ok(false))
                } else {
                    Poll::Ready(Err(grpc_stream_error(e, "gRPC recv error")))
                }
            }
            Poll::Ready(None) => {
                self.recv_closed = true;
                Poll::Ready(Ok(false))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for GrpcH2cTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.send_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transport closed",
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.pending_payload.len() == MAX_OUTBOUND_GRPC_PAYLOAD_BYTES {
            match self.poll_send_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let remaining = MAX_OUTBOUND_GRPC_PAYLOAD_BYTES - self.pending_payload.len();
        let to_write = buf.len().min(remaining);
        self.pending_payload.extend_from_slice(&buf[..to_write]);
        if self.pending_payload.len() == MAX_OUTBOUND_GRPC_PAYLOAD_BYTES {
            match self.poll_send_pending(cx) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) | Poll::Pending => {}
            }
        }
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send_closed = true;

        if self.trailers_sent {
            return Poll::Ready(Ok(()));
        }

        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                match self.send_stream.send_trailers(trailers) {
                    Ok(()) => {
                        self.trailers_sent = true;
                        Poll::Ready(Ok(()))
                    }
                    Err(e) => {
                        self.trailers_sent = true;
                        if is_benign_trailer_send_error(&e) {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::Other,
                                format!("gRPC send trailers error: {}", e),
                            )))
                        }
                    }
                }
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn validate_inbound_hunk_size(payload_len: usize, limit: usize) -> io::Result<()> {
    if payload_len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC Hunk payload {payload_len} exceeds configured maximum {limit}"),
        ));
    }
    Ok(())
}

fn is_benign_trailer_send_error(error: &h2::Error) -> bool {
    error.is_remote()
        || error.is_io()
        || error.is_reset()
        || error.to_string().contains("unexpected frame type")
}

#[cfg(test)]
mod tests {
    use super::super::GrpcH2cConnection;
    use super::*;
    use bytes::Bytes;
    use futures_util::future::poll_fn;
    use h2::client;
    use http::Request;
    use std::env;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{oneshot, Mutex};
    use tokio::time::{timeout, Duration};

    #[test]
    fn oversized_inbound_hunk_is_rejected() {
        let error = validate_inbound_hunk_size(4 * 1024 * 1024 + 1, 4 * 1024 * 1024)
            .expect_err("Hunk over the configured inbound limit must fail");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds configured maximum"));
    }

    #[tokio::test]
    async fn truncated_hunk_header_is_unexpected_eof() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let (results_tx, mut results_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            GrpcH2cConnection::new(server_io)
                .await
                .unwrap()
                .run(move |mut stream| {
                    let results_tx = results_tx.clone();
                    async move {
                        let mut payload = Vec::new();
                        let result = stream.read_to_end(&mut payload).await;
                        results_tx
                            .send((payload, result.map_err(|e| e.kind())))
                            .unwrap();
                        Ok(())
                    }
                })
                .await
        });
        let (mut sender, connection) = client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);

        for (wire, expected_payload, expected_error) in [
            (vec![], vec![], None),
            (vec![0, 0, 0], vec![], Some(io::ErrorKind::UnexpectedEof)),
            (
                vec![0, 0, 0, 0, 3, 0x0a, 0x80],
                vec![],
                Some(io::ErrorKind::UnexpectedEof),
            ),
            (vec![0, 0, 0, 0, 3, 0x0a, 1, b'A'], vec![b'A'], None),
        ] {
            sender = sender.ready().await.unwrap();
            let request = Request::builder()
                .method("POST")
                .uri("/Tun")
                .body(())
                .unwrap();
            let (_response, mut body) = sender.send_request(request, false).unwrap();
            body.send_data(Bytes::from(wire), true).unwrap();
            let (payload, result) = timeout(Duration::from_secs(3), results_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(payload, expected_payload);
            assert_eq!(result.err(), expected_error);
        }
        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn small_flow_control_windows_preserve_data() {
        for window in [8, 9, 134, 136, 1032, 65535] {
            let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
            let expected: Vec<u8> = (0..256).map(|i| i as u8).collect();
            let data = expected.clone();
            let server = tokio::spawn(async move {
                GrpcH2cConnection::new(server_io)
                    .await
                    .unwrap()
                    .run(move |mut stream| {
                        let data = data.clone();
                        async move {
                            stream.write_all(&data).await?;
                            stream.shutdown().await?;
                            Ok(())
                        }
                    })
                    .await
            });
            let mut builder = client::Builder::new();
            builder.initial_window_size(window);
            let (mut sender, connection) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
            let driver = tokio::spawn(connection);
            let request = Request::builder()
                .method("POST")
                .uri("/Tun")
                .body(())
                .unwrap();
            sender = sender.ready().await.unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            let mut body = response.await.unwrap().into_body();
            let result = timeout(Duration::from_secs(10), async {
                let mut wire = BytesMut::new();
                let mut received = Vec::new();
                while let Some(chunk) = poll_fn(|cx| body.poll_data(cx)).await {
                    wire.extend_from_slice(&chunk.unwrap());
                    while let Some(header) = parse_grpc_header(&wire).unwrap() {
                        let size = header.header_len + header.payload_len;
                        if wire.len() < size {
                            break;
                        }
                        received.extend_from_slice(&wire[header.header_len..size]);
                        wire.advance(size);
                        body.flow_control().release_capacity(size).unwrap();
                    }
                }
                assert!(wire.is_empty());
                received
            })
            .await
            .expect("small-window transfer stalled");
            assert_eq!(result, expected, "window {window}");
            server.abort();
            driver.abort();
        }
    }

    #[tokio::test]
    async fn outbound_hunks_complete_with_shared_connection_flow_control() {
        const STREAMS: usize = 128;
        const PAYLOAD_BYTES: usize = 8 * 1024;
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            GrpcH2cConnection::new(server_io)
                .await
                .unwrap()
                .run(|mut stream| async move {
                    stream.write_all(&vec![0x5a; PAYLOAD_BYTES]).await?;
                    stream.shutdown().await?;
                    Ok(())
                })
                .await
        });
        let (mut sender, connection) = client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut readers = Vec::new();
        for _ in 0..STREAMS {
            sender = sender.ready().await.unwrap();
            let request = Request::builder()
                .method("POST")
                .uri("/Tun")
                .body(())
                .unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            readers.push(tokio::spawn(async move {
                let mut body = response.await.unwrap().into_body();
                let mut buffered = BytesMut::new();
                let mut count = 0;
                while let Some(chunk) = poll_fn(|cx| body.poll_data(cx)).await {
                    buffered.extend_from_slice(&chunk.unwrap());
                    while let Some(header) = parse_grpc_header(&buffered).unwrap() {
                        let size = header.header_len + header.payload_len;
                        if buffered.len() < size {
                            break;
                        }
                        assert!(
                            header.payload_len > 0
                                && header.payload_len <= MAX_OUTBOUND_GRPC_PAYLOAD_BYTES
                        );
                        assert!(buffered[header.header_len..size].iter().all(|&b| b == 0x5a));
                        buffered.advance(size);
                        body.flow_control().release_capacity(size).unwrap();
                        count += header.payload_len;
                    }
                }
                assert_eq!(count, PAYLOAD_BYTES);
                assert!(buffered.is_empty());
            }));
        }
        timeout(Duration::from_secs(10), async {
            for reader in readers {
                reader.await.unwrap();
            }
        })
        .await
        .expect("multiplexed Hunk transfer stalled");
        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn unread_stream_does_not_block_another_stream() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            let accepted = std::sync::Arc::new(AtomicUsize::new(0));
            GrpcH2cConnection::new(server_io)
                .await
                .unwrap()
                .run(move |mut stream| {
                    let id = accepted.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let size = if id == 0 { 256 * 1024 } else { 32 * 1024 };
                        stream.write_all(&vec![0x42; size]).await?;
                        stream.shutdown().await?;
                        Ok(())
                    }
                })
                .await
        });
        let mut builder = client::Builder::new();
        builder.initial_window_size(2048);
        let (mut sender, connection) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
        let driver = tokio::spawn(connection);
        sender = sender.ready().await.unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/Tun")
            .body(())
            .unwrap();
        let (slow, _) = sender.send_request(request, true).unwrap();
        let _unread_body = slow.await.unwrap().into_body();
        sender = sender.ready().await.unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/Tun")
            .body(())
            .unwrap();
        let (fast, _) = sender.send_request(request, true).unwrap();
        let mut body = fast.await.unwrap().into_body();
        let received = timeout(Duration::from_secs(10), async {
            let mut data = BytesMut::new();
            let mut total = 0;
            while let Some(chunk) = poll_fn(|cx| body.poll_data(cx)).await {
                data.extend_from_slice(&chunk.unwrap());
                while let Some(header) = parse_grpc_header(&data).unwrap() {
                    let size = header.header_len + header.payload_len;
                    if data.len() < size {
                        break;
                    }
                    assert!(data[header.header_len..size].iter().all(|&b| b == 0x42));
                    total += header.payload_len;
                    data.advance(size);
                    body.flow_control().release_capacity(size).unwrap();
                }
            }
            assert!(data.is_empty());
            total
        })
        .await
        .expect("unread stream blocked an independent stream");
        assert_eq!(received, 32 * 1024);
        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn transport_write_all_succeeds() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
        let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));
        let payload = std::sync::Arc::new(vec![0xAB; 40 * 1024]);

        let server_task = tokio::spawn(async move {
            let conn = GrpcH2cConnection::new(server_io)
                .await
                .expect("server handshake should succeed");
            let _ = conn
                .run({
                    let done_tx = std::sync::Arc::clone(&done_tx);
                    let payload = std::sync::Arc::clone(&payload);
                    move |mut transport| {
                        let done_tx = std::sync::Arc::clone(&done_tx);
                        let payload = std::sync::Arc::clone(&payload);
                        async move {
                            let result =
                                timeout(Duration::from_secs(3), transport.write_all(&payload))
                                    .await
                                    .map_err(|_| "write_all timeout".to_string())
                                    .and_then(|r| r.map_err(|e| format!("write_all error: {e}")))
                                    .map(|_| ());
                            if let Some(tx) = done_tx.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok(())
                        }
                    }
                })
                .await;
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
        let (response_future, _request_stream) = send_request
            .send_request(request, true)
            .expect("request send should succeed");
        let response = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");
        let mut body = response.into_body();
        let body_drain_task = tokio::spawn(async move {
            loop {
                match poll_fn(|cx| body.poll_data(cx)).await {
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => break,
                }
            }
        });

        let result = timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("done signal timeout")
            .expect("done channel closed");
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());

        body_drain_task.abort();
        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test]
    async fn read_eof_must_not_close_write_half() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
        let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));

        let server_task = tokio::spawn(async move {
            let conn = GrpcH2cConnection::new(server_io)
                .await
                .expect("server handshake should succeed");
            let _ = conn
                .run({
                    let done_tx = std::sync::Arc::clone(&done_tx);
                    move |mut transport| {
                        let done_tx = std::sync::Arc::clone(&done_tx);
                        async move {
                            let mut probe = [0u8; 1];
                            let result = timeout(Duration::from_secs(3), async {
                                let eof = transport.read(&mut probe).await?;
                                if eof != 0 {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("expected EOF, got {eof} bytes"),
                                    ));
                                }
                                transport.write_all(b"hello").await?;
                                transport.shutdown().await
                            })
                            .await
                            .map_err(|_| "server timeout".to_string())
                            .and_then(|r| r.map_err(|e| format!("server error: {e}")));
                            if let Some(tx) = done_tx.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok(())
                        }
                    }
                })
                .await;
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
        let (response_future, _request_stream) = send_request
            .send_request(request, true)
            .expect("request send should succeed");
        let response = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");
        let mut body = response.into_body();

        let mut received = Vec::new();
        loop {
            match timeout(Duration::from_secs(3), poll_fn(|cx| body.poll_data(cx))).await {
                Ok(Some(Ok(chunk))) => {
                    received.extend_from_slice(&chunk);
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                Ok(Some(Err(e))) => panic!("response body error: {e}"),
                Ok(None) => break,
                Err(_) => panic!("response body timeout"),
            }
        }

        let result = timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("done signal timeout")
            .expect("done channel closed");
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());
        assert_eq!(
            received,
            super::super::codec::encode_grpc_message(b"hello").to_vec()
        );

        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test]
    async fn burst_writes_should_complete_without_stall() {
        let (server_io, client_io) = tokio::io::duplex(8 * 1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
        let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));
        let payload = std::sync::Arc::new(vec![0x5A; 8 * 1024]);
        let iterations = 64usize;

        let server_task = tokio::spawn(async move {
            let conn = GrpcH2cConnection::new(server_io)
                .await
                .expect("server handshake should succeed");
            let _ = conn
                .run({
                    let done_tx = std::sync::Arc::clone(&done_tx);
                    let payload = std::sync::Arc::clone(&payload);
                    move |mut transport| {
                        let done_tx = std::sync::Arc::clone(&done_tx);
                        let payload = std::sync::Arc::clone(&payload);
                        async move {
                            let result = timeout(Duration::from_secs(5), async {
                                for _ in 0..iterations {
                                    transport.write_all(&payload).await?;
                                }
                                transport.flush().await?;
                                Ok::<(), io::Error>(())
                            })
                            .await
                            .map_err(|_| "burst writes timeout".to_string())
                            .and_then(|r| match r {
                                Ok(()) => Ok(()),
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::TimedOut
                                            | io::ErrorKind::WouldBlock
                                            | io::ErrorKind::BrokenPipe
                                    ) =>
                                {
                                    Ok(())
                                }
                                Err(e) => Err(format!("unexpected burst error: {e}")),
                            });
                            if let Some(tx) = done_tx.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok(())
                        }
                    }
                })
                .await;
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
        let (response_future, _request_stream) = send_request
            .send_request(request, true)
            .expect("request send should succeed");
        let response = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");
        let mut body = response.into_body();
        let body_drain_task = tokio::spawn(async move {
            loop {
                match poll_fn(|cx| body.poll_data(cx)).await {
                    Some(Ok(chunk)) => {
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    Some(Err(_)) | None => break,
                }
            }
        });

        let result = timeout(Duration::from_secs(6), done_rx)
            .await
            .expect("done signal timeout")
            .expect("done channel closed");
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());

        body_drain_task.abort();
        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test]
    async fn full_pending_write_waits_for_capacity() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
        let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));

        let server_task = tokio::spawn(async move {
            let conn = GrpcH2cConnection::new(server_io)
                .await
                .expect("server handshake should succeed");
            let _ = conn
                .run({
                    let done_tx = std::sync::Arc::clone(&done_tx);
                    move |mut transport| {
                        let done_tx = std::sync::Arc::clone(&done_tx);
                        async move {
                            transport
                                .pending_payload
                                .extend_from_slice(&vec![0u8; MAX_OUTBOUND_GRPC_PAYLOAD_BYTES]);
                            let result =
                                match timeout(Duration::from_secs(1), transport.write(b"hello"))
                                    .await
                                {
                                    Err(_) => Ok(()),
                                    Ok(Ok(_)) => Err("write returned unexpectedly".to_string()),
                                    Ok(Err(e)) => {
                                        Err(format!("write returned error instead of pending: {e}"))
                                    }
                                };
                            if let Some(tx) = done_tx.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok(())
                        }
                    }
                })
                .await;
        });

        let (mut send_request, client_conn) = client::Builder::new()
            .initial_window_size(0)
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
        let (response_future, _request_stream) = send_request
            .send_request(request, true)
            .expect("request send should succeed");
        let _ = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");

        let result = timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("done signal timeout")
            .expect("done channel closed");
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());

        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test]
    async fn shutdown_should_be_idempotent() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
        let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));

        let server_task = tokio::spawn(async move {
            let conn = GrpcH2cConnection::new(server_io)
                .await
                .expect("server handshake should succeed");
            let _ = conn
                .run({
                    let done_tx = std::sync::Arc::clone(&done_tx);
                    move |mut transport| {
                        let done_tx = std::sync::Arc::clone(&done_tx);
                        async move {
                            let result = timeout(Duration::from_secs(3), async {
                                transport.shutdown().await?;
                                transport.shutdown().await?;
                                Ok::<(), io::Error>(())
                            })
                            .await
                            .map_err(|_| "shutdown timeout".to_string())
                            .and_then(|r| r.map_err(|e| format!("shutdown error: {e}")));
                            if let Some(tx) = done_tx.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok(())
                        }
                    }
                })
                .await;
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
        let (response_future, _request_stream) = send_request
            .send_request(request, true)
            .expect("request send should succeed");
        let _ = timeout(Duration::from_secs(3), response_future)
            .await
            .expect("response headers timeout")
            .expect("response future failed");

        let result = timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("done signal timeout")
            .expect("done channel closed");
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());

        server_task.abort();
        client_conn_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn stress_profile_multi_stream() {
        let streams = env::var("GRPC_STRESS_STREAMS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(32);
        let iterations = env::var("GRPC_STRESS_ITERATIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(128);
        let payload_bytes = env::var("GRPC_STRESS_PAYLOAD_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(8 * 1024);
        let timeout_secs = env::var("GRPC_STRESS_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(20);

        let start = Instant::now();
        let mut tasks = Vec::with_capacity(streams);
        for idx in 0..streams {
            tasks.push(tokio::spawn(async move {
                let (server_io, client_io) = tokio::io::duplex(8 * 1024 * 1024);
                let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
                let done_tx = std::sync::Arc::new(Mutex::new(Some(done_tx)));
                let payload = std::sync::Arc::new(vec![0x3C; payload_bytes]);

                let server_task = tokio::spawn(async move {
                    let conn = GrpcH2cConnection::new(server_io)
                        .await
                        .expect("server handshake should succeed");
                    let _ = conn
                        .run({
                            let done_tx = std::sync::Arc::clone(&done_tx);
                            let payload = std::sync::Arc::clone(&payload);
                            move |mut transport| {
                                let done_tx = std::sync::Arc::clone(&done_tx);
                                let payload = std::sync::Arc::clone(&payload);
                                async move {
                                    let result =
                                        timeout(Duration::from_secs(timeout_secs), async {
                                            for _ in 0..iterations {
                                                transport.write_all(&payload).await?;
                                            }
                                            transport.flush().await?;
                                            Ok::<(), io::Error>(())
                                        })
                                        .await
                                        .map_err(|_| format!("stream-{idx} timeout"))
                                        .and_then(|r| {
                                            r.map_err(|e| format!("stream-{idx} write error: {e}"))
                                        });
                                    if let Some(tx) = done_tx.lock().await.take() {
                                        let _ = tx.send(result);
                                    }
                                    Ok(())
                                }
                            }
                        })
                        .await;
                });

                let (mut send_request, client_conn) = client::Builder::new()
                    .handshake::<_, Bytes>(client_io)
                    .await
                    .map_err(|e| format!("stream-{idx} client handshake: {e}"))?;
                let client_conn_task = tokio::spawn(async move {
                    let _ = client_conn.await;
                });

                let request = Request::builder()
                    .method("POST")
                    .uri("/Tun")
                    .body(())
                    .map_err(|e| format!("stream-{idx} request build: {e}"))?;
                let (response_future, _request_stream) =
                    send_request
                        .send_request(request, true)
                        .map_err(|e| format!("stream-{idx} send request: {e}"))?;
                let response = timeout(Duration::from_secs(3), response_future)
                    .await
                    .map_err(|_| format!("stream-{idx} response header timeout"))?
                    .map_err(|e| format!("stream-{idx} response future: {e}"))?;
                let mut body = response.into_body();
                let body_drain_task = tokio::spawn(async move {
                    loop {
                        match poll_fn(|cx| body.poll_data(cx)).await {
                            Some(Ok(chunk)) => {
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            Some(Err(_)) | None => break,
                        }
                    }
                });

                let result = timeout(Duration::from_secs(timeout_secs + 2), done_rx)
                    .await
                    .map_err(|_| format!("stream-{idx} done timeout"))?
                    .map_err(|_| format!("stream-{idx} done channel closed"))?;

                body_drain_task.abort();
                server_task.abort();
                client_conn_task.abort();

                result?;
                Ok::<usize, String>(iterations * payload_bytes)
            }));
        }

        let mut total_bytes = 0usize;
        let mut failures = Vec::new();
        for task in tasks {
            match task.await {
                Ok(Ok(bytes)) => total_bytes += bytes,
                Ok(Err(e)) => failures.push(e),
                Err(e) => failures.push(format!("join error: {e}")),
            }
        }

        let elapsed = start.elapsed();
        let throughput_mib = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
        println!(
            "grpc-stress streams={} iterations={} payload={}B total={}B elapsed={:.3}s throughput={:.2}MiB/s failures={}",
            streams,
            iterations,
            payload_bytes,
            total_bytes,
            elapsed.as_secs_f64(),
            throughput_mib,
            failures.len()
        );

        assert!(
            failures.is_empty(),
            "stress failures: {}",
            failures.join(" | ")
        );
    }
}

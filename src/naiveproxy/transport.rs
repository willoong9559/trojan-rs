use bytes::{Buf, Bytes, BytesMut};
use h2::{Reason, RecvStream, SendStream};
use rand::Rng as _;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tracing::warn;

use crate::grpc::GrpcLimits;

const INIT_BUF: usize = 16 * 1024;
const MAX_PADDED_PAYLOAD_BYTES: usize = 1024;
const MAX_PLAIN_WRITE_BYTES: usize = 16 * 1024;
const FIRST_PADDINGS: u8 = 8;

/// An HTTP/2 CONNECT byte stream with NaiveProxy's negotiated first-eight
/// PaddedData records.  HTTP/2 DATA flow control is returned as data is
/// consumed, so a slow target cannot grow an unbounded receive buffer.
pub struct NaiveH2Transport {
    recv_stream: RecvStream,
    send_stream: SendStream<Bytes>,
    read_pending: BytesMut,
    read_remaining: usize,
    padding_remaining: usize,
    pending_release_capacity: usize,
    inbound_paddings_remaining: u8,
    outbound_paddings_remaining: u8,
    padding_enabled: bool,
    recv_closed: bool,
    send_closed: bool,
    end_stream_sent: bool,
    current_frame: Option<Bytes>,
    current_offset: usize,
    send_capacity_timeout: Duration,
    send_capacity_deadline: Option<Pin<Box<Sleep>>>,
    limits: GrpcLimits,
}

impl NaiveH2Transport {
    pub(crate) fn with_flow_control_timeout(
        recv_stream: RecvStream,
        send_stream: SendStream<Bytes>,
        send_capacity_timeout: Duration,
        limits: GrpcLimits,
        padding_enabled: bool,
    ) -> Self {
        Self {
            recv_stream,
            send_stream,
            read_pending: BytesMut::with_capacity(INIT_BUF.min(limits.max_read_buffer_bytes)),
            read_remaining: 0,
            padding_remaining: 0,
            pending_release_capacity: 0,
            inbound_paddings_remaining: padding_enabled.then_some(FIRST_PADDINGS).unwrap_or(0),
            outbound_paddings_remaining: padding_enabled.then_some(FIRST_PADDINGS).unwrap_or(0),
            padding_enabled,
            recv_closed: false,
            send_closed: false,
            end_stream_sent: false,
            current_frame: None,
            current_offset: 0,
            send_capacity_timeout,
            send_capacity_deadline: None,
            limits,
        }
    }

    fn release(&mut self, amount: usize) {
        let amount = amount.min(self.pending_release_capacity);
        if amount == 0 {
            return;
        }
        if let Err(error) = self.recv_stream.flow_control().release_capacity(amount) {
            warn!(%error, amount, "Failed to release NaiveProxy HTTP/2 flow-control capacity");
        }
        self.pending_release_capacity -= amount;
    }

    fn consume(&mut self, amount: usize) {
        self.read_pending.advance(amount);
        self.release(amount);
    }

    fn reset_read_buffer_if_needed(&mut self) {
        if self.read_pending.is_empty()
            && self.read_pending.capacity() >= self.limits.max_read_buffer_bytes
        {
            self.read_pending =
                BytesMut::with_capacity(INIT_BUF.min(self.limits.max_read_buffer_bytes));
        }
    }

    fn poll_recv_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self.recv_stream.poll_data(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                if self.read_pending.len() + chunk.len() > self.limits.max_read_buffer_bytes {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "NaiveProxy read buffer overflow",
                    )));
                }
                self.pending_release_capacity += chunk.len();
                self.read_pending.extend_from_slice(&chunk);
                Poll::Ready(Ok(true))
            }
            Poll::Ready(Some(Err(error))) => {
                self.recv_closed = true;
                if normal_close(&error) {
                    Poll::Ready(Ok(false))
                } else {
                    Poll::Ready(Err(h2_error(error, "NaiveProxy receive error")))
                }
            }
            Poll::Ready(None) => {
                self.recv_closed = true;
                Poll::Ready(Ok(false))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(frame) = &self.current_frame {
            if self.current_offset == frame.len() {
                self.current_frame = None;
                self.current_offset = 0;
                self.send_capacity_deadline = None;
                // Return any surplus reservation to other streams sharing the
                // HTTP/2 connection.
                self.send_stream.reserve_capacity(0);
                continue;
            }
            let capacity = self.send_stream.capacity();
            if capacity == 0 {
                let timeout = self.send_capacity_timeout;
                let deadline = self
                    .send_capacity_deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    self.send_closed = true;
                    self.send_stream.send_reset(Reason::CANCEL);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "NaiveProxy stream flow-control capacity timed out",
                    )));
                }
                self.send_stream
                    .reserve_capacity(frame.len() - self.current_offset);
                loop {
                    match self.send_stream.poll_capacity(cx) {
                        Poll::Ready(Some(Ok(cap))) if cap > 0 => break,
                        Poll::Ready(Some(Ok(_))) => continue,
                        Poll::Ready(Some(Err(error))) => {
                            return Poll::Ready(Err(h2_error(error, "NaiveProxy capacity error")))
                        }
                        Poll::Ready(None) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "NaiveProxy stream closed",
                            )))
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                continue;
            }
            self.send_capacity_deadline = None;
            let end = (self.current_offset + capacity).min(frame.len());
            let data = frame.slice(self.current_offset..end);
            self.send_stream
                .send_data(data, false)
                .map_err(|error| h2_error(error, "NaiveProxy send error"))?;
            self.current_offset = end;
        }
        Poll::Ready(Ok(()))
    }

    fn set_outbound_frame(&mut self, payload: &[u8]) {
        self.current_frame = Some(Bytes::copy_from_slice(payload));
        self.current_offset = 0;
    }
}

impl AsyncRead for NaiveH2Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_remaining > 0 && !self.read_pending.is_empty() {
                let count = self
                    .read_remaining
                    .min(buf.remaining())
                    .min(self.read_pending.len());
                buf.put_slice(&self.read_pending[..count]);
                self.consume(count);
                self.read_remaining -= count;
                self.reset_read_buffer_if_needed();
                return Poll::Ready(Ok(()));
            }
            if self.read_remaining > 0 {
                if self.recv_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NaiveProxy stream ended in padded payload",
                    )));
                }
                match self.poll_recv_data(cx) {
                    Poll::Ready(Ok(true)) => continue,
                    Poll::Ready(Ok(false)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "NaiveProxy stream ended in padded payload",
                        )));
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.read_remaining == 0 && self.padding_remaining > 0 {
                if self.read_pending.len() >= self.padding_remaining {
                    let count = self.padding_remaining;
                    self.consume(count);
                    self.padding_remaining = 0;
                    self.reset_read_buffer_if_needed();
                    continue;
                }
                if self.recv_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NaiveProxy stream ended in padding",
                    )));
                }
                match self.poll_recv_data(cx) {
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.read_remaining == 0 && self.inbound_paddings_remaining > 0 {
                if self.read_pending.len() >= 3 {
                    let payload_len =
                        u16::from_be_bytes([self.read_pending[0], self.read_pending[1]]) as usize;
                    let padding_len = self.read_pending[2] as usize;
                    self.consume(3);
                    self.read_remaining = payload_len;
                    self.padding_remaining = padding_len;
                    self.inbound_paddings_remaining -= 1;
                    continue;
                }
                if self.recv_closed {
                    if self.read_pending.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NaiveProxy stream ended in padded header",
                    )));
                }
                match self.poll_recv_data(cx) {
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if !self.read_pending.is_empty() {
                let count = buf.remaining().min(self.read_pending.len());
                buf.put_slice(&self.read_pending[..count]);
                self.consume(count);
                self.reset_read_buffer_if_needed();
                return Poll::Ready(Ok(()));
            }
            if self.recv_closed {
                return Poll::Ready(Ok(()));
            }
            match self.poll_recv_data(cx) {
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NaiveH2Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.send_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "NaiveProxy transport closed",
            )));
        }
        match self.poll_send_frame(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.padding_enabled && self.outbound_paddings_remaining > 0 {
            // Send only complete padded records. A peer is permitted to wait
            // for the entire record before returning connection-level credit.
            loop {
                let capacity = self.send_stream.capacity();
                if capacity >= 4 {
                    self.send_capacity_deadline = None;
                    let padding_limit = (capacity - 4).min(255);
                    let padding_len = rand::rng().random_range(0..=padding_limit);
                    let count = buf
                        .len()
                        .min(MAX_PADDED_PAYLOAD_BYTES)
                        .min(capacity - 3 - padding_len);
                    let mut frame = BytesMut::with_capacity(3 + count + padding_len);
                    frame.extend_from_slice(&(count as u16).to_be_bytes());
                    frame.extend_from_slice(&[padding_len as u8]);
                    frame.extend_from_slice(&buf[..count]);
                    frame.resize(frame.len() + padding_len, 0);
                    self.send_stream
                        .send_data(frame.freeze(), false)
                        .map_err(|error| h2_error(error, "NaiveProxy send error"))?;
                    self.outbound_paddings_remaining -= 1;
                    self.send_stream.reserve_capacity(0);
                    return Poll::Ready(Ok(count));
                }
                let timeout = self.send_capacity_timeout;
                let deadline = self
                    .send_capacity_deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    self.send_closed = true;
                    self.send_stream.send_reset(Reason::CANCEL);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "NaiveProxy stream flow-control capacity timed out",
                    )));
                }
                self.send_stream
                    .reserve_capacity(buf.len().min(MAX_PADDED_PAYLOAD_BYTES) + 3 + 255);
                match self.send_stream.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(cap))) if cap >= 4 => continue,
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(h2_error(error, "NaiveProxy capacity error")))
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "NaiveProxy stream closed",
                        )))
                    }
                }
            }
        }
        let count = buf.len().min(MAX_PLAIN_WRITE_BYTES);
        self.set_outbound_frame(&buf[..count]);
        let _ = self.poll_send_frame(cx);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send_frame(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        self.send_closed = true;
        if !self.end_stream_sent {
            self.end_stream_sent = true;
            self.send_stream
                .send_data(Bytes::new(), true)
                .map_err(|error| h2_error(error, "NaiveProxy end stream error"))?;
        }
        Poll::Ready(Ok(()))
    }
}

fn normal_close(error: &h2::Error) -> bool {
    matches!(error.reason(), Some(Reason::NO_ERROR | Reason::CANCEL))
        || error.is_io()
        || error.is_reset()
}

fn h2_error(error: h2::Error, context: &str) -> io::Error {
    if normal_close(&error) {
        io::Error::new(io::ErrorKind::BrokenPipe, "NaiveProxy stream closed")
    } else {
        io::Error::other(format!("{context}: {error}"))
    }
}

#[cfg(test)]
mod padded_eof_tests {
    use super::*;
    use crate::grpc::GrpcLimits;
    use h2::{client, server};
    use http::{Request, Response};
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    async fn read_padded(wire: &'static [u8]) -> (Vec<u8>, Option<io::ErrorKind>) {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut connection = server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(Response::builder().status(200).body(()).unwrap(), false)
                .unwrap();
            let mut limits = GrpcLimits::default();
            limits.max_inbound_hunk_bytes = 1;
            let mut stream = NaiveH2Transport::with_flow_control_timeout(
                request.into_body(),
                send,
                Duration::from_secs(3),
                limits,
                true,
            );
            tokio::spawn(async move {
                let mut data = Vec::new();
                let result = stream.read_to_end(&mut data).await;
                let _ = tx.send((data, result.err().map(|e| e.kind())));
            });
            while connection.accept().await.is_some() {}
        });
        let (mut sender, connection) = client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(connection);
        let request = Request::builder()
            .method("CONNECT")
            .uri("example.com:443")
            .body(())
            .unwrap();
        let (_response, mut body) = sender.send_request(request, false).unwrap();
        body.send_data(Bytes::from_static(wire), true).unwrap();
        let result = timeout(Duration::from_secs(3), rx).await.unwrap().unwrap();
        server_task.abort();
        driver.abort();
        result
    }

    #[tokio::test]
    async fn record_boundary_eof_and_truncation() {
        assert_eq!(read_padded(b"").await, (vec![], None));
        assert_eq!(
            read_padded(&[0, 3, 2, b'a', b'b', b'c', 0, 0]).await,
            (b"abc".to_vec(), None)
        );
        assert_eq!(
            read_padded(&[0, 3, 0, b'a', b'b']).await,
            (b"ab".to_vec(), Some(io::ErrorKind::UnexpectedEof))
        );
        assert_eq!(
            read_padded(&[0, 3, 2, b'a', b'b', b'c', 0]).await,
            (b"abc".to_vec(), Some(io::ErrorKind::UnexpectedEof))
        );
        assert_eq!(
            read_padded(&[0, 3]).await,
            (vec![], Some(io::ErrorKind::UnexpectedEof))
        );
    }
}

#[cfg(test)]
mod send_flow_tests {
    use super::*;
    use futures_util::future::poll_fn;
    use h2::{client, server};
    use http::{Request, Response};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    async fn check_released_capacity(padding: bool) {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let (capacity_tx, capacity_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut connection = server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(Response::builder().status(200).body(()).unwrap(), false)
                .unwrap();
            let mut stream = NaiveH2Transport::with_flow_control_timeout(
                request.into_body(),
                send,
                Duration::from_secs(3),
                GrpcLimits::default(),
                padding,
            );
            tokio::spawn(async move {
                stream.write_all(b"A").await.unwrap();
                stream.flush().await.unwrap();
                capacity_tx.send(stream.send_stream.capacity()).unwrap();
                std::future::pending::<()>().await;
                drop(stream);
            });
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(Response::builder().status(200).body(()).unwrap(), false)
                .unwrap();
            tokio::spawn(async move {
                let mut stream = NaiveH2Transport::with_flow_control_timeout(
                    request.into_body(),
                    send,
                    Duration::from_secs(3),
                    GrpcLimits::default(),
                    padding,
                );
                if padding {
                    for _ in 0..FIRST_PADDINGS {
                        stream.write_all(b"B").await.unwrap();
                    }
                }
                let payload = vec![0x5a; MAX_PLAIN_WRITE_BYTES + 1];
                assert_eq!(stream.write(&payload).await.unwrap(), 16 * 1024);
                stream.shutdown().await.unwrap();
            });
            while connection.accept().await.is_some() {}
        });
        let (mut sender, connection) = client::Builder::new()
            .initial_window_size(511)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let request = || {
            Request::builder()
                .method("CONNECT")
                .uri("example.com:443")
                .body(())
                .unwrap()
        };
        let (first, _) = sender.send_request(request(), true).unwrap();
        let _first_body = first.await.unwrap().into_body();
        let capacity = timeout(Duration::from_secs(3), capacity_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(capacity, 0, "idle stream retained shared capacity");
        sender = sender.ready().await.unwrap();
        let (second, _) = sender.send_request(request(), true).unwrap();
        let mut body = second.await.unwrap().into_body();
        let mut data = Vec::new();
        while let Some(chunk) = timeout(Duration::from_secs(3), poll_fn(|cx| body.poll_data(cx)))
            .await
            .unwrap()
        {
            let chunk = chunk.unwrap();
            data.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        let mut wire = data.as_slice();
        if padding {
            for _ in 0..FIRST_PADDINGS {
                assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 1);
                assert_eq!(wire[3], b'B');
                wire = &wire[4 + wire[2] as usize..];
            }
        }
        assert_eq!(wire, vec![0x5a; 16 * 1024]);
        server_task.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn idle_stream_releases_shared_send_capacity() {
        check_released_capacity(false).await;
        check_released_capacity(true).await;
    }
}

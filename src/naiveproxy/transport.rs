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

use crate::grpc::{GrpcLimits, MAX_FRAME_SIZE};

const INIT_BUF: usize = 16 * 1024;
// Keep the same small, fair outbound unit as the gRPC transport.  NaiveProxy
// wraps the first eight units in its PaddedData record format.
const MAX_OUTBOUND_PAYLOAD_BYTES: usize = 1024;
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
                continue;
            }
            let capacity = self.send_stream.capacity();
            if capacity == 0 {
                let deadline = self.send_capacity_deadline.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(self.send_capacity_timeout))
                });
                if deadline.as_mut().poll(cx).is_ready() {
                    self.send_closed = true;
                    self.send_stream.send_reset(Reason::CANCEL);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "NaiveProxy stream flow-control capacity timed out",
                    )));
                }
                self.send_stream.reserve_capacity(MAX_FRAME_SIZE as usize);
                match self.send_stream.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(cap))) if cap > 0 => continue,
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(h2_error(error, "NaiveProxy capacity error")))
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "NaiveProxy stream closed",
                        )))
                    }
                    Poll::Ready(Some(Ok(_))) | Poll::Pending => return Poll::Pending,
                }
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
        if self.padding_enabled && self.outbound_paddings_remaining > 0 {
            self.outbound_paddings_remaining -= 1;
            let padding_len = rand::rng().random_range(0..=255usize);
            let mut frame = BytesMut::with_capacity(3 + payload.len() + padding_len);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(&[padding_len as u8]);
            frame.extend_from_slice(payload);
            frame.resize(frame.len() + padding_len, 0);
            self.current_frame = Some(frame.freeze());
        } else {
            self.current_frame = Some(Bytes::copy_from_slice(payload));
        }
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
                    if payload_len > self.limits.max_inbound_hunk_bytes {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "NaiveProxy padded payload exceeds configured maximum",
                        )));
                    }
                    self.consume(3);
                    self.read_remaining = payload_len;
                    self.padding_remaining = padding_len;
                    self.inbound_paddings_remaining -= 1;
                    continue;
                }
                if self.recv_closed {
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
        let count = buf.len().min(MAX_OUTBOUND_PAYLOAD_BYTES);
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

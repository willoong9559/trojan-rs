//! VLESS Vision padding transport.
use bytes::{Buf, Bytes, BytesMut};
use rand::Rng;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HEADER_LEN: usize = 5;
const UUID_LEN: usize = 16;
const MAX_WRITE: usize = 32 * 1024;
// A ServerHello's extensions have a 16-bit length, plus its fixed fields.
const MAX_SERVER_HELLO: usize = 65535 + 256;

/// An outer TLS transport able to transition its read side to the raw socket.
///
/// Implementations must preserve TLS plaintext, buffered ciphertext and any
/// raw bytes already read from the socket, maintaining their original order.
/// The caller must ensure the switch occurs at a safe TLS record boundary.
pub trait VisionSwitch {
    fn poll_switch_direct_read(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_switch_direct_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Vision direct write unavailable",
        )))
    }
}

#[derive(Default)]
struct DownlinkDetector {
    first_handshake: BytesMut,
    handshake_len: Option<usize>,
    enabled: bool,
    disabled: bool,
    records_remaining: usize,
    record_header: [u8; 5],
    header_len: usize,
    current_app: bool,
}

impl DownlinkDetector {
    /// Byte offset of a complete application-data record in this write.
    fn observe(&mut self, input: &[u8]) -> Option<usize> {
        self.track(input)
    }

    fn track(&mut self, mut bytes: &[u8]) -> Option<usize> {
        let original_len = bytes.len();
        while !bytes.is_empty() && !self.disabled {
            if self.records_remaining > 0 {
                let mut n = self.records_remaining.min(bytes.len());
                if !self.enabled {
                    // Buffer only the ServerHello handshake; handshake
                    // fragments may span records or share a record with a
                    // following handshake message.
                    let needed = self.handshake_len.unwrap_or(4) - self.first_handshake.len();
                    n = n.min(needed);
                    self.first_handshake.extend_from_slice(&bytes[..n]);
                }
                self.records_remaining -= n;
                bytes = &bytes[n..];
                if !self.enabled && self.handshake_len.is_none() && self.first_handshake.len() == 4
                {
                    let h = &self.first_handshake;
                    let total = 4 + ((h[1] as usize) << 16 | (h[2] as usize) << 8 | h[3] as usize);
                    if h[0] != 2 || total > MAX_SERVER_HELLO {
                        self.disabled = true;
                        return None;
                    }
                    self.handshake_len = Some(total);
                }
                if !self.enabled && self.handshake_len == Some(self.first_handshake.len()) {
                    if !is_tls13_server_hello(&self.first_handshake) {
                        self.disabled = true;
                        return None;
                    }
                    self.enabled = true;
                    self.first_handshake.clear();
                }
                if self.records_remaining == 0 && self.current_app {
                    return Some(original_len - bytes.len());
                }
                continue;
            }
            let n = (5 - self.header_len).min(bytes.len());
            self.record_header[self.header_len..self.header_len + n].copy_from_slice(&bytes[..n]);
            self.header_len += n;
            bytes = &bytes[n..];
            if self.header_len == 5 {
                if self.record_header[1..3] != [3, 3]
                    || !matches!(self.record_header[0], 20..=23)
                    || (!self.enabled && self.record_header[0] != 22)
                {
                    self.disabled = true;
                    return None;
                }
                self.records_remaining =
                    u16::from_be_bytes([self.record_header[3], self.record_header[4]]) as usize;
                self.current_app = self.record_header[0] == 23;
                self.header_len = 0;
                if self.records_remaining > 16384 + 256
                    || (self.current_app && self.records_remaining < 17)
                {
                    self.disabled = true;
                    return None;
                }
            }
        }
        None
    }
}

fn is_tls13_server_hello(record: &[u8]) -> bool {
    if record.len() < 44 || record[0] != 2 {
        return false;
    }
    let handshake_len =
        (usize::from(record[1]) << 16) | (usize::from(record[2]) << 8) | usize::from(record[3]);
    if handshake_len + 4 != record.len() || record[4..6] != [3, 3] {
        return false;
    }
    let session_len = record[38] as usize;
    let pos = 39 + session_len;
    if pos + 5 > record.len() {
        return false;
    }
    let cipher = u16::from_be_bytes([record[pos], record[pos + 1]]);
    if !matches!(cipher, 0x1301..=0x1304) || record[pos + 2] != 0 {
        return false;
    }
    let extensions_len = u16::from_be_bytes([record[pos + 3], record[pos + 4]]) as usize;
    let mut i = pos + 5;
    if i + extensions_len != record.len() {
        return false;
    }
    while i + 4 <= record.len() {
        let kind = u16::from_be_bytes([record[i], record[i + 1]]);
        let len = u16::from_be_bytes([record[i + 2], record[i + 3]]) as usize;
        i += 4;
        if i + len > record.len() {
            return false;
        }
        if kind == 43 {
            return len == 2 && record[i..i + 2] == [3, 4];
        }
        i += len;
    }
    false
}

/// Decodes Vision padding and emits a padded initial response followed by a
/// normal encrypted stream. Command 2 delegates the read-side transition to
/// the outer transport; it is never treated as ordinary TLS plaintext.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    incoming: BytesMut,
    first_read: bool,
    raw_read: bool,
    switch_pending: bool,
    content_left: usize,
    padding_left: usize,
    command: u8,
    have_header: bool,
    first_write: bool,
    write_padding: bool,
    write_switch_pending: bool,
    detector: DownlinkDetector,
    outgoing: Bytes,
    offset: usize,
    eof: bool,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, uuid: [u8; 16], initial: Bytes) -> Self {
        Self {
            inner,
            uuid,
            incoming: BytesMut::from(initial.as_ref()),
            first_read: true,
            raw_read: false,
            switch_pending: false,
            content_left: 0,
            padding_left: 0,
            command: 0,
            have_header: false,
            first_write: true,
            write_padding: true,
            write_switch_pending: false,
            detector: DownlinkDetector::default(),
            outgoing: Bytes::new(),
            offset: 0,
            eof: false,
        }
    }

    fn poll_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + VisionSwitch + Unpin,
    {
        while self.offset < self.outgoing.len() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.offset..]) {
                Poll::Ready(Ok(n)) if n > 0 => n,
                Poll::Ready(Ok(_)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.offset += n;
        }
        self.outgoing = Bytes::new();
        self.offset = 0;
        if self.write_switch_pending {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            match Pin::new(&mut self.inner).poll_switch_direct_write(cx) {
                Poll::Ready(Ok(())) => {
                    tracing::debug!("Vision downlink switched to direct TCP");
                    self.write_switch_pending = false;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + VisionSwitch + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.switch_pending {
                // Plaintext already returned by the TLS reader precedes any raw
                // socket bytes and must be delivered before the transition.
                if !self.incoming.is_empty() {
                    let n = out.remaining().min(self.incoming.len());
                    out.put_slice(&self.incoming.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                match Pin::new(&mut self.inner).poll_switch_direct_read(cx) {
                    Poll::Ready(Ok(())) => {
                        self.switch_pending = false;
                        self.raw_read = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.raw_read {
                if !self.incoming.is_empty() {
                    let n = out.remaining().min(self.incoming.len());
                    out.put_slice(&self.incoming.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, out);
            }
            if self.first_read && self.incoming.len() >= UUID_LEN {
                if self.incoming[..UUID_LEN] != self.uuid {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Vision UUID",
                    )));
                }
                self.incoming.advance(UUID_LEN);
                self.first_read = false;
            }
            if !self.first_read && !self.have_header && self.incoming.len() >= HEADER_LEN {
                self.command = self.incoming[0];
                if self.command > 2 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Vision command",
                    )));
                }
                self.content_left =
                    u16::from_be_bytes([self.incoming[1], self.incoming[2]]) as usize;
                self.padding_left =
                    u16::from_be_bytes([self.incoming[3], self.incoming[4]]) as usize;
                self.incoming.advance(HEADER_LEN);
                self.have_header = true;
            }
            if self.have_header && self.content_left > 0 && !self.incoming.is_empty() {
                let n = self
                    .content_left
                    .min(self.incoming.len())
                    .min(out.remaining());
                out.put_slice(&self.incoming.split_to(n));
                self.content_left -= n;
                return Poll::Ready(Ok(()));
            }
            if self.have_header && self.content_left == 0 {
                let n = self.padding_left.min(self.incoming.len());
                self.incoming.advance(n);
                self.padding_left -= n;
                if self.padding_left == 0 {
                    self.have_header = false;
                    match self.command {
                        0 => continue,
                        1 => {
                            self.raw_read = true;
                            continue;
                        }
                        2 => {
                            self.switch_pending = true;
                            continue;
                        }
                        _ => unreachable!(),
                    }
                }
            }
            if self.eof {
                if !self.first_read && !self.have_header && self.incoming.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete Vision padding",
                )));
            }
            let mut chunk = [0u8; 8192];
            let mut read = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => self.eof = true,
                Poll::Ready(Ok(())) => self.incoming.extend_from_slice(read.filled()),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + VisionSwitch + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_outgoing(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.write_padding {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let limit = buf.len().min(MAX_WRITE);
        let direct_end = self.detector.observe(&buf[..limit]);
        let n = direct_end.unwrap_or(limit);
        let direct = direct_end.is_some();
        let end = !direct && self.detector.disabled;
        let padding = rand::rng().random_range(0..=255usize);
        let mut frame = BytesMut::with_capacity(UUID_LEN + HEADER_LEN + n + padding);
        if self.first_write {
            frame.extend_from_slice(&self.uuid);
        }
        frame.extend_from_slice(&[
            if direct {
                2
            } else if end {
                1
            } else {
                0
            },
            (n >> 8) as u8,
            n as u8,
            (padding >> 8) as u8,
            padding as u8,
        ]);
        frame.extend_from_slice(&buf[..n]);
        frame.resize(frame.len() + padding, 0);
        self.outgoing = frame.freeze();
        self.first_write = false;
        if direct || end {
            self.write_padding = false;
        }
        if direct {
            self.write_switch_pending = true;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_outgoing(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_outgoing(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hello(cipher: u16, tls13: bool) -> Vec<u8> {
        let mut out = vec![22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
        out.extend_from_slice(&[0; 32]);
        out.push(0);
        out.extend_from_slice(&cipher.to_be_bytes());
        out.extend_from_slice(&[0, 0, 6, 0, 43, 0, 2, 3, if tls13 { 4 } else { 3 }]);
        out
    }

    #[test]
    fn detector_switches_only_after_tls13_serverhello_at_record_boundary() {
        let mut detector = DownlinkDetector::default();
        let handshake = hello(0x1301, true);
        assert_eq!(detector.observe(&handshake[..13]), None);
        assert_eq!(detector.observe(&handshake[13..]), None);
        assert!(detector.enabled);
        let mut app = vec![23, 3, 3, 0, 17];
        app.extend_from_slice(&[1; 17]);
        assert_eq!(detector.observe(&app), Some(app.len()));
        for hello in [hello(0x1305, true), hello(0x1301, false)] {
            let mut detector = DownlinkDetector::default();
            assert_eq!(detector.observe(&hello), None);
            assert_eq!(detector.observe(&app), None);
        }
        let mut detector = DownlinkDetector::default();
        assert_eq!(detector.observe(&hello(0x1301, true)), None);
        assert_eq!(detector.observe(&[22, 3, 3, 0, 3, 1]), None);
        assert_eq!(detector.observe(&[23, 3, 3, 0, 2, 1, 2]), None);

        let mut detector = DownlinkDetector::default();
        assert_eq!(detector.observe(&hello(0x1301, true)), None);
        let mut full = vec![23, 3, 3, 0x40, 0x00];
        full.extend_from_slice(&[0; 16384]);
        full.extend_from_slice(&app);
        assert_eq!(detector.observe(&full), Some(16389));

        let mut detector = DownlinkDetector::default();
        let mut combined = hello(0x1301, true);
        combined.extend_from_slice(&app);
        combined.extend_from_slice(b"next");
        assert_eq!(detector.observe(&combined), Some(combined.len() - 4));

        let mut detector = DownlinkDetector::default();
        assert_eq!(detector.observe(&hello(0x1301, true)), None);
        assert_eq!(detector.observe(&app[..9]), None);
        let mut suffix = app[9..].to_vec();
        suffix.extend_from_slice(b"following raw data");
        assert_eq!(detector.observe(&suffix), Some(app.len() - 9));
    }

    #[test]
    fn detector_handles_fragmented_and_coalesced_server_hello() {
        let hello = hello(0x1301, true);
        let body = &hello[5..];
        let mut app = vec![23, 3, 3, 0, 17];
        app.extend_from_slice(&[1; 17]);

        // A handshake message may be split between TLS records at any byte.
        for split in 1..body.len() {
            let mut records = vec![22, 3, 3, 0, split as u8];
            records.extend_from_slice(&body[..split]);
            records.extend_from_slice(&[22, 3, 3, 0, (body.len() - split) as u8]);
            records.extend_from_slice(&body[split..]);
            records.extend_from_slice(&app);
            let mut detector = DownlinkDetector::default();
            for byte in &records[..records.len() - 1] {
                assert_eq!(detector.observe(std::slice::from_ref(byte)), None);
            }
            assert_eq!(detector.observe(&records[records.len() - 1..]), Some(1));
            assert!(detector.enabled, "split {split}");
        }

        // A record may carry another handshake after the ServerHello.
        let mut combined = hello.clone();
        combined[4] += 4;
        combined.extend_from_slice(&[8, 0, 0, 0]);
        combined.extend_from_slice(&app);
        combined.extend_from_slice(b"next");
        let mut detector = DownlinkDetector::default();
        assert_eq!(detector.observe(&combined), Some(combined.len() - 4));
    }

    #[test]
    fn detector_rejects_oversized_handshake_without_buffering_it() {
        let mut detector = DownlinkDetector::default();
        assert_eq!(
            detector.observe(&[22, 3, 3, 0, 4, 2, 0xff, 0xff, 0xff]),
            None
        );
        assert!(detector.disabled);
        assert_eq!(detector.first_handshake.len(), 4);
    }

    #[test]
    fn detector_checks_fragmented_hello_and_application_record_boundaries() {
        let hello = hello(0x1301, true);
        let body = &hello[5..];
        let mut detector = DownlinkDetector::default();
        let mut first = vec![22, 3, 3, 0, 2];
        first.extend_from_slice(&body[..2]);
        assert_eq!(detector.observe(&first), None);
        assert_eq!(detector.observe(&[23, 3, 3, 0, 17]), None);
        assert!(detector.disabled);

        let mut fragmented = vec![22, 3, 3, 0, 2];
        fragmented.extend_from_slice(&body[..2]);
        fragmented.extend_from_slice(&[22, 3, 3, 0, (body.len() - 2) as u8]);
        fragmented.extend_from_slice(&body[2..]);
        let mut detector = DownlinkDetector::default();
        assert_eq!(detector.observe(&fragmented), None);
        let mut app = vec![23, 3, 3, 0, 17];
        app.extend_from_slice(&[0x44; 17]);
        assert_eq!(detector.observe(&app[..10]), None);
        let mut rest = app[10..].to_vec();
        rest.extend_from_slice(b"trailing");
        assert_eq!(detector.observe(&rest), Some(app.len() - 10));
    }

    #[derive(Default)]
    struct CaptureWriter {
        tls: Vec<u8>,
        raw: Vec<u8>,
        flushed: bool,
        direct: bool,
    }

    impl VisionSwitch for CaptureWriter {
        fn poll_switch_direct_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_switch_direct_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(
                self.flushed,
                "outer TLS must be flushed before direct write"
            );
            self.direct = true;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CaptureWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.direct {
                self.raw.extend_from_slice(data);
            } else {
                self.tls.extend_from_slice(data);
            }
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushed = true;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn split_record_switches_at_boundary_and_preserves_trailing_data() {
        let id = [7; 16];
        let mut stream = VisionStream::new(CaptureWriter::default(), id, Bytes::new());
        let handshake = hello(0x1301, true);
        let mut app = vec![23, 3, 3, 0, 17];
        app.extend_from_slice(&[1; 17]);
        stream.write_all(&handshake[..13]).await.unwrap();
        let mut middle = handshake[13..].to_vec();
        middle.extend_from_slice(&app[..9]);
        stream.write_all(&middle).await.unwrap();
        let mut suffix = app[9..].to_vec();
        suffix.extend_from_slice(b"raw-tail");
        stream.write_all(&suffix).await.unwrap();
        stream.flush().await.unwrap();
        assert!(stream.inner.direct);
        assert_eq!(stream.inner.raw, b"raw-tail");
        let mut wire = &stream.inner.tls[16..];
        let mut content = Vec::new();
        let mut commands = Vec::new();
        while !wire.is_empty() {
            let n = u16::from_be_bytes([wire[1], wire[2]]) as usize;
            let padding = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            commands.push(wire[0]);
            content.extend_from_slice(&wire[5..5 + n]);
            wire = &wire[5 + n + padding..];
        }
        assert_eq!(commands, [0, 0, 2]);
        assert_eq!(content, [handshake, app].concat());
    }

    impl VisionSwitch for tokio::io::DuplexStream {
        fn poll_switch_direct_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no raw TLS socket",
            )))
        }
    }

    struct Switchable {
        encrypted: Bytes,
        raw: Bytes,
        switched: bool,
        pending_once: bool,
    }

    impl AsyncRead for Switchable {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let data = if self.switched {
                &mut self.raw
            } else {
                &mut self.encrypted
            };
            let n = data.len().min(buf.remaining());
            buf.put_slice(&data.split_to(n));
            Poll::Ready(Ok(()))
        }
    }

    impl VisionSwitch for Switchable {
        fn poll_switch_direct_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pending_once {
                self.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.switched = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fragmented_frames_and_end() {
        let (mut client, server) = tokio::io::duplex(1024);
        let id = [42u8; 16];
        let task = tokio::spawn(async move {
            let mut wire = id.to_vec();
            wire.extend_from_slice(&[0, 0, 3, 0, 2, b'a', b'b', b'c', 0, 0]);
            wire.extend_from_slice(&[1, 0, 2, 0, 1, b'd', b'e', 0, b'f']);
            for byte in wire {
                client.write_all(&[byte]).await.unwrap();
            }
        });
        let mut stream = VisionStream::new(server, id, Bytes::new());
        let mut data = [0; 6];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"abcdef");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn eof_at_padding_frame_boundary_is_clean() {
        let (mut client, server) = tokio::io::duplex(128);
        let id = [5u8; 16];
        client.write_all(&id).await.unwrap();
        client.write_all(&[0, 0, 1, 0, 0, b'a']).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream = VisionStream::new(server, id, Bytes::new());
        let mut result = Vec::new();
        stream.read_to_end(&mut result).await.unwrap();
        assert_eq!(result, b"a");
    }

    #[tokio::test]
    async fn refuses_direct_command() {
        let (mut client, server) = tokio::io::duplex(128);
        let id = [7u8; 16];
        client.write_all(&id).await.unwrap();
        client.write_all(&[2, 0, 0, 0, 0]).await.unwrap();
        let mut stream = VisionStream::new(server, id, Bytes::new());
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[tokio::test]
    async fn direct_switch_waits_for_outer_transport_before_reading_raw() {
        let id = [9u8; 16];
        let mut encrypted = id.to_vec();
        encrypted.extend_from_slice(&[2, 0, 1, 0, 1, b'a', 0]);
        let inner = Switchable {
            encrypted: encrypted.into(),
            raw: Bytes::from_static(b"raw"),
            switched: false,
            pending_once: true,
        };
        let mut stream = VisionStream::new(inner, id, Bytes::new());
        let mut data = [0u8; 4];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"araw");
        assert!(stream.inner.switched);
    }

    #[tokio::test]
    async fn direct_switch_delivers_trailing_plaintext_before_raw() {
        let id = [9u8; 16];
        let mut encrypted = id.to_vec();
        encrypted.extend_from_slice(&[2, 0, 0, 0, 0, b'x']);
        let inner = Switchable {
            encrypted: encrypted.into(),
            raw: Bytes::from_static(b"y"),
            switched: false,
            pending_once: false,
        };
        let mut stream = VisionStream::new(inner, id, Bytes::new());
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        assert!(!stream.inner.switched);
        assert_eq!(stream.read_u8().await.unwrap(), b'y');
        assert!(stream.inner.switched);
    }

    #[tokio::test]
    async fn first_write_has_uuid_and_end_frame_then_raw() {
        let (mut client, server) = tokio::io::duplex(4096);
        let id = [3u8; 16];
        let mut stream = VisionStream::new(server, id, Bytes::new());
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut header = [0u8; 21];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..16], &id);
        assert_eq!(header[16], 1);
        assert_eq!(u16::from_be_bytes([header[17], header[18]]), 5);
        let pad = u16::from_be_bytes([header[19], header[20]]) as usize;
        let mut payload = vec![0; 5 + pad];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload[..5], b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
        let mut raw = [0u8; 5];
        client.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"world");
    }
}

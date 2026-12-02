//! Opt-in boundary detection for the legacy `xtls-rprx-direct` flow.
//!
//! The caller owns TLS I/O and must only switch after the indicated plaintext
//! has been delivered and pending encrypted records have been flushed. Read
//! detection must be fed one complete decrypted outer TLS record at a time.
//! This module does not alter ordinary TLS or REALITY connections.

const TLS13_MAX_CIPHERTEXT: usize = 16_384 + 256;
const MAX_PROBES: u8 = 10;

fn inner_app_record_len(data: &[u8]) -> Option<usize> {
    if data.len() < 5 || data[..3] != [23, 3, 3] {
        return None;
    }
    let len = u16::from_be_bytes([data[3], data[4]]) as usize;
    (len <= TLS13_MAX_CIPHERTEXT).then_some(len + 5)
}

/// Legacy Direct inbound record detector, created only after request authentication.
#[derive(Debug, Default)]
pub struct LegacyRead {
    probes: u8,
    expected: Option<usize>,
    seen: usize,
    disabled: bool,
    direct: bool,
}

impl LegacyRead {
    /// Construct a fresh detector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe a **complete decrypted TLS application record**.
    /// Returns true once the record completes the switch boundary. Drain all
    /// already-decrypted plaintext before reading the underlying socket.
    pub fn on_plaintext_record(&mut self, data: &[u8], tls13: bool) -> bool {
        if self.direct {
            return true;
        }
        if self.disabled {
            return false;
        }
        if self.expected.is_none() && data.len() >= 5 {
            if !tls13 {
                self.disabled = true;
                return false;
            }
            self.probes += 1;
            if let Some(len) = inner_app_record_len(data) {
                self.expected = Some(len);
                self.probes = 0;
            } else if self.probes == MAX_PROBES {
                self.disabled = true;
            }
        }
        if let Some(total) = self.expected {
            self.seen = self.seen.saturating_add(data.len());
            if self.seen == total {
                self.direct = true;
            }
        }
        self.direct
    }

    /// Whether probing stopped without switching to direct.
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
}

/// How the caller should send a slice supplied to `observe_write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAction {
    /// Send this many bytes through TLS.
    Tls(usize),
    /// Send this prefix through TLS, flush it, then switch to direct I/O.
    TlsThenDirect(usize),
    /// The caller has switched; send all further bytes directly.
    Direct,
}

/// Legacy Direct outbound detector.
#[derive(Debug, Default, Clone)]
pub struct LegacyWrite {
    probes: u8,
    remaining: Option<usize>,
    disabled: bool,
    direct: bool,
}

impl LegacyWrite {
    /// Construct a fresh detector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Process the next application write and return how much must use TLS.
    /// Call again with any unsent suffix after completing the switch.
    pub fn observe_write(&mut self, data: &[u8], tls13: bool) -> WriteAction {
        if self.direct {
            return WriteAction::Direct;
        }
        if self.disabled {
            return WriteAction::Tls(data.len());
        }
        if self.remaining.is_none() && data.len() >= 5 {
            if !tls13 {
                self.disabled = true;
                return WriteAction::Tls(data.len());
            }
            self.probes += 1;
            if let Some(len) = inner_app_record_len(data) {
                self.remaining = Some(len);
                self.probes = 0;
            } else if self.probes == MAX_PROBES {
                self.disabled = true;
                return WriteAction::Tls(data.len());
            }
        }
        if let Some(remaining) = self.remaining {
            let n = data.len().min(remaining);
            let left = remaining - n;
            self.remaining = Some(left);
            if left == 0 {
                self.direct = true;
                return WriteAction::TlsThenDirect(n);
            }
        }
        WriteAction::Tls(data.len())
    }

    /// Whether probing stopped without switching to direct.
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_switches_only_at_exact_outer_record_boundary() {
        let mut s = LegacyRead::new();
        assert!(!s.on_plaintext_record(b"GET / HTTP/1.1", true));
        assert!(!s.on_plaintext_record(&[23, 3, 3, 0, 4, 1, 2], true));
        assert!(s.on_plaintext_record(&[3, 4], true));
        assert!(s.on_plaintext_record(b"next", true));
        let mut overshoot = LegacyRead::new();
        assert!(!overshoot.on_plaintext_record(&[23, 3, 3, 0, 1, 5, 6], true));
        assert!(!overshoot.on_plaintext_record(b"later", true));
    }

    #[test]
    fn write_switches_at_first_complete_inner_record() {
        let mut s = LegacyWrite::new();
        assert_eq!(s.observe_write(b"HTTP/1.1", true), WriteAction::Tls(8));
        assert_eq!(
            s.observe_write(&[23, 3, 3, 0, 4, 1, 2], true),
            WriteAction::Tls(7)
        );
        assert_eq!(
            s.observe_write(&[3, 4, 9, 8], true),
            WriteAction::TlsThenDirect(2)
        );
        assert_eq!(s.observe_write(&[9, 8], true), WriteAction::Direct);
    }

    #[test]
    fn disable_after_ten_unmatched_records_or_tls12() {
        let mut r = LegacyRead::new();
        let mut w = LegacyWrite::new();
        for _ in 0..10 {
            assert!(!r.on_plaintext_record(b"hello", true));
            assert_eq!(w.observe_write(b"hello", true), WriteAction::Tls(5));
        }
        assert!(r.is_disabled());
        assert!(w.is_disabled());
        assert!(!LegacyRead::new().on_plaintext_record(&[23, 3, 3, 0, 1, 1], false));
    }
}

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone)]
pub(crate) struct ConnectionLimits {
    pub(crate) active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    settings: Arc<RwLock<ConnectionLimitSettings>>,
    per_ip_connections: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

#[derive(Clone, Copy)]
struct ConnectionLimitSettings {
    max_connections: usize,
    max_tls_handshakes: usize,
    per_ip_limit: usize,
}

pub(crate) struct ConnectionPermit {
    active_connections: Arc<AtomicUsize>,
    _ip: Option<IpConnectionPermit>,
}

pub(crate) struct TlsHandshakePermit {
    active_handshakes: Arc<AtomicUsize>,
}

struct IpConnectionPermit {
    ip: IpAddr,
    connections: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

#[derive(Debug)]
pub(crate) enum ConnectionLimitError {
    Total,
    PerIp(IpAddr),
}

impl ConnectionLimits {
    pub(crate) fn new(
        max_connections: usize,
        max_tls_handshakes: usize,
        per_ip_limit: usize,
    ) -> Self {
        Self {
            active_connections: Arc::new(AtomicUsize::new(0)),
            tls_handshakes: Arc::new(AtomicUsize::new(0)),
            settings: Arc::new(RwLock::new(ConnectionLimitSettings {
                max_connections,
                max_tls_handshakes,
                per_ip_limit,
            })),
            per_ip_connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn update(
        &self,
        max_connections: usize,
        max_tls_handshakes: usize,
        per_ip_limit: usize,
    ) {
        let mut settings = self
            .settings
            .write()
            .expect("connection limit settings lock poisoned");
        *settings = ConnectionLimitSettings {
            max_connections,
            max_tls_handshakes,
            per_ip_limit,
        };
    }

    fn settings(&self) -> ConnectionLimitSettings {
        *self
            .settings
            .read()
            .expect("connection limit settings lock poisoned")
    }

    pub(crate) fn try_acquire_connection(
        &self,
        peer_ip: Option<IpAddr>,
    ) -> std::result::Result<ConnectionPermit, ConnectionLimitError> {
        let settings = self.settings();
        if !try_acquire_counter(&self.active_connections, settings.max_connections) {
            return Err(ConnectionLimitError::Total);
        }

        let ip = match peer_ip {
            Some(ip) => {
                let mut connections = self
                    .per_ip_connections
                    .lock()
                    .expect("per-IP connection counter lock poisoned");
                let count = connections.entry(ip).or_default();
                if *count >= settings.per_ip_limit {
                    self.active_connections.fetch_sub(1, Ordering::Release);
                    return Err(ConnectionLimitError::PerIp(ip));
                }
                *count += 1;
                Some(IpConnectionPermit {
                    ip,
                    connections: Arc::clone(&self.per_ip_connections),
                })
            }
            None => None,
        };

        Ok(ConnectionPermit {
            active_connections: Arc::clone(&self.active_connections),
            _ip: ip,
        })
    }

    pub(crate) fn try_acquire_tls_handshake(&self) -> Option<TlsHandshakePermit> {
        let settings = self.settings();
        try_acquire_counter(&self.tls_handshakes, settings.max_tls_handshakes).then(|| {
            TlsHandshakePermit {
                active_handshakes: Arc::clone(&self.tls_handshakes),
            }
        })
    }

    pub(crate) fn active_connection_count(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }
}

fn try_acquire_counter(counter: &AtomicUsize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(value) => current = value,
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active_connections.fetch_sub(1, Ordering::Release);
    }
}

impl Drop for TlsHandshakePermit {
    fn drop(&mut self) {
        self.active_handshakes.fetch_sub(1, Ordering::Release);
    }
}

impl Drop for IpConnectionPermit {
    fn drop(&mut self) {
        let mut connections = self
            .connections
            .lock()
            .expect("per-IP connection counter lock poisoned");
        let count = connections
            .get_mut(&self.ip)
            .expect("per-IP connection counter missing");
        *count -= 1;
        if *count == 0 {
            connections.remove(&self.ip);
        }
    }
}

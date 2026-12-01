use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use futures_util::FutureExt;
use h2::server;
use http::{header, Method, Response, StatusCode};
use rand::Rng as _;
use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Duration;
use tracing::{debug, info, warn};

use super::transport::NaiveH2Transport;
use crate::grpc::{GrpcLimits, GRPC_FLOW_CONTROL_TIMEOUT_SECS, MAX_FRAME_SIZE};
use crate::socks5::Address;

const CONNECTION_IDLE_TIMEOUT_SECS: u64 = 600;
const HTTP2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const PREAMBLE_RESPONSE: &[u8] =
    b"<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>";

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

pub struct NaiveConnect {
    pub transport: NaiveH2Transport,
    pub target: Address,
}

pub struct NaiveProxyConnection<S> {
    h2_conn: server::Connection<S, Bytes>,
    credentials: Credentials,
    limits: GrpcLimits,
}

impl<S> NaiveProxyConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub async fn with_limits(
        stream: S,
        credentials: Credentials,
        limits: GrpcLimits,
    ) -> io::Result<Self> {
        Self::with_handshake_timeout(stream, credentials, limits, HTTP2_HANDSHAKE_TIMEOUT).await
    }

    async fn with_handshake_timeout(
        stream: S,
        credentials: Credentials,
        limits: GrpcLimits,
        duration: Duration,
    ) -> io::Result<Self> {
        let handshake = server::Builder::new()
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(limits.max_concurrent_streams)
            .handshake(stream);
        let h2_conn = tokio::time::timeout(duration, handshake)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 handshake timed out"))?
            .map_err(|e| io::Error::other(format!("h2 handshake: {e}")))?;
        Ok(Self {
            h2_conn,
            credentials,
            limits,
        })
    }

    pub async fn run<F, Fut>(self, handler: F) -> Result<()>
    where
        F: Fn(NaiveConnect) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let mut h2_conn = self.h2_conn;
        let credentials = self.credentials;
        let limits = self.limits;
        let mut handlers = FuturesUnordered::new();
        let mut connection_open = true;

        while connection_open || !handlers.is_empty() {
            let accepted = if handlers.is_empty() {
                tokio::select! {
                    accepted = h2_conn.accept() => Some(accepted),
                    _ = tokio::time::sleep(Duration::from_secs(CONNECTION_IDLE_TIMEOUT_SECS)) => {
                        info!("Closing idle NaiveProxy HTTP/2 connection");
                        None
                    }
                }
            } else if connection_open {
                tokio::select! {
                    accepted = h2_conn.accept() => Some(accepted),
                    completed = handlers.next() => { log_result(completed); continue; }
                }
            } else {
                log_result(handlers.next().await);
                continue;
            };

            let Some(accepted) = accepted else { break };
            match accepted {
                Some(Ok((request, mut respond))) => {
                    if matches!(request.method(), &Method::GET | &Method::HEAD) {
                        let response = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                            .body(())
                            .unwrap();
                        match respond.send_response(response, request.method() == Method::HEAD) {
                            Ok(mut body) if request.method() == Method::GET => {
                                let _ = body.send_data(Bytes::from_static(PREAMBLE_RESPONSE), true);
                            }
                            Ok(_) => {}
                            Err(error) => {
                                warn!(%error, "Failed to send NaiveProxy preamble response")
                            }
                        }
                        continue;
                    }
                    if request.method() != Method::CONNECT {
                        let response = Response::builder()
                            .status(StatusCode::METHOD_NOT_ALLOWED)
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                        continue;
                    }
                    if !authorized(request.headers(), &credentials) {
                        let response = Response::builder()
                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                            .header(header::PROXY_AUTHENTICATE, "Basic realm=\"trojan-rs\"")
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                        continue;
                    }
                    let Some(target) = request.uri().authority().and_then(parse_authority) else {
                        let response = Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                        continue;
                    };
                    let padding = request.headers().contains_key("padding");
                    let mut response = Response::builder().status(StatusCode::OK);
                    if padding {
                        response = response.header("padding", random_padding_header(30..=62));
                    }
                    let send_stream = match respond.send_response(response.body(()).unwrap(), false)
                    {
                        Ok(stream) => stream,
                        Err(error) => {
                            warn!(%error, "Failed to send NaiveProxy response");
                            continue;
                        }
                    };
                    let transport = NaiveH2Transport::with_flow_control_timeout(
                        request.into_body(),
                        send_stream,
                        Duration::from_secs(GRPC_FLOW_CONTROL_TIMEOUT_SECS),
                        limits,
                        padding,
                    );
                    debug!(target = %target.to_key(), padding, active_streams = handlers.len() + 1, "Accepted NaiveProxy CONNECT stream");
                    let handler = Arc::clone(&handler);
                    handlers.push(
                        AssertUnwindSafe(handler(NaiveConnect { transport, target }))
                            .catch_unwind(),
                    );
                }
                Some(Err(error)) => {
                    return Err(anyhow::anyhow!(
                        "NaiveProxy HTTP/2 connection error: {error}"
                    ))
                }
                None => connection_open = false,
            }
        }
        Ok(())
    }
}

fn log_result(result: Option<std::thread::Result<Result<()>>>) {
    match result {
        Some(Ok(Ok(()))) => debug!("NaiveProxy stream handler finished"),
        Some(Ok(Err(error))) => warn!(%error, "NaiveProxy stream handler failed"),
        Some(Err(_)) => warn!("NaiveProxy stream handler panicked"),
        None => {}
    }
}

fn authorized(headers: &http::HeaderMap, credentials: &Credentials) -> bool {
    let Some(value) = headers
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(encoded) else {
        return false;
    };
    decoded == format!("{}:{}", credentials.username, credentials.password).as_bytes()
}

fn parse_authority(authority: &http::uri::Authority) -> Option<Address> {
    let port = authority.port_u16()?;
    let host = authority.host();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(ip) => Address::IPv4(ip.octets(), port),
            std::net::IpAddr::V6(ip) => Address::IPv6(ip.octets(), port),
        });
    }
    (!host.is_empty()).then(|| Address::Domain(host.to_owned(), port))
}

fn random_padding_header(length: std::ops::RangeInclusive<usize>) -> String {
    const ALPHABET: &[u8] = b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::rng();
    let len = rng.random_range(length);
    (0..len)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        authorized, parse_authority, random_padding_header, Credentials, NaiveProxyConnection,
        PREAMBLE_RESPONSE,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use bytes::Bytes;
    use futures_util::future::poll_fn;
    use h2::client;
    use http::Request;
    use http::{header, HeaderMap, StatusCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn incomplete_h2_preface_times_out() {
        let (server, mut client) = tokio::io::duplex(4096);
        client.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();
        let result = NaiveProxyConnection::with_handshake_timeout(
            server,
            Credentials {
                username: "user".into(),
                password: "pass".into(),
            },
            crate::grpc::GrpcLimits::default(),
            Duration::from_millis(30),
        )
        .await;
        assert!(matches!(result, Err(ref error) if error.kind() == std::io::ErrorKind::TimedOut));
    }

    #[test]
    fn basic_credentials_and_connect_target_are_parsed() {
        let credentials = Credentials {
            username: "user".into(),
            password: "password".into(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::PROXY_AUTHORIZATION,
            format!("Basic {}", STANDARD.encode("user:password"))
                .parse()
                .unwrap(),
        );
        assert!(authorized(&headers, &credentials));
        let authority: http::uri::Authority = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(
            parse_authority(&authority).unwrap().to_key(),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn server_padding_header_has_the_negotiated_size() {
        let value = random_padding_header(30..=62);
        assert!((30..=62).contains(&value.len()));
        assert!(value.is_ascii());
    }

    #[tokio::test]
    async fn connect_stream_authenticates_and_exchanges_padded_data() {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            let connection = NaiveProxyConnection::with_limits(
                server_io,
                Credentials {
                    username: "user".into(),
                    password: "password".into(),
                },
                crate::grpc::GrpcLimits::default(),
            )
            .await
            .unwrap();
            connection
                .run(|mut connect| async move {
                    let mut received = [0; 3];
                    connect.transport.read_exact(&mut received).await?;
                    assert_eq!(&received, b"hey");
                    connect.transport.write_all(b"ok").await?;
                    connect.transport.shutdown().await?;
                    Ok(())
                })
                .await
                .unwrap();
        });

        let (mut sender, client_connection) = client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let client_driver = tokio::spawn(async move {
            let _ = client_connection.await;
        });
        let preamble = Request::builder().method("GET").uri("/").body(()).unwrap();
        let (preamble_response, _) = sender.send_request(preamble, true).unwrap();
        let preamble_response = timeout(Duration::from_secs(2), preamble_response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(preamble_response.status(), StatusCode::OK);
        let mut preamble_body = preamble_response.into_body();
        let preamble_data = timeout(
            Duration::from_secs(2),
            poll_fn(|cx| preamble_body.poll_data(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(preamble_data.as_ref(), PREAMBLE_RESPONSE);
        drop(preamble_body);
        let request = Request::builder()
            .method("CONNECT")
            .uri("example.com:443")
            .header(
                header::PROXY_AUTHORIZATION,
                format!("Basic {}", STANDARD.encode("user:password")),
            )
            .header("padding", "client-random-header")
            .body(())
            .unwrap();
        let (response, mut request_body) = sender.send_request(request, false).unwrap();
        let response = timeout(Duration::from_secs(2), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().contains_key("padding"));
        request_body
            .send_data(Bytes::from_static(&[0, 3, 1, b'h', b'e', b'y', 0]), true)
            .unwrap();

        let mut response_body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = timeout(
            Duration::from_secs(2),
            poll_fn(|cx| response_body.poll_data(cx)),
        )
        .await
        .unwrap()
        {
            bytes.extend_from_slice(&data.unwrap());
        }
        assert_eq!(u16::from_be_bytes([bytes[0], bytes[1]]), 2);
        assert_eq!(&bytes[3..5], b"ok");

        drop(response_body);
        drop(request_body);
        drop(sender);
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        client_driver.abort();
    }

    #[tokio::test]
    async fn shared_window_completes_when_credit_follows_complete_padding_record() {
        const STREAMS: usize = 1;
        const RECORDS: usize = 8;
        const PAYLOAD: usize = 1024;
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            NaiveProxyConnection::with_limits(
                server_io,
                Credentials {
                    username: "user".into(),
                    password: "password".into(),
                },
                crate::grpc::GrpcLimits::default(),
            )
            .await
            .unwrap()
            .run(|mut connect| async move {
                for _ in 0..RECORDS {
                    connect.transport.write_all(&[0x5a; PAYLOAD]).await?;
                }
                connect.transport.shutdown().await?;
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
                .method("CONNECT")
                .uri("example.com:443")
                .header(
                    header::PROXY_AUTHORIZATION,
                    format!("Basic {}", STANDARD.encode("user:password")),
                )
                .header("padding", "client-padding")
                .body(())
                .unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            readers.push(tokio::spawn(async move {
                let mut body = response.await.unwrap().into_body();
                let mut buffer = Vec::new();
                let mut records = 0;
                let mut received = 0;
                while let Some(chunk) = poll_fn(|cx| body.poll_data(cx)).await {
                    buffer.extend_from_slice(&chunk.unwrap());
                    while records < RECORDS && buffer.len() >= 3 {
                        let payload_len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                        let length = 3 + payload_len + buffer[2] as usize;
                        if buffer.len() < length {
                            break;
                        }
                        assert!(payload_len > 0 && payload_len <= PAYLOAD);
                        assert!(buffer[3..3 + payload_len].iter().all(|b| *b == 0x5a));
                        received += payload_len;
                        buffer.drain(..length);
                        body.flow_control().release_capacity(length).unwrap();
                        records += 1;
                    }
                    if records == RECORDS && !buffer.is_empty() {
                        assert!(buffer.iter().all(|b| *b == 0x5a));
                        received += buffer.len();
                        body.flow_control().release_capacity(buffer.len()).unwrap();
                        buffer.clear();
                    }
                }
                assert!(buffer.is_empty());
                assert!(records <= RECORDS);
                assert_eq!(received, RECORDS * PAYLOAD);
            }));
        }
        timeout(Duration::from_secs(10), async {
            for reader in readers {
                reader.await.unwrap();
            }
        })
        .await
        .expect("padded streams stalled with shared flow control");
        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn padded_writes_complete_with_small_stream_windows() {
        for window in [4, 8, 16, 258, 259, 1024] {
            let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
            let server = tokio::spawn(async move {
                NaiveProxyConnection::with_limits(
                    server_io,
                    Credentials {
                        username: "user".into(),
                        password: "password".into(),
                    },
                    crate::grpc::GrpcLimits::default(),
                )
                .await
                .unwrap()
                .run(|mut connect| async move {
                    connect.transport.write_all(&[0x5a; 64]).await?;
                    connect.transport.shutdown().await?;
                    Ok(())
                })
                .await
            });
            let mut builder = client::Builder::new();
            builder.initial_window_size(window);
            let (mut sender, connection) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
            let driver = tokio::spawn(connection);
            sender = sender.ready().await.unwrap();
            let request = Request::builder()
                .method("CONNECT")
                .uri("example.com:443")
                .header(
                    header::PROXY_AUTHORIZATION,
                    format!("Basic {}", STANDARD.encode("user:password")),
                )
                .header("padding", "client-padding")
                .body(())
                .unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            let mut body = response.await.unwrap().into_body();
            let result = timeout(Duration::from_secs(5), async {
                let mut buffer = Vec::new();
                let mut records = 0;
                let mut received = Vec::new();
                while let Some(chunk) = poll_fn(|cx| body.poll_data(cx)).await {
                    buffer.extend_from_slice(&chunk.unwrap());
                    while records < 8 && buffer.len() >= 3 {
                        let payload_len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                        let len = 3 + payload_len + buffer[2] as usize;
                        if buffer.len() < len {
                            break;
                        }
                        received.extend_from_slice(&buffer[3..3 + payload_len]);
                        buffer.drain(..len);
                        body.flow_control().release_capacity(len).unwrap();
                        records += 1;
                    }
                    if records == 8 && !buffer.is_empty() {
                        received.extend_from_slice(&buffer);
                        body.flow_control().release_capacity(buffer.len()).unwrap();
                        buffer.clear();
                    }
                }
                assert!(buffer.is_empty());
                received
            })
            .await
            .unwrap_or_else(|_| panic!("window {window} stalled"));
            assert_eq!(result, vec![0x5a; 64], "window {window}");
            server.abort();
            driver.abort();
        }
    }
}

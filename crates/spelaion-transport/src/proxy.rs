//! SOCKS5, SOCKS4 and HTTP CONNECT clients (SpelaionDB's ADR-027): a TCP connection to the
//! proxy, then a tunnel through it to `host:port`. The target name is sent as a name, so the
//! proxy resolves it (like `socks5h`; SOCKS4a for SOCKS4): internal names only the proxy knows
//! work.
//!
//! Small enough to keep here instead of a dependency: RFC 1928 (SOCKS5) with RFC 1929
//! (username and password), SOCKS4 with its 4a extension (a user id, no password), and
//! `CONNECT` with `Proxy-Authorization: Basic`.

use std::sync::Arc;
use std::time::Duration;

use crate::Secret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Interaction, ProxyFailure, ProxyKind, ProxySpec, SecretRequest, TransportError};

/// A proxy failure and what to say about it.
type Failure = (ProxyFailure, String);

/// Opens a connection to `host:port` through the proxy, within `timeout`. The proxy's
/// password is asked through `ui` when it has a user and no password.
pub(crate) async fn connect(
    proxy: &ProxySpec,
    host: &str,
    port: u16,
    timeout: Duration,
    ui: &Arc<dyn Interaction>,
) -> Result<TcpStream, TransportError> {
    let password = match (&proxy.user, &proxy.password) {
        // SOCKS4 has a user id and no password: nothing to ask; one given is refused below.
        _ if proxy.kind == ProxyKind::Socks4 => None,
        (Some(_), Some(password)) => Some(Secret::new(password.expose())),
        (Some(user), None) => Some(
            ui.ask_secret(&SecretRequest::ProxyPassword {
                user: user.clone(),
                host: proxy.host.clone(),
            })
            .await
            .ok_or(TransportError::Cancelled)?,
        ),
        (None, _) => None,
    };
    let fail = |(failure, message): Failure| TransportError::Proxy {
        proxy: format!("{}:{}", proxy.host, proxy.port),
        message,
        failure,
    };
    let attempt = async {
        let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
            .await
            .map_err(|e| {
                fail((
                    ProxyFailure::Unreachable,
                    format!("could not reach the proxy: {e}"),
                ))
            })?;
        let _ = stream.set_nodelay(true);
        let user = proxy.user.as_deref();
        match proxy.kind {
            ProxyKind::Socks5 => socks5(&mut stream, host, port, user, password.as_ref()).await,
            ProxyKind::Socks4 if proxy.password.is_some() => Err((
                ProxyFailure::Rejected,
                "a SOCKS4 proxy takes a user id and no password, and this one has a password"
                    .into(),
            )),
            ProxyKind::Socks4 => socks4(&mut stream, host, port, user).await,
            ProxyKind::Http => http_connect(&mut stream, host, port, user, password.as_ref()).await,
        }
        .map_err(fail)?;
        Ok(stream)
    };
    tokio::time::timeout(timeout, attempt).await.map_err(|_| {
        fail((
            ProxyFailure::Timeout,
            format!("no answer in {} s", timeout.as_secs()),
        ))
    })?
}

/// Checks a proxy before any target is known: it answers, and a SOCKS5 proxy accepts the
/// username and password. An HTTP proxy only checks them on a `CONNECT`, so for it this only
/// checks that it answers.
pub(crate) async fn check(proxy: &ProxySpec, timeout: Duration) -> Result<(), TransportError> {
    let fail = |(failure, message): Failure| TransportError::Proxy {
        proxy: format!("{}:{}", proxy.host, proxy.port),
        message,
        failure,
    };
    let attempt = async {
        let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
            .await
            .map_err(|e| {
                fail((
                    ProxyFailure::Unreachable,
                    format!("could not reach the proxy: {e}"),
                ))
            })?;
        if proxy.kind == ProxyKind::Socks5 {
            socks5_greeting(&mut stream, proxy.user.as_deref(), proxy.password.as_ref())
                .await
                .map_err(fail)?;
        }
        Ok(())
    };
    tokio::time::timeout(timeout, attempt).await.map_err(|_| {
        fail((
            ProxyFailure::Timeout,
            format!("no answer in {} s", timeout.as_secs()),
        ))
    })?
}

/// SOCKS4 `CONNECT`: to an IPv4 address as SOCKS4, to a name as SOCKS4a (the proxy resolves
/// it), with the user id if there is one.
async fn socks4(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    user: Option<&str>,
) -> Result<(), Failure> {
    let io = |e: std::io::Error| (ProxyFailure::Protocol, format!("the connection broke: {e}"));
    let user = user.unwrap_or_default();
    if user.contains('\0') || host.contains('\0') {
        return Err((
            ProxyFailure::Protocol,
            "SOCKS4 cannot send a user id or a host name with a NUL in it".into(),
        ));
    }
    if user.len() > 255 {
        return Err((
            ProxyFailure::Rejected,
            "the user id is too long for SOCKS4 (at most 255 bytes)".into(),
        ));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err((
            ProxyFailure::Target,
            format!(
                "SOCKS4 cannot reach the IPv6 address {bare}: use a host name, an IPv4 address or \
                 a SOCKS5 proxy"
            ),
        ));
    }
    if host.is_empty() || host.len() > 255 {
        return Err((
            ProxyFailure::Target,
            "the host name is empty or too long for SOCKS4a (at most 255 bytes)".into(),
        ));
    }
    let mut request = vec![0x04, 0x01];
    request.extend_from_slice(&port.to_be_bytes());
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(address) => {
            request.extend_from_slice(&address.octets());
            request.extend_from_slice(user.as_bytes());
            request.push(0);
        }
        Err(_) => {
            // SOCKS4a: the address 0.0.0.x (x not 0), then the name after the user id.
            request.extend_from_slice(&[0, 0, 0, 1]);
            request.extend_from_slice(user.as_bytes());
            request.push(0);
            request.extend_from_slice(host.as_bytes());
            request.push(0);
        }
    }
    stream.write_all(&request).await.map_err(io)?;
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await.map_err(io)?;
    if reply[0] != 0x00 && reply[0] != 0x04 {
        return Err((ProxyFailure::Protocol, "it is not a SOCKS4 proxy".into()));
    }
    match reply[1] {
        0x5a => Ok(()),
        0x5c | 0x5d => Err((
            ProxyFailure::Rejected,
            "the proxy refused the user id (it checks it with identd)".into(),
        )),
        _ => Err((
            ProxyFailure::Target,
            format!("it refused or could not reach {host}:{port}"),
        )),
    }
}

async fn socks5(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    user: Option<&str>,
    password: Option<&Secret>,
) -> Result<(), Failure> {
    let io = |e: std::io::Error| (ProxyFailure::Protocol, format!("the connection broke: {e}"));
    socks5_greeting(stream, user, password).await?;
    // CONNECT with the name, resolved by the proxy.
    if host.len() > 255 {
        return Err((
            ProxyFailure::Protocol,
            "the host name is too long for SOCKS5".into(),
        ));
    }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(io)?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.map_err(io)?;
    if reply[1] != 0x00 {
        return Err((
            ProxyFailure::Target,
            format!(
                "it could not reach {host}:{port}: {}",
                socks_reply(reply[1])
            ),
        ));
    }
    // The address the proxy bound: read and ignore it.
    let skip = match reply[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(io)?;
            usize::from(len[0])
        }
        other => {
            return Err((
                ProxyFailure::Protocol,
                format!("unexpected address type {other} in its answer"),
            ));
        }
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

/// Method negotiation and, if the proxy asks, username and password (RFC 1929).
async fn socks5_greeting(
    stream: &mut TcpStream,
    user: Option<&str>,
    password: Option<&Secret>,
) -> Result<(), Failure> {
    let io = |e: std::io::Error| (ProxyFailure::Protocol, format!("the connection broke: {e}"));
    // Greeting: no authentication, and username/password when there is a user.
    let methods: &[u8] = if user.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await.map_err(io)?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.map_err(io)?;
    if choice[0] != 0x05 {
        return Err((ProxyFailure::Protocol, "it is not a SOCKS5 proxy".into()));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let (Some(user), Some(password)) = (user, password) else {
                return Err((
                    ProxyFailure::Rejected,
                    "the proxy asks for a username and password".into(),
                ));
            };
            let password = password.expose();
            if user.len() > 255 || password.len() > 255 {
                return Err((
                    ProxyFailure::Protocol,
                    "SOCKS5 usernames and passwords are at most 255 bytes".into(),
                ));
            }
            // Holds the password: wiped once sent, and sized first, so growing it leaves no
            // copy behind.
            let mut auth =
                zeroize::Zeroizing::new(Vec::with_capacity(3 + user.len() + password.len()));
            auth.extend_from_slice(&[0x01, user.len() as u8]);
            auth.extend_from_slice(user.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            stream.write_all(&auth).await.map_err(io)?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status).await.map_err(io)?;
            if status[1] != 0x00 {
                return Err((
                    ProxyFailure::Rejected,
                    "the proxy rejected the username or password".into(),
                ));
            }
        }
        0xff if user.is_none() => {
            return Err((
                ProxyFailure::Rejected,
                "the proxy asks for a username and password".into(),
            ));
        }
        _ => {
            return Err((
                ProxyFailure::Rejected,
                "the proxy accepts none of our authentication methods".into(),
            ));
        }
    }
    Ok(())
}

fn socks_reply(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "not allowed by its rules",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "timed out",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

async fn http_connect(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    user: Option<&str>,
    password: Option<&Secret>,
) -> Result<(), Failure> {
    let io = |e: std::io::Error| (ProxyFailure::Protocol, format!("the connection broke: {e}"));
    if host.contains(['\r', '\n', ' ']) {
        return Err((
            ProxyFailure::Protocol,
            "the host name has spaces or line breaks".into(),
        ));
    }
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    // Holds the password, in base64, when the proxy wants one: wiped once sent, as is each
    // string it was built from. Each is made at its final size, and the request is sized
    // before anything is added, so growing it leaves no copy behind.
    let header = zeroize::Zeroizing::new(match user {
        Some(user) => {
            let password = password.map(Secret::expose).unwrap_or_default();
            let mut pair =
                zeroize::Zeroizing::new(String::with_capacity(user.len() + 1 + password.len()));
            pair.push_str(user);
            pair.push(':');
            pair.push_str(password);
            let credentials = zeroize::Zeroizing::new(base64(pair.as_bytes()));
            let mut header = String::with_capacity(32 + credentials.len());
            header.push_str("Proxy-Authorization: Basic ");
            header.push_str(&credentials);
            header.push_str("\r\n");
            header
        }
        None => String::new(),
    });
    let start = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    let mut request =
        zeroize::Zeroizing::new(String::with_capacity(start.len() + header.len() + 2));
    request.push_str(&start);
    request.push_str(&header);
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.map_err(io)?;
    // Read the answer's headers byte by byte: nothing after them may be consumed, it belongs
    // to the tunnel.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err((ProxyFailure::Protocol, "its answer is too long".into()));
        }
        let n = stream.read(&mut byte).await.map_err(io)?;
        if n == 0 {
            return Err((
                ProxyFailure::Protocol,
                "it closed the connection without answering".into(),
            ));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line.split_whitespace().nth(1).unwrap_or_default();
    match status {
        "200" => Ok(()),
        // 407 is the standard answer; some proxies (tinyproxy) answer 401.
        "407" | "401" => Err((
            ProxyFailure::Rejected,
            if user.is_some() {
                "the proxy rejected the username or password".into()
            } else {
                "the proxy asks for a username and password".into()
            },
        )),
        _ => Err((
            ProxyFailure::Target,
            format!(
                "it refused to connect to {host}:{port}: {}",
                status_line.trim()
            ),
        )),
    }
}

/// Standard base64 with padding, for `Proxy-Authorization`.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(char::from(ALPHABET[(n >> 18) as usize & 63]));
        out.push(char::from(ALPHABET[(n >> 12) as usize & 63]));
        out.push(if chunk.len() > 1 {
            char::from(ALPHABET[(n >> 6) as usize & 63])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ALPHABET[n as usize & 63])
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    /// What a SOCKS4 request for `host` fails with, and that not a byte of it was sent.
    async fn socks4_refusal(host: &str, user: Option<&str>) -> super::Failure {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = proxy.accept().await.unwrap();
        let answer = async {
            let mut sent = [0u8; 64];
            let count = server.read(&mut sent).await.unwrap();
            drop(server);
            count
        };
        let asked = async {
            let failure = super::socks4(&mut client, host, 22, user)
                .await
                .expect_err("refused");
            drop(client);
            failure
        };
        let (failure, sent) = tokio::join!(asked, answer);
        assert_eq!(sent, 0, "{host}: {failure:?}");
        failure
    }

    #[tokio::test]
    async fn socks4_refuses_an_ipv6_address_and_what_is_too_long_without_sending_it() {
        for host in ["::1", "[2001:db8::7]"] {
            let (failure, message) = socks4_refusal(host, Some("ops")).await;
            assert_eq!(failure, crate::ProxyFailure::Target);
            assert!(
                message.contains("SOCKS4 cannot reach the IPv6 address"),
                "{message}"
            );
        }
        let long = "a".repeat(256);
        let (_, message) = socks4_refusal(&long, None).await;
        assert!(message.contains("too long for SOCKS4a"), "{message}");
        let (_, message) = socks4_refusal("web", Some(&long)).await;
        assert!(message.contains("user id is too long"), "{message}");
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(super::base64(b""), "");
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foo"), "Zm9v");
        assert_eq!(
            super::base64(b"proxyuser:proxy-pass"),
            "cHJveHl1c2VyOnByb3h5LXBhc3M="
        );
    }
}

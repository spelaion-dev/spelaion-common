//! Smoke tests of the test environment (`testing/docker`): every service answers, at the level
//! of bytes on a socket, until the transport crate can do more. Each is skipped, loudly, when
//! its variable is not set.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use spelaion_testing::{self as env, inside};

const TIMEOUT: Duration = Duration::from_secs(10);

fn connect(addr: &str) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connecting to {addr}: {e}"));
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    stream
}

/// Reads until `needle` has arrived, and returns everything read (and what came after it).
fn read_until(stream: &mut TcpStream, mut seen: Vec<u8>, needle: &str) -> Vec<u8> {
    let mut chunk = [0u8; 4096];
    while !contains(&seen, needle.as_bytes()) {
        let n = stream
            .read(&mut chunk)
            .unwrap_or_else(|e| panic!("waiting for {needle:?}: {e}; got {:?}", text(&seen)));
        assert!(n > 0, "closed before {needle:?}; got {:?}", text(&seen));
        seen.extend_from_slice(&chunk[..n]);
    }
    seen
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The server's SSH identification line, given what was already read from it.
fn assert_openssh(stream: &mut TcpStream, seen: Vec<u8>) {
    let seen = read_until(stream, seen, "\r\n");
    assert!(
        seen.starts_with(b"SSH-2.0-OpenSSH"),
        "not an OpenSSH banner: {:?}",
        text(&seen)
    );
}

fn ssh_banner_at(var: &str) {
    let Some(addr) = env::address(var) else {
        return;
    };
    assert_openssh(&mut connect(&addr), Vec::new());
}

#[test]
fn the_first_bastion_answers_ssh() {
    ssh_banner_at(env::SSH_BASTION);
}

#[test]
fn the_target_answers_ssh() {
    ssh_banner_at(env::SSH_TARGET);
}

#[test]
fn the_target_with_one_key_exchange_answers_ssh() {
    // Which one each offers is what spelaion-transport's tests/key_exchange.rs checks.
    ssh_banner_at(env::SSH_SNTRUP);
    ssh_banner_at(env::SSH_CLASSICAL_KEX);
}

#[test]
fn the_target_without_sftp_answers_ssh() {
    // That it has no SFTP subsystem is its health check's job (compose.yaml).
    ssh_banner_at(env::SSH_NOSFTP);
}

#[test]
fn telnet_negotiates_and_logs_in() {
    let Some(addr) = env::address(env::TELNET) else {
        return;
    };
    let mut stream = connect(&addr);
    // It opens with option negotiation (IAC = 0xff) before the prompt. Leaving every option
    // unanswered is allowed, and the server goes on.
    let seen = read_until(&mut stream, Vec::new(), "login: ");
    assert_eq!(
        seen[0],
        0xff,
        "no Telnet negotiation first: {:?}",
        text(&seen)
    );
    write!(stream, "{}\r\n", env::SSH_USER).unwrap();
    read_until(&mut stream, Vec::new(), "Password: ");
    write!(stream, "{}\r\n", env::SSH_PASSWORD).unwrap();
    // The shell answers a command with something the command line itself does not contain.
    write!(stream, "echo smoke-$((40 + 2))\r\n").unwrap();
    read_until(&mut stream, Vec::new(), "smoke-42");
}

/// Opens a SOCKS5 connection to `target` (`name:port`), resolved by the proxy.
fn socks_connect(addr: &str, target: &str) -> TcpStream {
    let (host, port) = target.rsplit_once(':').unwrap();
    let port: u16 = port.parse().unwrap();
    let mut stream = connect(addr);
    // Version 5, one method: username and password (RFC 1929).
    stream.write_all(&[5, 1, 2]).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(
        reply,
        [5, 2],
        "the proxy did not take username and password"
    );
    let mut auth = vec![1, env::PROXY_USER.len() as u8];
    auth.extend_from_slice(env::PROXY_USER.as_bytes());
    auth.push(env::PROXY_PASSWORD.len() as u8);
    auth.extend_from_slice(env::PROXY_PASSWORD.as_bytes());
    stream.write_all(&auth).unwrap();
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [1, 0], "the proxy rejected its own test credentials");
    // CONNECT to a domain name.
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[..2], [5, 0], "the proxy could not reach {target}");
    let bound = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).unwrap();
            len[0] as usize + 2
        }
        other => panic!("unknown address type {other} in the proxy's reply"),
    };
    stream.read_exact(&mut vec![0u8; bound]).unwrap();
    stream
}

#[test]
fn socks_reaches_the_second_bastion_and_the_target_by_name() {
    let Some(addr) = env::address(env::SOCKS) else {
        return;
    };
    for target in [inside::BASTION2, inside::TARGET, inside::TARGET_NOSFTP] {
        assert_openssh(&mut socks_connect(&addr, target), Vec::new());
    }
    let mut telnet = socks_connect(&addr, inside::TELNET);
    read_until(&mut telnet, Vec::new(), "login: ");
}

#[test]
fn socks_refuses_a_client_without_credentials() {
    let Some(addr) = env::address(env::SOCKS) else {
        return;
    };
    let mut stream = connect(&addr);
    // Only "no authentication" offered.
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(
        reply,
        [5, 0xff],
        "the proxy accepted a client without credentials"
    );
}

/// Sends `CONNECT target` and returns the proxy's status line and what followed the headers.
fn http_connect(addr: &str, target: &str, credentials: bool) -> (TcpStream, String, Vec<u8>) {
    let mut stream = connect(addr);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if credentials {
        // base64 of PROXY_USER:PROXY_PASSWORD, "proxyuser:proxy-pass".
        request.push_str("Proxy-Authorization: Basic cHJveHl1c2VyOnByb3h5LXBhc3M=\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let seen = read_until(&mut stream, Vec::new(), "\r\n\r\n");
    let end = seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let status = text(&seen[..end])
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    (stream, status, seen[end..].to_vec())
}

#[test]
fn the_http_proxy_reaches_the_second_bastion_and_the_target_by_name() {
    let Some(addr) = env::address(env::HTTP_PROXY) else {
        return;
    };
    for target in [inside::BASTION2, inside::TARGET, inside::TARGET_NOSFTP] {
        let (mut stream, status, rest) = http_connect(&addr, target, true);
        assert!(status.contains(" 200"), "CONNECT {target}: {status}");
        assert_openssh(&mut stream, rest);
    }
}

#[test]
fn the_http_proxy_refuses_a_client_without_credentials() {
    let Some(addr) = env::address(env::HTTP_PROXY) else {
        return;
    };
    let (_, status, _) = http_connect(&addr, inside::TARGET, false);
    assert!(status.contains(" 407"), "expected 407, got {status}");
}

#[test]
fn the_keys_and_known_hosts_are_there() {
    let Some(keys) = env::keys() else {
        return;
    };
    for file in [
        "id_ed25519",
        "id_ed25519_pass",
        "id_rsa",
        "id_agent",
        "authorized_keys",
    ] {
        assert!(
            keys.join(file).is_file(),
            "{file} is missing from {}",
            keys.display()
        );
    }
    let known_hosts = std::fs::read_to_string(keys.join("known_hosts")).unwrap();
    for name in ["bastion2 ", "target ", "target-nosftp "] {
        assert!(
            known_hosts.lines().any(|line| line.starts_with(name)),
            "known_hosts has no line for {name:?}"
        );
    }
}

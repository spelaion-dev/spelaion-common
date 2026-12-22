//! Byte streams to a Telnet device over each kind of route (ROUTE-6, ADR-012), against
//! testing/docker (its README): through bastion1 and bastion2, through the SOCKS5 proxy and
//! through the HTTP proxy, each to `telnet:23`, which only those routes reach by name. The
//! device's first bytes are its option negotiation (IAC), then its login prompt.
//!
//! Without testing/docker's variables a test says it was skipped, and skipped is not tested.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ByteStream, HopSpec, KnownHosts, NonInteractive, ProxyKind, ProxySpec, RouteSpec,
    RouteStage, Secret, Target, open_stream,
};
use tokio::io::AsyncReadExt;

const LIMIT: Duration = Duration::from_secs(20);

fn split(addr: &str) -> (String, u16) {
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    (host.to_string(), port.parse().expect("port"))
}

fn telnet() -> Target {
    let (host, port) = split(env::inside::TELNET);
    Target { host, port }
}

/// `ssh-ed25519 AAAA…` of `server`'s host key.
fn host_key(keys: &Path, server: &str) -> String {
    let path = keys
        .join("hostkeys")
        .join(server)
        .join("ssh_host_ed25519_key.pub");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut fields = text.split_whitespace();
    format!(
        "{} {}",
        fields.next().expect("key type"),
        fields.next().expect("key")
    )
}

/// A `known_hosts` of its own pinning bastion1 at the address the test reaches it by, and
/// bastion2, so it holds whatever ports the environment runs on.
struct Pinned {
    dir: PathBuf,
    known_hosts: KnownHosts,
}

impl Pinned {
    fn new(name: &str, keys: &Path, bastion1: &(String, u16)) -> Self {
        let dir =
            std::env::temp_dir().join(format!("spelaion-stream-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a folder");
        let file = dir.join("known_hosts");
        std::fs::write(
            &file,
            format!(
                "[{}]:{} {}\nbastion2 {}\n",
                bastion1.0,
                bastion1.1,
                host_key(keys, "bastion1"),
                host_key(keys, "bastion2")
            ),
        )
        .expect("written");
        Pinned {
            known_hosts: KnownHosts {
                team_files: Vec::new(),
                user_file: Some(file),
                app_file: dir.join("app_known_hosts"),
            },
            dir,
        }
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn hop(host: &str, port: u16, keys: &Path) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: env::SSH_USER.into(),
        auth: vec![AuthMethod::Key],
        identity_file: Some(keys.join("id_ed25519")),
        password: None,
        command: None,
        certificate: None,
    }
}

/// Reads until the login prompt, and returns everything read.
async fn until_login(stream: &mut ByteStream) -> Vec<u8> {
    let mut seen = Vec::new();
    let read = tokio::time::timeout(LIMIT, async {
        let mut buffer = [0u8; 1024];
        while !seen.windows(7).any(|w| w == b"login: ") {
            let n = stream.read(&mut buffer).await.expect("read");
            assert!(n > 0, "closed before the prompt: {seen:?}");
            seen.extend_from_slice(&buffer[..n]);
        }
    })
    .await;
    assert!(read.is_ok(), "no login prompt in time: {seen:?}");
    seen
}

#[tokio::test]
async fn through_two_hops_the_stream_reaches_the_device_and_reports_each_hop() {
    let (Some(bastion1), Some(keys)) = (env::address(env::SSH_BASTION), env::keys()) else {
        return;
    };
    let bastion1 = split(&bastion1);
    let pinned = Pinned::new("hops", &keys, &bastion1);
    let (bastion2, bastion2_port) = split(env::inside::BASTION2);
    let route = RouteSpec {
        hops: vec![
            hop(&bastion1.0, bastion1.1, &keys),
            hop(&bastion2, bastion2_port, &keys),
        ],
        ..RouteSpec::default()
    };
    let stages = Arc::new(Mutex::new(Vec::new()));
    let observed = stages.clone();
    let mut stream = tokio::time::timeout(
        LIMIT,
        open_stream(
            &route,
            &pinned.known_hosts,
            &telnet(),
            Arc::new(NonInteractive),
            move |stage| observed.lock().unwrap().push(stage),
        ),
    )
    .await
    .expect("in time")
    .expect("the device is reached through both hops");
    let seen = until_login(&mut stream).await;
    assert_eq!(seen[0], 0xff, "the device negotiates first: {seen:?}");
    assert_eq!(
        *stages.lock().unwrap(),
        [RouteStage::Hop(0), RouteStage::Hop(1)]
    );
}

#[tokio::test]
async fn through_either_proxy_the_stream_reaches_the_device() {
    let (Some(socks), Some(http)) = (env::address(env::SOCKS), env::address(env::HTTP_PROXY))
    else {
        return;
    };
    for (kind, addr) in [(ProxyKind::Socks5, socks), (ProxyKind::Http, http)] {
        let (host, port) = split(&addr);
        let route = RouteSpec {
            proxy: Some(ProxySpec {
                kind,
                host,
                port,
                user: Some(env::PROXY_USER.into()),
                password: Some(Secret::new(env::PROXY_PASSWORD)),
            }),
            ..RouteSpec::default()
        };
        let known_hosts = KnownHosts {
            team_files: Vec::new(),
            user_file: None,
            app_file: std::env::temp_dir().join("spelaion-stream-proxy-known_hosts"),
        };
        let mut stream = tokio::time::timeout(
            LIMIT,
            open_stream(
                &route,
                &known_hosts,
                &telnet(),
                Arc::new(NonInteractive),
                |_| {},
            ),
        )
        .await
        .expect("in time")
        .unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        let seen = until_login(&mut stream).await;
        assert_eq!(seen[0], 0xff, "{kind:?}: {seen:?}");
    }
}

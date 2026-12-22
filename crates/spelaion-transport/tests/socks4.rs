//! SOCKS4 and SOCKS4a proxies (ROUTE-8) against testing/docker's SOCKS4 proxy
//! (`SPELAION_TEST_SOCKS4`, its README): OpenSSH's dynamic forward through the target, so names
//! resolve and connections start on the target's side. Not yet a value of a
//! network profile: SpelaionDB has to accept it first (SDB-568). Without testing/docker's
//! variables a test says it was skipped, and skipped is not tested.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ChannelEvent, HopSpec, KnownHosts, NonInteractive, ProxyFailure, ProxyKind,
    ProxySpec, Route, RouteSpec, Secret, Target, TransportError, connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(20);

struct Setup {
    proxy: ProxySpec,
    keys: PathBuf,
    dir: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SOCKS4)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let dir =
            std::env::temp_dir().join(format!("spelaion-socks4-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self {
            proxy: ProxySpec {
                kind: ProxyKind::Socks4,
                host: host.into(),
                port: port.parse().expect("port"),
                user: None,
                password: None,
            },
            keys,
            dir,
        })
    }

    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        }
    }

    fn hop(&self, addr: &str) -> HopSpec {
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        HopSpec {
            host: host.into(),
            port: port.parse().expect("port"),
            user: env::SSH_USER.into(),
            auth: vec![AuthMethod::Key],
            identity_file: Some(self.keys.join("id_ed25519")),
            password: None,
            command: None,
            certificate: None,
        }
    }

    fn route(&self, proxy: ProxySpec, hops: Vec<HopSpec>) -> RouteSpec {
        RouteSpec {
            proxy: Some(proxy),
            hops,
            ..Default::default()
        }
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn target() -> Target {
    let (host, port) = env::inside::TARGET.rsplit_once(':').expect("host:port");
    Target {
        host: host.into(),
        port: port.parse().expect("port"),
    }
}

/// Through SOCKS4 alone: to a name (SOCKS4a: `target` resolves only on the proxy's side) the
/// target greets; to an IPv4 address (SOCKS4 proper) the echo service on the target's loopback
/// answers. With a user id, the same.
#[tokio::test]
async fn socks4_alone_reaches_a_name_and_an_address() {
    let Some(setup) = Setup::new("alone") else {
        return;
    };
    for user in [None, Some("someone")] {
        let mut proxy = setup.proxy.clone();
        proxy.user = user.map(String::from);
        let route = Route::connect(
            &setup.route(proxy, Vec::new()),
            &setup.known(),
            Arc::new(NonInteractive),
        )
        .await
        .expect("the proxy answers");
        let mut by_name = route.stream(&target()).await.expect("SOCKS4a to a name");
        let mut greeting = [0u8; 7];
        tokio::time::timeout(LIMIT, by_name.read_exact(&mut greeting))
            .await
            .expect("in time")
            .unwrap();
        assert_eq!(&greeting, b"SSH-2.0", "{user:?}");

        // An address, as SOCKS4 proper: the target's own loopback, where only its echo
        // service listens.
        let (echo_host, echo_port) = env::inside::ECHO.rsplit_once(':').expect("host:port");
        let mut by_address = route
            .stream(&Target {
                host: echo_host.into(),
                port: echo_port.parse().expect("port"),
            })
            .await
            .expect("SOCKS4 to an address");
        by_address.write_all(b"socks4").await.unwrap();
        let mut echoed = [0u8; 6];
        tokio::time::timeout(LIMIT, by_address.read_exact(&mut echoed))
            .await
            .expect("in time")
            .unwrap();
        assert_eq!(&echoed, b"socks4", "{user:?}");
        route.close().await;
    }
}

/// SOCKS4 before the hops: straight to the target, and before bastion2 then the target, with
/// a user id and no question about a password; a command runs on the target.
#[tokio::test]
async fn socks4_goes_before_one_hop_and_two() {
    let Some(setup) = Setup::new("hops") else {
        return;
    };
    let mut proxy = setup.proxy.clone();
    proxy.user = Some("someone".into());
    for hops in [
        vec![setup.hop(env::inside::TARGET)],
        vec![
            setup.hop(env::inside::BASTION2),
            setup.hop(env::inside::TARGET),
        ],
    ] {
        let count = hops.len();
        let connection = tokio::time::timeout(
            LIMIT,
            connect(
                &setup.route(proxy.clone(), hops),
                &setup.known(),
                Arc::new(NonInteractive),
                |_| {},
            ),
        )
        .await
        .expect("in time")
        .unwrap_or_else(|e| panic!("{count} hops: {e}"));
        let mut channel = connection.open_session().await.unwrap();
        channel.exec("echo through-socks4").await.unwrap();
        let mut out = Vec::new();
        while let Some(event) = channel.next().await {
            if let ChannelEvent::Data(data) = event {
                out.extend_from_slice(&data);
            }
        }
        assert_eq!(out, b"through-socks4\n", "{count} hops");
        connection.close().await;
    }
}

/// SOCKS4 has no password: a route that gives one is refused before anything is sent, and a
/// user with no password is never asked for one.
#[tokio::test]
async fn a_socks4_proxy_takes_no_password() {
    let Some(setup) = Setup::new("password") else {
        return;
    };
    let mut with_password = setup.proxy.clone();
    with_password.user = Some("someone".into());
    with_password.password = Some(Secret::new("socks4-has-no-password"));
    let error = connect(
        &setup.route(with_password, vec![setup.hop(env::inside::TARGET)]),
        &setup.known(),
        Arc::new(NonInteractive),
        |_| {},
    )
    .await
    .expect_err("refused");
    match &error {
        TransportError::Proxy {
            failure: ProxyFailure::Rejected,
            message,
            ..
        } => assert!(message.contains("no password"), "{message}"),
        other => panic!("expected a proxy refusal, got {other:?}"),
    }
    assert!(!format!("{error} {error:?}").contains("socks4-has-no-password"));
}

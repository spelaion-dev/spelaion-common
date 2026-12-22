//! SOCKS5 and HTTP `CONNECT` proxies (ROUTE-2) against testing/docker's four (its README): each
//! kind with a user and a password, and again without authentication. A proxy goes before the
//! first hop, or alone straight to the target (a byte stream); its credentials are optional.
//!
//! The proxies resolve names on their side: `bastion2` and `target` only resolve there, so a
//! route that reaches them went through the proxy. Without testing/docker's variables a test
//! says it was skipped, and skipped is not tested.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ByteStream, ChannelEvent, Connection, HopSpec, HostInfo, Interaction, KnownHosts,
    NonInteractive, ProxyKind, ProxySpec, Route, RouteSpec, Secret, SecretRequest, Target,
    TransportError, connect,
};
use tokio::io::AsyncReadExt;

const LIMIT: Duration = Duration::from_secs(20);

/// One of testing/docker's proxies, with its name for messages.
struct Proxy {
    name: &'static str,
    spec: ProxySpec,
}

fn proxy(var: &str, kind: ProxyKind, with_password: bool, name: &'static str) -> Option<Proxy> {
    let addr = env::address(var)?;
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    Some(Proxy {
        name,
        spec: ProxySpec {
            kind,
            host: host.into(),
            port: port.parse().expect("port"),
            user: with_password.then(|| env::PROXY_USER.into()),
            password: with_password.then(|| Secret::new(env::PROXY_PASSWORD)),
        },
    })
}

/// All four, or `None` (said loudly) when one is missing.
fn proxies() -> Option<Vec<Proxy>> {
    Some(vec![
        proxy(
            env::SOCKS,
            ProxyKind::Socks5,
            true,
            "SOCKS5 with a password",
        )?,
        proxy(
            env::HTTP_PROXY,
            ProxyKind::Http,
            true,
            "HTTP with a password",
        )?,
        proxy(
            env::SOCKS_OPEN,
            ProxyKind::Socks5,
            false,
            "SOCKS5 without one",
        )?,
        proxy(
            env::HTTP_PROXY_OPEN,
            ProxyKind::Http,
            false,
            "HTTP without one",
        )?,
    ])
}

struct Keys {
    keys: PathBuf,
    app_file: PathBuf,
}

impl Keys {
    fn new(name: &str) -> Option<Self> {
        let keys = env::keys()?;
        let app_file = std::env::temp_dir()
            .join(format!("spelaion-proxies-{name}-{}", std::process::id()))
            .join("known_hosts");
        Some(Self { keys, app_file })
    }

    /// testing/docker's `known_hosts` pins every server: nobody is asked about a host.
    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.app_file.clone(),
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

    async fn connect(
        &self,
        proxy: &ProxySpec,
        hops: Vec<HopSpec>,
        person: Arc<dyn Interaction>,
    ) -> Result<Connection, TransportError> {
        let route = RouteSpec {
            proxy: Some(proxy.clone()),
            hops,
            ..Default::default()
        };
        tokio::time::timeout(LIMIT, connect(&route, &self.known(), person, |_| {}))
            .await
            .expect("connects or fails in time")
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        if let Some(dir) = self.app_file.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn target() -> Target {
    let (host, port) = env::inside::TARGET.rsplit_once(':').expect("host:port");
    Target {
        host: host.into(),
        port: port.parse().expect("port"),
    }
}

async fn greeting(mut stream: ByteStream) -> [u8; 7] {
    let mut buffer = [0u8; 7];
    tokio::time::timeout(LIMIT, stream.read_exact(&mut buffer))
        .await
        .expect("a greeting in time")
        .expect("reads");
    buffer
}

async fn run(connection: &Connection, command: &str) -> String {
    let mut channel = connection.open_session().await.expect("a session channel");
    channel.exec(command).await.expect("runs");
    let mut out = Vec::new();
    while let Some(event) = channel.next().await {
        if let ChannelEvent::Data(data) = event {
            out.extend_from_slice(&data);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Through each proxy: alone, straight to the target (a byte stream greets); SSH straight to
/// the target; and SSH through two hops behind it, bastion2 then the target. A command runs on
/// the target each time.
#[tokio::test]
async fn every_proxy_reaches_the_target_alone_and_with_hops() {
    let (Some(proxies), Some(keys)) = (proxies(), Keys::new("each")) else {
        return;
    };
    for proxy in proxies {
        let name = proxy.name;
        let alone = RouteSpec {
            proxy: Some(proxy.spec.clone()),
            ..Default::default()
        };
        let route = Route::connect(&alone, &keys.known(), Arc::new(NonInteractive))
            .await
            .unwrap_or_else(|e| panic!("{name}, alone: {e}"));
        let stream = route
            .stream(&target())
            .await
            .expect("a stream to the target");
        assert_eq!(&greeting(stream).await, b"SSH-2.0", "{name}");
        route.close().await;

        let direct = keys
            .connect(
                &proxy.spec,
                vec![keys.hop(env::inside::TARGET)],
                Arc::new(NonInteractive),
            )
            .await
            .unwrap_or_else(|e| panic!("{name}, one hop: {e}"));
        assert_eq!(run(&direct, "echo one-hop").await, "one-hop\n", "{name}");
        direct.close().await;

        let chained = keys
            .connect(
                &proxy.spec,
                vec![
                    keys.hop(env::inside::BASTION2),
                    keys.hop(env::inside::TARGET),
                ],
                Arc::new(NonInteractive),
            )
            .await
            .unwrap_or_else(|e| panic!("{name}, two hops: {e}"));
        assert_eq!(run(&chained, "echo two-hops").await, "two-hops\n", "{name}");
        chained.close().await;
    }
}

/// Records each question, and answers a proxy's password.
#[derive(Default)]
struct Person {
    asked: Mutex<Vec<SecretRequest>>,
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        self.asked.lock().unwrap().push(request.clone());
        Some(Secret::new(env::PROXY_PASSWORD))
    }
}

/// Credentials are optional both ways: a user with no password is asked for it once (and with
/// nobody to ask the opening is refused), a proxy that asks for none takes a route that has
/// some, and a proxy that wants them refuses a route that has none, saying so.
#[tokio::test]
async fn credentials_are_asked_when_missing_and_refused_when_needed() {
    let (Some(proxies), Some(keys)) = (proxies(), Keys::new("credentials")) else {
        return;
    };
    let target_hop = || vec![keys.hop(env::inside::TARGET)];
    for proxy in proxies {
        let name = proxy.name;
        if proxy.spec.user.is_some() {
            // A user and no password: asked, once, naming the user and the proxy.
            let mut asking = proxy.spec.clone();
            asking.password = None;
            let person = Arc::new(Person::default());
            keys.connect(&asking, target_hop(), person.clone())
                .await
                .unwrap_or_else(|e| panic!("{name}, asked: {e}"))
                .close()
                .await;
            let asked = person.asked.lock().unwrap().clone();
            assert!(
                matches!(asked.as_slice(), [SecretRequest::ProxyPassword { user, host }]
                    if user == env::PROXY_USER && *host == proxy.spec.host),
                "{name}: {asked:?}"
            );
            let refused = keys
                .connect(&asking, target_hop(), Arc::new(NonInteractive))
                .await
                .expect_err("nobody to ask");
            assert!(
                matches!(refused, TransportError::Cancelled),
                "{name}: {refused:?}"
            );

            // No credentials at all: the proxy refuses, and says it wants them.
            let mut none = proxy.spec.clone();
            none.user = None;
            none.password = None;
            match keys
                .connect(&none, target_hop(), Arc::new(NonInteractive))
                .await
            {
                Err(error @ TransportError::Proxy { .. }) => {
                    let message = error.to_string();
                    assert!(
                        message.contains("asks for a username and password"),
                        "{name}: {message}"
                    );
                }
                other => panic!("{name}: expected a proxy refusal, got {:?}", other.err()),
            }
        } else {
            // A proxy that asks for nothing takes a route that has credentials anyway.
            let mut with = proxy.spec.clone();
            with.user = Some(env::PROXY_USER.into());
            with.password = Some(Secret::new(env::PROXY_PASSWORD));
            keys.connect(&with, target_hop(), Arc::new(NonInteractive))
                .await
                .unwrap_or_else(|e| panic!("{name}, with credentials: {e}"))
                .close()
                .await;
        }
    }
}

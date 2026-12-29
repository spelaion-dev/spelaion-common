//! A first hop reached at another address than its own ([`connect_at`]): a port of this machine
//! that another program leads to it. Its key is checked under the hop's own name, never under
//! the address it is reached at, and the tests that try to get around that use a key that
//! matches the address and not the name.
//!
//! Against SSH servers of this test's own: no testing/docker is needed. The hops' names end in
//! `.invalid`, which never resolves (RFC 2606), so a route that called one by its name fails.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use spelaion_transport::{
    AuthMethod, Connection, HopSpec, HostInfo, Interaction, Knock, KnockProtocol, KnockSequence,
    KnownHosts, LogEvent, NonInteractive, ProxyKind, ProxySpec, RouteSpec, Secret, SecretRequest,
    Target, TransportError, Via, connect_at,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const LIMIT: Duration = Duration::from_secs(20);
/// The first hop's own name. Its port is 22, so `known_hosts` names it with no port.
const BASTION: &str = "bastion.invalid";
/// The hop behind it, at a port of its own.
const INNER: (&str, u16) = ("inner.invalid", 2222);

fn random(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap()
}

/// `type base64` of a key's public half.
fn public(key: &PrivateKey) -> String {
    let line = key.public_key().to_openssh().unwrap();
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A folder of its own for one test's `known_hosts`, removed at the end.
struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let call = CALLS.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "spelaion-first-hop-address-{call}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// `known_hosts` files where the person's says `user`.
    fn known(&self, user: &str) -> KnownHosts {
        let user_file = self.0.join("user_known_hosts");
        std::fs::write(&user_file, user).unwrap();
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(user_file),
            app_file: self.0.join("app_known_hosts"),
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Lets anyone in, and joins what is asked of it to `behind`, if anything is there.
#[derive(Clone)]
struct Doorman {
    behind: Option<u16>,
    /// The hosts and ports the client asked it for.
    asked: Arc<Mutex<Vec<(String, u32)>>>,
}

impl russh::server::Handler for Doorman {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<Msg>,
        host: &str,
        port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.asked.lock().unwrap().push((host.to_owned(), port));
        let Some(behind) = self.behind else {
            return Ok(());
        };
        let mut there = TcpStream::connect(("127.0.0.1", behind)).await.unwrap();
        reply.accept().await;
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut there).await;
        });
        Ok(())
    }
}

/// An SSH server on a port of this machine.
struct Server {
    port: u16,
    asked: Arc<Mutex<Vec<(String, u32)>>>,
}

impl Server {
    async fn start(keys: &[&PrivateKey], behind: Option<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(russh::server::Config {
            keys: keys.iter().map(|key| (*key).clone()).collect(),
            ..Default::default()
        });
        let doorman = Doorman {
            behind,
            asked: Arc::default(),
        };
        let asked = doorman.asked.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (config, doorman) = (config.clone(), doorman.clone());
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, socket, doorman).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self { port, asked }
    }

    /// Where it is reached.
    fn at(&self) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: self.port,
        }
    }

    /// Lines that pin `key` under every name of the address the server is reached at.
    fn local_lines(&self, key: &PrivateKey) -> String {
        let (port, key) = (self.port, public(key));
        format!(
            "127.0.0.1 {key}\n[127.0.0.1]:{port} {key}\nlocalhost {key}\n[localhost]:{port} {key}\n"
        )
    }
}

fn hop(host: &str, port: u16) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: "someone".into(),
        auth: vec![AuthMethod::Password],
        identity_file: None,
        password: Some(Secret::new("pass-word")),
        command: None,
        certificate: None,
    }
}

/// A route to the bastion alone.
fn to_the_bastion() -> RouteSpec {
    RouteSpec {
        hops: vec![hop(BASTION, 22)],
        ..Default::default()
    }
}

/// Asks nothing: a test that uses it has every key pinned.
struct Nobody;

#[async_trait]
impl Interaction for Nobody {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("nothing should be asked here: {request:?}");
    }
}

/// Says yes to every key, and keeps what it was asked.
#[derive(Default)]
struct Yes(Mutex<Vec<HostInfo>>);

#[async_trait]
impl Interaction for Yes {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        self.0.lock().unwrap().push(host.clone());
        true
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("nothing should be asked here: {request:?}");
    }
}

async fn open(
    route: &RouteSpec,
    at: &Target,
    known: &KnownHosts,
    ui: Arc<dyn Interaction>,
) -> Result<Connection, TransportError> {
    tokio::time::timeout(LIMIT, connect_at(route, at, known, ui, |_| {}, |_| {}))
        .await
        .expect("connects or fails in time")
}

/// The hop's name pins one of the server's two keys, and only by that name can the route know
/// which to ask for: asked for the other, the server would show a key nothing pins.
#[tokio::test]
async fn it_is_reached_at_the_address_and_checked_under_its_own_name() {
    let (pinned, other) = (
        random(Algorithm::Ed25519),
        random(Algorithm::MlDsa44Ed25519),
    );
    let server = Server::start(&[&other, &pinned], None).await;
    let files = Files::new();
    let known = files.known(&format!("{BASTION} {}\n", public(&pinned)));

    let connection = open(&to_the_bastion(), &server.at(), &known, Arc::new(Nobody))
        .await
        .expect("connects");
    let agreed = connection.algorithms().expect("a key exchange");
    assert_eq!(agreed.host_key, "ssh-ed25519");
    // What it calls the server from then on is its name.
    let asked = connection.another_connection(1);
    assert_eq!((asked.host.as_str(), asked.port), (BASTION, 22));
    connection.close().await;
}

/// The key the server shows is pinned under every name of the local address, and nothing says
/// whose key the hop's is: it is unknown, and whoever is asked is asked about the hop.
#[tokio::test]
async fn a_key_pinned_for_the_address_is_unknown_for_the_hop() {
    let key = random(Algorithm::Ed25519);
    let server = Server::start(&[&key], None).await;
    let files = Files::new();
    let known = files.known(&server.local_lines(&key));

    let error = open(
        &to_the_bastion(),
        &server.at(),
        &known,
        Arc::new(NonInteractive),
    )
    .await
    .expect_err("nobody vouched for the hop's key");
    assert!(
        matches!(&error, TransportError::HostKeyRejected { hop: 0, host } if host == BASTION),
        "{error:?}"
    );

    let person = Arc::new(Yes::default());
    let connection = open(&to_the_bastion(), &server.at(), &known, person.clone())
        .await
        .expect("the person accepted it");
    connection.close().await;
    let asked = person.0.lock().unwrap();
    let [asked] = asked.as_slice() else {
        panic!("asked once: {asked:?}");
    };
    assert_eq!((asked.host.as_str(), asked.port), (BASTION, 22));
}

/// The key matches the local address and not the hop's name, which has another: changed, and
/// not even a person who says yes to everything gets past it.
#[tokio::test]
async fn a_key_that_matches_the_address_and_not_the_hop_is_a_changed_key() {
    let (shown, own) = (random(Algorithm::Ed25519), random(Algorithm::Ed25519));
    let server = Server::start(&[&shown], None).await;
    let files = Files::new();
    let known = files.known(&format!(
        "{}{BASTION} {}\n",
        server.local_lines(&shown),
        public(&own)
    ));

    let person = Arc::new(Yes::default());
    let error = open(&to_the_bastion(), &server.at(), &known, person.clone())
        .await
        .expect_err("it is not the hop's key");
    assert!(
        matches!(
            &error,
            TransportError::HostKeyChanged { hop: 0, host, line: 5, .. } if host == BASTION
        ),
        "{error:?}"
    );
    assert!(person.0.lock().unwrap().is_empty(), "nothing is asked");
}

/// Revoked for the hop, and pinned for the local address.
#[tokio::test]
async fn a_key_revoked_for_the_hop_is_refused_whatever_the_address_pins() {
    let key = random(Algorithm::Ed25519);
    let server = Server::start(&[&key], None).await;
    let files = Files::new();
    let known = files.known(&format!(
        "{}@revoked {BASTION} {}\n",
        server.local_lines(&key),
        public(&key)
    ));

    let error = open(
        &to_the_bastion(),
        &server.at(),
        &known,
        Arc::new(Yes::default()),
    )
    .await
    .expect_err("the hop's key is revoked");
    assert!(
        matches!(&error, TransportError::HostKeyRevoked { hop: 0, host, .. } if host == BASTION),
        "{error:?}"
    );
}

/// Whoever opens the local port gets another each time. The key is learned for the hop, so the
/// next connection asks nothing, and nothing is ever written about the local address.
#[tokio::test]
async fn a_new_key_is_learned_for_the_hop_and_serves_at_any_address() {
    let key = random(Algorithm::Ed25519);
    let first = Server::start(&[&key], None).await;
    let second = Server::start(&[&key], None).await;
    let files = Files::new();
    let known = files.known("");

    open(
        &to_the_bastion(),
        &first.at(),
        &known,
        Arc::new(Yes::default()),
    )
    .await
    .expect("the person accepted it")
    .close()
    .await;
    let learned = std::fs::read_to_string(&known.app_file).unwrap();
    assert_eq!(learned.trim_end(), format!("{BASTION} {}", public(&key)));

    open(&to_the_bastion(), &second.at(), &known, Arc::new(Nobody))
        .await
        .expect("known already")
        .close()
        .await;
}

/// The hop behind it is asked of the first by its own name and port, and checked under them.
#[tokio::test]
async fn only_the_first_hop_is_reached_elsewhere() {
    let (outer_key, inner_key) = (random(Algorithm::Ed25519), random(Algorithm::Ed25519));
    let inner = Server::start(&[&inner_key], None).await;
    let outer = Server::start(&[&outer_key], Some(inner.port)).await;
    let files = Files::new();
    let (host, port) = INNER;
    let known = files.known(&format!(
        "{BASTION} {}\n[{host}]:{port} {}\n",
        public(&outer_key),
        public(&inner_key)
    ));
    let route = RouteSpec {
        hops: vec![hop(BASTION, 22), hop(host, port)],
        ..Default::default()
    };

    let connection = open(&route, &outer.at(), &known, Arc::new(Nobody))
        .await
        .expect("connects through both");
    assert_eq!(
        *outer.asked.lock().unwrap(),
        [(host.to_owned(), u32::from(port))]
    );
    connection.close().await;
}

/// A proxy is not gone around: it is asked for the address, as for any first hop's.
#[tokio::test]
async fn the_routes_proxy_is_asked_for_the_address() {
    let key = random(Algorithm::Ed25519);
    let server = Server::start(&[&key], None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let asked = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut request = String::new();
        let mut reader = BufReader::new(&mut client);
        while !request.ends_with("\r\n\r\n") {
            reader.read_line(&mut request).await.unwrap();
        }
        let first = request.lines().next().unwrap().to_owned();
        let address = first.split(' ').nth(1).unwrap().to_owned();
        let mut there = TcpStream::connect(&address).await.unwrap();
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut there).await;
        });
        address
    });
    let files = Files::new();
    let known = files.known(&format!("{BASTION} {}\n", public(&key)));
    let route = RouteSpec {
        proxy: Some(ProxySpec {
            kind: ProxyKind::Http,
            host: proxy.ip().to_string(),
            port: proxy.port(),
            user: None,
            password: None,
        }),
        ..to_the_bastion()
    };

    let connection = open(&route, &server.at(), &known, Arc::new(Nobody))
        .await
        .expect("connects through the proxy");
    assert_eq!(asked.await.unwrap(), format!("127.0.0.1:{}", server.port));
    connection.close().await;
}

/// A command that leads to the first hop is told the address too. This one only repeats what it
/// was told, which the error shows.
#[tokio::test]
async fn the_hops_command_is_told_the_address() {
    let command = if cfg!(windows) {
        "cmd /C echo told %h %p 1>&2"
    } else {
        "sh -c 'echo told $1 $2 >&2' sh %h %p"
    };
    let route = RouteSpec {
        hops: vec![HopSpec {
            command: Some(command.into()),
            ..hop(BASTION, 22)
        }],
        ..Default::default()
    };
    let at = Target {
        host: "127.0.0.1".into(),
        port: 50022,
    };
    let files = Files::new();
    let error = open(&route, &at, &files.known(""), Arc::new(Nobody))
        .await
        .expect_err("it leads nowhere");
    let message = error.to_string();
    assert!(message.contains("told 127.0.0.1 50022"), "{message}");
    assert!(message.contains(BASTION), "{message}");
}

/// The ports are knocked where the route connects, never somewhere else.
#[tokio::test]
async fn the_address_is_the_one_knocked() {
    let key = random(Algorithm::Ed25519);
    let server = Server::start(&[&key], None).await;
    let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = door.local_addr().unwrap().port();
    let files = Files::new();
    let known = files.known(&format!("{BASTION} {}\n", public(&key)));
    let route = RouteSpec {
        knock: Some(KnockSequence {
            knocks: vec![Knock {
                port,
                protocol: KnockProtocol::Tcp,
            }],
            pause: Duration::from_millis(50),
        }),
        ..to_the_bastion()
    };

    let connection = open(&route, &server.at(), &known, Arc::new(Nobody))
        .await
        .expect("connects");
    tokio::time::timeout(LIMIT, door.accept())
        .await
        .expect("it was knocked")
        .unwrap();
    connection.close().await;
}

/// The connection log says the hop and where it was reached.
#[tokio::test]
async fn the_log_says_where_the_hop_was_reached() {
    let key = random(Algorithm::Ed25519);
    let server = Server::start(&[&key], None).await;
    let files = Files::new();
    let known = files.known(&format!("{BASTION} {}\n", public(&key)));
    let events: Arc<Mutex<Vec<LogEvent>>> = Arc::default();
    let kept = events.clone();

    let connection = tokio::time::timeout(
        LIMIT,
        connect_at(
            &to_the_bastion(),
            &server.at(),
            &known,
            Arc::new(Nobody),
            |_| {},
            move |event| kept.lock().unwrap().push(event),
        ),
    )
    .await
    .expect("in time")
    .expect("connects");
    connection.close().await;

    let events = events.lock().unwrap();
    assert_eq!(
        events[0],
        LogEvent::Reaching {
            hop: 0,
            host: BASTION.into(),
            port: 22,
            at: Some(server.at()),
            via: Via::Tcp,
        }
    );
    assert_eq!(
        events[0].to_string(),
        format!(
            "hop 1: reaching {BASTION} port 22 at 127.0.0.1:{} over TCP",
            server.port
        )
    );
    // What each hop agreed is told while the route logs in.
    assert!(
        events
            .iter()
            .any(|event| matches!(event, LogEvent::Negotiated { hop: 0, .. })),
        "{events:?}"
    );
}

/// There is no first hop to reach.
#[tokio::test]
async fn a_route_with_no_hops_is_refused() {
    let files = Files::new();
    let at = Target {
        host: "127.0.0.1".into(),
        port: 1,
    };
    let error = open(
        &RouteSpec::default(),
        &at,
        &files.known(""),
        Arc::new(Nobody),
    )
    .await
    .expect_err("no hops");
    assert!(matches!(error, TransportError::Route(_)), "{error:?}");
}

//! Remote forwards: each connection the server announces reaches the forward it belongs to, and
//! no other. Against an SSH server of this test's own, which announces whatever it is told to,
//! and against testing/docker's target (its README), where OpenSSH says how a real server names
//! the address. Without its variables that one says it was skipped, and skipped is not tested.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, Handle, Session};
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ByteStream, ConnectOptions, Connection, HopSpec, KnownHosts, NonInteractive,
    RemoteForward, RouteSpec, Secret, connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(20);
/// Long enough to see that nothing arrives: what does arrive takes a few milliseconds.
const NOTHING: Duration = Duration::from_millis(300);

async fn in_time<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future)
        .await
        .unwrap_or_else(|_| panic!("{what}: not in time"))
}

fn hop(host: &str, port: u16) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: "someone".into(),
        auth: vec![AuthMethod::Password],
        identity_file: None,
        password: Some(Secret::new("anything")),
        command: None,
        certificate: None,
    }
}

async fn open(
    hop: HopSpec,
    known_hosts: PathBuf,
    dir: &Path,
    options: ConnectOptions,
) -> Connection {
    let route = RouteSpec {
        hops: vec![hop],
        options,
        ..Default::default()
    };
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(known_hosts),
        app_file: dir.join("app_known_hosts"),
    };
    in_time(
        "connecting",
        connect(&route, &known, Arc::new(NonInteractive), |_| {}),
    )
    .await
    .expect("connects")
}

/// A server that grants every forward, whatever its address, and listens nowhere.
#[derive(Clone, Default)]
struct Grants {
    cancelled: Arc<Mutex<Vec<(String, u32)>>>,
    /// A cancel is answered once this can be taken: the server does nothing else until then.
    answers: Arc<tokio::sync::Mutex<()>>,
}

impl russh::server::Handler for Grants {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.cancelled
            .lock()
            .unwrap()
            .push((address.to_owned(), port));
        drop(self.answers.lock().await);
        Ok(true)
    }
}

struct Server {
    handle: Handle,
    grants: Grants,
}

impl Server {
    /// Starts one, and a connection to it.
    async fn start(dir: &Path) -> (Self, Connection) {
        Self::start_with(dir, ConnectOptions::default()).await
    }

    async fn start_with(dir: &Path, options: ConnectOptions) -> (Self, Connection) {
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let public = host_key.public_key().to_openssh().unwrap();
        let public: Vec<&str> = public.split_whitespace().take(2).collect();
        let known_hosts = dir.join("known_hosts");
        std::fs::write(
            &known_hosts,
            format!("[127.0.0.1]:{port} {}\n", public.join(" ")),
        )
        .unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let grants = Grants::default();
        let (sender, handle) = tokio::sync::oneshot::channel();
        let handler = grants.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let session = russh::server::run_stream(config, socket, handler)
                .await
                .unwrap();
            let _ = sender.send(session.handle());
            let _ = session.await;
        });
        let connection = open(hop("127.0.0.1", port), known_hosts, dir, options).await;
        let handle = in_time("the server's session", handle).await.unwrap();
        (Self { handle, grants }, connection)
    }

    /// Waits until it was asked to cancel a forward.
    async fn asked_to_cancel(&self) {
        in_time("the cancel", async {
            while self.grants.cancelled.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// Announces a connection to `address`:`port` that says `text`; `false` if it is refused.
    async fn announce(&self, address: &str, port: u32, text: &str) -> bool {
        let channel = in_time(
            "announcing",
            self.handle
                .channel_open_forwarded_tcpip(address, port, "192.0.2.1", 4000),
        )
        .await;
        let Ok(channel) = channel else {
            return false;
        };
        channel.data(text.as_bytes()).await.unwrap();
        channel.eof().await.unwrap();
        true
    }
}

async fn said(mut stream: ByteStream) -> String {
    let mut text = String::new();
    in_time("reading", stream.read_to_string(&mut text))
        .await
        .unwrap();
    text
}

async fn next(forward: &mut RemoteForward) -> String {
    said(
        in_time("a connection", forward.accept())
            .await
            .expect("the forward is up"),
    )
    .await
}

async fn nothing(forward: &mut RemoteForward) {
    assert!(
        tokio::time::timeout(NOTHING, forward.accept())
            .await
            .is_err(),
        "a connection that is not this forward's arrived"
    );
}

/// Two on one port: each gets its own, whichever was asked for last.
#[tokio::test]
async fn forwards_on_one_port_of_two_addresses_are_told_apart() {
    let dir = tempfile::tempdir().unwrap();
    let (server, connection) = Server::start(dir.path()).await;
    let mut first = connection.forward_remote("127.0.0.1", 8080).await.unwrap();
    let mut second = connection.forward_remote("10.0.0.5", 8080).await.unwrap();
    assert!(server.announce("127.0.0.1", 8080, "for the first").await);
    assert!(server.announce("10.0.0.5", 8080, "for the second").await);
    assert_eq!(next(&mut first).await, "for the first");
    assert_eq!(next(&mut second).await, "for the second");
    nothing(&mut first).await;
    nothing(&mut second).await;
    // An address that is neither's is nobody's: which one it is for cannot be known.
    assert!(!server.announce("192.0.2.9", 8080, "whose?").await);
    assert!(!server.announce("127.0.0.1", 8081, "another port").await);
    connection.close().await;
}

/// Closing one leaves the other working, and gives it nothing of the one that closed, not even
/// what the server announces before it hears of the end.
#[tokio::test]
async fn closing_a_forward_leaves_the_other_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (server, connection) = Server::start(dir.path()).await;
    let first = connection.forward_remote("127.0.0.1", 8080).await.unwrap();
    let mut second = connection.forward_remote("10.0.0.5", 8080).await.unwrap();
    drop(first);
    assert!(!server.announce("127.0.0.1", 8080, "too late").await);
    assert!(server.announce("10.0.0.5", 8080, "for the second").await);
    assert_eq!(next(&mut second).await, "for the second");
    server.asked_to_cancel().await;
    assert_eq!(
        *server.grants.cancelled.lock().unwrap(),
        [("127.0.0.1".to_owned(), 8080)]
    );
    // The same address again, once it was cancelled: a forward like any other.
    let mut again = connection.forward_remote("127.0.0.1", 8080).await.unwrap();
    tokio::time::sleep(NOTHING).await;
    assert!(server.announce("127.0.0.1", 8080, "for the new one").await);
    assert_eq!(next(&mut again).await, "for the new one");
    nothing(&mut second).await;
    connection.close().await;
}

/// A server that does not answer the cancel in time may still be listening: what it announces for
/// the closed forward is refused, never handed to the port's other one.
#[tokio::test]
async fn a_forward_whose_cancel_is_not_answered_goes_on_being_refused() {
    let dir = tempfile::tempdir().unwrap();
    let options = ConnectOptions {
        connect_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let waits = options.connect_timeout + Duration::from_secs(1);
    let (server, connection) = Server::start_with(dir.path(), options).await;
    let first = connection.forward_remote("127.0.0.1", 8080).await.unwrap();
    let mut second = connection.forward_remote("10.0.0.5", 8080).await.unwrap();
    let unanswered = server.grants.answers.clone().lock_owned().await;
    drop(first);
    server.asked_to_cancel().await;
    tokio::time::sleep(waits).await;
    drop(unanswered);
    assert!(!server.announce("127.0.0.1", 8080, "still there").await);
    assert!(server.announce("10.0.0.5", 8080, "for the second").await);
    assert_eq!(next(&mut second).await, "for the second");
    nothing(&mut second).await;
    connection.close().await;
}

/// A server may name the address it listens on in its own way (`localhost` for `127.0.0.1`):
/// with one forward on the port there is no doubt whose it is.
#[tokio::test]
async fn one_forward_on_a_port_gets_its_connections_however_the_server_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let (server, connection) = Server::start(dir.path()).await;
    let mut only = connection.forward_remote("localhost", 8080).await.unwrap();
    let mut other = connection.forward_remote("localhost", 9090).await.unwrap();
    for named in ["localhost", "127.0.0.1", "::1", ""] {
        assert!(server.announce(named, 8080, named).await, "{named:?}");
        assert_eq!(next(&mut only).await, named);
    }
    nothing(&mut other).await;
    // Once closed, it gets nothing under any name.
    drop(only);
    for named in ["localhost", "127.0.0.1"] {
        assert!(!server.announce(named, 8080, "too late").await, "{named:?}");
    }
    connection.close().await;
}

/// OpenSSH, with one port of both its loopback addresses.
#[tokio::test]
async fn openssh_forwards_on_one_port_reach_their_own() {
    let (Some(address), Some(keys)) = (env::address(env::SSH_TARGET), env::keys()) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (host, port) = address.rsplit_once(':').expect("host:port");
    let hop = HopSpec {
        user: env::SSH_USER.into(),
        auth: vec![AuthMethod::Key],
        identity_file: Some(keys.join("id_ed25519")),
        password: None,
        ..hop(host, port.parse().expect("port"))
    };
    let connection = open(
        hop,
        keys.join("known_hosts"),
        dir.path(),
        ConnectOptions::default(),
    )
    .await;
    // The server chooses the first one's port.
    let mut four = connection.forward_remote("127.0.0.1", 0).await.unwrap();
    let port = four.port();
    assert_ne!(port, 0);
    let mut six = connection.forward_remote("::1", port).await.unwrap();
    // Each connection comes from the server itself, told whom it called.
    let mut caller = connection.open_session().await.unwrap();
    caller
        .exec(&format!(
            "echo four | nc -w 5 127.0.0.1 {port}; echo six | nc -w 5 ::1 {port}"
        ))
        .await
        .unwrap();
    let mut arrived = in_time("the first", four.accept()).await.unwrap();
    let mut text = [0; 5];
    in_time("reading", arrived.read_exact(&mut text))
        .await
        .unwrap();
    assert_eq!(&text, b"four\n");
    arrived.shutdown().await.unwrap();
    drop(arrived);
    let mut arrived = in_time("the second", six.accept()).await.unwrap();
    let mut text = [0; 4];
    in_time("reading", arrived.read_exact(&mut text))
        .await
        .unwrap();
    assert_eq!(&text, b"six\n");
    connection.close().await;
}

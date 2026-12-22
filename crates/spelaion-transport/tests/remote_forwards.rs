//! Where the connections to a remote forward's port arrive (SSH-67), with several forwards on
//! one connection. Against an SSH server of this test's own, which says which address and port
//! each connection came to: no listener of the system is needed, nor testing/docker.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, Handle, Session};
use spelaion_transport::{
    AuthMethod, Connection, HopSpec, KnownHosts, NonInteractive, RemoteForward, RouteSpec, Secret,
    connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const LIMIT: Duration = Duration::from_secs(20);

/// Lets anyone in, accepts every remote forward, and tells the test what it was asked.
#[derive(Clone)]
struct Server {
    sessions: mpsc::UnboundedSender<Handle>,
    cancelled: mpsc::UnboundedSender<(String, u32)>,
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let _ = self.sessions.send(session.handle());
        Ok(())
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
        let _ = self.cancelled.send((address.to_owned(), port));
        Ok(true)
    }
}

/// A connection to a server of its own, and that server's side of it.
struct Pair {
    connection: Connection,
    server: Handle,
    cancelled: mpsc::UnboundedReceiver<(String, u32)>,
    _dir: tempfile::TempDir,
}

impl Pair {
    async fn new() -> Self {
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let public = host_key.public_key().to_openssh().unwrap();
        std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {public}\n")).unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let (sessions, mut session) = mpsc::unbounded_channel();
        let (cancelled_sender, cancelled) = mpsc::unbounded_channel();
        let handler = Server {
            sessions,
            cancelled: cancelled_sender,
        };
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                let _ = session.await;
            }
        });
        let route = RouteSpec {
            hops: vec![HopSpec {
                host: "127.0.0.1".into(),
                port,
                user: "someone".into(),
                auth: vec![AuthMethod::Password],
                identity_file: None,
                password: Some(Secret::new("anything")),
                command: None,
                certificate: None,
            }],
            ..Default::default()
        };
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(known_hosts),
            app_file: dir.path().join("app_known_hosts"),
        };
        let connection = tokio::time::timeout(
            LIMIT,
            connect(&route, &known, Arc::new(NonInteractive), |_| {}),
        )
        .await
        .expect("connects in time")
        .expect("connects");
        let server = session.recv().await.expect("the server's side");
        Self {
            connection,
            server,
            cancelled,
            _dir: dir,
        }
    }

    async fn forward(&self, address: &str) -> RemoteForward {
        self.connection
            .forward_remote(address, 8080)
            .await
            .expect("the server listens")
    }

    /// A connection the server got on `address`:8080, which sends `text` and ends. Whether it
    /// was accepted.
    async fn arrives(&self, address: &str, text: &str) -> bool {
        let opened = self
            .server
            .channel_open_forwarded_tcpip(address, 8080, "192.0.2.1", 50000);
        let Ok(channel) = tokio::time::timeout(LIMIT, opened).await.expect("in time") else {
            return false;
        };
        let mut stream = channel.into_stream();
        stream.write_all(text.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        true
    }
}

/// What the next connection of `forward` sends.
async fn next(forward: &mut RemoteForward) -> String {
    let read = async {
        let mut stream = forward.accept().await.expect("a connection");
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        text
    };
    tokio::time::timeout(LIMIT, read).await.expect("in time")
}

#[tokio::test]
async fn forwards_on_one_port_of_two_addresses_get_their_own_connections() {
    let pair = Pair::new().await;
    let mut first = pair.forward("10.0.0.1").await;
    let mut second = pair.forward("10.0.0.2").await;
    assert!(pair.arrives("10.0.0.1", "to the first").await);
    assert!(pair.arrives("10.0.0.2", "to the second").await);
    assert_eq!(next(&mut first).await, "to the first");
    assert_eq!(next(&mut second).await, "to the second");
}

#[tokio::test]
async fn a_dropped_forward_stops_alone_and_its_connections_go_nowhere_else() {
    let mut pair = Pair::new().await;
    let first = pair.forward("10.0.0.1").await;
    let mut second = pair.forward("10.0.0.2").await;
    drop(first);
    // Before the server knows, and after.
    assert!(!pair.arrives("10.0.0.1", "to the first").await);
    let cancelled = tokio::time::timeout(LIMIT, pair.cancelled.recv()).await;
    assert_eq!(cancelled.unwrap(), Some(("10.0.0.1".into(), 8080)));
    assert!(pair.arrives("10.0.0.2", "to the second").await);
    assert_eq!(next(&mut second).await, "to the second");
}

/// A server may say the address it listens on in its own way, not as it was asked: with one
/// forward on the port there is no doubt, and with two nothing is guessed.
#[tokio::test]
async fn an_address_said_in_another_way_is_taken_only_when_there_is_no_doubt() {
    let pair = Pair::new().await;
    let mut only = pair.forward("localhost").await;
    assert!(pair.arrives("127.0.0.1", "to the only one").await);
    assert_eq!(next(&mut only).await, "to the only one");
    let _another = pair.forward("10.0.0.2").await;
    assert!(!pair.arrives("127.0.0.1", "to whom?").await);
    assert!(pair.arrives("localhost", "as asked").await);
    assert_eq!(next(&mut only).await, "as asked");
}

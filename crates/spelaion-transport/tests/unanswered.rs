//! A server that keeps the connection up and leaves what it is asked unanswered (SSH-335,
//! SSH-337): the opening of a session channel, what is asked on one and a remote forward end at
//! the route's time limit with an error that says so, and the connection stays usable. A
//! forward's opening has no limit, as OpenSSH's has none, and a command's start has the
//! command's. What the server grants once nobody waits for it is given back. Against an SSH
//! server of this test's own, which answers when the test says: no testing/docker is needed.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, Pty};
use spelaion_transport::{
    AuthMethod, ConnectOptions, Connection, ConnectionState, HopSpec, KnownHosts, NonInteractive,
    Route, RouteSpec, Secret, SessionChannel, Target, TransportError, connect, open_stream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// How long a wait that must end may take: far longer than [`SHORT`].
const LIMIT: Duration = Duration::from_secs(20);
/// The route's time limit where an opening must end at it. The login counts against it too.
const SHORT: Duration = Duration::from_secs(3);
/// The route's time limit where the test gives up on the opening itself.
const LONG: Duration = Duration::from_secs(600);

/// An opening that waits for the test to answer it.
struct Opening {
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
}

impl Opening {
    /// Confirms it. The server's side of the channel must be kept, or it would close it itself.
    async fn accept(self) -> Channel<Msg> {
        self.reply.accept().await;
        self.channel
    }
}

/// A remote forward the client gives back, answered when `answer` is used or dropped.
struct Cancelled {
    forward: (String, u32),
    answer: oneshot::Sender<bool>,
}

/// Lets anyone in, and hands the test every opening, every request on a channel and every
/// remote forward, none of them answered; and every channel and forward the client gives back.
struct Server {
    openings: mpsc::UnboundedSender<Opening>,
    closed: mpsc::UnboundedSender<ChannelId>,
    requests: mpsc::UnboundedSender<(ChannelId, Handle)>,
    forwards: mpsc::UnboundedSender<oneshot::Sender<bool>>,
    cancelled: mpsc::UnboundedSender<Cancelled>,
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.openings.send(Opening { channel, reply });
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.closed.send(channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _host: &str,
        _port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.openings.send(Opening { channel, reply });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _columns: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.requests.send((channel, session.handle()));
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        _value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.requests.send((channel, session.handle()));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.requests.send((channel, session.handle()));
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.requests.send((channel, session.handle()));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.requests.send((channel, session.handle()));
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // The answer is this function's return: the server does nothing else until the test
        // gives it.
        let (answer, answered) = oneshot::channel();
        let _ = self.forwards.send(answer);
        Ok(answered.await.unwrap_or(false))
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let (answer, answered) = oneshot::channel();
        let _ = self.cancelled.send(Cancelled {
            forward: (address.to_owned(), port),
            answer,
        });
        Ok(answered.await.unwrap_or(true))
    }
}

/// The server's side of a connection, as the test sees it.
struct Far {
    openings: mpsc::UnboundedReceiver<Opening>,
    closed: mpsc::UnboundedReceiver<ChannelId>,
    requests: mpsc::UnboundedReceiver<(ChannelId, Handle)>,
    forwards: mpsc::UnboundedReceiver<oneshot::Sender<bool>>,
    cancelled: mpsc::UnboundedReceiver<Cancelled>,
    /// Told when the server's side of the connection has ended.
    ended: oneshot::Receiver<()>,
    _dir: tempfile::TempDir,
}

/// The next one of what the server tells the test.
async fn next<T>(told: &mut mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(LIMIT, told.recv())
        .await
        .expect("it reaches the server")
        .expect("the server is up")
}

/// A server of its own for one connection, and the route to it, whose limit is `limit`.
async fn server(limit: Duration) -> (RouteSpec, KnownHosts, Far) {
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
    let (openings, got_openings) = mpsc::unbounded_channel();
    let (closed, got_closed) = mpsc::unbounded_channel();
    let (requests, got_requests) = mpsc::unbounded_channel();
    let (forwards, got_forwards) = mpsc::unbounded_channel();
    let (cancelled, got_cancelled) = mpsc::unbounded_channel();
    let (end, ended) = oneshot::channel();
    let handler = Server {
        openings,
        closed,
        requests,
        forwards,
        cancelled,
    };
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
            let _ = session.await;
        }
        let _ = end.send(());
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
        options: ConnectOptions {
            connect_timeout: limit,
            ..Default::default()
        },
        ..Default::default()
    };
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(known_hosts),
        app_file: dir.path().join("app_known_hosts"),
    };
    let far = Far {
        openings: got_openings,
        closed: got_closed,
        requests: got_requests,
        forwards: got_forwards,
        cancelled: got_cancelled,
        ended,
        _dir: dir,
    };
    (route, known, far)
}

/// A connection to a server of its own, and that server's side of it.
struct Pair {
    connection: Connection,
    far: Far,
}

impl Pair {
    async fn new(limit: Duration) -> Self {
        let (route, known, far) = server(limit).await;
        let connection = tokio::time::timeout(
            LIMIT,
            connect(&route, &known, Arc::new(NonInteractive), |_| {}),
        )
        .await
        .expect("connects in time")
        .expect("connects");
        Self { connection, far }
    }

    /// The next opening the server gets.
    async fn opening(&mut self) -> Opening {
        next(&mut self.far.openings).await
    }

    /// Opens a session that the server leaves unanswered: the error, and the opening.
    async fn unanswered(&mut self) -> (TransportError, Opening) {
        let error = tokio::time::timeout(LIMIT, self.connection.open_session())
            .await
            .expect("the opening ends at its limit")
            .expect_err("nothing was opened");
        (error, self.opening().await)
    }

    /// A session channel, and the server's side of it.
    async fn session(&mut self) -> (SessionChannel, Channel<Msg>) {
        let connection = self.connection.clone();
        let (opened, far) = tokio::join!(connection.open_session(), async {
            self.opening().await.accept().await
        });
        (opened.expect("a session"), far)
    }

    /// The client closes `channel`, and nothing of it is left counted.
    async fn closes(&mut self, channel: &Channel<Msg>) {
        assert_eq!(next(&mut self.far.closed).await, channel.id());
        assert_eq!(self.connection.sessions_open(), 0);
        assert_eq!(self.connection.state(), ConnectionState::Up);
    }
}

fn is_timeout(error: &TransportError) -> bool {
    matches!(error, TransportError::Timeout { hop: 0, after, .. } if *after == SHORT)
}

fn target() -> Target {
    Target {
        host: "db.internal".into(),
        port: 5432,
    }
}

#[tokio::test]
async fn an_unanswered_opening_ends_at_the_limit_and_leaves_the_connection_usable() {
    let mut pair = Pair::new(SHORT).await;
    let (error, _held) = pair.unanswered().await;
    assert!(
        matches!(&error, TransportError::Timeout { hop: 0, host, after } if host == "127.0.0.1" && *after == SHORT),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "hop 1 (127.0.0.1): no response in 3 s");
    assert_eq!(pair.connection.state(), ConnectionState::Up);
    assert_eq!(pair.connection.sessions_open(), 0);

    // The server answers the next one: the connection carries it.
    let connection = pair.connection.clone();
    let (opened, _server_side) = tokio::join!(connection.open_session(), async {
        pair.opening().await.accept().await
    });
    let _channel = opened.expect("a channel on the same connection");
    assert_eq!(connection.sessions_open(), 1);
}

#[tokio::test]
async fn a_channel_confirmed_after_the_limit_is_closed() {
    let mut pair = Pair::new(SHORT).await;
    let (_, opening) = pair.unanswered().await;
    let late = opening.accept().await;
    pair.closes(&late).await;
}

/// The person closed what they were opening, before the server answered.
#[tokio::test]
async fn a_channel_confirmed_after_its_opening_was_abandoned_is_closed() {
    let mut pair = Pair::new(LONG).await;
    let connection = pair.connection.clone();
    let opening = tokio::select! {
        opened = connection.open_session() => panic!("nobody answered: {opened:?}"),
        opening = pair.opening() => opening,
    };
    let late = opening.accept().await;
    pair.closes(&late).await;
}

/// What waits for a late answer does not hold the connection.
#[tokio::test]
async fn a_dropped_connection_ends_with_an_opening_still_unanswered() {
    let mut pair = Pair::new(SHORT).await;
    let (_, _held) = pair.unanswered().await;
    let state = pair.connection.when_ended();
    drop(pair.connection);
    let ended = tokio::time::timeout(LIMIT, state)
        .await
        .expect("the connection ends");
    assert_eq!(ended, ConnectionState::Closed);
    tokio::time::timeout(LIMIT, pair.far.ended)
        .await
        .expect("the server sees it end")
        .expect("the server's side ended");
}

// ----------------------------------------------------------------- what is asked on a channel

/// Asks for one thing on a session channel, which the server never answers: it ends at the
/// limit, and the channel goes with it, so a late answer is never another request's.
async fn ends_with_its_channel(asked: &str) {
    let mut pair = Pair::new(SHORT).await;
    let (mut channel, far) = pair.session().await;
    let result = tokio::time::timeout(LIMIT, async {
        match asked {
            "terminal" => channel.request_pty("xterm", 80, 24).await,
            "variable" => channel.set_env("LANG", "C").await.map(drop),
            "shell" => channel.shell().await,
            "sftp" => channel.subsystem("sftp").await,
            other => panic!("nothing asks for {other}"),
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{asked}: it ends at its limit"));
    let error = result.expect_err("the server agreed to nothing");
    assert!(is_timeout(&error), "{asked}: {error:?}");
    pair.closes(&far).await;

    let (id, server) = next(&mut pair.far.requests).await;
    let _ = server.channel_success(id).await;
    channel
        .shell()
        .await
        .expect_err("a late answer starts nothing");
    assert!(pair.far.requests.try_recv().is_err(), "nor is it asked");
}

#[tokio::test]
async fn what_a_channel_asks_ends_at_the_limit_and_its_channel_is_closed() {
    tokio::join!(
        ends_with_its_channel("terminal"),
        ends_with_its_channel("variable"),
        ends_with_its_channel("shell"),
        ends_with_its_channel("sftp"),
    );
}

/// Once asked for, a command may be running: only its own limit ends it (SSH-333).
#[tokio::test]
async fn a_commands_start_is_waited_for_past_the_limit() {
    let mut pair = Pair::new(SHORT).await;
    let (mut channel, _far) = pair.session().await;
    let started = tokio::time::timeout(LIMIT, async {
        tokio::join!(channel.exec("true"), async {
            let (id, server) = next(&mut pair.far.requests).await;
            tokio::time::sleep(SHORT + Duration::from_secs(1)).await;
            let _ = server.channel_success(id).await;
        })
    })
    .await
    .expect("the server answered");
    started.0.expect("the command started");
}

// ------------------------------------------------------------------------- forwards, streams

/// As OpenSSH's local forward: a server slow to reach the target is waited for.
#[tokio::test]
async fn a_forwards_opening_is_waited_for_past_the_limit() {
    let mut pair = Pair::new(SHORT).await;
    let connection = pair.connection.clone();
    let target = target();
    let (opened, far) = tokio::join!(connection.open_direct_tcpip(&target), async {
        let opening = pair.opening().await;
        tokio::time::sleep(SHORT + Duration::from_secs(1)).await;
        opening.accept().await
    });
    let mut near = opened.expect("a stream");
    let mut far = far.into_stream();
    near.write_all(b"hello").await.unwrap();
    near.flush().await.unwrap();
    let mut got = [0; 5];
    tokio::time::timeout(LIMIT, far.read_exact(&mut got))
        .await
        .expect("in time")
        .unwrap();
    assert_eq!(&got, b"hello");
}

/// The forward was stopped before the server reached the target.
#[tokio::test]
async fn a_forwards_channel_confirmed_after_it_was_abandoned_is_closed() {
    let mut pair = Pair::new(SHORT).await;
    let connection = pair.connection.clone();
    let target = target();
    let opening = tokio::select! {
        _ = connection.open_direct_tcpip(&target) => panic!("nobody answered"),
        opening = pair.opening() => opening,
    };
    let late = opening.accept().await;
    pair.closes(&late).await;
}

/// Telnet through a jump server has the limit it has with no route, or through a proxy.
#[tokio::test]
async fn a_stream_through_a_hop_ends_at_the_limit() {
    let (route, known, mut far) = server(SHORT).await;
    let target = target();
    let opened = tokio::time::timeout(
        LIMIT,
        open_stream(&route, &known, &target, Arc::new(NonInteractive), |_| {}),
    )
    .await
    .expect("it ends at its limit");
    let Err(error) = opened else {
        panic!("nobody answered");
    };
    assert!(
        matches!(&error, TransportError::Target { host, port: 5432, timed_out: true, .. } if host == "db.internal"),
        "{error:?}"
    );
    assert!(error.to_string().contains("no answer in 3 s"), "{error}");
    let _held = next(&mut far.openings).await;
    // Its route served it alone.
    tokio::time::timeout(LIMIT, far.ended)
        .await
        .expect("the server sees it end")
        .expect("the server's side ended");
}

#[tokio::test]
async fn a_channel_confirmed_after_a_probes_limit_is_closed() {
    let (route, known, mut far) = server(LONG).await;
    let route = Route::connect(&route, &known, Arc::new(NonInteractive))
        .await
        .expect("connects");
    let error = route
        .probe(&target(), Duration::from_secs(1))
        .await
        .expect_err("nobody answered");
    assert!(
        matches!(
            error,
            TransportError::Target {
                timed_out: true,
                ..
            }
        ),
        "{error:?}"
    );
    let late = next(&mut far.openings).await.accept().await;
    assert_eq!(next(&mut far.closed).await, late.id());
}

#[tokio::test]
async fn an_unanswered_remote_forward_ends_at_the_limit_and_is_cancelled_if_it_starts_late() {
    let mut pair = Pair::new(SHORT).await;
    let asked = tokio::time::timeout(LIMIT, pair.connection.forward_remote("localhost", 8080))
        .await
        .expect("it ends at its limit");
    let Err(error) = asked else {
        panic!("nobody answered");
    };
    assert!(is_timeout(&error), "{error:?}");
    let answer = next(&mut pair.far.forwards).await;
    answer.send(true).expect("the server waits for the test");
    assert_eq!(
        next(&mut pair.far.cancelled).await.forward,
        ("localhost".to_owned(), 8080)
    );
    assert_eq!(pair.connection.state(), ConnectionState::Up);
}

/// The person stopped the forward while the server had not answered.
#[tokio::test]
async fn a_remote_forward_that_starts_after_it_was_abandoned_is_cancelled() {
    let mut pair = Pair::new(LONG).await;
    let connection = pair.connection.clone();
    let answer = tokio::select! {
        _ = connection.forward_remote("localhost", 8080) => panic!("nobody answered"),
        answer = next(&mut pair.far.forwards) => answer,
    };
    answer.send(true).expect("the server waits for the test");
    assert_eq!(
        next(&mut pair.far.cancelled).await.forward,
        ("localhost".to_owned(), 8080)
    );
}

/// Its last handle was the forward's: a server that never answers does not keep it open.
#[tokio::test]
async fn an_unanswered_cancellation_does_not_hold_the_connection() {
    let mut pair = Pair::new(SHORT).await;
    let (forward, ()) = tokio::join!(pair.connection.forward_remote("localhost", 8080), async {
        let answer = next(&mut pair.far.forwards).await;
        answer.send(true).expect("the server waits for the test");
    });
    let ended = pair.connection.when_ended();
    drop((forward.expect("the forward"), pair.connection));
    let unanswered = next(&mut pair.far.cancelled).await;
    let state = tokio::time::timeout(LIMIT, ended)
        .await
        .expect("the connection closes");
    assert_eq!(state, ConnectionState::Closed);
    drop(unanswered.answer);
}

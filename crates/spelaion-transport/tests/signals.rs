//! A signal sent to the command running on a session channel: with
//! [`SessionChannel::signal`], or with [`ProgramEnd::signal`] once the channel is a stream.
//!
//! Against an SSH server of this test's own, which hands the test each signal it is sent: no
//! testing/docker is needed. What a real program does with one is in `connection.rs`, against
//! testing/docker.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, Sig};
use spelaion_transport::{
    AuthMethod, ChannelEvent, Connection, HopProblem, HopSpec, HostInfo, Interaction, KnownHosts,
    RouteSpec, Secret, SecretRequest, SessionChannel, Signal, TransportError, connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const LIMIT: Duration = Duration::from_secs(20);

/// A signal the server was sent, and on which of its channels.
struct Signalled {
    channel: ChannelId,
    signal: String,
}

/// Lets anyone in and says it runs any command, which does nothing but give back what it reads.
struct Server {
    signals: mpsc::UnboundedSender<Signalled>,
    /// Each command started: its channel, what it runs, and what answers for it.
    started: mpsc::UnboundedSender<(ChannelId, String, Handle)>,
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
        reply.accept().await;
        // Kept, or the server would close it itself.
        tokio::spawn(async move {
            let mut channel = channel;
            while channel.wait().await.is_some() {}
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let command = String::from_utf8_lossy(command).into_owned();
        let _ = self.started.send((channel, command, session.handle()));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let signal = format!("{signal:?}");
        let _ = self.signals.send(Signalled { channel, signal });
        Ok(())
    }
}

/// What the test sees of the server.
struct Seen {
    signals: mpsc::UnboundedReceiver<Signalled>,
    started: mpsc::UnboundedReceiver<(ChannelId, String, Handle)>,
}

impl Seen {
    async fn signal(&mut self) -> Signalled {
        tokio::time::timeout(LIMIT, self.signals.recv())
            .await
            .expect("a signal in time")
            .expect("the server is there")
    }

    async fn started(&mut self) -> (ChannelId, String, Handle) {
        tokio::time::timeout(LIMIT, self.started.recv())
            .await
            .expect("a command in time")
            .expect("the server is there")
    }
}

/// Accepts the server's key: these tests are not about it.
struct Yes;

#[async_trait::async_trait]
impl Interaction for Yes {
    async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
        true
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("nothing should be asked here: {request:?}");
    }
}

async fn connected() -> (Connection, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let (signals, heard) = mpsc::unbounded_channel();
    let (started, commands) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let server = Server { signals, started };
        if let Ok(session) = russh::server::run_stream(config, socket, server).await {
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
            password: Some(Secret::new("pass-word")),
            command: None,
            certificate: None,
        }],
        ..Default::default()
    };
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: None,
        app_file: std::env::temp_dir().join(format!(
            "spelaion-signals-{port}-{}-known_hosts",
            std::process::id()
        )),
    };
    let connection = tokio::time::timeout(LIMIT, connect(&route, &known, Arc::new(Yes), |_| {}))
        .await
        .expect("in time")
        .expect("connects");
    let _ = std::fs::remove_file(&known.app_file);
    let seen = Seen {
        signals: heard,
        started: commands,
    };
    (connection, seen)
}

async fn running(connection: &Connection, command: &str) -> SessionChannel {
    let mut channel = connection.open_session().await.expect("a channel");
    channel.exec(command).await.expect("it starts");
    channel
}

/// Each signal arrives with its name, at the command it is for and at no other.
#[tokio::test]
async fn a_signal_reaches_the_command_of_its_channel() {
    let (connection, mut seen) = connected().await;
    let one = running(&connection, "one").await;
    let two = running(&connection, "two").await;
    let (first, command, _) = seen.started().await;
    assert_eq!(command, "one");
    let (second, command, _) = seen.started().await;
    assert_eq!(command, "two");

    for (signal, name) in [
        (Signal::Interrupt, "INT"),
        (Signal::Terminate, "TERM"),
        (Signal::Kill, "KILL"),
    ] {
        two.signal(signal).await.expect("sent");
        let got = seen.signal().await;
        assert_eq!((got.channel, got.signal.as_str()), (second, name));
        one.signal(signal).await.expect("sent");
        let got = seen.signal().await;
        assert_eq!((got.channel, got.signal.as_str()), (first, name));
    }
    connection.close().await;
}

/// The channel goes on as a stream, and the signal does not get into what it carries.
#[tokio::test]
async fn a_signal_reaches_a_command_whose_channel_is_a_stream() {
    let (connection, mut seen) = connected().await;
    let (mut stream, end) = running(&connection, "echo it")
        .await
        .into_stream_and_end()
        .expect("a stream");
    let (channel, _, server) = seen.started().await;

    let mut back = [0; 6];
    for round in [b"before", b"after!"] {
        stream.write_all(round).await.unwrap();
        tokio::time::timeout(LIMIT, stream.read_exact(&mut back))
            .await
            .expect("in time")
            .unwrap();
        assert_eq!(&back, round);
        end.signal(Signal::Interrupt).await.expect("sent");
        let got = seen.signal().await;
        assert_eq!((got.channel, got.signal.as_str()), (channel, "INT"));
    }

    // The program ends for it, and its end is told as ever.
    server.exit_status_request(channel, 130).await.unwrap();
    server.eof(channel).await.unwrap();
    server.close(channel).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(LIMIT, stream.read_to_end(&mut rest))
        .await
        .expect("it ends")
        .unwrap();
    assert!(rest.is_empty(), "{rest:?}");
    let status = tokio::time::timeout(LIMIT, end.exit_status()).await;
    assert_eq!(status.expect("told in time"), Some(130));
    connection.close().await;
}

/// The command may end just before: the signal is for nobody, and harms neither the connection
/// nor the command that runs next.
#[tokio::test]
async fn a_signal_for_a_command_that_ended_does_nothing() {
    let (connection, mut seen) = connected().await;
    let mut channel = running(&connection, "short").await;
    let (mut stream, end) = running(&connection, "short, as a stream")
        .await
        .into_stream_and_end()
        .expect("a stream");
    for _ in 0..2 {
        let (channel, _, server) = seen.started().await;
        server.exit_status_request(channel, 0).await.unwrap();
        server.eof(channel).await.unwrap();
        server.close(channel).await.unwrap();
    }
    // Read to its end, the channel is known to be closed.
    let mut events = Vec::new();
    while let Some(event) = tokio::time::timeout(LIMIT, channel.next())
        .await
        .expect("in time")
    {
        events.push(event);
    }
    assert_eq!(events, [ChannelEvent::ExitStatus(0), ChannelEvent::Eof]);
    let error = channel
        .signal(Signal::Interrupt)
        .await
        .expect_err("it is closed");
    assert!(
        matches!(
            error,
            TransportError::Hop {
                hop: 0,
                problem: HopProblem::ChannelClosed,
                ..
            }
        ),
        "{error:?}"
    );
    let mut rest = Vec::new();
    tokio::time::timeout(LIMIT, stream.read_to_end(&mut rest))
        .await
        .expect("it ends")
        .unwrap();
    end.signal(Signal::Kill).await.expect("nobody to tell");

    let next = running(&connection, "next").await;
    let (its, command, _) = seen.started().await;
    assert_eq!(command, "next");
    next.signal(Signal::Interrupt).await.expect("sent");
    // The first the server is sent: the others never left, or were for no command.
    let got = seen.signal().await;
    assert_eq!((got.channel, got.signal.as_str()), (its, "INT"));
    connection.close().await;
}

/// On a connection that ended, it says so.
#[tokio::test]
async fn a_signal_on_a_connection_that_ended_says_so() {
    let (connection, _seen) = connected().await;
    let channel = running(&connection, "one").await;
    let (_stream, end) = running(&connection, "two")
        .await
        .into_stream_and_end()
        .expect("a stream");
    connection.close().await;
    for error in [
        channel.signal(Signal::Interrupt).await,
        end.signal(Signal::Interrupt).await,
    ] {
        let error = error.expect_err("the connection is closed");
        assert!(matches!(error, TransportError::Route(_)), "{error:?}");
    }
}

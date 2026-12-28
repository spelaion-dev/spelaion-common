//! The connection the core uses (`docs/contracts.md`, "Transport → core"): a route opened to
//! its last hop, on which session channels (a shell, a command, SFTP) and `direct-tcpip`
//! channels (forwards) are opened. One connection carries every use of a server (ADR-003).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelOpenFailure};

use crate::log::Log;
use crate::program_end::ProgramEnd;
use crate::route::{ByteStream, Route};
use crate::{
    Algorithms, AnotherConnection, ChannelRequest, ChannelStep, ConnectionState, HopProblem,
    Interaction, KnownHosts, ProvenHostKey, RouteProblem, RouteSpec, RouteStage, Target,
    TransportError,
};
use crate::{ChannelKind, LogEvent};

/// Opens `route` and returns the connection to its last hop, authenticated. Every hop's key
/// is checked against `known_hosts` (ADR-007): a key that changed is
/// [`TransportError::HostKeyChanged`], with no way to accept it, and a revoked one
/// [`TransportError::HostKeyRevoked`]; an unknown one is asked to
/// `interaction`, and learned into the app's own file if accepted. `observer` is told each part
/// of the route as it starts, so a failure can be placed.
///
/// A route with no hops has no SSH server to connect to, and is refused.
pub async fn connect(
    route: &RouteSpec,
    known_hosts: &KnownHosts,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
) -> Result<Connection, TransportError> {
    open(
        route,
        None,
        known_hosts,
        interaction,
        observer,
        Log::default(),
    )
    .await
}

/// [`connect`], telling `log` what each hop does as it happens, and what the connection does
/// afterwards (its channels): the connection log (TERM-12). No [`LogEvent`] can hold a secret.
pub async fn connect_logged(
    route: &RouteSpec,
    known_hosts: &KnownHosts,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
    log: impl Fn(LogEvent) + Send + Sync + 'static,
) -> Result<Connection, TransportError> {
    let log = Log::to(log);
    open(route, None, known_hosts, interaction, observer, log).await
}

/// [`connect_logged`], with the route's first hop reached at `first_hop_at` and not at its own
/// host and port: the local end of a tunnel to it that another program opened (OpenSSH's
/// `HostKeyAlias`, the other way round: here the hop keeps its name and the address is apart).
///
/// Only where it is connected to changes. The hop is still the one [`RouteSpec::hops`] names:
/// its key is checked, asked about and learned under its own host and port, **never under
/// `first_hop_at`**, and the errors name it. So a key pinned for the local address says nothing
/// of the hop, and a new local port each time asks nothing again.
///
/// Whatever leads to the first hop is given the address: the route's proxy is asked for it, the
/// hop's command has it as `%h` and `%p`, and the ports are knocked there. The hops after it are
/// reached as ever.
pub async fn connect_at(
    route: &RouteSpec,
    first_hop_at: &Target,
    known_hosts: &KnownHosts,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
    log: impl Fn(LogEvent) + Send + Sync + 'static,
) -> Result<Connection, TransportError> {
    let (at, log) = (Some(first_hop_at), Log::to(log));
    open(route, at, known_hosts, interaction, observer, log).await
}

async fn open(
    route: &RouteSpec,
    first_hop_at: Option<&Target>,
    known_hosts: &KnownHosts,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
    log: Log,
) -> Result<Connection, TransportError> {
    let Some(last) = route.hops.last() else {
        return Err(TransportError::Route(RouteProblem::ConnectionNeedsHop));
    };
    let hop = route.hops.len() - 1;
    let host = last.host.clone();
    let (port, user) = (last.port, last.user.clone());
    let opened = Route::connect_logged(
        route,
        first_hop_at,
        known_hosts,
        interaction,
        &observer,
        log.clone(),
    )
    .await?;
    Ok(Connection {
        inner: Arc::new(Shared {
            route: opened,
            hop,
            host,
            port,
            user,
            answer_limit: route.options.connect_timeout,
            sessions: Arc::new(AtomicUsize::new(0)),
            log,
        }),
    })
}

/// What a connection's handles and channels share. The route closes when the last of them is
/// dropped.
pub(crate) struct Shared {
    route: Route,
    /// The last hop, which channels are opened on (0-based) and its host, for messages.
    hop: usize,
    host: String,
    /// The last hop's port and user, for [`AnotherConnection`].
    port: u16,
    user: String,
    /// How long the server may take to answer the opening of a session channel, what is asked on
    /// one, or a remote forward.
    answer_limit: Duration,
    /// Session channels open on the connection: each holds a [`SessionSlot`].
    sessions: Arc<AtomicUsize>,
    /// Where the channels opened are told (the connection log).
    log: Log,
}

impl Shared {
    /// The error for something the server did not answer in time: the connection's own end when
    /// that came first.
    fn no_answer(&self) -> TransportError {
        match self.route.usable() {
            Err(down) => down,
            Ok(()) => TransportError::Timeout {
                hop: self.hop,
                host: self.host.clone(),
                after: self.answer_limit,
            },
        }
    }

    /// The error for a channel step russh failed at: the connection's own end when that was the
    /// cause, else what russh said.
    pub(crate) fn failed(&self, step: ChannelStep, error: &russh::Error) -> TransportError {
        match self.route.usable() {
            Err(down) => down,
            Ok(()) => TransportError::Hop {
                hop: self.hop,
                host: self.host.clone(),
                problem: HopProblem::Channel {
                    step,
                    detail: error.to_string(),
                },
            },
        }
    }

    /// Why nothing can go through the connection, if it cannot.
    pub(crate) fn usable(&self) -> Result<(), TransportError> {
        self.route.usable()
    }
}

/// One session channel counted in [`Connection::sessions_open`], from the moment the server
/// opened it until it is closed (by us or by the server) or dropped. A stream made from the
/// channel keeps it until the stream is dropped.
pub(crate) struct SessionSlot(Arc<AtomicUsize>);

impl SessionSlot {
    fn take(sessions: &Arc<AtomicUsize>) -> Self {
        sessions.fetch_add(1, Ordering::SeqCst);
        Self(sessions.clone())
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An authenticated SSH connection to a route's last hop. Cloning it gives another handle to
/// the same connection. The route lives until [`Connection::close`], or until every handle and
/// every channel opened on it is dropped; either closes every hop.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<Shared>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("hop", &self.inner.hop)
            .field("host", &self.inner.host)
            .field("state", &self.state())
            .finish()
    }
}

impl Connection {
    /// What the server and this app agreed on in the last key exchange: a session that uses a
    /// legacy algorithm (only the server's `legacy_algorithms` switch offers one, ADR-019)
    /// says so, naming [`Algorithms::legacy`].
    pub fn algorithms(&self) -> Option<Algorithms> {
        self.inner.route.algorithms()
    }

    /// What each hop of the route agreed on, from the first hop to the server (AUTH-10). A hop
    /// whose exchange is not known yet is `None`.
    pub fn hop_algorithms(&self) -> Vec<Option<Algorithms>> {
        self.inner.route.hop_algorithms()
    }

    /// What each hop's server proved itself with and how the person logged in there, from the
    /// first hop to the server (AUTH-10, ADR-029). A hop whose host key is not known yet is
    /// `None`.
    pub fn hop_keys(&self) -> Vec<Option<crate::HopKeys>> {
        self.inner.route.hop_keys()
    }

    /// The post-quantum hybrid host keys its hops' servers proved and that nothing pins yet
    /// (ADR-029): none at first, since a server announces them once the person has logged in
    /// and each is proved after that. Always none when the interaction it was opened with does
    /// not gain host keys ([`Interaction::gains_host_keys`]). The receiver keeps nothing of the
    /// connection alive.
    pub fn proven_host_keys(&self) -> tokio::sync::watch::Receiver<Vec<ProvenHostKey>> {
        self.inner.route.proven_host_keys()
    }

    /// Where the connection is now.
    pub fn state(&self) -> ConnectionState {
        self.inner.route.state().borrow().clone()
    }

    /// Resolves when the state is no longer [`ConnectionState::Up`], with the state it moved
    /// to (it never moves again).
    pub async fn ended(&self) -> ConnectionState {
        let mut state = self.inner.route.state();
        match state
            .wait_for(|state| !matches!(state, ConnectionState::Up))
            .await
        {
            Ok(ended) => ended.clone(),
            // The route owns the sender and lives as long as `self`: not reached.
            Err(_) => self.state(),
        }
    }

    /// The connection's state as it changes, without a handle: the receiver keeps nothing of
    /// the connection alive. Once every handle is gone it keeps the last state, and waiting for
    /// a change ends with an error.
    pub fn state_changes(&self) -> tokio::sync::watch::Receiver<ConnectionState> {
        self.inner.route.state()
    }

    /// [`Connection::ended`] without a handle: the future keeps nothing of the connection alive,
    /// so whoever waits on it does not hold it open. A connection already dropped has ended
    /// as [`ConnectionState::Closed`], unless it went down first.
    pub fn when_ended(
        &self,
    ) -> impl std::future::Future<Output = ConnectionState> + Send + 'static {
        let mut state = self.inner.route.state();
        async move {
            let ended = state
                .wait_for(|state| !matches!(state, ConnectionState::Up))
                .await
                .map(|ended| ended.clone());
            match ended {
                Ok(ended) => ended,
                // The route is gone with every handle: closed, unless it went down first.
                Err(_) => match state.borrow().clone() {
                    ConnectionState::Up => ConnectionState::Closed,
                    other => other,
                },
            }
        }
    }

    /// A session channel: for a shell with a PTY, a command, or a subsystem (SFTP). A server
    /// that will not open one more (its `MaxSessions`) is [`TransportError::SessionRefused`],
    /// with how many were open, and the connection stays usable. The transport never opens
    /// another connection for it: that is the core's, after
    /// [`crate::Interaction::confirm_another_connection`] (ADR-021).
    ///
    /// A server that does not answer within the route's [`crate::ConnectOptions::connect_timeout`]
    /// is [`TransportError::Timeout`], and the connection stays up: its other channels may be
    /// working, and nothing says it is full. A channel the server confirms once nobody waits for
    /// it (after the limit, or this future dropped) is closed, never handed to anyone.
    pub async fn open_session(&self) -> Result<SessionChannel, TransportError> {
        let session = self.session()?.clone();
        let shared = Arc::downgrade(&self.inner);
        let opened = self
            .answer(async move {
                let channel = session.channel_open_session().await?;
                // With no handle left the connection closes, and the channel with it.
                let shared = shared.upgrade().ok_or(russh::Error::Disconnect)?;
                Ok(SessionChannel::new(channel, shared))
            })
            .await?;
        match opened {
            Ok(channel) => {
                self.inner.log.emit(|| LogEvent::ChannelOpened {
                    kind: ChannelKind::Session,
                });
                Ok(channel)
            }
            Err(russh::Error::ChannelOpenFailure(failure)) => Err(TransportError::SessionRefused {
                hop: self.inner.hop,
                host: self.inner.host.clone(),
                reason: describe(&failure),
                open: self.sessions_open(),
            }),
            Err(error) => Err(self.failed(ChannelStep::OpenSession, &error)),
        }
    }

    /// How many session channels are open on this connection: every [`SessionChannel`] not yet
    /// closed (by us or by the server) or dropped, and every stream made from one not yet
    /// dropped. `direct-tcpip` channels are not counted, as servers do not count them.
    pub fn sessions_open(&self) -> usize {
        self.inner.sessions.load(Ordering::SeqCst)
    }

    /// What to ask the person before a second connection of this route, when the server
    /// refused one more session with `limit` open (ADR-021): this connection's last hop.
    pub fn another_connection(&self, limit: usize) -> AnotherConnection {
        AnotherConnection {
            host: self.inner.host.clone(),
            port: self.inner.port,
            user: self.inner.user.clone(),
            limit,
        }
    }

    /// A `direct-tcpip` channel from the server to `target`: a forward, or a stream to another
    /// host. Servers do not count these against `MaxSessions`. One the server cannot open is
    /// [`TransportError::Target`]. It has no time limit, as OpenSSH's forwards have none: the
    /// server answers once it has reached the target, or given up. One it opens once this future
    /// is dropped is closed.
    pub async fn open_direct_tcpip(&self, target: &Target) -> Result<ByteStream, TransportError> {
        let stream = self.inner.route.stream(target).await?;
        self.inner.log.emit(|| LogEvent::ChannelOpened {
            kind: ChannelKind::DirectTcpip {
                host: target.host.clone(),
                port: target.port,
            },
        });
        Ok(stream.keeping(self.inner.clone()))
    }

    /// A remote forward (SSH-67): the server listens on `address`:`port` (0: a port it
    /// chooses) and each connection to it arrives as a stream on the forward. Refused when the
    /// server does not allow it; [`TransportError::Timeout`] when it does not answer within the
    /// route's [`crate::ConnectOptions::connect_timeout`]. One the server starts once nobody
    /// waits for it is stopped. Two may share a port with different addresses: each gets its own
    /// connections.
    pub async fn forward_remote(
        &self,
        address: &str,
        port: u32,
    ) -> Result<RemoteForward, TransportError> {
        let session = self.session()?.clone();
        let shared = Arc::downgrade(&self.inner);
        let address = address.to_owned();
        self.answer(async move {
            let chosen = session.tcpip_forward(address.clone(), port).await?;
            // With no handle left the connection closes, and the forward with it.
            let shared = shared.upgrade().ok_or(russh::Error::Disconnect)?;
            let port = if port == 0 { chosen } else { port };
            Ok(RemoteForward::new(
                address,
                port,
                Connection { inner: shared },
            ))
        })
        .await?
        .map_err(|error| self.failed(ChannelStep::RemoteForward, &error))
    }

    /// Closes every hop, in an orderly way, for every handle of it. Its channels end. A
    /// connection already down keeps the reason it went down.
    pub async fn close(&self) {
        self.inner.route.close().await;
    }

    /// The server's answer to `asked`, within the time limit; [`Route::answer`] says what
    /// becomes of one that comes later. The connection stays up: its other channels may be
    /// working.
    async fn answer<T: Send + 'static>(
        &self,
        asked: impl Future<Output = Result<T, russh::Error>> + Send + 'static,
    ) -> Result<Result<T, russh::Error>, TransportError> {
        let limit = self.inner.answer_limit;
        match tokio::time::timeout(limit, self.inner.route.answer(asked)).await {
            Ok(answer) => Ok(answer),
            Err(_) => Err(self.inner.no_answer()),
        }
    }

    /// The last hop's session, if the connection is still up.
    fn session(
        &self,
    ) -> Result<&Arc<russh::client::Handle<crate::route::HopHandler>>, TransportError> {
        self.inner.route.usable()?;
        self.inner.route.last_session().ok_or(
            // `connect` refuses a route with no hops, so it always has a last session.
            TransportError::Route(RouteProblem::NoSession),
        )
    }

    /// The error for a channel that could not open ([`Shared::failed`]).
    fn failed(&self, step: ChannelStep, error: &russh::Error) -> TransportError {
        self.inner.failed(step, error)
    }
}

/// The reason an SSH server gave for not opening a channel, in words.
fn describe(failure: &ChannelOpenFailure) -> String {
    match failure {
        ChannelOpenFailure::AdministrativelyProhibited => "administratively prohibited".into(),
        ChannelOpenFailure::ConnectFailed => "open failed".into(),
        ChannelOpenFailure::UnknownChannelType => "unknown channel type".into(),
        ChannelOpenFailure::ResourceShortage => "resource shortage".into(),
        ChannelOpenFailure::Other { code, reason } => format!("{reason} (code {code})"),
    }
}

/// What a session channel received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Standard output (a terminal's output, with a PTY).
    Data(Vec<u8>),
    /// Standard error (extended data).
    Stderr(Vec<u8>),
    /// The server will send no more data.
    Eof,
    /// The command or shell exited with this status.
    ExitStatus(u32),
    /// The command or shell was ended by a signal.
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
}

/// A signal for the command running on a session channel ([`SessionChannel::signal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// `INT`: stop what it is doing, as Ctrl+C in a terminal. A program may catch it and go on.
    Interrupt,
    /// `TERM`: end. A program may catch it, to tidy up first.
    Terminate,
    /// `KILL`: ended by the system, whatever it was doing.
    Kill,
}

impl Signal {
    pub(crate) fn sig(self) -> russh::Sig {
        match self {
            Self::Interrupt => russh::Sig::INT,
            Self::Terminate => russh::Sig::TERM,
            Self::Kill => russh::Sig::KILL,
        }
    }
}

/// What [`SessionChannel::send`] did with its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// Every byte was handed to the channel.
    All,
    /// The far side ended first (an exit status, a signal or the channel's close): not every
    /// byte was sent, and no one reads the rest. What it sent meanwhile is kept for `next`.
    FarEnded,
}

/// A remote forward of a [`Connection`]: the port the server listens on, and the streams of
/// the connections to it. Dropping it stops the forward on the server.
pub struct RemoteForward {
    address: String,
    port: u32,
    incoming: tokio::sync::mpsc::UnboundedReceiver<ByteStream>,
    connection: Connection,
}

impl RemoteForward {
    /// The forward the server just started on `address`:`port`.
    fn new(address: String, port: u32, connection: Connection) -> Self {
        let incoming = connection.inner.route.forwards().add(&address, port);
        Self {
            address,
            port,
            incoming,
            connection,
        }
    }

    /// The port the server listens on.
    pub fn port(&self) -> u32 {
        self.port
    }

    /// The next connection to the forwarded port; `None` once the connection is gone.
    pub async fn accept(&mut self) -> Option<ByteStream> {
        self.incoming.recv().await
    }
}

impl Drop for RemoteForward {
    fn drop(&mut self) {
        // From now on it takes nothing, and until the server says it stopped listening the
        // route remembers it, so its late connections are refused.
        self.incoming.close();
        // The server stops listening; a connection that is gone has nothing to stop.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let connection = self.connection.clone();
            let (address, port) = (self.address.clone(), self.port);
            runtime.spawn(async move {
                if let Ok(session) = connection.session() {
                    // Not waited for longer: this holds the connection.
                    let stopped = tokio::time::timeout(
                        connection.inner.answer_limit,
                        session.cancel_tcpip_forward(address.clone(), port),
                    )
                    .await;
                    // It may be listening still: the route goes on refusing what it announces.
                    if stopped.is_err() {
                        return;
                    }
                }
                connection
                    .inner
                    .route
                    .forwards()
                    .forget_closed(&address, port);
            });
        }
    }
}

/// A session channel of a [`Connection`]: one shell, command or subsystem. It is always closed
/// on the server: by [`SessionChannel::close`], or when it is dropped (phase 0 found that a
/// dropped `russh` channel is not, and keeps its session on the server). It keeps its
/// connection alive while it is open.
///
/// What is asked on it, except by [`SessionChannel::exec`], is answered within the
/// route's [`crate::ConnectOptions::connect_timeout`] or is [`TransportError::Timeout`], and the
/// channel is closed: its answers carry no name, so a late one would be taken for the next
/// request's. Nothing of it waits for the person, who logged in before.
pub struct SessionChannel {
    /// `None` once closed, or handed to a byte stream.
    channel: Option<Channel<Msg>>,
    /// Events that arrived while a request waited for its reply, given first by `next`.
    pending: VecDeque<ChannelEvent>,
    /// The server closed the channel.
    closed: bool,
    hop: usize,
    host: String,
    /// Counts the channel in [`Connection::sessions_open`] while it is open.
    slot: Option<SessionSlot>,
    /// The terminal's size, once one was asked for: what the nudge after the start repeats.
    pty: Option<(u32, u32)>,
    /// Declared last: the channel's close is sent before the connection can go.
    _connection: Arc<Shared>,
}

impl fmt::Debug for SessionChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionChannel")
            .field("hop", &self.hop)
            .field("host", &self.host)
            .field("open", &(self.channel.is_some() && !self.closed))
            .finish()
    }
}

impl SessionChannel {
    /// `channel`, which the server just confirmed on `connection`.
    fn new(channel: Channel<Msg>, connection: Arc<Shared>) -> Self {
        Self {
            channel: Some(channel),
            pending: VecDeque::new(),
            closed: false,
            hop: connection.hop,
            host: connection.host.clone(),
            slot: Some(SessionSlot::take(&connection.sessions)),
            pty: None,
            _connection: connection,
        }
    }

    /// Asks for a pseudo-terminal of `cols` × `rows` characters, for a shell.
    pub async fn request_pty(
        &mut self,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(), TransportError> {
        let channel = self.channel()?;
        let sent = channel.request_pty(true, term, cols, rows, 0, 0, &[]).await;
        self.reply(ChannelRequest::Terminal, sent).await?;
        self.pty = Some((cols, rows));
        Ok(())
    }

    /// Asks the server to set the environment variable `name` for what starts on this channel:
    /// `false` when it refuses, as an OpenSSH server does for a name its `AcceptEnv` does not
    /// list. Before the shell or the command.
    pub async fn set_env(&mut self, name: &str, value: &str) -> Result<bool, TransportError> {
        let sent = self.channel()?.set_env(true, name, value).await;
        self.answer(
            ChannelRequest::Variable {
                name: name.to_owned(),
            },
            sent,
        )
        .await
    }

    /// Asks the server to forward the person's agent for this connection (SSH-71): `false` when
    /// it refuses. Once asked, the server can open agent channels on the connection while it is
    /// up, which are joined to the system's agent; until then any it opens is refused. Before
    /// the shell or the command.
    pub async fn forward_agent(&mut self) -> Result<bool, TransportError> {
        // Allowed before asking: the server may open its channel as soon as it agrees.
        self._connection.route.allow_agent_forwarding();
        let sent = self.channel()?.agent_forward(true).await;
        self.answer(ChannelRequest::AgentForwarding, sent).await
    }

    /// Asks the server to forward X11 to `display` for this channel (SSH-72): `false` when it
    /// refuses. The server is given a made-up cookie, never the display's own; a program there
    /// that does not present it is dropped before anything reaches the display. Before the
    /// shell or the command; the caller checks that the display answers first.
    pub async fn request_x11(
        &mut self,
        display: &crate::x11::X11Display,
    ) -> Result<bool, TransportError> {
        let forwarding = self
            ._connection
            .route
            .x11_forwarding(display)
            .ok_or(TransportError::Route(RouteProblem::NoX11Cookie))?;
        let sent = self
            .channel()?
            .request_x11(
                true,
                false,
                "MIT-MAGIC-COOKIE-1",
                forwarding.fake_hex(),
                forwarding.screen(),
            )
            .await;
        self.answer(ChannelRequest::X11Forwarding, sent).await
    }

    /// Starts the user's shell.
    pub async fn shell(&mut self) -> Result<(), TransportError> {
        let sent = self.channel()?.request_shell(true).await;
        self.reply(ChannelRequest::Shell, sent).await?;
        self.nudge().await;
        Ok(())
    }

    /// Runs `command` (through the user's shell on the server). Its start has no time limit
    /// here: once asked for, it may be running, so only its caller, who knows how long it may
    /// take and what to say of it, ends the wait.
    pub async fn exec(&mut self, command: &str) -> Result<(), TransportError> {
        self.start(None, command).await
    }

    /// [`SessionChannel::exec`], its start answered within the time limit. It does not cut a
    /// command that is slow: a server says that it started one before the command does anything.
    /// But one asked for and not answered ([`TransportError::Timeout`]) may be running all the
    /// same: where it changes something, whoever asked says so.
    pub async fn exec_answered(&mut self, command: &str) -> Result<(), TransportError> {
        self.start(Some(self._connection.answer_limit), command)
            .await
    }

    async fn start(
        &mut self,
        limit: Option<Duration>,
        command: &str,
    ) -> Result<(), TransportError> {
        let sent = self.channel()?.exec(true, command).await;
        let started = self.answer_in(limit, ChannelRequest::Command, sent).await?;
        self.agreed(ChannelRequest::Command, started)?;
        self.nudge().await;
        Ok(())
    }

    /// Through a jump server, sends the last hop a message that asks for no reply, right after
    /// the shell or the command started (SSH-110). A jump server's sshd leaves Nagle's algorithm
    /// on for a connection that carries no terminal of its own, and the hop before it delays
    /// its ACK (about 40 ms on Linux) when it has nothing to send back: the program's first
    /// output waited behind the start's reply for that ACK. These few bytes cross every hop
    /// after the reply, and each carries the ACK, so the output leaves at once (first byte
    /// through two hops: about 48 ms before, a few ms after).
    ///
    /// The message is the terminal's size again (`window-change`, no reply): the same size
    /// changes nothing (the system signals the program only when the size changes), and with no
    /// terminal an OpenSSH server ignores it. Not a keepalive: one that asks for a reply has
    /// the server answer before the output, which then waits for that answer's ACK; and
    /// `russh` 0.65.4 queues one that asks for none as if it awaited a reply, so the next real
    /// reply (a remote forward's) is taken for its and the connection ends. A failure here is
    /// the connection's, which the channel reports.
    async fn nudge(&self) {
        if self.hop == 0 {
            return;
        }
        let (cols, rows) = self.pty.unwrap_or((0, 0));
        if let Ok(channel) = self.channel() {
            let _ = channel.window_change(cols, rows, 0, 0).await;
        }
    }

    /// Starts the subsystem `name` (`sftp`).
    pub async fn subsystem(&mut self, name: &str) -> Result<(), TransportError> {
        let sent = self.channel()?.request_subsystem(true, name).await;
        self.reply(
            ChannelRequest::Subsystem {
                name: name.to_owned(),
            },
            sent,
        )
        .await
    }

    /// Tells the server the terminal's new size.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), TransportError> {
        let sent = self.channel()?.window_change(cols, rows, 0, 0).await;
        sent.map_err(|e| self.failed(ChannelStep::Resize, &e))
    }

    /// Sends `signal` to the command started on this channel, and to no other. SSH has no answer
    /// for it: `Ok` says it was sent, never that the command got it, nor that it ended. OpenSSH
    /// delivers it since 7.9, to everything the command started; a server that does not ignores
    /// it, and so does one whose command has just ended.
    ///
    /// It does not wait for the input to be read. It does wait, as everything on the
    /// connection does, while the output of one of its channels is full and nobody reads it.
    pub async fn signal(&self, signal: Signal) -> Result<(), TransportError> {
        self._connection.usable()?;
        let sent = self.channel()?.signal(signal.sig()).await;
        sent.map_err(|e| self.failed(ChannelStep::Send, &e))
    }

    /// Sends `data` to the standard input (or the terminal).
    pub async fn write(&self, data: &[u8]) -> Result<(), TransportError> {
        let sent = self.channel()?.data(data).await;
        sent.map_err(|e| self.failed(ChannelStep::Send, &e))
    }

    /// Sends `data` to the standard input of a command that may end before it reads it all:
    /// an upload's (SSH-228). [`SessionChannel::write`] would wait for room in the channel's
    /// window that a channel whose command has ended never gives; this one also watches what
    /// the server sends, and stops when the command ends (its exit status or signal) or the
    /// channel closes, keeping those messages for [`SessionChannel::next`].
    pub async fn send(&mut self, data: &[u8]) -> Result<Sent, TransportError> {
        if self.closed {
            return Err(self.gone());
        }
        let Some(channel) = self.channel.as_mut() else {
            return Err(self.gone());
        };
        let mut writer = channel.make_writer();
        let mut received = Vec::new();
        let mut closed_now = false;
        let outcome = {
            let send = async {
                tokio::io::AsyncWriteExt::write_all(&mut writer, data).await?;
                tokio::io::AsyncWriteExt::flush(&mut writer).await
            };
            tokio::pin!(send);
            loop {
                tokio::select! {
                    sent = &mut send => break sent.map(|()| Sent::All),
                    message = channel.wait() => {
                        let Some(message) = message else {
                            closed_now = true;
                            break Ok(Sent::FarEnded);
                        };
                        let ended = matches!(
                            message,
                            ChannelMsg::ExitStatus { .. }
                                | ChannelMsg::ExitSignal { .. }
                                | ChannelMsg::Close
                        );
                        received.push(message);
                        if ended {
                            break Ok(Sent::FarEnded);
                        }
                    }
                }
            }
        };
        drop(writer);
        for message in received {
            if let Some(event) = self.event(message) {
                self.pending.push_back(event);
            }
        }
        if closed_now {
            self.mark_closed();
        }
        outcome.map_err(|error| match self._connection.route.usable() {
            Err(down) => down,
            Ok(()) => TransportError::Hop {
                hop: self.hop,
                host: self.host.clone(),
                problem: HopProblem::Channel {
                    step: ChannelStep::Send,
                    detail: error.to_string(),
                },
            },
        })
    }

    /// Tells the server no more data will be sent.
    pub async fn eof(&self) -> Result<(), TransportError> {
        let sent = self.channel()?.eof().await;
        sent.map_err(|e| self.failed(ChannelStep::SendEnd, &e))
    }

    /// The next thing the server sent; `None` once the channel is closed (by the server, by
    /// the connection's end, or by [`SessionChannel::close`]).
    pub async fn next(&mut self) -> Option<ChannelEvent> {
        if let Some(event) = self.pending.pop_front() {
            return Some(event);
        }
        loop {
            if self.closed {
                return None;
            }
            let message = self.channel.as_mut()?.wait().await;
            match message {
                None => {
                    self.mark_closed();
                    return None;
                }
                Some(message) => {
                    if let Some(event) = self.event(message) {
                        return Some(event);
                    }
                }
            }
        }
    }

    /// [`SessionChannel::next`], for a command that only reads something and is short by nature:
    /// silence as long as the time limit is [`TransportError::Timeout`], and the channel is
    /// closed. Never for one that changes something, or that may take its time.
    pub async fn next_answered(&mut self) -> Result<Option<ChannelEvent>, TransportError> {
        let limit = self._connection.answer_limit;
        match tokio::time::timeout(limit, self.next()).await {
            Ok(event) => Ok(event),
            Err(_) => Err(self.unanswered()),
        }
    }

    /// Closes the channel, which did not answer in time.
    fn unanswered(&mut self) -> TransportError {
        self.mark_closed();
        self.let_go();
        self._connection.no_answer()
    }

    /// Closes the channel on the server, which frees its session there.
    pub async fn close(mut self) {
        if let Some(channel) = self.channel.take() {
            // A connection that is down has nothing left to close.
            let _ = channel.close().await;
        }
    }

    /// The channel as a byte stream, once its subsystem started (an SFTP client reads and
    /// writes it). The stream closes the channel when dropped.
    pub fn into_stream(mut self) -> Result<ByteStream, TransportError> {
        let channel = self.channel.take().ok_or_else(|| self.gone())?;
        let stream = ByteStream::new(channel.into_stream());
        // The stream holds the session (and the connection) until it is dropped.
        let slot = self.slot.take();
        Ok(stream.keeping(Arc::new((self._connection.clone(), slot))))
    }

    /// [`SessionChannel::into_stream`], and what tells how the channel's program ended once the
    /// stream did: the server says so after the end of file, which is where a stream stops. The
    /// channel is closed, and stops counting as a session, once both are dropped. The program is
    /// sent signals through the second ([`ProgramEnd::signal`]).
    pub fn into_stream_and_end(mut self) -> Result<(ByteStream, ProgramEnd), TransportError> {
        let channel = self.channel.take().ok_or_else(|| self.gone())?;
        let slot = self.slot.take();
        let connection = self._connection.clone();
        Ok(crate::program_end::stream_and_end(
            channel, slot, connection,
        ))
    }

    fn channel(&self) -> Result<&Channel<Msg>, TransportError> {
        match &self.channel {
            Some(channel) if !self.closed => Ok(channel),
            Some(_) | None => Err(self.gone()),
        }
    }

    fn gone(&self) -> TransportError {
        self._connection
            .route
            .usable()
            .err()
            .unwrap_or_else(|| TransportError::Hop {
                hop: self.hop,
                host: self.host.clone(),
                problem: HopProblem::ChannelClosed,
            })
    }

    fn failed(&self, step: ChannelStep, error: &russh::Error) -> TransportError {
        self._connection.failed(step, error)
    }

    /// Waits for the server's answer to a request just sent (`sent`), keeping whatever else
    /// arrives meanwhile for `next`.
    async fn reply(
        &mut self,
        request: ChannelRequest,
        sent: Result<(), russh::Error>,
    ) -> Result<(), TransportError> {
        let agreed = self.answer(request.clone(), sent).await?;
        self.agreed(request, agreed)
    }

    /// The error for a request the server did not agree to.
    fn agreed(&self, request: ChannelRequest, agreed: bool) -> Result<(), TransportError> {
        if agreed {
            Ok(())
        } else {
            Err(TransportError::Hop {
                hop: self.hop,
                host: self.host.clone(),
                problem: HopProblem::Refused { request },
            })
        }
    }

    /// Waits for the server's answer to a request, within the time limit: `true` when it agreed.
    async fn answer(
        &mut self,
        request: ChannelRequest,
        sent: Result<(), russh::Error>,
    ) -> Result<bool, TransportError> {
        self.answer_in(Some(self._connection.answer_limit), request, sent)
            .await
    }

    /// [`SessionChannel::answer`] within `limit`, if any: the channel is closed at it.
    async fn answer_in(
        &mut self,
        limit: Option<Duration>,
        request: ChannelRequest,
        sent: Result<(), russh::Error>,
    ) -> Result<bool, TransportError> {
        sent.map_err(|e| self.failed(ChannelStep::Ask(request), &e))?;
        let Some(limit) = limit else {
            return self.answered().await;
        };
        match tokio::time::timeout(limit, self.answered()).await {
            Ok(answer) => answer,
            Err(_) => Err(self.unanswered()),
        }
    }

    /// Waits for the server's answer to the request just sent.
    async fn answered(&mut self) -> Result<bool, TransportError> {
        loop {
            let Some(channel) = self.channel.as_mut() else {
                return Err(self.gone());
            };
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(true),
                Some(ChannelMsg::Failure) => return Ok(false),
                Some(message) => {
                    if let Some(event) = self.event(message) {
                        self.pending.push_back(event);
                    }
                }
                None => {
                    self.mark_closed();
                    return Err(self.gone());
                }
            }
        }
    }

    /// The server closed the channel (or the connection ended): its session there is free, and
    /// it no longer counts in [`Connection::sessions_open`].
    fn mark_closed(&mut self) {
        self.closed = true;
        self.slot = None;
    }

    /// Closes the channel on the server from a task, for who cannot wait. Outside a runtime there
    /// is none to send it from, and then the connection's own task has ended too, which ends the
    /// session on the server with it.
    fn let_go(&mut self) {
        if let Some(channel) = self.channel.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let _ = channel.close().await;
            });
        }
    }

    /// What a message means to the caller; `None` for what is the transport's business.
    fn event(&mut self, message: ChannelMsg) -> Option<ChannelEvent> {
        match message {
            ChannelMsg::Data { data } => Some(ChannelEvent::Data(data.to_vec())),
            ChannelMsg::ExtendedData { data, .. } => Some(ChannelEvent::Stderr(data.to_vec())),
            ChannelMsg::Eof => Some(ChannelEvent::Eof),
            ChannelMsg::ExitStatus { exit_status } => Some(ChannelEvent::ExitStatus(exit_status)),
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                ..
            } => Some(ChannelEvent::ExitSignal {
                signal: signal_name_of(&signal_name),
                core_dumped,
                message: error_message,
            }),
            ChannelMsg::Close => {
                self.mark_closed();
                None
            }
            // Window adjustments, replies to nothing we asked, and messages of the server side
            // (russh's enum is not exhaustive).
            _ => None,
        }
    }
}

/// The signal's name as SSH sends it (`TERM`, `KILL`…).
fn signal_name_of(signal: &russh::Sig) -> String {
    match signal {
        russh::Sig::Custom(name) => name.clone(),
        // russh's variants are the names themselves (`TERM`), and its `name` is private.
        known => format!("{known:?}"),
    }
}

impl Drop for SessionChannel {
    /// A channel dropped without [`SessionChannel::close`] is closed all the same.
    fn drop(&mut self) {
        self.let_go();
    }
}

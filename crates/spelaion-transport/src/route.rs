//! Opening a route (its chain of hops, or its proxy alone) and its lifecycle.

use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use russh::client::{self, DisconnectReason, Handle};
use russh::keys::{Algorithm, PublicKey, PublicKeyOrCertificate};
use russh::{Preferred, cipher, kex, mac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::Child;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::Secret;
use crate::auth::authenticate;
use crate::forwards::Forwards;
use crate::gained_host_key::{self, Accepted, Announcing, Proven};
use crate::hostkeys::{self, HostKeyTypes, KnownHosts};
use crate::log::Log;
use crate::{
    AlgorithmKind, Algorithms, CommandProblem, ConnectProblem, ConnectionState, HopKeys,
    HopProblem, HopSpec, HostInfo, HostKeyProof, Interaction, KnockSequence, LegacySwitch,
    LogEvent, Login, NoCommonAlgorithm, ProvenHostKey, ProxySpec, RouteProblem, RouteSpec,
    RouteStage, SecretRequest, Target, TransportError, Via,
};

/// How many questions a hop's handshake is waiting on a person to answer. The hop's connect
/// timeout only counts the time when there are none (SpelaionDB's ADR-007): comparing a fingerprint takes
/// as long as it takes, the network does not.
#[derive(Clone)]
struct Asking(Arc<watch::Sender<usize>>);

impl Asking {
    fn new() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }

    /// Marks a question as open until the guard is dropped (answered, or the handshake given
    /// up).
    fn open(&self) -> AskingGuard {
        self.0.send_modify(|n| *n += 1);
        AskingGuard(self.0.clone())
    }
}

struct AskingGuard(Arc<watch::Sender<usize>>);

impl Drop for AskingGuard {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// The person, as a hop's handshake sees them: the same questions, with the time spent
/// answering kept out of the connect timeout.
struct Timed {
    inner: Arc<dyn Interaction>,
    asking: Asking,
}

#[async_trait::async_trait]
impl Interaction for Timed {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        let _open = self.asking.open();
        self.inner.confirm_unknown_host(host).await
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        let _open = self.asking.open();
        self.inner.ask_secret(request).await
    }

    async fn ask_key_passphrase(
        &self,
        request: &SecretRequest,
    ) -> Option<crate::KeyPassphraseAnswer> {
        let _open = self.asking.open();
        self.inner.ask_key_passphrase(request).await
    }

    fn passphrases_kept(&self) -> bool {
        self.inner.passphrases_kept()
    }

    async fn remembered_passphrase(&self, key: &std::path::Path) -> Option<Secret> {
        self.inner.remembered_passphrase(key).await
    }

    async fn remember_passphrase(&self, key: &std::path::Path, passphrase: &Secret) {
        self.inner.remember_passphrase(key, passphrase).await;
    }

    async fn forget_passphrase(&self, key: &std::path::Path) {
        self.inner.forget_passphrase(key).await;
    }

    async fn confirm_another_connection(&self, request: &crate::AnotherConnection) -> bool {
        let _open = self.asking.open();
        self.inner.confirm_another_connection(request).await
    }

    async fn confirm_tool_before_connecting(&self, request: &crate::ToolBeforeConnecting) -> bool {
        let _open = self.asking.open();
        self.inner.confirm_tool_before_connecting(request).await
    }

    async fn ask_password(&self, request: &SecretRequest) -> Option<crate::PasswordAnswer> {
        let _open = self.asking.open();
        self.inner.ask_password(request).await
    }

    fn password_kept(&self, hop: usize) -> bool {
        self.inner.password_kept(hop)
    }

    async fn remember_password(&self, hop: usize, password: &Secret) {
        self.inner.remember_password(hop, password).await;
    }

    async fn typed_password(&self, hop: &crate::PasswordHop) -> Option<Secret> {
        self.inner.typed_password(hop).await
    }

    async fn typed_password_accepted(&self, hop: &crate::PasswordHop, password: &Secret) {
        self.inner.typed_password_accepted(hop, password).await;
    }

    async fn forget_typed_password(&self, hop: &crate::PasswordHop) {
        self.inner.forget_typed_password(hop).await;
    }

    fn gains_host_keys(&self) -> bool {
        self.inner.gains_host_keys()
    }
}

/// Runs `work` with at most `limit` of the time no person is being asked anything; `None` if
/// that time ran out first.
async fn within_network_time<T>(
    limit: Duration,
    asking: &Asking,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let mut remaining = limit;
    let mut questions = asking.0.subscribe();
    tokio::pin!(work);
    loop {
        if *questions.borrow_and_update() > 0 {
            // The clock is stopped while the person answers. `asking` holds a sender, so
            // `changed` only ends when the count changes.
            tokio::select! {
                done = &mut work => return Some(done),
                _ = questions.changed() => continue,
            }
        }
        let started = tokio::time::Instant::now();
        tokio::select! {
            done = &mut work => return Some(done),
            () = tokio::time::sleep(remaining) => return None,
            _ = questions.changed() => {
                remaining = remaining.saturating_sub(started.elapsed());
            }
        }
    }
}

/// The transitions of a [`ConnectionState`], the only place that changes one. It only moves
/// forward: up, then down (the first reason wins) or closed; nothing ever reopens it on its own
/// (SpelaionDB's ADR-007): the person decides whether to connect again. A route being opened is
/// up until a part of it is lost, and it is returned only if it still is.
impl ConnectionState {
    /// Up → down, with `reason`. The first reason wins: a connection already down or closed
    /// stays as it is. Whether it changed.
    pub(crate) fn lose(&mut self, reason: String) -> bool {
        match self {
            ConnectionState::Up => {
                *self = ConnectionState::Down { reason };
                true
            }
            ConnectionState::Down { .. } | ConnectionState::Closed => false,
        }
    }

    /// Up → closed. A connection already down keeps the reason it went down. Whether it
    /// changed.
    pub(crate) fn close(&mut self) -> bool {
        match self {
            ConnectionState::Up => {
                *self = ConnectionState::Closed;
                true
            }
            ConnectionState::Down { .. } | ConnectionState::Closed => false,
        }
    }
}

/// What took a route down: a hop's session ended. Kept as an error for an opening it ends.
#[derive(Debug, Clone)]
struct Loss {
    hop: usize,
    host: String,
    problem: HopProblem,
}

impl Loss {
    /// The reason a route down for it shows.
    fn reason(&self) -> String {
        format!("hop {} ({}): {}", self.hop + 1, self.host, self.problem)
    }

    /// Whether it comes before `hop` in the chain.
    fn before(&self, hop: usize) -> bool {
        self.hop < hop
    }

    fn into_error(self) -> TransportError {
        TransportError::Hop {
            hop: self.hop,
            host: self.host,
            problem: self.problem,
        }
    }
}

/// A route's state, shared with the handlers that notice it was lost.
#[derive(Clone)]
struct Lifecycle {
    state: Arc<watch::Sender<ConnectionState>>,
    /// What took it down: set in the same change that makes it [`ConnectionState::Down`].
    loss: Arc<Mutex<Option<Loss>>>,
}

impl Lifecycle {
    fn new() -> Self {
        Self {
            state: Arc::new(watch::Sender::new(ConnectionState::Up)),
            loss: Arc::new(Mutex::new(None)),
        }
    }

    /// Whether it is still up once every part has opened: false if a part was lost (or it was
    /// closed) while it opened.
    fn opened(&self) -> bool {
        match &*self.state.borrow() {
            ConnectionState::Up => true,
            ConnectionState::Down { .. } | ConnectionState::Closed => false,
        }
    }

    /// Down for `loss`, unless it already is down or closed (the first reason wins).
    fn lose(&self, loss: Loss) {
        self.state.send_if_modified(|state| {
            let changed = state.lose(loss.reason());
            if changed {
                *self.loss.lock().expect("lock poisoned") = Some(loss);
            }
            changed
        });
    }

    fn close(&self) {
        self.state.send_if_modified(ConnectionState::close);
    }

    fn loss(&self) -> Option<Loss> {
        self.loss.lock().expect("lock poisoned").clone()
    }

    /// The loss of a part of the chain before `hop`, if one was lost.
    fn lost_before(&self, hop: usize) -> Option<Loss> {
        self.loss().filter(|loss| loss.before(hop))
    }

    /// Waits until a part of the chain before `hop` is lost; never ends otherwise.
    async fn wait_lost_before(&self, hop: usize) -> Loss {
        let mut state = self.state.subscribe();
        loop {
            if let Some(loss) = self.lost_before(hop) {
                return loss;
            }
            if state.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Opens `hop` with `work`, unless a part of the chain before it is lost first: then the
    /// opening fails at once with that part's reason, whatever `hop` was waiting for (a person
    /// may take minutes to answer). An error of `hop` that the loss caused gives way to the
    /// loss too, except a changed host key, which is never hidden.
    async fn unless_lost<T>(
        &self,
        hop: usize,
        work: impl std::future::Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        let done = tokio::select! {
            // The hop's own result first when both are ready: what follows sorts it out.
            biased;
            done = work => done,
            loss = self.wait_lost_before(hop) => return Err(loss.into_error()),
        };
        match done {
            Ok(value) => Ok(value),
            Err(
                blocked @ (TransportError::HostKeyChanged { .. }
                | TransportError::HostKeyRevoked { .. }
                | TransportError::HybridHostKeyMissing { .. }),
            ) => Err(blocked),
            Err(error) => Err(self.lost_before(hop).map_or(error, Loss::into_error)),
        }
    }

    /// Why nothing can go through the route, if it cannot.
    fn usable(&self) -> Result<(), TransportError> {
        let down = match &*self.state.borrow() {
            ConnectionState::Up => return Ok(()),
            ConnectionState::Down { .. } => true,
            ConnectionState::Closed => false,
        };
        // The loss is set in the same change that makes the route down: a route down has one.
        Err(TransportError::Route(match self.loss().filter(|_| down) {
            Some(loss) => RouteProblem::Down {
                hop: loss.hop,
                host: loss.host,
                problem: loss.problem,
            },
            None => RouteProblem::Closed,
        }))
    }
}

/// Whether a session of the route asked its server to forward the person's agent (SSH-71):
/// until then, an `auth-agent@openssh.com` channel the server opens is refused.
pub(crate) type AgentForwarding = Arc<std::sync::atomic::AtomicBool>;

/// The route's X11 forwarding, once a session asked for it (SSH-72): until then, an `x11`
/// channel the server opens is refused.
pub(crate) type X11Slot = Arc<Mutex<Option<Arc<crate::x11::X11Forwarding>>>>;

/// Whether a channel a server opens on its own (a remote forward's, the agent's) is accepted:
/// only from the route's last hop, the server the sessions are on, and only for what was asked
/// of it. A jump server never gets one: it was asked for nothing.
fn accepts_server_channel(last_hop: bool, asked: bool) -> bool {
    last_hop && asked
}

/// Session handler for a hop: verifies the server key and reports if it goes down.
pub(crate) struct HopHandler {
    /// The remote forwards of the route (only the last hop's server opens such channels).
    forwards: Arc<Forwards>,
    /// Whether the agent may be forwarded to the last hop.
    agent_forwarding: AgentForwarding,
    /// The X11 forwarding of the last hop, once asked for.
    x11: X11Slot,
    /// This hop is the route's last: the server itself.
    last_hop: bool,
    hop: usize,
    host: String,
    port: u16,
    known: Arc<KnownHosts>,
    ui: Arc<dyn Interaction>,
    outcome: Arc<Mutex<Option<crate::TransportError>>>,
    lifecycle: Lifecycle,
    /// What the last key exchange agreed on (a rekey updates it).
    algorithms: Arc<Mutex<Option<Algorithms>>>,
    /// What the host key it accepted proves (AUTH-10, ADR-029); a rekey checks it again.
    host_key: Arc<Mutex<Option<HostKeyProof>>>,
    /// The key this connection was accepted with, as the server presented it: `russh` asks only
    /// in the first key exchange.
    accepted: Accepted,
    /// Where the first hybrid key the server announces goes, to be proved (ADR-029); `None`
    /// once one went, and when nobody is there to be offered it.
    announced: Option<oneshot::Sender<PublicKey>>,
    log: Log,
}

impl client::Handler for HopHandler {
    type Error = russh::Error;

    /// A channel the server opens for a remote forward: handed to the forward it is for
    /// ([`Forwards::find`]); one nobody asked for is refused.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match self.forwards.find(connected_address, connected_port) {
            Some(sender) if accepts_server_channel(self.last_hop, true) => {
                reply.accept().await;
                let _ = sender.send(ByteStream::new(channel.into_stream()));
            }
            Some(_) | None => drop(reply),
        }
        Ok(())
    }

    /// A channel the server opens to use the person's agent (SSH-71): accepted only from the
    /// last hop once a session asked for agent forwarding, and then joined to the system's agent
    /// (`$SSH_AUTH_SOCK`; on Windows the OpenSSH agent's pipe, then Pageant). Its keys never
    /// leave the agent: the server can only ask it to sign while the channel is open. Any other
    /// is refused, so a jump server, or a server nobody asked, gets nothing.
    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // Accepted only from the last hop once a session asked (SSH-72), and then only joined
        // to the display if its first packet carries the made-up cookie (`X11Forwarding::serve`).
        let forwarding = self.x11.lock().expect("lock poisoned").clone();
        let Some(forwarding) = forwarding.filter(|_| accepts_server_channel(self.last_hop, true))
        else {
            drop(reply);
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            forwarding.serve(channel.into_stream()).await;
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let asked = self
            .agent_forwarding
            .load(std::sync::atomic::Ordering::SeqCst);
        if !accepts_server_channel(self.last_hop, asked) {
            drop(reply);
            return Ok(());
        }
        let Some(mut agent) = crate::agents::local_agent_stream().await else {
            drop(reply);
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut agent).await;
        });
        Ok(())
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let algorithms = Algorithms {
            kex: names.kex.as_ref().to_string(),
            host_key: names.key.to_string(),
            cipher: names.client_cipher.as_ref().to_string(),
            server_cipher: names.server_cipher.as_ref().to_string(),
            mac: mac_used(&names.client_cipher, &names.client_mac),
            server_mac: mac_used(&names.server_cipher, &names.server_mac),
        };
        self.log.emit(|| LogEvent::Negotiated {
            hop: self.hop,
            server: String::from_utf8_lossy(session.remote_sshid())
                .trim()
                .to_string(),
            algorithms: algorithms.clone(),
        });
        *self.algorithms.lock().expect("lock poisoned") = Some(algorithms);
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // A part of the chain before this hop lost while the person compares the fingerprint
        // gives the question up (its dialog closes): the opening has failed, and the key is
        // not accepted. The check itself does not change.
        tokio::select! {
            proved = hostkeys::verify(
                &self.known,
                &self.ui,
                self.hop,
                &self.host,
                self.port,
                key,
                &self.outcome,
                &self.log,
            ) => {
                let trusted = proved.is_some();
                if let Some(proved) = proved {
                    *self.host_key.lock().expect("lock poisoned") = Some(proved);
                    *self.accepted.lock().expect("lock poisoned") =
                        Some(Arc::new(hostkeys::Presented::new(key)));
                }
                Ok(trusted)
            }
            _ = self.lifecycle.wait_lost_before(self.hop) => Ok(false),
        }
    }

    /// An OpenSSH server announces its host keys right after authentication, and with Nagle's
    /// algorithm on (a connection with no terminal yet) whatever it sends next, such as the
    /// first channel's confirmation, waits for our ACK of that announcement, which the system
    /// delays (about 40 ms on Linux) when it has nothing to send (SSH-110). A keepalive carries
    /// the ACK at once. It asks for a reply: `russh` 0.65.4 queues every keepalive as awaiting
    /// one, and a server's reply to a later request (a remote forward's) would otherwise be
    /// taken for this one's.
    ///
    /// Of the keys, only the first hybrid one is used (ADR-029), and only to ask the server to
    /// prove it (`gained_host_key::ask`, in a task of its own: awaited here, the proof would
    /// wait for itself).
    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let _ = session.send_keepalive(true);
        if let Some(key) = keys
            .into_iter()
            .find(|key| hostkeys::is_hybrid(&key.algorithm()))
            && let Some(announced) = self.announced.take()
        {
            let _ = announced.send(key);
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        let problem = match &reason {
            DisconnectReason::ReceivedDisconnect(info) => HopProblem::ServerClosed {
                detail: format!("{info:?}"),
            },
            DisconnectReason::Error(e) => HopProblem::Said {
                detail: e.to_string(),
            },
        };
        self.lifecycle.lose(Loss {
            hop: self.hop,
            host: self.host.clone(),
            problem,
        });
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(e) => Err(e),
        }
    }
}

impl Drop for HopHandler {
    /// The hop's session task owns its handler: dropped, the session has ended, however it
    /// ended. russh does not always call `disconnected` (a connection reset makes it give up
    /// before), so this is the one notice that never fails. A reason already given wins, and a
    /// route closed on purpose stays closed.
    fn drop(&mut self) {
        self.lifecycle.lose(Loss {
            hop: self.hop,
            host: self.host.clone(),
            problem: HopProblem::ConnectionEnded,
        });
    }
}

/// How a route reaches its targets.
enum Shape {
    /// A chain of SSH sessions; streams go through the last one.
    Hops {
        earlier: Vec<Arc<Handle<HopHandler>>>,
        last: Arc<Handle<HopHandler>>,
    },
    /// The proxy alone (SpelaionDB's ADR-027), its password already asked if it needed one.
    Proxy(Arc<ProxySpec>, Duration),
}

/// Knocks `sequence` at the first hop's address, before anything connects to it. Knocking
/// opens a port to whoever knocks, so it is done only from this machine, to the address this
/// machine connects to: through a proxy it would open the port to everyone behind that proxy,
/// and around it it would bypass the proxy the person chose; a first hop that is an external
/// command is reached by that command, not from here. Both are refused.
async fn knock_first_hop(
    spec: &RouteSpec,
    first_hop_at: Option<&Target>,
    sequence: &KnockSequence,
) -> Result<(), TransportError> {
    if spec.proxy.is_some() {
        return Err(TransportError::Route(RouteProblem::KnockThroughProxy));
    }
    let Some(first) = spec.hops.first() else {
        return Err(TransportError::Route(RouteProblem::NoHops));
    };
    if first.command.is_some() {
        return Err(TransportError::Route(RouteProblem::KnockBeforeCommand));
    }
    let host = first_hop_at.map_or(&first.host, |at| &at.host);
    crate::knock::knock(host, sequence).await;
    Ok(())
}

/// An open route: a chain of SSH sessions, or its proxy alone. Streams to one or more targets
/// are opened on it ([`Route::stream`]) and share the same sessions. Dropping it closes
/// everything.
pub struct Route {
    lifecycle: Lifecycle,
    shape: Shape,
    /// The first hop's command, if it is reached through one: killed with all it started.
    child: Mutex<Option<HopProcess>>,
    /// What the last hop's key exchange agreed on; `None` for a proxy alone.
    algorithms: Option<Arc<Mutex<Option<Algorithms>>>>,
    /// What every hop's key exchange agreed on, from the first hop to the server (AUTH-10).
    hop_algorithms: Vec<Arc<Mutex<Option<Algorithms>>>>,
    /// What every hop's host key proved and how the person logged in there, from the first hop
    /// to the server (AUTH-10, ADR-029).
    hop_host_keys: Vec<Arc<Mutex<Option<HostKeyProof>>>>,
    hop_logins: Vec<Login>,
    /// Where the channels of remote forwards go (SSH-67).
    forwards: Arc<Forwards>,
    /// Whether the last hop may use the person's agent (SSH-71).
    agent_forwarding: AgentForwarding,
    /// The last hop's X11 forwarding, once asked for (SSH-72).
    x11: X11Slot,
    /// The hybrid host keys its hops proved, and the tasks that ask for the proofs, which end
    /// with the route (ADR-029, SSH-219).
    proven: Proven,
    _asking: Vec<gained_host_key::Asking>,
}

impl Route {
    /// Opens the chain of sessions hop by hop.
    pub async fn connect(
        spec: &RouteSpec,
        known_hosts: &KnownHosts,
        ui: Arc<dyn Interaction>,
    ) -> Result<Route, TransportError> {
        Self::connect_observed(spec, known_hosts, ui, &|_| {}).await
    }

    /// Like [`Route::connect`], telling `observe` each part as it starts, so the connection
    /// test can say which one failed (SpelaionDB's ADR-032). An error belongs to the last part
    /// started.
    pub async fn connect_observed(
        spec: &RouteSpec,
        known_hosts: &KnownHosts,
        ui: Arc<dyn Interaction>,
        observe: &(dyn Fn(RouteStage) + Send + Sync),
    ) -> Result<Route, TransportError> {
        Self::connect_logged(spec, None, known_hosts, ui, observe, Log::default()).await
    }

    /// [`Route::connect_observed`], telling `log` what each hop does (the connection log), and
    /// with the first hop reached at `first_hop_at`, if given ([`crate::connect_at`]).
    pub(crate) async fn connect_logged(
        spec: &RouteSpec,
        first_hop_at: Option<&Target>,
        known_hosts: &KnownHosts,
        ui: Arc<dyn Interaction>,
        observe: &(dyn Fn(RouteStage) + Send + Sync),
        log: Log,
    ) -> Result<Route, TransportError> {
        if spec.hops.is_empty() && spec.proxy.is_none() {
            return Err(TransportError::Route(RouteProblem::NoHops));
        }
        if spec.proxy.is_some() && spec.hops.first().is_some_and(|h| h.command.is_some()) {
            return Err(TransportError::Route(RouteProblem::CommandBehindProxy));
        }
        if let Some(sequence) = &spec.knock {
            knock_first_hop(spec, first_hop_at, sequence).await?;
        }
        if spec.hops.is_empty() {
            observe(RouteStage::Proxy);
            return Self::proxy_only(spec, &ui).await;
        }
        if spec.hops.iter().skip(1).any(|h| h.command.is_some()) {
            return Err(TransportError::Route(RouteProblem::CommandNotFirst));
        }
        if spec.proxy.is_some() {
            observe(RouteStage::Proxy);
        }
        // Human interaction is not part of the network handshake timeout.
        let mut proxy = spec.proxy.clone();
        // A SOCKS4 proxy has a user id and no password: nothing to ask.
        if let Some(proxy) = &mut proxy
            && proxy.kind != crate::ProxyKind::Socks4
            && let (Some(user), None) = (&proxy.user, &proxy.password)
        {
            proxy.password = Some(
                ui.ask_secret(&SecretRequest::ProxyPassword {
                    user: user.clone(),
                    host: proxy.host.clone(),
                })
                .await
                .ok_or(TransportError::Cancelled)?,
            );
        }
        // Each hop asks its server for the key types `known_hosts` pins for it first, and for
        // host certificates when a file trusts an authority for it.
        // The route's server (the last hop) is also offered the legacy algorithms when its
        // switch is on (ADR-019); a jump server never is.
        let switch = |hop: usize| match (hop + 1 == spec.hops.len(), spec.legacy_algorithms) {
            (true, true) => Switch::On,
            (true, false) => Switch::Off,
            (false, _) => Switch::NotForAHop,
        };
        let hop_config = |hop: usize, types: &HostKeyTypes| {
            Arc::new(client::Config {
                keepalive_interval: spec.options.keepalive_interval,
                keepalive_max: usize::try_from(spec.options.keepalive_count).unwrap_or(usize::MAX),
                nodelay: true,
                preferred: preferred(types, switch(hop) == Switch::On),
                ..Default::default()
            })
        };
        let mut negotiated = Vec::new();
        let mut host_keys = Vec::new();
        let mut logins = Vec::new();
        let known = Arc::new(known_hosts.clone());
        let lifecycle = Lifecycle::new();
        let forwards = Arc::new(Forwards::default());
        let agent_forwarding = AgentForwarding::default();
        let x11 = X11Slot::default();
        let mut sessions: Vec<Arc<Handle<HopHandler>>> = Vec::new();
        let mut child = None;
        let proven = Proven::default();
        let mut asking_for_keys = Vec::new();
        let gains_host_keys = ui.gains_host_keys();

        for (hop, hop_spec) in spec.hops.iter().enumerate() {
            // The first hop behind a proxy starts once the proxy has let us through.
            if hop > 0 || proxy.is_none() {
                observe(RouteStage::Hop(hop));
            }
            // Where this hop is connected to, and nothing else: its key, the questions about it
            // and its errors go by its own host and port (`hop_spec`).
            let elsewhere = first_hop_at.filter(|_| hop == 0);
            let reached = elsewhere.cloned().unwrap_or_else(|| Target {
                host: hop_spec.host.clone(),
                port: hop_spec.port,
            });
            let types = hostkeys::host_key_types(known_hosts, &hop_spec.host, hop_spec.port);
            let config = hop_config(hop, &types);
            let algorithms = Arc::new(Mutex::new(None));
            negotiated.push(algorithms.clone());
            let host_key = Arc::new(Mutex::new(None));
            host_keys.push(host_key.clone());
            let accepted = Arc::new(Mutex::new(None));
            let (announced_to, announced) = oneshot::channel();
            let outcome = Arc::new(Mutex::new(None));
            // The questions of this hop's handshake (the unknown-host one) wait for the person:
            // their time is not counted against the connect timeout (SpelaionDB's ADR-007).
            let asking = Asking::new();
            let timed_ui: Arc<dyn Interaction> = Arc::new(Timed {
                inner: ui.clone(),
                asking: asking.clone(),
            });
            let handler = HopHandler {
                forwards: forwards.clone(),
                agent_forwarding: agent_forwarding.clone(),
                x11: x11.clone(),
                last_hop: hop + 1 == spec.hops.len(),
                hop,
                host: hop_spec.host.clone(),
                port: hop_spec.port,
                known: known.clone(),
                ui: timed_ui.clone(),
                outcome: outcome.clone(),
                lifecycle: lifecycle.clone(),
                algorithms,
                host_key,
                accepted: accepted.clone(),
                announced: gains_host_keys.then_some(announced_to),
                log: log.clone(),
            };
            log.emit(|| LogEvent::Reaching {
                hop,
                host: hop_spec.host.clone(),
                port: hop_spec.port,
                at: elsewhere.cloned(),
                via: match (hop, &hop_spec.command, &proxy) {
                    (0, Some(command), _) => Via::Command {
                        program: command_words(command)
                            .ok()
                            .and_then(|words| words.into_iter().next())
                            .unwrap_or_default(),
                    },
                    (0, None, Some(proxy)) => Via::Proxy {
                        kind: proxy.kind,
                        host: proxy.host.clone(),
                        port: proxy.port,
                    },
                    (0, None, None) => Via::Tcp,
                    _ => Via::PreviousHop,
                },
            });
            let timeout = spec.options.connect_timeout;
            let handshake = async {
                match (sessions.last(), &hop_spec.command) {
                    (None, Some(command)) => {
                        let (stream, mut process, stderr) =
                            spawn_command(command, &reached, hop_spec, hop)?;
                        match client::connect_stream(config.clone(), stream, handler).await {
                            Ok(session) => {
                                child = Some(process);
                                Ok(Ok(session))
                            }
                            Err(e) => {
                                // A command that failed may have just exited: its error output
                                // is still on its way. Stop it and wait (briefly) for the rest.
                                process.kill_tree();
                                let said = stderr.collect(COMMAND_STDERR_WAIT).await;
                                let e = handshake_failed(&e, switch(hop));
                                Ok(Err(if said.is_empty() {
                                    e
                                } else {
                                    ConnectProblem::CommandSaid {
                                        problem: Box::new(e),
                                        said,
                                    }
                                }))
                            }
                        }
                    }
                    (None, None) => match &proxy {
                        // The first hop through the proxy (SpelaionDB's ADR-027).
                        Some(proxy) => {
                            let stream = crate::proxy::connect(
                                proxy,
                                &reached.host,
                                reached.port,
                                timeout,
                                &timed_ui,
                            )
                            .await?;
                            observe(RouteStage::Hop(hop));
                            Ok(client::connect_stream(config.clone(), stream, handler)
                                .await
                                .map_err(|e| handshake_failed(&e, switch(hop))))
                        }
                        None => Ok(client::connect(
                            config.clone(),
                            (reached.host.as_str(), reached.port),
                            handler,
                        )
                        .await
                        .map_err(|e| handshake_failed(&e, switch(hop)))),
                    },
                    (Some(previous), _) => match previous
                        .channel_open_direct_tcpip(
                            reached.host.clone(),
                            reached.port.into(),
                            "127.0.0.1",
                            0,
                        )
                        .await
                    {
                        Ok(channel) => Ok(client::connect_stream(
                            config.clone(),
                            channel.into_stream(),
                            handler,
                        )
                        .await
                        .map_err(|e| handshake_failed(&e, switch(hop)))),
                        Err(e) => Err(TransportError::Tunnel {
                            hop,
                            host: hop_spec.host.clone(),
                            message: e.to_string(),
                        }),
                    },
                }
            };
            let open_hop = async {
                let connected = match within_network_time(timeout, &asking, handshake).await {
                    Some(result) => result?,
                    None => {
                        return Err(TransportError::Timeout {
                            hop,
                            host: hop_spec.host.clone(),
                            after: timeout,
                        });
                    }
                };
                let mut session = match connected {
                    Ok(session) => session,
                    Err(problem) => {
                        // The detailed reason (changed key, rejected…) is left by the handler.
                        let detailed = outcome.lock().expect("lock poisoned").take();
                        // A pinned hybrid key was the only type asked: a server with no type
                        // in common does not have it, which blocks as a changed key does.
                        let missing = types
                            .hybrid
                            .as_ref()
                            .filter(|_| problem.no_host_key_type_in_common())
                            .map(|pin| TransportError::HybridHostKeyMissing {
                                hop,
                                host: hop_spec.host.clone(),
                                file: pin.file.clone(),
                                line: pin.line,
                            });
                        return Err(detailed.or(missing).unwrap_or(TransportError::Connect {
                            hop,
                            host: hop_spec.host.clone(),
                            problem,
                        }));
                    }
                };
                let login = authenticate(&mut session, hop, hop_spec, &ui, &log).await?;
                Ok((session, login))
            };
            // Boxed: the handshake is a large future, and callers that wait on a route deep in
            // their own futures overflowed the stack of a debug build.
            let session = match lifecycle.unless_lost(hop, Box::pin(open_hop)).await {
                Ok((session, login)) => {
                    logins.push(login);
                    session
                }
                Err(error) => {
                    // A changed or revoked key the handler found is never hidden behind
                    // another reason.
                    let changed = outcome.lock().expect("lock poisoned").take().filter(|e| {
                        matches!(
                            e,
                            TransportError::HostKeyChanged { .. }
                                | TransportError::HostKeyRevoked { .. }
                                | TransportError::HybridHostKeyMissing { .. }
                        )
                    });
                    let error = changed.unwrap_or(error);
                    log.emit(|| LogEvent::HopFailed {
                        hop,
                        message: error.to_string(),
                    });
                    return Err(error);
                }
            };
            log.emit(|| LogEvent::HopUp { hop });
            let session = Arc::new(session);
            if gains_host_keys {
                // Only now that the hop has logged in: before, no announcement is used.
                asking_for_keys.push(gained_host_key::ask(
                    Arc::downgrade(&session),
                    Announcing {
                        hop,
                        host: hop_spec.host.clone(),
                        port: hop_spec.port,
                        known: known.clone(),
                        accepted,
                        announced,
                    },
                    proven.clone(),
                ));
            }
            sessions.push(session);
        }

        // A hop lost after its own opening, while a later one opened.
        if !lifecycle.opened() {
            return Err(lifecycle.loss().map_or_else(
                || TransportError::Route(RouteProblem::ClosedWhileOpening),
                Loss::into_error,
            ));
        }
        let Some(last) = sessions.pop() else {
            return Err(TransportError::Route(RouteProblem::NoHops));
        };
        let mut route = Route::new(
            lifecycle,
            Shape::Hops {
                earlier: sessions,
                last,
            },
            child,
        );
        route.algorithms = negotiated.last().cloned();
        route.hop_algorithms = negotiated;
        route.hop_host_keys = host_keys;
        route.hop_logins = logins;
        route.forwards = forwards;
        route.agent_forwarding = agent_forwarding;
        route.x11 = x11;
        route.proven = proven;
        route._asking = asking_for_keys;
        Ok(route)
    }

    fn new(lifecycle: Lifecycle, shape: Shape, child: Option<HopProcess>) -> Route {
        Route {
            lifecycle,
            shape,
            child: Mutex::new(child),
            algorithms: None,
            hop_algorithms: Vec::new(),
            hop_host_keys: Vec::new(),
            hop_logins: Vec::new(),
            forwards: Arc::new(Forwards::default()),
            agent_forwarding: AgentForwarding::default(),
            x11: X11Slot::default(),
            proven: Proven::default(),
            _asking: Vec::new(),
        }
    }

    /// The hybrid host keys the route's servers proved so far, and each one more as it is.
    pub(crate) fn proven_host_keys(&self) -> watch::Receiver<Vec<ProvenHostKey>> {
        self.proven.subscribe()
    }

    /// The route's remote forwards.
    pub(crate) fn forwards(&self) -> &Forwards {
        &self.forwards
    }

    /// The route's X11 forwarding to `display` (SSH-72): the one already made for an earlier
    /// session of the connection, so its made-up cookie stays valid, or a new one. `None` when
    /// no cookie could be made up.
    pub(crate) fn x11_forwarding(
        &self,
        display: &crate::x11::X11Display,
    ) -> Option<Arc<crate::x11::X11Forwarding>> {
        let mut slot = self.x11.lock().expect("lock poisoned");
        if let Some(existing) = slot.as_ref() {
            return Some(existing.clone());
        }
        let made = Arc::new(crate::x11::X11Forwarding::new(display.clone())?);
        *slot = Some(made.clone());
        Some(made)
    }

    /// Lets the last hop's server use the person's agent from now on (SSH-71).
    pub(crate) fn allow_agent_forwarding(&self) {
        self.agent_forwarding
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// What the last hop's key exchange agreed on (the server's, for an SSH session); `None`
    /// for a route that is only a proxy.
    pub fn algorithms(&self) -> Option<Algorithms> {
        self.algorithms
            .as_ref()
            .and_then(|algorithms| algorithms.lock().expect("lock poisoned").clone())
    }

    /// What each hop's key exchange agreed on, from the first hop to the server: each hop is
    /// its own SSH connection, with its own exchange (AUTH-10). Empty for a route that is only
    /// a proxy.
    pub fn hop_algorithms(&self) -> Vec<Option<Algorithms>> {
        self.hop_algorithms
            .iter()
            .map(|algorithms| algorithms.lock().expect("lock poisoned").clone())
            .collect()
    }

    /// What each hop's host key proved and how the person logged in there, from the first hop
    /// to the server (AUTH-10, ADR-029). Empty for a route that is only a proxy; a hop whose
    /// host key is not known yet is `None`.
    pub fn hop_keys(&self) -> Vec<Option<HopKeys>> {
        self.hop_host_keys
            .iter()
            .zip(&self.hop_logins)
            .map(|(host_key, login)| {
                let host_key = host_key.lock().expect("lock poisoned").clone()?;
                Some(HopKeys {
                    host_key,
                    login: login.clone(),
                })
            })
            .collect()
    }

    /// A route that is only a proxy: its password is asked now (once), and the proxy is
    /// checked, so a wrong address or password shows here rather than in the first stream.
    async fn proxy_only(
        spec: &RouteSpec,
        ui: &Arc<dyn Interaction>,
    ) -> Result<Route, TransportError> {
        let mut proxy = spec.proxy.clone().expect("a proxy-only route has a proxy");
        let timeout = spec.options.connect_timeout;
        // A SOCKS4 proxy has a user id and no password: nothing to ask.
        if let (Some(user), None, false) = (
            &proxy.user,
            &proxy.password,
            proxy.kind == crate::ProxyKind::Socks4,
        ) {
            proxy.password = Some(
                ui.ask_secret(&SecretRequest::ProxyPassword {
                    user: user.clone(),
                    host: proxy.host.clone(),
                })
                .await
                .ok_or(TransportError::Cancelled)?,
            );
        }
        crate::proxy::check(&proxy, timeout).await?;
        // Nothing left to open: up at once.
        Ok(Route::new(
            Lifecycle::new(),
            Shape::Proxy(Arc::new(proxy), timeout),
            None,
        ))
    }

    /// Checks that the route reaches `target`: opens a connection to it from the last hop
    /// (or through the proxy alone) and closes it at once, within `timeout`. Nothing is sent
    /// to the target. The connection test's "reach the target" step (SpelaionDB's ADR-032).
    pub async fn probe(&self, target: &Target, timeout: Duration) -> Result<(), TransportError> {
        self.stream_within(target, timeout).await.map(drop)
    }

    /// A byte stream to `target`: a `direct-tcpip` channel of the last session, or a
    /// connection through the proxy alone. Several streams share the route's sessions. This is
    /// what each connection to SpelaionDB's local port got, handed to the caller instead.
    ///
    /// A channel has no time limit, as OpenSSH's forwards have none: the last hop answers once it
    /// has reached the target, or given up. One it opens once this future is dropped is closed.
    pub async fn stream(&self, target: &Target) -> Result<ByteStream, TransportError> {
        self.lifecycle.usable()?;
        match &self.shape {
            Shape::Proxy(proxy, timeout) => through_proxy(proxy, target, *timeout).await,
            Shape::Hops { last, .. } => self.open_channel(last, target).await,
        }
    }

    /// [`Route::stream`], opened within `limit`.
    pub(crate) async fn stream_within(
        &self,
        target: &Target,
        limit: Duration,
    ) -> Result<ByteStream, TransportError> {
        self.lifecycle.usable()?;
        match &self.shape {
            Shape::Proxy(proxy, _) => through_proxy(proxy, target, limit).await,
            Shape::Hops { last, .. } => {
                match tokio::time::timeout(limit, self.open_channel(last, target)).await {
                    Ok(opened) => opened,
                    Err(_) => {
                        self.usable()?;
                        Err(TransportError::Target {
                            host: target.host.clone(),
                            port: target.port,
                            message: format!("no answer in {}", seconds(limit)),
                            timed_out: true,
                        })
                    }
                }
            }
        }
    }

    /// A `direct-tcpip` channel of `session` to `target`, for as long as the server takes.
    async fn open_channel(
        &self,
        session: &Arc<Handle<HopHandler>>,
        target: &Target,
    ) -> Result<ByteStream, TransportError> {
        let session = session.clone();
        let (host, port) = (target.host.clone(), target.port);
        self.answer(async move {
            let channel = session
                .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)
                .await?;
            Ok(ByteStream::new(channel.into_stream()))
        })
        .await
        .map_err(|error| match self.usable() {
            Err(down) => down,
            Ok(()) => TransportError::Target {
                host: target.host.clone(),
                port: target.port,
                message: error.to_string(),
                timed_out: false,
            },
        })
    }

    /// The server's answer to `asked`, waited for in a task of its own, so it is always taken:
    /// `russh` waits with no limit, and leaves what the server grants open there when whoever
    /// asked stops waiting before it does. `asked` gives what closes itself when dropped, as it
    /// is when nobody waits any more. The wait does not hold the route: it ends with it.
    pub(crate) async fn answer<T: Send + 'static>(
        &self,
        asked: impl Future<Output = Result<T, russh::Error>> + Send + 'static,
    ) -> Result<T, russh::Error> {
        let mut state = self.state();
        let (answer, answered) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::select! {
                got = asked => {
                    let _ = answer.send(got);
                }
                _ = state.wait_for(|state| !matches!(state, ConnectionState::Up)) => {}
            }
        });
        answered.await.unwrap_or(Err(russh::Error::Disconnect))
    }

    /// The last hop's session: what a [`crate::Connection`] opens its channels on. `None` for
    /// a route that is only a proxy.
    pub(crate) fn last_session(&self) -> Option<&Arc<Handle<HopHandler>>> {
        match &self.shape {
            Shape::Hops { last, .. } => Some(last),
            Shape::Proxy(..) => None,
        }
    }

    /// Why nothing can go through the route, if it cannot.
    pub(crate) fn usable(&self) -> Result<(), TransportError> {
        self.lifecycle.usable()
    }

    /// Current state and change notifications.
    pub fn state(&self) -> watch::Receiver<ConnectionState> {
        self.lifecycle.state.subscribe()
    }

    /// Closes the route in an orderly way (also for whoever shares it). A route already lost
    /// keeps the reason it went down.
    pub async fn close(&self) {
        self.lifecycle.close();
        if let Shape::Hops { earlier, last } = &self.shape {
            for session in std::iter::once(last).chain(earlier.iter().rev()) {
                let _ = session
                    .disconnect(russh::Disconnect::ByApplication, "", "es")
                    .await;
            }
        }
        let child = self.child.lock().expect("lock poisoned").take();
        if let Some(child) = child {
            child.kill().await;
        }
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        self.lifecycle.close();
        // The first hop's command and all it started are killed when `child` drops
        // (`HopProcess`); sessions close when their Handle is dropped.
    }
}

/// A connection to `target` through the proxy alone, within `limit`. The proxy's password was
/// asked when the route opened: nothing is asked here.
async fn through_proxy(
    proxy: &ProxySpec,
    target: &Target,
    limit: Duration,
) -> Result<ByteStream, TransportError> {
    let ui: Arc<dyn Interaction> = Arc::new(crate::NonInteractive);
    let stream = crate::proxy::connect(proxy, &target.host, target.port, limit, &ui).await?;
    Ok(ByteStream::new(stream))
}

/// What both kinds of stream are: readable and writable bytes.
trait Bytes: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Bytes for T {}

/// A byte stream to a target ([`Route::stream`]). Dropping it closes it: a `direct-tcpip`
/// channel's stream sends its close, and a proxy's connection is a TCP socket.
pub struct ByteStream {
    inner: Pin<Box<dyn Bytes>>,
    /// What must live as long as the stream (the [`crate::Connection`] it was opened on).
    /// Declared after `inner`, so the stream closes first.
    _keep: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl ByteStream {
    pub(crate) fn new(inner: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) -> Self {
        Self {
            inner: Box::pin(inner),
            _keep: None,
        }
    }

    /// The same stream, keeping `owner` alive until it is dropped.
    pub(crate) fn keeping(self, owner: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        Self {
            inner: self.inner,
            _keep: Some(owner),
        }
    }
}

impl AsyncRead for ByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for ByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

/// `15 s`, or `1.5 s` for a fraction.
pub(crate) fn seconds(duration: Duration) -> String {
    let secs = duration.as_secs_f64();
    if secs.fract() == 0.0 {
        format!("{secs:.0} s")
    } else {
        format!("{secs} s")
    }
}

/// The key exchanges a hop offers (SpelaionDB's ADR-097): every post-quantum one russh has
/// first (AUTH-10), then russh's classical defaults, with the ECDH curves OpenSSH's client also
/// offers in the place OpenSSH gives them (after Curve25519, before finite-field
/// Diffie-Hellman). The post-quantum ones, in OpenSSH's order and then the NIST hybrids
/// (RFC 10042), which OpenSSH does not have: `mlkem768x25519-sha256` (OpenSSH's default since
/// 10.0), `sntrup761x25519-sha512` and its older name (OpenSSH's first choice from 9.0 to 9.9),
/// `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`. None is behind a switch, and a
/// server with none of them gets the classical ones as before. The last four are not
/// exchanges: they announce extensions (`ext-info-c`) and the strict key exchange that closes
/// Terrapin (`kex-strict-c-v00@openssh.com`); russh sends only the client's.
const KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::MLKEM768NISTP256_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G18_SHA512,
    kex::DH_G17_SHA512,
    kex::DH_G16_SHA512,
    kex::DH_G15_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// The ciphers a hop offers (SpelaionDB's ADR-097): russh's defaults, with `aes128-gcm@openssh.com`, which
/// OpenSSH's client offers and russh leaves out, beside the other AES-GCM.
const CIPHER_ORDER: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

/// The MACs a hop offers (SpelaionDB's ADR-097): russh's defaults (SHA-2), then HMAC-SHA1, which OpenSSH's
/// client still offers, so an old server that has nothing newer is reached as `ssh` reaches it.
/// SHA-1 goes last: a server with any SHA-2 MAC never gets it. russh has no `umac-*`.
const MAC_ORDER: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
    mac::HMAC_SHA1_ETM,
    mac::HMAC_SHA1,
];

/// The MAC that one direction of a hop's traffic uses, `None` where its cipher authenticates
/// itself: russh still names one both lists share, which is not used.
fn mac_used(cipher: &cipher::Name, mac: &mac::Name) -> Option<String> {
    (!authenticates_itself(cipher)).then(|| mac.as_ref().to_string())
}

/// Whether `cipher` is authenticated encryption, which needs no MAC. Every other one a hop
/// offers, with the `legacy_algorithms` switch or without it, needs one
/// (`a_mac_is_told_only_with_a_cipher_that_needs_one` classifies each cipher russh has).
fn authenticates_itself(cipher: &cipher::Name) -> bool {
    [
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
    ]
    .contains(cipher)
}

/// The key exchanges the `legacy_algorithms` switch adds for the route's server (ADR-019), after
/// every modern one: SHA-1 Diffie-Hellman, as old equipment still speaks it.
const LEGACY_KEX: &[kex::Name] = &[kex::DH_G14_SHA1, kex::DH_GEX_SHA1, kex::DH_G1_SHA1];

/// The ciphers the switch adds, after every modern one: AES-CBC, then 3DES (russh's
/// `cipher-3des`).
const LEGACY_CIPHERS: &[cipher::Name] = &[
    cipher::AES_256_CBC,
    cipher::AES_192_CBC,
    cipher::AES_128_CBC,
    cipher::TRIPLE_DES_CBC,
];

/// The key exchanges that are post-quantum (AUTH-10): each a hybrid of a post-quantum scheme
/// and a classical one, so it holds while either does. Every such name OpenSSH or russh knows,
/// whether or not this build offers it: `KEX_ORDER` offers them all, first.
const POST_QUANTUM_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

/// Whether the key exchange `name` is post-quantum: what was recorded of a session that used
/// it cannot be opened later by breaking the classical half alone. It says nothing of the
/// host's key or the person's, which are classical in every case.
pub(crate) fn is_post_quantum(name: &str) -> bool {
    POST_QUANTUM_KEX.contains(&name)
}

/// Whether `name` is an algorithm only the switch offers.
pub(crate) fn is_legacy(name: &str) -> bool {
    LEGACY_KEX.iter().any(|k| k.as_ref() == name)
        || LEGACY_CIPHERS.iter().any(|c| c.as_ref() == name)
}

/// What a hop offers its server (SpelaionDB's ADR-097): the algorithms above, the host key types `known_hosts`
/// pins for it first, and russh's compression. Host certificates are asked for only when a
/// file trusts an authority for the host, in the same order as the keys: a server that has
/// one then presents it ahead of a plain key, and with no such file it is never shown one.
/// With `legacy` (the route's server with its switch on, ADR-019) the legacy key exchanges and
/// ciphers follow the modern ones, so a server that offers anything better never gets them.
fn preferred(types: &HostKeyTypes, legacy: bool) -> Preferred {
    let key = host_key_order(types);
    let (mut kex, mut cipher) = (KEX_ORDER.to_vec(), CIPHER_ORDER.to_vec());
    if legacy {
        // Before the extension names, which are announcements and never chosen.
        let modern = KEX_ORDER
            .iter()
            .position(|name| name.as_ref().starts_with("ext-info-"))
            .unwrap_or(kex.len());
        kex.splice(modern..modern, LEGACY_KEX.iter().copied());
        cipher.extend_from_slice(LEGACY_CIPHERS);
    }
    Preferred {
        kex: kex.into(),
        host_key_certificates: if types.certificates {
            key.clone().into()
        } else {
            Vec::new().into()
        },
        key: key.into(),
        cipher: cipher.into(),
        mac: MAC_ORDER.into(),
        ..Preferred::DEFAULT
    }
}

/// Whether the route's switch applies to a hop: the last one is the server; the others are
/// jump servers, which the switch never reaches (ADR-019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Switch {
    /// The server, with `legacy_algorithms` on.
    On,
    /// The server, with it off.
    Off,
    /// A jump server.
    NotForAHop,
}

/// A handshake's failure in the person's terms. With nothing in common it names what the
/// server offered and what this app offered, and says when the switch would let it connect.
fn handshake_failed(error: &russh::Error, switch: Switch) -> ConnectProblem {
    let russh::Error::NoCommonAlgo { kind, ours, theirs } = error else {
        return ConnectProblem::Said {
            detail: error.to_string(),
        };
    };
    // The client's error has its own list as `ours` and the server's as `theirs`; the
    // extension announcements are no algorithm.
    let real = |names: &[String]| -> Vec<String> {
        names
            .iter()
            .filter(|name| !name.starts_with("ext-info-") && !name.starts_with("kex-strict-"))
            .cloned()
            .collect()
    };
    let (ours, theirs) = (real(ours), real(theirs));
    let kind = match kind {
        russh::AlgorithmKind::Kex => AlgorithmKind::KeyExchange,
        russh::AlgorithmKind::Key => AlgorithmKind::HostKeyType,
        russh::AlgorithmKind::Cipher => AlgorithmKind::Cipher,
        russh::AlgorithmKind::Mac => AlgorithmKind::Mac,
        russh::AlgorithmKind::Compression => AlgorithmKind::Compression,
    };
    let legacy: Vec<String> = theirs
        .iter()
        .filter(|name| is_legacy(name))
        .cloned()
        .collect();
    let legacy = match switch {
        _ if legacy.is_empty() => None,
        Switch::Off => Some((legacy, LegacySwitch::Off)),
        Switch::NotForAHop => Some((legacy, LegacySwitch::JumpServer)),
        Switch::On => None,
    };
    ConnectProblem::NoCommonAlgorithm(Box::new(NoCommonAlgorithm {
        kind,
        server: theirs,
        ours,
        legacy,
    }))
}

/// The host key types a hop asks its server for (ADR-029):
/// - a host whose deciding file pins a post-quantum hybrid key: that type alone. Its classical
///   lines no longer authenticate it, and a server that cannot present the hybrid key finds
///   no type in common, which blocks (`TransportError::HybridHostKeyMissing`);
/// - a known host whose files pin only classical keys: the classical types, the pinned ones
///   first, exactly as before hybrid keys were read;
/// - a host with nothing pinned: the hybrid type first and the classical ones after, so a new
///   host is confirmed with its hybrid key, and pinned by it, when it has one.
///
/// `ssh-mldsa87-p384` is never asked for (`hostkeys::reads`).
fn host_key_order(types: &HostKeyTypes) -> Vec<Algorithm> {
    let defaults = &Preferred::DEFAULT.key;
    let hybrid: Vec<Algorithm> = defaults
        .iter()
        .filter(|algorithm| hostkeys::is_hybrid(algorithm))
        .cloned()
        .collect();
    let classical: Vec<Algorithm> = defaults
        .iter()
        .filter(|algorithm| hostkeys::reads(algorithm) && !hostkeys::is_hybrid(algorithm))
        .cloned()
        .collect();
    if types.hybrid.is_some() {
        return hybrid;
    }
    let classical = preferred_key_types(&types.pinned, &classical);
    if types.pinned.is_empty() {
        hybrid.into_iter().chain(classical).collect()
    } else {
        classical
    }
}

/// The classical host key types a hop asks its server for: the defaults, with those
/// `known_hosts` pins for the host first. A server usually has several keys and a file often pins one
/// (the one `ssh` first negotiated): asked in the default order, the server would present
/// another, which is a blocking "host key changed" (as OpenSSH does, the pinned types go
/// first). The pinned types keep the defaults' order among themselves, so the server presents
/// the same key as with the defaults whenever that type is pinned. A pinned `ssh-rsa` key is
/// asked with its SHA-2 signatures first. The check itself does not change.
fn preferred_key_types(pinned: &[Algorithm], defaults: &[Algorithm]) -> Vec<Algorithm> {
    let is_pinned = |candidate: &&Algorithm| {
        pinned.iter().any(|p| {
            p == *candidate
                || matches!(
                    (p, candidate),
                    (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })
                )
        })
    };
    let (first, rest): (Vec<&Algorithm>, Vec<&Algorithm>) = defaults.iter().partition(is_pinned);
    first.into_iter().chain(rest).cloned().collect()
}

type CommandStream = tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>;

/// How long a failed hop command's error output may take to arrive after it is stopped.
const COMMAND_STDERR_WAIT: Duration = Duration::from_secs(2);

/// A hop command's error output, read as it comes so the command never blocks on it.
struct CommandStderr {
    text: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

impl CommandStderr {
    /// Everything it said, once its output ends or `wait` passes. Read as soon as the
    /// handshake fails, a command that exits at once (`sh` does, faster than `cmd`) would
    /// otherwise have said nothing yet.
    async fn collect(self, wait: Duration) -> String {
        if let Some(reader) = self.reader {
            let _ = tokio::time::timeout(wait, reader).await;
        }
        self.text.lock().expect("lock poisoned").trim().to_string()
    }
}

/// Launches a hop's command (`ProxyCommand`) and uses its stdin/stdout as the connection.
/// The words of a hop's command (ROUTE-3), as a shell splits a line, but run by no shell (the
/// owner's decision for SSH-30): a host name never becomes part of a shell line. Words are
/// separated by spaces or tabs; `"…"` and `'…'` keep spaces inside one word and are removed;
/// a backslash is an ordinary character, so a Windows path needs no doubling. Nothing else of
/// a shell exists: no variables, pipes, redirections or globbing. A command that needs them
/// names its shell itself (`sh -c "…"`), and then `%h` is one argument of it, not text of its
/// line.
pub(crate) fn command_words(command: &str) -> Result<Vec<String>, CommandProblem> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote = None;
    for c in command.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                in_word = true;
            }
            (None, ' ' | '\t') => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (None, c) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return Err(CommandProblem::QuoteNotClosed);
    }
    if in_word {
        words.push(word);
    }
    if words.is_empty() {
        return Err(CommandProblem::Empty);
    }
    Ok(words)
}

/// `word` with `%h` the hop's host, `%p` its port and `%%` a `%`, each word on its own: a host
/// is never split into several arguments, nor joined to another word's. A host that begins
/// with `-` is refused where it would be substituted: a program would read it as an option
/// (`nc -e…`), and no host name begins with one.
pub(crate) fn substitute(word: &str, host: &str, port: u16) -> Result<String, CommandProblem> {
    let mut out = String::new();
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => {
                if host.starts_with('-') {
                    return Err(CommandProblem::HostIsOption {
                        host: host.to_owned(),
                    });
                }
                out.push_str(host);
            }
            Some('p') => out.push_str(&port.to_string()),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

/// A hop's command and everything it starts: killed whole when the route closes or is
/// dropped (ROUTE-3: they end with the session). On Unix the command leads its own process
/// group, which is killed; on Windows it is in a job object from before it runs, and closing the
/// job kills its processes. Nothing is stopped by an id that may be another program's: the
/// command's is its own until it is reaped, and [`Child::id`] gives none after that.
pub(crate) struct HopProcess {
    child: Child,
    #[cfg(windows)]
    job: Option<win32job::Job>,
}

impl HopProcess {
    /// Kills the command and everything it started, and waits for the command.
    async fn kill(mut self) {
        self.kill_tree();
        let _ = self.child.kill().await;
    }

    /// Kills everything the command started and the command itself, without waiting.
    fn kill_tree(&mut self) {
        #[cfg(unix)]
        if let Some(group) = self
            .child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            // Gone already (all of them exited) is not an error.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        #[cfg(windows)]
        {
            // Closing the job kills every process in it (`limit_kill_on_job_close`).
            self.job.take();
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for HopProcess {
    fn drop(&mut self) {
        self.kill_tree();
    }
}

/// Starts the command. On Windows it does not run yet: [`tie`] lets it.
fn start(program: &str, args: &[String]) -> std::io::Result<Child> {
    let mut process = tokio::process::Command::new(program);
    process.args(args);
    // Its own process group, so what it starts can be killed with it.
    #[cfg(unix)]
    process.process_group(0);
    #[cfg(windows)]
    {
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        process.creation_flags(CREATE_SUSPENDED);
    }
    process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
}

/// Puts the command in a job object of its own, which ends every process in it when closed, and
/// lets it run. One that ran before could start a process the job does not have.
#[cfg(windows)]
fn tie(child: &Child) -> std::io::Result<win32job::Job> {
    use process_wrap::tokio::ChildWrapper;
    use std::io::Error;
    use std::os::windows::io::AsRawHandle;
    let job = win32job::Job::create_with_limit_info(
        win32job::ExtendedLimitInfo::new().limit_kill_on_job_close(),
    )
    .map_err(Error::other)?;
    let program = child
        .process_handle()
        .ok_or_else(|| Error::other("the command has already exited"))?;
    // A handle is an address-sized value; the job only passes it to Windows.
    job.assign_process(program.as_raw_handle() as isize)
        .map_err(Error::other)?;
    process_wrap::tokio::resume_process(program)?;
    Ok(job)
}

fn spawn_command(
    command: &str,
    reached: &Target,
    spec: &HopSpec,
    hop: usize,
) -> Result<(CommandStream, HopProcess, CommandStderr), TransportError> {
    let refused = |problem: CommandProblem| TransportError::Connect {
        hop,
        host: spec.host.clone(),
        problem: ConnectProblem::Command(problem),
    };
    let words = command_words(command)
        .and_then(|words| {
            words
                .iter()
                .map(|word| substitute(word, &reached.host, reached.port))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(refused)?;
    let (program, args) = words.split_first().expect("command_words is never empty");
    let mut child = start(program, args).map_err(|e| {
        refused(CommandProblem::NotLaunched {
            program: program.clone(),
            detail: e.to_string(),
        })
    })?;
    #[cfg(windows)]
    let job = match tie(&child) {
        Ok(job) => Some(job),
        Err(e) => {
            let _ = child.start_kill();
            return Err(refused(CommandProblem::NotTied {
                program: program.clone(),
                detail: e.to_string(),
            }));
        }
    };
    let stdout = child.stdout.take().expect("piped stdout");
    let stdin = child.stdin.take().expect("piped stdin");
    // stderr is kept to explain failures (and must be read so the command does not block).
    let stderr_text = Arc::new(Mutex::new(String::new()));
    let reader = child.stderr.take().map(|mut stderr| {
        let sink = stderr_text.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut text = sink.lock().expect("lock poisoned");
                if text.len() < 16 * 1024 {
                    text.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
        })
    });
    Ok((
        tokio::io::join(stdout, stdin),
        HopProcess {
            child,
            #[cfg(windows)]
            job,
        },
        CommandStderr {
            text: stderr_text,
            reader,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The barrier of SSH-71 and SSH-67: a channel a server opens on its own is taken only from
    /// the last hop, and only for what was asked. A jump server that opens an agent channel, or
    /// a server that opens one nobody asked for, gets a refusal.
    #[test]
    fn only_the_last_hop_gets_a_channel_and_only_when_asked() {
        assert!(accepts_server_channel(true, true));
        assert!(!accepts_server_channel(true, false), "not asked");
        assert!(!accepts_server_channel(false, true), "a jump server");
        assert!(!accepts_server_channel(false, false));
    }

    /// ROUTE-3 on Windows: however late the command is put in its job, what it starts is in it too,
    /// and ends with the route. What it starts writes `late` if it is let live.
    #[cfg(windows)]
    #[tokio::test]
    async fn what_a_hop_command_starts_at_once_does_not_escape_its_job() {
        async fn appears(file: &std::path::Path, limit: Duration) -> bool {
            let look = async {
                while !file.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(limit, look).await.is_ok()
        }
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("other.cmd");
        std::fs::write(
            &other,
            "@echo started>\"%~dp0started\"\r\n@ping -n 4 127.0.0.1 >nul\r\n@echo late>\"%~dp0late\"\r\n",
        )
        .unwrap();
        let args = ["/d", "/c", "cmd", "/d", "/c", other.to_str().unwrap()].map(String::from);
        let child = start("cmd", &args).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let job = Some(tie(&child).unwrap());
        let started = appears(&dir.path().join("started"), Duration::from_secs(20)).await;
        assert!(started, "it runs");
        drop(HopProcess { child, job });
        let late = appears(&dir.path().join("late"), Duration::from_secs(6)).await;
        assert!(!late, "one escaped");
    }

    #[test]
    fn a_hop_command_is_split_into_words_without_a_shell() {
        let words = |text: &str| command_words(text).unwrap();
        assert_eq!(
            words(r#"ssh -i "C:\Users\a b\id" -W %h:%p   user@bastion"#),
            [
                "ssh",
                "-i",
                r"C:\Users\a b\id",
                "-W",
                "%h:%p",
                "user@bastion"
            ]
        );
        assert_eq!(words("nc\t%h  %p"), ["nc", "%h", "%p"]);
        // Quotes join and keep what is inside as it is, the other kind of quote included.
        assert_eq!(
            words(r#"sh -c 'exec nc "$1" 22' sh"#),
            ["sh", "-c", r#"exec nc "$1" 22"#, "sh"]
        );
        assert_eq!(words(r#"a"b c"d ''"#), ["ab cd", ""]);
        // Nothing of a shell: these are ordinary characters of words.
        assert_eq!(
            words("a;b | c > d $HOME"),
            ["a;b", "|", "c", ">", "d", "$HOME"]
        );
        assert!(command_words("ssh 'unclosed").is_err());
        assert!(command_words("   ").is_err());
    }

    /// `%h` stays one argument whatever the host holds: nothing in a host name can add an
    /// argument, end one, or reach a shell. A host that begins with `-` is refused.
    #[test]
    fn a_host_is_substituted_into_one_argument_and_never_as_an_option() {
        let sub = |word: &str, host: &str| substitute(word, host, 2222);
        assert_eq!(sub("%h:%p", "bastion").unwrap(), "bastion:2222");
        assert_eq!(
            sub("%h:%p", r"x; rm -rf / & del /q c:\ $(id)").unwrap(),
            r"x; rm -rf / & del /q c:\ $(id):2222"
        );
        assert_eq!(sub("100%% %h %x %", "h").unwrap(), "100% h %x %");
        for host in ["-oProxyCommand=evil", "-e/bin/sh"] {
            let refused = sub("%h", host).unwrap_err().to_string();
            assert!(refused.contains("begins with '-'"), "{refused}");
        }
        // Only where it is substituted: a word without `%h` is left alone.
        assert_eq!(sub("-W", "-evil").unwrap(), "-W");
    }
    use russh::keys::{EcdsaCurve, HashAlg};

    /// Answers the second-connection question as told, and records each question.
    struct Answers {
        yes: bool,
        asked: std::sync::Mutex<Vec<crate::AnotherConnection>>,
    }

    #[async_trait::async_trait]
    impl Interaction for Answers {
        async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
            false
        }

        async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
            None
        }

        async fn confirm_another_connection(&self, request: &crate::AnotherConnection) -> bool {
            self.asked.lock().unwrap().push(request.clone());
            self.yes
        }
    }

    /// The route's wrapper of the person forwards the second-connection question and its
    /// answer, both ways, as it forwards the passphrase methods; while it is asked, the
    /// network clock is stopped like for any other question.
    #[tokio::test]
    async fn the_timed_wrapper_forwards_the_second_connection_question() {
        let request = crate::AnotherConnection {
            host: "target".into(),
            port: 2222,
            user: "spelaion".into(),
            limit: 1,
        };
        for yes in [true, false] {
            let person = Arc::new(Answers {
                yes,
                asked: std::sync::Mutex::new(Vec::new()),
            });
            let asking = Asking::new();
            let timed = Timed {
                inner: person.clone(),
                asking: asking.clone(),
            };
            assert_eq!(timed.confirm_another_connection(&request).await, yes);
            assert_eq!(
                *person.asked.lock().unwrap(),
                std::slice::from_ref(&request)
            );
            assert_eq!(
                *asking.0.borrow(),
                0,
                "the question is closed once answered"
            );
        }
    }

    const P256: Algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };

    fn names(types: &[Algorithm]) -> Vec<String> {
        types.iter().map(ToString::to_string).collect()
    }

    /// Every host key type a host with no hybrid pin is asked for, in order: russh's defaults
    /// without the hybrid ones.
    const CLASSICAL_HOST_KEY_TYPES: [&str; 7] = [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ssh-rsa",
    ];

    fn hybrid_pin() -> Option<hostkeys::HybridPin> {
        Some(hostkeys::HybridPin {
            file: "known_hosts".into(),
            line: 3,
        })
    }

    /// ADR-029's order: a pinned hybrid key is asked for alone, its certificate form too when
    /// an authority is trusted; a known classical host is asked as before; a new host is asked
    /// for the hybrid type first and the classical ones after. `ssh-mldsa87-p384` is never
    /// asked for.
    #[test]
    fn a_pinned_hybrid_key_is_asked_for_alone_and_a_new_hosts_first() {
        let pinned = HostKeyTypes {
            pinned: vec![Algorithm::Ed25519, Algorithm::MlDsa44Ed25519],
            certificates: false,
            hybrid: hybrid_pin(),
        };
        let offered = preferred(&pinned, false);
        assert_eq!(names(&offered.key), ["ssh-mldsa44-ed25519"]);
        assert!(offered.host_key_certificates.is_empty());
        let with_authority = preferred(
            &HostKeyTypes {
                certificates: true,
                ..pinned.clone()
            },
            true,
        );
        assert_eq!(names(&with_authority.key), ["ssh-mldsa44-ed25519"]);
        assert_eq!(
            with_authority
                .host_key_certificates
                .iter()
                .map(|algorithm| algorithm.to_certificate_type())
                .collect::<Vec<_>>(),
            ["ssh-mldsa44-ed25519-cert"]
        );

        // A known classical host: exactly as before, its pinned type first.
        let classical = HostKeyTypes {
            pinned: vec![P256],
            certificates: false,
            hybrid: None,
        };
        let order = preferred(&classical, false).key;
        assert_eq!(order[0], P256);
        assert_eq!(order.len(), CLASSICAL_HOST_KEY_TYPES.len());
        assert!(!order.iter().any(hostkeys::is_hybrid));

        // A new host: the hybrid type first, then the classical ones in their order. With an
        // authority trusted for it, its certificates in that order too, which russh asks for
        // ahead of every plain key: a server with a classical certificate still shows it before
        // a plain hybrid key it gained since.
        let new = HostKeyTypes::default();
        let hybrid_first: Vec<&str> = std::iter::once("ssh-mldsa44-ed25519")
            .chain(CLASSICAL_HOST_KEY_TYPES)
            .collect();
        let offered = preferred(&new, false);
        assert_eq!(names(&offered.key), hybrid_first);
        assert!(offered.host_key_certificates.is_empty());
        let with_authority = preferred(
            &HostKeyTypes {
                certificates: true,
                ..Default::default()
            },
            false,
        );
        assert_eq!(names(&with_authority.key), hybrid_first);
        assert_eq!(names(&with_authority.host_key_certificates), hybrid_first);

        // russh knows ssh-mldsa87-p384; no hop ever asks for it.
        assert!(
            Preferred::DEFAULT
                .key
                .iter()
                .any(|algorithm| algorithm.as_str() == "ssh-mldsa87-p384")
        );
        for types in [&pinned, &classical, &new] {
            assert!(!names(&host_key_order(types)).contains(&"ssh-mldsa87-p384".to_owned()));
        }
    }

    /// No host key type in common is told apart from the other handshake failures, through a
    /// hop's command too: it is what a server without the pinned hybrid key gives.
    #[test]
    fn no_host_key_type_in_common_is_told_apart() {
        let nothing = |kind| russh::Error::NoCommonAlgo {
            kind,
            ours: vec!["ssh-mldsa44-ed25519".into()],
            theirs: vec!["ssh-ed25519".into()],
        };
        let key = handshake_failed(&nothing(russh::AlgorithmKind::Key), Switch::Off);
        assert!(key.no_host_key_type_in_common());
        let through_a_command = ConnectProblem::CommandSaid {
            problem: Box::new(key),
            said: "bye".into(),
        };
        assert!(through_a_command.no_host_key_type_in_common());
        let kex = handshake_failed(&nothing(russh::AlgorithmKind::Kex), Switch::Off);
        assert!(!kex.no_host_key_type_in_common());
        assert!(
            !handshake_failed(&russh::Error::Disconnect, Switch::Off).no_host_key_type_in_common()
        );
    }

    #[test]
    fn pinned_key_types_come_first_in_the_default_order() {
        let defaults = &Preferred::DEFAULT.key;
        // Nothing pinned (an unknown host): the defaults, as they are.
        assert_eq!(preferred_key_types(&[], defaults), defaults.to_vec());
        // Only ECDSA pinned: asked first; nothing is left out.
        let ecdsa = preferred_key_types(&[P256], defaults);
        assert_eq!(ecdsa[0], P256);
        assert_eq!(ecdsa.len(), defaults.len());
        // `ssh-rsa` in known_hosts: the same key with SHA-2 signatures first.
        let rsa = preferred_key_types(&[Algorithm::Rsa { hash: None }], defaults);
        assert_eq!(
            names(&rsa[..3]),
            ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
        );
        assert_eq!(rsa[3], Algorithm::Ed25519);
        // Several pinned: the defaults' order among them, whatever the file's order.
        let both = preferred_key_types(&[Algorithm::Rsa { hash: None }, P256], defaults);
        assert_eq!(both[0], P256);
        assert_eq!(
            both[1],
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }
        );
        let with_ed = preferred_key_types(&[P256, Algorithm::Ed25519], defaults);
        assert_eq!(&with_ed[..2], &[Algorithm::Ed25519, P256]);
        // A pinned type russh does not offer is not added.
        let dsa = preferred_key_types(&[Algorithm::Dsa], defaults);
        assert_eq!(dsa, defaults.to_vec());
    }

    /// OpenSSH 10.0's client defaults (`ssh -G host`), the reference SpelaionDB's ADR-097 compares with.
    const OPENSSH_KEX: &[&str] = &[
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
    ];
    const OPENSSH_CIPHERS: &[&str] = &[
        "chacha20-poly1305@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
    ];
    const OPENSSH_MACS: &[&str] = &[
        "umac-64-etm@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha1-etm@openssh.com",
        "umac-64@openssh.com",
        "umac-128@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-512",
        "hmac-sha1",
    ];

    fn strings<T: AsRef<str>>(names: &[T]) -> Vec<&str> {
        names.iter().map(AsRef::as_ref).collect()
    }

    /// Ours keeps every russh default, adds only what OpenSSH's client offers, and russh
    /// implements every name.
    fn widens_only_with_openssh<T: AsRef<str>>(ours: &[T], russh: &[T], openssh: &[&str]) {
        for name in strings(russh) {
            assert!(
                strings(ours).contains(&name),
                "{name}: a russh default left out"
            );
        }
        for name in strings(ours) {
            assert!(
                strings(russh).contains(&name) || openssh.contains(&name),
                "{name}: neither a russh default nor an OpenSSH client default"
            );
        }
        let mut seen = strings(ours);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), ours.len(), "a name is offered twice");
    }

    #[test]
    fn a_hop_offers_what_openssh_offers_and_nothing_older() {
        let offered = preferred(&HostKeyTypes::default(), false);
        let defaults = Preferred::DEFAULT;
        // The NIST hybrids are neither russh's defaults nor OpenSSH's: every post-quantum
        // exchange is offered all the same (AUTH-10).
        let openssh_and_post_quantum: Vec<&str> = OPENSSH_KEX
            .iter()
            .chain(POST_QUANTUM_KEX)
            .copied()
            .collect();
        widens_only_with_openssh(&offered.kex, &defaults.kex, &openssh_and_post_quantum);
        widens_only_with_openssh(&offered.cipher, &defaults.cipher, OPENSSH_CIPHERS);
        widens_only_with_openssh(&offered.mac, &defaults.mac, OPENSSH_MACS);
        // The extension announcements are names russh sends, not exchanges it runs.
        let extension =
            |name: &str| name.starts_with("ext-info-") || name.starts_with("kex-strict-");
        for name in strings(&offered.kex) {
            assert!(
                extension(name) || kex::Name::try_from(name).is_ok(),
                "{name}: not in russh"
            );
        }
        for name in strings(&offered.cipher) {
            assert!(cipher::Name::try_from(name).is_ok(), "{name}: not in russh");
        }
        for name in strings(&offered.mac) {
            assert!(mac::Name::try_from(name).is_ok(), "{name}: not in russh");
        }
        // The gaps russh's defaults left, closed.
        for name in [
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
        ] {
            assert!(strings(&offered.kex).contains(&name), "{name}");
        }
        assert!(strings(&offered.cipher).contains(&"aes128-gcm@openssh.com"));
        // The strict key exchange (Terrapin) and extension negotiation stay announced.
        assert!(strings(&offered.kex).contains(&"kex-strict-c-v00@openssh.com"));
        assert!(strings(&offered.kex).contains(&"ext-info-c"));
        // SHA-1 MACs last, after every SHA-2 one.
        assert_eq!(
            strings(&offered.mac),
            [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha1",
            ]
        );
        // Never by default: what OpenSSH's client no longer offers.
        let all: Vec<&str> = strings(&offered.kex)
            .into_iter()
            .chain(strings(&offered.cipher))
            .chain(strings(&offered.mac))
            .collect();
        for name in all {
            for old in [
                "md5",
                "group1-sha1",
                "group14-sha1",
                "exchange-sha1",
                "3des",
                "arcfour",
            ] {
                assert!(!name.contains(old), "{name} is offered");
            }
            assert!(!name.ends_with("-cbc"), "{name} is offered");
            assert!(!matches!(name, "none" | "clear"), "{name} is offered");
        }
        // Host key types of a new host: the hybrid one, then russh's classical ones (ADR-029);
        // compression russh's.
        assert_eq!(offered.key[0], Algorithm::MlDsa44Ed25519);
        assert_eq!(names(&offered.key[1..]), CLASSICAL_HOST_KEY_TYPES);
        assert!(offered.host_key_certificates.is_empty());
        assert_eq!(
            strings(&offered.compression),
            strings(&defaults.compression)
        );
    }

    /// With the server's switch on (ADR-019), the legacy key exchanges and ciphers come after
    /// every modern one, and everything else is as without it: a server that offers anything
    /// modern is never given a legacy one. Each name exists in russh as built here.
    #[test]
    fn only_the_hybrid_key_exchanges_are_post_quantum() {
        // Every post-quantum one is offered, first, and every other one offered is not.
        assert_eq!(
            strings(&KEX_ORDER[..POST_QUANTUM_KEX.len()]),
            POST_QUANTUM_KEX
        );
        for (at, name) in KEX_ORDER.iter().enumerate() {
            assert_eq!(
                is_post_quantum(name.as_ref()),
                at < POST_QUANTUM_KEX.len(),
                "{}",
                name.as_ref()
            );
        }
        for name in LEGACY_KEX {
            assert!(!is_post_quantum(name.as_ref()), "{}", name.as_ref());
        }
        for name in ["curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-c", ""] {
            assert!(!is_post_quantum(name), "{name}");
        }
        // The connection log says it of each hop.
        let said = |kex: &str| {
            crate::log::LogEvent::Negotiated {
                hop: 0,
                server: "SSH-2.0-OpenSSH_10.0".into(),
                algorithms: Algorithms {
                    kex: kex.into(),
                    host_key: "ssh-ed25519".into(),
                    cipher: "chacha20-poly1305@openssh.com".into(),
                    server_cipher: "chacha20-poly1305@openssh.com".into(),
                    mac: None,
                    server_mac: None,
                },
            }
            .to_string()
        };
        for name in POST_QUANTUM_KEX {
            assert!(
                said(name).ends_with("(post-quantum key exchange)"),
                "{}",
                said(name)
            );
        }
        assert!(
            said("curve25519-sha256").ends_with("(key exchange not post-quantum)"),
            "{}",
            said("curve25519-sha256")
        );
    }

    /// Every name a hop offers, exactly and in order (what the pull request that changes it
    /// lists): the post-quantum key exchanges first, then the classical ones as they were.
    /// A russh update or a feature left out that drops or moves one fails here.
    #[test]
    fn a_hop_offers_exactly_these_names() {
        let offered = preferred(&HostKeyTypes::default(), false);
        assert_eq!(
            strings(&offered.kex),
            [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com",
                "mlkem768nistp256-sha256",
                "mlkem1024nistp384-sha384",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp521",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group17-sha512",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group15-sha512",
                "diffie-hellman-group14-sha256",
                "ext-info-c",
                "ext-info-s",
                "kex-strict-c-v00@openssh.com",
                "kex-strict-s-v00@openssh.com",
            ]
        );
        assert_eq!(
            offered
                .key
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "ssh-mldsa44-ed25519",
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
            ]
        );
        assert_eq!(
            strings(&offered.cipher),
            [
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ]
        );
        assert_eq!(
            strings(&offered.mac),
            [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha1",
            ]
        );
        assert_eq!(
            strings(&offered.compression),
            ["none", "zlib", "zlib@openssh.com"]
        );
        // The server with its switch on (ADR-019): the same, and the legacy ones after the
        // modern ones.
        let switched = preferred(&HostKeyTypes::default(), true);
        assert_eq!(
            strings(&switched.kex)[16..19],
            [
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
                "diffie-hellman-group1-sha1",
            ]
        );
        assert_eq!(
            strings(&switched.cipher)[6..],
            ["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"]
        );
    }

    #[test]
    fn the_switch_adds_the_legacy_algorithms_after_the_modern_ones() {
        let off = preferred(&HostKeyTypes::default(), false);
        let on = preferred(&HostKeyTypes::default(), true);
        let modern_kex: Vec<&str> = strings(&off.kex)
            .into_iter()
            .filter(|name| !name.starts_with("ext-info-") && !name.starts_with("kex-strict-"))
            .collect();
        let on_kex = strings(&on.kex);
        assert_eq!(
            &on_kex[..modern_kex.len() + 3],
            [
                modern_kex.as_slice(),
                &[
                    "diffie-hellman-group14-sha1",
                    "diffie-hellman-group-exchange-sha1",
                    "diffie-hellman-group1-sha1"
                ]
            ]
            .concat()
        );
        // The announcements are still there, after them.
        assert!(on_kex.contains(&"kex-strict-c-v00@openssh.com"));
        assert!(on_kex.contains(&"ext-info-c"));
        assert_eq!(
            strings(&on.cipher),
            [
                strings(&off.cipher).as_slice(),
                &["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"]
            ]
            .concat()
        );
        for name in strings(&on.kex).into_iter().filter(|n| is_legacy(n)) {
            assert!(kex::Name::try_from(name).is_ok(), "{name}: not in russh");
        }
        for name in strings(&on.cipher).into_iter().filter(|n| is_legacy(n)) {
            assert!(cipher::Name::try_from(name).is_ok(), "{name}: not in russh");
        }
        assert_eq!(strings(&on.mac), strings(&off.mac));
        assert_eq!(on.key, off.key);
    }

    fn no_common(kind: russh::AlgorithmKind, ours: &[&str], theirs: &[&str]) -> russh::Error {
        russh::Error::NoCommonAlgo {
            kind,
            ours: ours.iter().map(ToString::to_string).collect(),
            theirs: theirs.iter().map(ToString::to_string).collect(),
        }
    }

    /// Nothing in common: the message names what the server offered and what this app did,
    /// and says the switch would help only where it would (the server, its switch off, an
    /// algorithm the switch adds on offer).
    #[test]
    fn nothing_in_common_names_both_sides_and_when_the_switch_helps() {
        let legacy_only = no_common(
            russh::AlgorithmKind::Kex,
            &["curve25519-sha256", "ext-info-c"],
            &[
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "ext-info-s",
            ],
        );
        let off = handshake_failed(&legacy_only, Switch::Off).to_string();
        assert!(
            off.starts_with(
                "no key exchange in common: the server offers diffie-hellman-group1-sha1, \
                 diffie-hellman-group14-sha1; this app offers curve25519-sha256"
            ),
            "{off}"
        );
        assert!(
            off.contains("`legacy_algorithms = true` in the server's file"),
            "{off}"
        );
        let hop = handshake_failed(&legacy_only, Switch::NotForAHop).to_string();
        assert!(
            hop.contains("jump server") && !hop.contains("= true"),
            "{hop}"
        );
        let on = handshake_failed(&legacy_only, Switch::On).to_string();
        assert!(!on.contains("legacy_algorithms"), "{on}");
        // A server whose offer the switch would not fix: no hint.
        let md5 = no_common(
            russh::AlgorithmKind::Mac,
            &["hmac-sha2-256", "hmac-sha1"],
            &["hmac-md5"],
        );
        let message = handshake_failed(&md5, Switch::Off).to_string();
        assert_eq!(
            message,
            "no MAC in common: the server offers hmac-md5; this app offers hmac-sha2-256, hmac-sha1"
        );
        // Any other error is russh's own words.
        assert_eq!(
            handshake_failed(&russh::Error::Disconnect, Switch::Off).to_string(),
            russh::Error::Disconnect.to_string()
        );
    }

    #[test]
    fn only_what_the_switch_adds_is_legacy() {
        let algorithms = Algorithms {
            kex: "diffie-hellman-group14-sha1".into(),
            host_key: "ssh-ed25519".into(),
            cipher: "aes128-cbc".into(),
            server_cipher: "aes128-cbc".into(),
            mac: Some("hmac-sha1".into()),
            server_mac: Some("hmac-sha1".into()),
        };
        assert_eq!(
            algorithms.legacy(),
            ["diffie-hellman-group14-sha1", "aes128-cbc"]
        );
        let modern = Algorithms {
            kex: "curve25519-sha256".into(),
            host_key: "ssh-ed25519".into(),
            cipher: "chacha20-poly1305@openssh.com".into(),
            server_cipher: "chacha20-poly1305@openssh.com".into(),
            mac: None,
            server_mac: None,
        };
        assert!(modern.legacy().is_empty());
        // Each direction's cipher is agreed on its own: a legacy one in either is named.
        let from_the_server = Algorithms {
            server_cipher: "3des-cbc".into(),
            ..modern.clone()
        };
        assert_eq!(from_the_server.legacy(), ["3des-cbc"]);
        let to_the_server = Algorithms {
            cipher: "aes256-cbc".into(),
            ..modern
        };
        assert_eq!(to_the_server.legacy(), ["aes256-cbc"]);
    }

    /// Each cipher russh has, by its whole name: one it gains is in neither list, and fails
    /// here until it is put in one.
    #[test]
    fn a_mac_is_told_only_with_a_cipher_that_needs_one() {
        let authenticated = [
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
        ];
        let with_a_mac = [
            "aes256-ctr",
            "aes192-ctr",
            "aes128-ctr",
            "aes256-cbc",
            "aes192-cbc",
            "aes128-cbc",
            "3des-cbc",
        ];
        // No encryption at all: russh knows them, and a hop never offers them.
        let never_offered = ["clear", "none"];
        let offered = preferred(&HostKeyTypes::default(), true).cipher;
        for cipher in cipher::ALL_CIPHERS {
            let name = cipher.as_ref();
            if never_offered.contains(&name) {
                assert!(!offered.contains(cipher), "{name}");
                continue;
            }
            assert_ne!(
                authenticated.contains(&name),
                with_a_mac.contains(&name),
                "{name} must be classified"
            );
            let told = with_a_mac.contains(&name).then_some("hmac-sha2-256");
            assert_eq!(
                mac_used(cipher, &mac::HMAC_SHA256).as_deref(),
                told,
                "{name}"
            );
        }
    }

    /// The connection log says the MAC once when both directions agreed the same, each one's
    /// when they did not, and nothing of a direction that uses none.
    #[test]
    fn the_connection_log_tells_the_mac_of_each_direction() {
        let said = |mac: Option<&str>, server_mac: Option<&str>| {
            let line = crate::log::LogEvent::Negotiated {
                hop: 0,
                server: "SSH-2.0-OpenSSH_10.0".into(),
                algorithms: Algorithms {
                    kex: "curve25519-sha256".into(),
                    host_key: "ssh-ed25519".into(),
                    cipher: "aes256-ctr".into(),
                    server_cipher: "aes256-ctr".into(),
                    mac: mac.map(Into::into),
                    server_mac: server_mac.map(Into::into),
                },
            }
            .to_string();
            let (_, after) = line.split_once("cipher aes256-ctr").expect("the cipher");
            let (macs, _) = after.split_once(" (key exchange").expect("the exchange");
            macs.to_string()
        };
        let (sha256, sha512) = (Some("hmac-sha2-256"), Some("hmac-sha2-512"));
        assert_eq!(said(None, None), "");
        assert_eq!(said(sha256, sha256), ", MAC hmac-sha2-256");
        assert_eq!(
            said(sha256, sha512),
            ", MAC hmac-sha2-256 (from the server hmac-sha2-512)"
        );
        assert_eq!(
            said(None, sha512),
            ", MAC hmac-sha2-512 (only from the server)"
        );
        assert_eq!(
            said(sha256, None),
            ", MAC hmac-sha2-256 (only to the server)"
        );
    }

    #[test]
    fn a_connection_moves_only_forward_and_the_first_reason_wins() {
        let mut state = ConnectionState::Up;
        assert!(state.lose("hop 1 (a): gone".into()));
        assert!(!state.lose("hop 2 (b): gone too".into()));
        assert!(!state.close(), "closing keeps why it went down");
        assert_eq!(
            state,
            ConnectionState::Down {
                reason: "hop 1 (a): gone".into()
            }
        );

        // Closed: a later loss does not change it.
        let mut state = ConnectionState::Up;
        assert!(state.close());
        assert!(!state.lose("hop 1 (a): gone".into()));
        assert!(!state.close());
        assert_eq!(state, ConnectionState::Closed);
    }

    /// A route lost while it opened is not returned: it is down, never up again.
    #[test]
    fn a_route_lost_while_it_opened_is_not_opened() {
        let lifecycle = Lifecycle::new();
        assert!(lifecycle.opened(), "nothing lost: up");
        lifecycle.lose(Loss {
            hop: 0,
            host: "a".into(),
            problem: HopProblem::Said {
                detail: "gone".into(),
            },
        });
        assert!(!lifecycle.opened());
        lifecycle.close();
        assert!(!lifecycle.opened(), "closing does not bring it back");
        assert!(matches!(
            &*lifecycle.state.borrow(),
            ConnectionState::Down { reason } if reason == "hop 1 (a): gone"
        ));
    }

    #[tokio::test]
    async fn an_opening_gives_way_only_to_a_loss_before_its_hop() {
        let hop = |hop| Loss {
            hop,
            host: "bastion".into(),
            problem: HopProblem::Said {
                detail: "early eof".into(),
            },
        };
        // Its own hop lost: its own, more detailed error stands.
        let lifecycle = Lifecycle::new();
        lifecycle.lose(hop(1));
        let own: Result<(), TransportError> = lifecycle
            .unless_lost(1, async { Err(TransportError::Cancelled) })
            .await;
        assert!(matches!(own, Err(TransportError::Cancelled)), "{own:?}");

        // An earlier hop lost: that hop's reason, at once, whatever this one waits for.
        let lifecycle = Lifecycle::new();
        let waiting =
            lifecycle.unless_lost(1, std::future::pending::<Result<(), TransportError>>());
        lifecycle.lose(hop(0));
        let lost = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the loss ends the wait");
        assert!(
            matches!(&lost, Err(e @ TransportError::Hop { hop: 0, .. }) if e.to_string() == "hop 1 (bastion): early eof"),
            "{lost:?}"
        );
        assert_eq!(
            *lifecycle.state.borrow(),
            ConnectionState::Down {
                reason: "hop 1 (bastion): early eof".into()
            }
        );

        // An error the loss caused gives way to it, except a changed host key.
        let lifecycle = Lifecycle::new();
        lifecycle.lose(hop(0));
        let caused: Result<(), TransportError> = lifecycle
            .unless_lost(1, async {
                Err(TransportError::Connect {
                    hop: 1,
                    host: "bastion2".into(),
                    problem: ConnectProblem::Said {
                        detail: "early eof".into(),
                    },
                })
            })
            .await;
        assert!(
            matches!(&caused, Err(TransportError::Hop { hop: 0, .. })),
            "{caused:?}"
        );
        let changed: Result<(), TransportError> = lifecycle
            .unless_lost(1, async {
                Err(TransportError::HostKeyChanged {
                    hop: 1,
                    host: "bastion".into(),
                    file: "known_hosts".into(),
                    line: 1,
                })
            })
            .await;
        assert!(
            matches!(changed, Err(TransportError::HostKeyChanged { .. })),
            "{changed:?}"
        );
    }

    /// Work that takes `before` of network time, then asks the person for `answer`, then
    /// takes `after` more.
    ///
    /// The tests of `within_network_time` run on tokio's paused clock (`start_paused`): time
    /// moves only when every task waits, straight to the next timer, so what they measure is
    /// the exact sum of the sleeps, never the wall clock's granularity or a slow machine.
    async fn work(asking: &Asking, before: Duration, answer: Duration, after: Duration) {
        tokio::time::sleep(before).await;
        {
            let _open = asking.open();
            tokio::time::sleep(answer).await;
        }
        tokio::time::sleep(after).await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_a_person_takes_to_answer_is_not_counted() {
        let asking = Asking::new();
        let limit = Duration::from_millis(300);
        let ms = Duration::from_millis;
        // 150 ms of network time in all, around an answer that takes much longer than the limit.
        let done =
            within_network_time(limit, &asking, work(&asking, ms(100), ms(800), ms(50))).await;
        assert!(done.is_some());
        assert_eq!(*asking.0.borrow(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn network_time_still_runs_out_around_an_answer() {
        let asking = Asking::new();
        let limit = Duration::from_millis(300);
        let ms = Duration::from_millis;
        // 200 ms before the question and 200 ms after it: more than the limit in all.
        let started = tokio::time::Instant::now();
        let done =
            within_network_time(limit, &asking, work(&asking, ms(200), ms(500), ms(200))).await;
        assert!(done.is_none());
        // It ran out after the answer: the question's time was not counted, the rest was. The
        // 100 ms left at the question run out 100 ms after the answer, at 800 ms; counting the
        // question would have ended it at 300 ms, and not counting what follows would have let
        // the work finish at 900 ms.
        let elapsed = started.elapsed();
        assert!(elapsed >= ms(800), "{elapsed:?}");
        assert!(elapsed < ms(900), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn work_that_never_ends_times_out_when_nobody_is_asked() {
        let asking = Asking::new();
        let started = tokio::time::Instant::now();
        let done = within_network_time(
            Duration::from_millis(200),
            &asking,
            std::future::pending::<()>(),
        )
        .await;
        assert!(done.is_none());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(1000), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_question_does_not_stop_the_clock_for_good() {
        let asking = Asking::new();
        // A handshake given up while asking drops its question with it.
        let open = asking.open();
        drop(open);
        assert_eq!(*asking.0.borrow(), 0);
        let done = within_network_time(
            Duration::from_millis(200),
            &asking,
            std::future::pending::<()>(),
        )
        .await;
        assert!(done.is_none());
    }
}

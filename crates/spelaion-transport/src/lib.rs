//! A chain of hops to a target (proxies, per-hop authentication, `known_hosts`) that yields an
//! authenticated SSH connection to the target, or a byte stream to it for Telnet; independent
//! of any product. An `ADR-n` or `SSH-n` in this crate with no product's name is SpelaionSSH's,
//! where the code came from (docs/transport.md).
//!
//! # What is here today
//!
//! The crate's contract: the types a caller builds and receives, and the [`Interaction`] a
//! caller implements. And the code SpelaionDB's `crates/spelaion-ssh` connects with: a
//! [`Route`] opens a [`RouteSpec`] (its chain of hops with their authentication and host keys,
//! or its proxy alone) and gives byte streams to targets behind it.
//!
//! On it, the connection the core uses ([`connect`] and [`Connection`], `docs/contracts.md`):
//! a route opened to its last hop, on which [`SessionChannel`]s (a shell, a command, SFTP) and
//! `direct-tcpip` channels are opened. And [`open_stream`]: a byte stream to a target over a
//! route, for Telnet.
//!
//! These types are SpelaionDB's (`spelaion-dev/spelaiondb`, `crates/spelaion-ssh/src/lib.rs`
//! at commit `ae18589`, and `Secret` from `crates/spelaion-driver-api/src/secret.rs`), both
//! Apache-2.0, with these changes: `TunnelSpec`, `TunnelOptions` and `TunnelStage` are
//! [`RouteSpec`], [`ConnectOptions`] and [`RouteStage`]; `SshError` is [`TransportError`];
//! everything about AWS SSM and about the local-port tunnel is left out; and
//! [`ConnectionState`] and port knocking ([`RouteSpec::knock`], [`knock`]) are new. The code under them came later, from commit `8b0c3d4`: the
//! crate's `README.md` says what came, what was left out and what was changed.
//!
//! # Rules this crate guarantees
//!
//! - Only `direct-tcpip` is asked of a hop that is not the last one, never a shell.
//! - A changed host key is a blocking error ([`TransportError::HostKeyChanged`]), and so is a
//!   revoked one ([`TransportError::HostKeyRevoked`]) and a pinned post-quantum hybrid key the
//!   server does not present ([`TransportError::HybridHostKeyMissing`], ADR-029).
//! - A [`SessionChannel`] is closed on the server, explicitly or when it is dropped. A server
//!   that refuses one more is [`TransportError::SessionRefused`], and the connection stays up.
//! - A [`ConnectionState`] only moves forward. Nothing is ever reopened or re-run on its own.
//! - A [`Secret`] is never printed, and no message of [`TransportError`] holds one.

mod agents;
mod auth;
mod connection;
mod forwards;
mod gained_host_key;
mod hostkeys;
mod keygen;
mod knock;
mod known_hosts_page;
mod log;
mod ppk;
mod problems;
mod program_end;
mod proxy;
mod rfc4716;
mod route;
mod stream;
mod x11;

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;

pub use agents::{
    AgentError, AgentKey, AgentKind, AgentState, KeyFile, add_key_file, agent_state,
    default_key_files, key_file,
};
pub use connection::{
    ChannelEvent, Connection, RemoteForward, Sent, SessionChannel, Signal, connect, connect_at,
    connect_logged,
};
pub use gained_host_key::{HostKeyPlace, ProvenHostKey};
pub use hostkeys::{KnownHosts, TeamFile};
pub use keygen::{
    KdfSetting, KeyCurve, KeyDescription, KeyFileError, KeyFileFormat, KeyFormats, KeyKind,
    KeyType, LoadedKey, MadeKey, NewKey, OpensshKdf, PpkKdf, PublicFormat, RSA_SIZES,
    canonical_public_line, change_comment, change_passphrase, default_comment, generate,
    is_hybrid_key, load_key, public_line, save_as_openssh, save_as_ppk, save_public_key,
};
pub use knock::{Knock, KnockProtocol, KnockSequence, knock};
pub use known_hosts_page::{
    AuthorityKeyProblem, HostPatterns, HostsFile, HostsProblem, KnownHostLine, KnownHostsError,
    KnownHostsListing, LineKind,
};
pub use log::{AuthOutcome, ChannelKind, HostKeyVerdict, LogEvent, Via};
pub use problems::{
    AlgorithmKind, CertificateProblem, ChannelRequest, ChannelStep, CommandProblem, ConnectProblem,
    HopProblem, HostLineProblem, KeyProblem, LegacySwitch, NoCommonAlgorithm, RouteProblem,
};
pub use program_end::ProgramEnd;
pub use route::{ByteStream, Route};
pub use spelaion_secret::Secret;
pub use stream::{open_stream, open_stream_logged};
pub use x11::X11Display;

/// A route: an optional proxy, then hops in order. Each hop is reached through the one
/// before it; the first, through the proxy when there is one.
///
/// For an SSH session the last hop is the server itself, and the caller gets the connection
/// to it. For a byte stream (Telnet) the hops are only the jump servers, and the stream's
/// target is given apart; with no hops the proxy alone reaches the target, or nothing does
/// and the stream is a plain TCP connection.
#[derive(Debug, Clone, Default)]
pub struct RouteSpec {
    pub proxy: Option<ProxySpec>,
    pub hops: Vec<HopSpec>,
    pub options: ConnectOptions,
    /// Ports to knock at the first hop's address before connecting to it (ROUTE-7). A route
    /// that starts with a proxy, or whose first hop is an external command, does not reach
    /// that address itself, and is refused with one. New here: SpelaionDB has no such field.
    pub knock: Option<KnockSequence>,
    /// The server's `legacy_algorithms` switch (ADR-019): the last hop is also offered the
    /// legacy key exchanges and ciphers (SHA-1 Diffie-Hellman, CBC, 3DES), after every modern
    /// one, so they are used only when the server offers nothing better. Never a jump server's:
    /// the hops before the last are offered the modern lists alone. The caller sets it only
    /// for a route whose last hop is the server itself (an SSH session, not a byte stream's
    /// jump). New here: SpelaionDB has no such field.
    pub legacy_algorithms: bool,
}

/// What a connection's server and this app agreed on in the key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithms {
    pub kex: String,
    pub host_key: String,
    /// The cipher of what this app sends.
    pub cipher: String,
    /// The cipher of what the server sends: each direction is agreed on its own, and a server
    /// that lists other ciphers for it can end on another one. Usually the same as `cipher`.
    pub server_cipher: String,
    /// The MAC agreed for what this app sends, `None` when the two lists shared none. **A cipher
    /// that authenticates itself (AES-GCM, ChaCha20-Poly1305) uses no MAC**, whatever name is
    /// here: russh tells what the lists shared all the same.
    pub mac: Option<String>,
    /// The MAC agreed for what the server sends, on its own as `server_cipher` is, and with the
    /// same care: that cipher may use none.
    pub server_mac: Option<String>,
}

impl Algorithms {
    /// Whether the key exchange is post-quantum (AUTH-10). Only the key exchange: the host's
    /// key and the person's are [`HopKeys`], so this never means the connection is safe
    /// against a quantum computer.
    pub fn post_quantum_key_exchange(&self) -> bool {
        route::is_post_quantum(&self.kex)
    }

    /// The ones that only the `legacy_algorithms` switch offers (ADR-019), to name them to the
    /// person: a session using one says so, in either direction. Empty for a modern
    /// connection.
    pub fn legacy(&self) -> Vec<String> {
        let mut legacy: Vec<String> = Vec::new();
        for name in [&self.kex, &self.cipher, &self.server_cipher] {
            if route::is_legacy(name) && !legacy.contains(name) {
                legacy.push(name.clone());
            }
        }
        legacy
    }
}

/// What a hop's server proved itself with and how the person logged in there, each
/// post-quantum or not (AUTH-10, ADR-029). Its key exchange is [`Algorithms`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopKeys {
    pub host_key: HostKeyProof,
    pub login: Login,
}

/// The host key a hop's server proved itself with, once it was accepted (ADR-029, point 1).
/// Post-quantum only when it is a hybrid key, a certificate's only when its authority's key is
/// one too, and never while a classical authority is trusted for the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyProof {
    /// A key pinned for the host, or accepted on first use. Post-quantum when it is a hybrid
    /// key (`ssh-mldsa44-ed25519`).
    Key {
        /// Its type (`ssh-ed25519`).
        algorithm: String,
        post_quantum: bool,
    },
    /// A host certificate that an authority trusted for the host signed. Post-quantum only when
    /// the key it certifies and the authority's key are both hybrid keys.
    Certificate {
        /// The type of the key it certifies.
        algorithm: String,
        /// The type of the authority's key.
        authority: String,
        post_quantum: bool,
    },
    /// What would be post-quantum (a hybrid key, or a hybrid certificate from a hybrid
    /// authority), but a file read for the host trusts an authority with a classical key for
    /// it: that authority's classical signature could vouch for any key, so it is not.
    ClassicalAuthorityTrusted {
        /// The type of the key the server proved it holds.
        algorithm: String,
    },
}

impl HostKeyProof {
    pub fn post_quantum(&self) -> bool {
        match self {
            Self::Key { post_quantum, .. } | Self::Certificate { post_quantum, .. } => {
                *post_quantum
            }
            Self::ClassicalAuthorityTrusted { .. } => false,
        }
    }
}

/// How the person logged in at a hop (ADR-029, point 3). A login the server accepted in
/// several steps (a key, then a password) is said by its weakest key: see [`Login::of_steps`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    /// A key, from a file or an agent. Post-quantum when it is a hybrid key.
    Key {
        algorithm: String,
        post_quantum: bool,
    },
    /// A user certificate. Post-quantum only when the key it certifies and its authority's key
    /// are both hybrid keys.
    Certificate {
        /// The type of the key it certifies.
        algorithm: String,
        /// The type of the authority's key.
        authority: String,
        post_quantum: bool,
    },
    /// A password: no key of the person's, so it counts neither for nor against.
    Password,
    /// Keyboard-interactive (a password, a one-time code): no key of the person's either.
    KeyboardInteractive,
}

impl Login {
    /// Whether the person's key is post-quantum; `None` for a login with no key of theirs.
    pub fn post_quantum(&self) -> Option<bool> {
        match self {
            Self::Key { post_quantum, .. } | Self::Certificate { post_quantum, .. } => {
                Some(*post_quantum)
            }
            Self::Password | Self::KeyboardInteractive => None,
        }
    }

    /// A login of several steps the server accepted in turn, said as one: the first key that
    /// is not post-quantum, else the last key, else the last step (a password or
    /// keyboard-interactive). A key that could be forged is what matters, whatever else was
    /// asked with it. `None` when there was no step.
    pub fn of_steps(steps: Vec<Login>) -> Option<Login> {
        let weak = steps
            .iter()
            .position(|step| step.post_quantum() == Some(false));
        let keyed = steps.iter().rposition(|step| step.post_quantum().is_some());
        let chosen = weak.or(keyed).or(steps.len().checked_sub(1))?;
        steps.into_iter().nth(chosen)
    }
}

/// A SOCKS5, SOCKS4 or HTTP proxy.
#[derive(Debug, Clone)]
pub struct ProxySpec {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    /// Asked through [`Interaction`] when there is a user and no password, except for SOCKS4,
    /// which has none.
    pub password: Option<Secret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    /// SOCKS5; the proxy resolves the target's name.
    Socks5,
    /// SOCKS4, and SOCKS4a for a name, which the proxy resolves (ROUTE-8). A user id and no
    /// password: a route that gives a SOCKS4 proxy a password is refused. It cannot reach an
    /// IPv6 address.
    Socks4,
    /// HTTP `CONNECT`.
    Http,
}

/// How every connection of a route behaves on the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectOptions {
    /// Sends an SSH keep-alive when the server has sent nothing for this long (OpenSSH's
    /// `ServerAliveInterval`), so a NAT or firewall does not drop an idle session. `None`
    /// sends none.
    pub keepalive_interval: Option<Duration>,
    /// Unanswered keep-alives before the connection is closed as down
    /// (`ServerAliveCountMax`). 0 never gives up.
    pub keepalive_count: u32,
    /// How long each hop may take to answer and finish the SSH handshake. Authentication is
    /// not counted: it may be waiting for the person (a passphrase, a 2FA code). Once connected,
    /// how long the server may take to answer the opening of a session channel, what is asked on
    /// one (a terminal, a shell, SFTP; a command's start has its caller's limit) or a remote
    /// forward, and the target of [`open_stream`] to be reached.
    pub connect_timeout: Duration,
}

impl ConnectOptions {
    pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
    pub const DEFAULT_KEEPALIVE_COUNT: u32 = 3;
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            keepalive_interval: Some(Self::DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_count: Self::DEFAULT_KEEPALIVE_COUNT,
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HopSpec {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Methods to try, in order.
    pub auth: Vec<AuthMethod>,
    /// A specific private key. With an agent, only the agent key matching it is tried:
    /// trying them all hits `MaxAuthTries` on strict servers.
    pub identity_file: Option<PathBuf>,
    /// The OpenSSH certificate of `identity_file`'s key, named in the server's own file; without
    /// one, `<key>-cert.pub` beside the key is offered if it is there. A hop of a network
    /// profile, SpelaionDB's file, has only the one beside the key (ADR-017).
    pub certificate: Option<PathBuf>,
    pub password: Option<Secret>,
    /// External command whose stdin/stdout is the connection to this hop (like `ProxyCommand`).
    /// First hop only. It runs without a shell (SSH-30): its words are split as a shell would
    /// split them (spaces, `"…"` and `'…'`; a backslash is an ordinary character), then `%h`
    /// and `%p` are substituted into each word on its own, so a host name is always one
    /// argument and never a shell's text; a host that begins with `-` is refused. A command
    /// that needs a shell names it (`sh -c "…" sh %h`). The command and everything it starts
    /// end with the route. The caller passes it only from the personal layer or a trusted
    /// folder.
    pub command: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Agent,
    Key,
    Password,
    KeyboardInteractive,
}

/// Where a byte stream ends, as seen from the last hop (or from the proxy, or from this
/// machine, when there are no hops).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// Data of a server whose key is not in any `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    /// Position of the hop (0-based).
    pub hop: usize,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// `SHA256:…` fingerprint, the same one OpenSSH shows.
    pub fingerprint: String,
    /// The key is a post-quantum hybrid one (`ssh-mldsa44-ed25519`, ADR-029), which the
    /// first-use question says beside its type.
    pub post_quantum: bool,
}

/// What the person is asked before the core opens a second connection of a route, because the
/// server refused one more session channel on the first (ADR-021).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnotherConnection {
    /// The server that refused: the route's last hop, as the person reaches it.
    pub host: String,
    pub port: u16,
    pub user: String,
    /// How many session channels the connection had open when it refused.
    pub limit: usize,
}

/// What the person is asked the first time a team folder asks for one of their own tools to
/// run before its servers connect (ADR-018). The transport never asks it: the core does,
/// before the route opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolBeforeConnecting {
    /// The tool's name, in the person's `ssh/tools.toml`.
    pub tool: String,
    /// The program it starts, as the person's definition names it.
    pub program: String,
    /// The team folder that asks: its root.
    pub folder: PathBuf,
}

/// Something to ask the person while a route opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRequest {
    KeyPassphrase {
        hop: usize,
        path: PathBuf,
        retry: bool,
        /// The dialog may offer to remember it in the system keychain: the interaction keeps
        /// passphrases ([`Interaction::passphrases_kept`]).
        can_remember: bool,
    },
    Password {
        hop: usize,
        user: String,
        host: String,
        /// The dialog may offer to remember it in the system keychain: the interaction keeps
        /// this hop's password ([`Interaction::password_kept`]).
        can_remember: bool,
    },
    /// The password of the route's proxy.
    ProxyPassword { user: String, host: String },
    /// `keyboard-interactive` question (typically a 2FA code).
    Challenge {
        hop: usize,
        host: String,
        instructions: String,
        prompt: String,
        echo: bool,
    },
}

/// The answer to a key's passphrase question: the passphrase, and whether the person asked to
/// remember it in the system keychain.
#[derive(Debug, Clone)]
pub struct KeyPassphraseAnswer {
    pub passphrase: Secret,
    pub remember: bool,
}

/// The answer to a hop's password question: the password, and whether the person asked to
/// remember it in the system keychain.
#[derive(Debug, Clone)]
pub struct PasswordAnswer {
    pub password: Secret,
    pub remember: bool,
}

/// Dialogs a route may need to open. The app shows them, in the window that asked; the
/// headless MCP answers no to everything (so an unknown host is rejected).
///
/// A key's passphrase may be remembered: only an interaction that keeps passphrases (the
/// desktop app's, in the system keychain) overrides the methods that read and write them;
/// every other keeps the defaults, which read nothing, write nothing and offer nothing, so the
/// MCP server and the command line never read a remembered passphrase. A wrapper forwards
/// every method.
#[async_trait]
pub trait Interaction: Send + Sync {
    /// Unknown host: `true` to trust it and store its fingerprint.
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool;
    /// `None` cancels opening the route.
    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret>;

    /// Asks for a key's passphrase ([`SecretRequest::KeyPassphrase`]); `None` cancels. By
    /// default it is [`Interaction::ask_secret`], never remembered.
    async fn ask_key_passphrase(&self, request: &SecretRequest) -> Option<KeyPassphraseAnswer> {
        self.ask_secret(request)
            .await
            .map(|passphrase| KeyPassphraseAnswer {
                passphrase,
                remember: false,
            })
    }

    /// Whether this interaction keeps passphrases, so the dialog may offer to remember one.
    fn passphrases_kept(&self) -> bool {
        false
    }

    /// The passphrase remembered for the key file at `key` (its canonical path), if any.
    async fn remembered_passphrase(&self, _key: &Path) -> Option<Secret> {
        None
    }

    /// Remembers `passphrase` for the key file at `key`, once it decrypted the key.
    async fn remember_passphrase(&self, _key: &Path, _passphrase: &Secret) {}

    /// Forgets the passphrase remembered for the key file at `key` (it no longer decrypts it).
    async fn forget_passphrase(&self, _key: &Path) {}

    /// The server refused one more session on a connection: `true` lets the core open a second
    /// connection of the same route, which logs in again (ADR-021). The transport itself never
    /// asks this nor opens one. By default it answers no, so an interaction that does not
    /// override it (the MCP server's, the command line's) never opens a second connection.
    async fn confirm_another_connection(&self, _request: &AnotherConnection) -> bool {
        false
    }
    /// A team folder asks for one of the person's own tools to run before its server
    /// connects, for the first time: `true` lets it run, now and from then on (ADR-018). By
    /// default it answers no, so an interaction that does not override it (the MCP server's,
    /// the command line's) never runs one.
    async fn confirm_tool_before_connecting(&self, _request: &ToolBeforeConnecting) -> bool {
        false
    }
    /// Asks for a hop's password ([`SecretRequest::Password`]); `None` cancels. By default it
    /// is [`Interaction::ask_secret`], never remembered.
    async fn ask_password(&self, request: &SecretRequest) -> Option<PasswordAnswer> {
        self.ask_secret(request)
            .await
            .map(|password| PasswordAnswer {
                password,
                remember: false,
            })
    }

    /// Whether this interaction keeps hop `hop`'s password (0-based), so the dialog may offer
    /// to remember it.
    fn password_kept(&self, _hop: usize) -> bool {
        false
    }

    /// Remembers `password` for hop `hop` (0-based), once the hop's server accepted it.
    async fn remember_password(&self, _hop: usize, _password: &Secret) {}

    /// A password the person typed at hop `hop`'s prompt (0-based) for an earlier connection,
    /// which this interaction keeps while a connection it logged in is up (ADR-025). It is
    /// tried before asking; if the server refuses it,
    /// [`Interaction::forget_typed_password`] is called and the person is asked. By default
    /// there is none, so an interaction that does not override it (the MCP server's, the
    /// command line's, an agent's) never answers a prompt with one.
    async fn typed_password(&self, _hop: &PasswordHop) -> Option<Secret> {
        None
    }

    /// Hop `hop`'s server accepted `password`, which the person typed at its prompt for this
    /// connection, or which [`Interaction::typed_password`] gave. Never called for a password
    /// the route carried (the keychain, a variable, a program) nor for a keyboard-interactive
    /// answer, which may be a one-time code.
    async fn typed_password_accepted(&self, _hop: &PasswordHop, _password: &Secret) {}

    /// Hop `hop`'s server refused the password [`Interaction::typed_password`] gave: it is not
    /// to be given again.
    async fn forget_typed_password(&self, _hop: &PasswordHop) {}

    /// Whether a person is there to be offered a post-quantum host key that a known host's
    /// server proves (ADR-029). Only then is a server asked for a proof, and only then can the
    /// connection have a [`ProvenHostKey`]. By default no, so a connection of an interaction
    /// that does not override it (the MCP server's, the command line's, an agent's) never gains
    /// one.
    fn gains_host_keys(&self) -> bool {
        false
    }
}

/// The hop a typed password is for: its index (0-based) and the user and host it logs in as,
/// as the route names them (ADR-025).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PasswordHop {
    pub hop: usize,
    pub user: String,
    pub host: String,
}

/// Headless: rejects unknown hosts and answers no question.
#[derive(Debug, Clone, Copy, Default)]
pub struct NonInteractive;

#[async_trait]
impl Interaction for NonInteractive {
    async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
        false
    }

    async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
        None
    }
}
/// One way of logging in that a hop tried and the server did not take, in the order tried
/// (SSH-178): what the interface words in the person's language. Its text is the message's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthAttempt {
    Password,
    KeyboardInteractive,
    /// The agents, with what each did or why none was asked (the transport's own words).
    Agent {
        detail: String,
    },
    /// A key file, or, with no path, why no key file was tried.
    Key {
        path: Option<PathBuf>,
        detail: Option<String>,
    },
}

impl std::fmt::Display for AuthAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthAttempt::Password => f.write_str("password"),
            AuthAttempt::KeyboardInteractive => f.write_str("keyboard-interactive"),
            AuthAttempt::Agent { detail } => write!(f, "agent ({detail})"),
            AuthAttempt::Key {
                path: Some(path), ..
            } => write!(f, "key {}", path.display()),
            AuthAttempt::Key { path: None, detail } => {
                write!(f, "key ({})", detail.as_deref().unwrap_or("none"))
            }
        }
    }
}

/// The attempts as the message lists them.
fn attempts(tried: &[AuthAttempt]) -> String {
    tried
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What went wrong with a proxy, for the connection test's hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFailure {
    /// The proxy itself could not be reached.
    Unreachable,
    /// It rejected the username or password, or asks for some we do not have.
    Rejected,
    /// It answered, but could not reach the host behind it.
    Target,
    /// It did not answer in time.
    Timeout,
    /// It answered something we do not understand (not a SOCKS5 or HTTP proxy…).
    Protocol,
}

/// The part of a route being opened, reported to the caller's observer as it starts. The
/// previous part finished well when the next one starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStage {
    /// Connecting through the proxy (to the first hop, or checking it when it is alone).
    Proxy,
    /// Connecting to and authenticating on a hop (0-based).
    Hop(usize),
}

/// The life of a connection the transport returned. It only moves forward: up, then down (the
/// first reason wins) or closed. A down connection is never reopened by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Up,
    /// Lost: the network, a keep-alive that went unanswered, a hop that closed.
    Down {
        reason: String,
    },
    /// Closed by the caller.
    Closed,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("hop {} ({host}): could not connect: {problem}", hop + 1)]
    Connect {
        hop: usize,
        host: String,
        problem: ConnectProblem,
    },

    #[error(
        "hop {} ({host}): THE SERVER KEY HAS CHANGED! This could be an attack. The stored fingerprint is in {}:{line}",
        hop + 1,
        file.display()
    )]
    HostKeyChanged {
        hop: usize,
        host: String,
        file: PathBuf,
        line: usize,
    },

    /// The key the server presented (or the authority that signed its certificate) is marked
    /// `@revoked` for it in a `known_hosts`. Blocking like a changed key: nothing accepts it.
    #[error(
        "hop {} ({host}): THE SERVER KEY IS REVOKED and is refused. It is marked @revoked in {}:{line}",
        hop + 1,
        file.display()
    )]
    HostKeyRevoked {
        hop: usize,
        host: String,
        file: PathBuf,
        line: usize,
    },

    /// A `known_hosts` pins a post-quantum hybrid key for the host, and its server did not
    /// present it: it offered only other key types, or presented another (ADR-029). Blocking
    /// like a changed key: the classical lines beside it no longer authenticate the host, and
    /// only removing the hybrid line returns the host to its classical key.
    #[error(
        "hop {} ({host}): THE SERVER NO LONGER SHOWS ITS POST-QUANTUM HOST KEY. This could be an attack. The key pinned for it is in {}:{line}",
        hop + 1,
        file.display()
    )]
    HybridHostKeyMissing {
        hop: usize,
        host: String,
        file: PathBuf,
        line: usize,
    },

    #[error("hop {} ({host}): unknown server and its fingerprint was not confirmed", hop + 1)]
    HostKeyRejected { hop: usize, host: String },

    #[error("hop {} ({user}@{host}): authentication rejected (tried: {})", hop + 1, attempts(tried))]
    Auth {
        hop: usize,
        host: String,
        user: String,
        tried: Vec<AuthAttempt>,
    },

    #[error("cancelled")]
    Cancelled,

    /// A hop did not answer, or did not finish the SSH handshake, in time; or the server, on a
    /// connection that is still up, did not answer the opening of a session channel, what was
    /// asked on one or a remote forward.
    #[error("hop {} ({host}): no response in {}", hop + 1, route::seconds(*after))]
    Timeout {
        hop: usize,
        host: String,
        after: Duration,
    },

    #[error("proxy {proxy}: {message}")]
    Proxy {
        proxy: String,
        message: String,
        failure: ProxyFailure,
    },

    /// The route is open, but its end could not reach the target of a byte stream.
    #[error("could not reach {host}:{port}: {message}")]
    Target {
        host: String,
        port: u16,
        message: String,
        timed_out: bool,
    },

    /// The server would not open one more session channel on a connection that is still up:
    /// most often its limit of sessions per connection (OpenSSH's `MaxSessions`, 10 by
    /// default), which counts shells, SFTP and commands together. The connection stays usable;
    /// what to do then is the core's decision (ADR-021): it may ask the person
    /// ([`Interaction::confirm_another_connection`]) before it opens a second connection.
    #[error(
        "hop {} ({host}): the server refused one more session ({reason}) with {open} open; it may limit the sessions of one connection (MaxSessions)",
        hop + 1
    )]
    SessionRefused {
        hop: usize,
        host: String,
        reason: String,
        /// How many session channels the connection had open when the server refused: the
        /// limit it learned for that connection.
        open: usize,
    },

    /// The hop before `hop` is up, but it could not open the channel that reaches `hop`;
    /// `message` is what it or the server said.
    #[error("hop {} ({host}): the previous hop could not open the channel: {message}", hop + 1)]
    Tunnel {
        hop: usize,
        host: String,
        message: String,
    },

    /// Something failed at a hop that was reached: what, with its values.
    #[error("hop {} ({host}): {problem}", hop + 1)]
    Hop {
        hop: usize,
        host: String,
        problem: HopProblem,
    },

    /// The route could not be opened or used, apart from what a hop said.
    #[error("transport: {0}")]
    Route(RouteProblem),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_name_the_hop_counting_from_one() {
        let error = TransportError::HostKeyRejected {
            hop: 1,
            host: "bastion2".into(),
        };
        assert_eq!(
            error.to_string(),
            "hop 2 (bastion2): unknown server and its fingerprint was not confirmed"
        );
    }

    #[test]
    fn a_refused_session_says_it_may_be_the_servers_limit() {
        let error = TransportError::SessionRefused {
            hop: 0,
            host: "target".into(),
            reason: "open failed".into(),
            open: 10,
        };
        assert_eq!(
            error.to_string(),
            "hop 1 (target): the server refused one more session (open failed) with 10 open; it may limit the sessions of one connection (MaxSessions)"
        );
    }

    /// Answers the questions every interaction must, and nothing else: it keeps the default
    /// of everything it may override.
    struct OnlyRequired;

    #[async_trait]
    impl Interaction for OnlyRequired {
        async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
            true
        }

        async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
            Some(Secret::new("x"))
        }
    }

    /// Nobody opens a second connection without an interaction that says yes (ADR-021): the
    /// MCP server's and the command line's, and any that does not override the question.
    #[tokio::test]
    async fn a_second_connection_is_refused_unless_an_interaction_says_yes() {
        let request = AnotherConnection {
            host: "target".into(),
            port: 22,
            user: "spelaion".into(),
            limit: 10,
        };
        assert!(!NonInteractive.confirm_another_connection(&request).await);
        // Even one that accepts every host and answers every secret.
        assert!(!OnlyRequired.confirm_another_connection(&request).await);
    }

    #[test]
    fn a_timeout_says_how_long_it_waited() {
        let error = TransportError::Timeout {
            hop: 0,
            host: "bastion1".into(),
            after: Duration::from_secs(15),
        };
        assert_eq!(error.to_string(), "hop 1 (bastion1): no response in 15 s");
        let error = TransportError::Timeout {
            hop: 0,
            host: "bastion1".into(),
            after: Duration::from_millis(1500),
        };
        assert_eq!(error.to_string(), "hop 1 (bastion1): no response in 1.5 s");
    }

    #[test]
    fn a_route_with_nothing_in_it_is_the_default() {
        let route = RouteSpec::default();
        assert!(route.proxy.is_none());
        assert!(route.hops.is_empty());
        assert_eq!(route.options, ConnectOptions::default());
    }
}

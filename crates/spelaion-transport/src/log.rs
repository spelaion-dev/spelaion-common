//! The connection log (TERM-12, SSH-124): what each hop of a route did, in the person's terms,
//! for the session's log panel and for the file a person sends when they ask for help.
//!
//! It is built from the transport's own events, never from packets, so no payload is ever in
//! it, and its types have no field that could hold a secret: no password, passphrase, answer to
//! a server's question or typed input. A private key is named by its path and its public
//! fingerprint. The transport keeps nothing: the caller of [`crate::connect_logged`] keeps the
//! events (in memory, and in a file only when the person asks).

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{Algorithms, ProxyKind, Target};

/// One thing that happened while a route opened, or on its connection afterwards. Hops are
/// counted from 0 in fields and from 1 in the text ([`fmt::Display`]), as in errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    /// A hop is being reached, and how.
    Reaching {
        hop: usize,
        host: String,
        port: u16,
        /// The address it is reached at, when it is not its own ([`crate::connect_at`]).
        at: Option<Target>,
        via: Via,
    },
    /// The server's identification line and what the key exchange agreed (again on a rekey).
    Negotiated {
        hop: usize,
        server: String,
        algorithms: Algorithms,
    },
    /// The server's host key, and what the `known_hosts` files said of it.
    HostKey {
        hop: usize,
        algorithm: String,
        fingerprint: String,
        verdict: HostKeyVerdict,
    },
    /// One authentication attempt, and how it ended.
    Authentication {
        hop: usize,
        method: String,
        outcome: AuthOutcome,
    },
    /// The hop is authenticated.
    HopUp { hop: usize },
    /// The hop failed; the error's own message (which never holds a secret).
    HopFailed { hop: usize, message: String },
    /// A channel was opened on the connection's server.
    ChannelOpened { kind: ChannelKind },
}

/// How a hop was reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// A TCP connection from this machine.
    Tcp,
    /// Through the route's proxy.
    Proxy {
        kind: ProxyKind,
        host: String,
        port: u16,
    },
    /// Through the first hop's command: its program.
    Command { program: String },
    /// A `direct-tcpip` channel of the hop before it.
    PreviousHop,
}

/// What the `known_hosts` files said of a host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerdict {
    /// Pinned there (a key line), or signed by an authority trusted there (an
    /// `@cert-authority` line).
    Trusted { file: PathBuf, line: usize },
    /// Unknown; the person accepted it and it was stored in the app's own file.
    Accepted { stored_in: PathBuf },
    /// Unknown; not accepted (or nobody to ask).
    Rejected,
    /// Another key is pinned there: blocked.
    Changed { file: PathBuf, line: usize },
    /// Marked `@revoked` there: blocked.
    Revoked { file: PathBuf, line: usize },
    /// A post-quantum hybrid key is pinned there, and the key presented is not one (ADR-029):
    /// blocked.
    HybridMissing { file: PathBuf, line: usize },
    /// A file could not be read, or a certificate was not valid: the reason.
    Refused { message: String },
}

/// How an authentication attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted,
    /// The server refused it, and offers these methods to go on with.
    Refused {
        server_offers: Vec<String>,
    },
    /// Not tried: why (no agent, no key the agent holds…).
    Skipped {
        why: String,
    },
    /// It could not be tried to the end: the error's message (never a secret).
    Failed {
        message: String,
    },
}

/// A channel opened on the connection's server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelKind {
    /// A session: a shell, a command or a subsystem.
    Session,
    /// A forward, or a stream to another host.
    DirectTcpip { host: String, port: u16 },
}

impl fmt::Display for LogEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogEvent::Reaching {
                hop,
                host,
                port,
                at,
                via,
            } => {
                write!(f, "hop {}: reaching {host} port {port} ", hop + 1)?;
                if let Some(at) = at {
                    write!(f, "at {}:{} ", at.host, at.port)?;
                }
                match via {
                    Via::Tcp => write!(f, "over TCP"),
                    Via::Proxy { kind, host, port } => {
                        let kind = match kind {
                            ProxyKind::Socks5 => "SOCKS5",
                            ProxyKind::Socks4 => "SOCKS4",
                            ProxyKind::Http => "HTTP",
                        };
                        write!(f, "through the {kind} proxy {host}:{port}")
                    }
                    Via::Command { program } => write!(f, "through the command {program}"),
                    Via::PreviousHop => write!(f, "through hop {}", hop),
                }
            }
            LogEvent::Negotiated {
                hop,
                server,
                algorithms,
            } => {
                write!(
                    f,
                    "hop {}: server {server}; key exchange {}, host key {}, cipher {}",
                    hop + 1,
                    algorithms.kex,
                    algorithms.host_key,
                    algorithms.cipher
                )?;
                if algorithms.server_cipher != algorithms.cipher {
                    write!(f, " (from the server {})", algorithms.server_cipher)?;
                }
                // Nothing of a direction that uses none: its cipher authenticates itself.
                match (&algorithms.mac, &algorithms.server_mac) {
                    (None, None) => {}
                    (Some(mac), Some(server_mac)) if mac == server_mac => {
                        write!(f, ", MAC {mac}")?;
                    }
                    (Some(mac), Some(server_mac)) => {
                        write!(f, ", MAC {mac} (from the server {server_mac})")?;
                    }
                    (Some(mac), None) => write!(f, ", MAC {mac} (only to the server)")?,
                    (None, Some(server_mac)) => {
                        write!(f, ", MAC {server_mac} (only from the server)")?;
                    }
                }
                if algorithms.post_quantum_key_exchange() {
                    write!(f, " (post-quantum key exchange)")?;
                } else {
                    write!(f, " (key exchange not post-quantum)")?;
                }
                let legacy = algorithms.legacy();
                if !legacy.is_empty() {
                    write!(f, " (legacy: {})", legacy.join(", "))?;
                }
                Ok(())
            }
            LogEvent::HostKey {
                hop,
                algorithm,
                fingerprint,
                verdict,
            } => {
                write!(f, "hop {}: host key {algorithm} {fingerprint} ", hop + 1)?;
                match verdict {
                    HostKeyVerdict::Trusted { file, line } => {
                        write!(f, "trusted by {}:{line}", file.display())
                    }
                    HostKeyVerdict::Accepted { stored_in } => {
                        write!(f, "unknown, accepted and stored in {}", stored_in.display())
                    }
                    HostKeyVerdict::Rejected => write!(f, "unknown, not accepted"),
                    HostKeyVerdict::Changed { file, line } => write!(
                        f,
                        "CHANGED: another key is pinned at {}:{line}",
                        file.display()
                    ),
                    HostKeyVerdict::Revoked { file, line } => {
                        write!(f, "REVOKED at {}:{line}", file.display())
                    }
                    HostKeyVerdict::HybridMissing { file, line } => write!(
                        f,
                        "NOT THE POST-QUANTUM KEY pinned at {}:{line}",
                        file.display()
                    ),
                    HostKeyVerdict::Refused { message } => write!(f, "refused: {message}"),
                }
            }
            LogEvent::Authentication {
                hop,
                method,
                outcome,
            } => {
                write!(f, "hop {}: authentication {method}: ", hop + 1)?;
                match outcome {
                    AuthOutcome::Accepted => write!(f, "accepted"),
                    AuthOutcome::Refused { server_offers } if server_offers.is_empty() => {
                        write!(f, "refused")
                    }
                    AuthOutcome::Refused { server_offers } => {
                        write!(
                            f,
                            "refused (the server offers {})",
                            server_offers.join(", ")
                        )
                    }
                    AuthOutcome::Skipped { why } => write!(f, "not tried: {why}"),
                    AuthOutcome::Failed { message } => write!(f, "failed: {message}"),
                }
            }
            LogEvent::HopUp { hop } => write!(f, "hop {}: authenticated", hop + 1),
            LogEvent::HopFailed { hop, message } => {
                write!(f, "hop {}: failed: {message}", hop + 1)
            }
            LogEvent::ChannelOpened { kind } => match kind {
                ChannelKind::Session => write!(f, "session channel opened"),
                ChannelKind::DirectTcpip { host, port } => {
                    write!(f, "channel to {host}:{port} opened")
                }
            },
        }
    }
}

/// Where the transport sends its log events: the caller's, or nowhere.
#[derive(Clone, Default)]
pub(crate) struct Log(Option<Arc<dyn Fn(LogEvent) + Send + Sync>>);

impl Log {
    pub(crate) fn to(sink: impl Fn(LogEvent) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(sink)))
    }

    pub(crate) fn emit(&self, event: impl FnOnce() -> LogEvent) {
        if let Some(sink) = &self.0 {
            sink(event());
        }
    }
}

//! Why a hop, a route, a connection or a key file failed, as values (SSH-236): the file and its
//! line, the hop's request, the algorithms each side offered. Each `Display` is the English the
//! command line, the MCP server and the logs read; an interface words the values in its own
//! language instead. Free text is only what the system, the SSH library, a server or another
//! program said (`detail`).

use std::fmt;
use std::path::PathBuf;

/// Why a key file a hop or the keys page reads gave no key. Never holds a passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyProblem {
    /// It could not be read, or it reads as no key: the system's or the key reader's words.
    Unreadable { path: PathBuf, detail: String },
    /// A PEM key encrypted with a cipher that cannot be read; `ssh-keygen -p` rewrites it.
    UnsupportedCipher { path: PathBuf, cipher: String },
    /// None of the passphrases asked opened it.
    WrongPassphrase { path: PathBuf, asked: u32 },
}

impl fmt::Display for KeyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, detail } => write!(f, "reading {}: {detail}", path.display()),
            Self::UnsupportedCipher { path, cipher } => write!(
                f,
                "{} is encrypted with {cipher}, which cannot be read; `ssh-keygen -p -f {}` \
                 rewrites it in OpenSSH's format",
                path.display(),
                path.display()
            ),
            Self::WrongPassphrase { path, asked } => write!(
                f,
                "wrong passphrase for {} (asked {asked} times)",
                path.display()
            ),
        }
    }
}

/// Why a host certificate signed by an authority a `known_hosts` trusts is still refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProblem {
    NotHostCertificate,
    NotValidYet,
    Expired,
    BadSignature,
    CriticalOptions,
    /// It names no host: refused for every host (stricter than OpenSSH).
    NoPrincipals,
    /// It names other hosts than this one.
    NotForHost {
        host: String,
        principals: Vec<String>,
    },
}

impl fmt::Display for CertificateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHostCertificate => f.write_str("is not a host certificate"),
            Self::NotValidYet => f.write_str("is not valid yet"),
            Self::Expired => f.write_str("has expired"),
            Self::BadSignature => f.write_str("has a signature that does not verify"),
            Self::CriticalOptions => {
                f.write_str("has critical options, which a host certificate cannot have")
            }
            Self::NoPrincipals => f.write_str("names no host, and is refused for every host"),
            Self::NotForHost { host, principals } => {
                write!(f, "is not for {host} (it names {})", principals.join(", "))
            }
        }
    }
}

/// Why a `known_hosts` line that names the host cannot be used: it stops the host, whatever
/// the other lines say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLineProblem {
    /// The line has no key, or the file is not text there.
    InvalidEntry,
    /// The key does not parse, or is not of the type its line names.
    InvalidKey,
    /// A hashed host (`|1|…`) that is not one.
    InvalidHashedHost,
    /// A marker other than `@revoked` and `@cert-authority`.
    UnknownMarker,
    /// The server's certificate, signed by the authority on this line, is refused.
    Certificate(Box<CertificateProblem>),
}

impl fmt::Display for HostLineProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntry => f.write_str("invalid host key entry"),
            Self::InvalidKey => f.write_str("invalid or unsupported host key"),
            Self::InvalidHashedHost => f.write_str("invalid hashed hostname"),
            Self::UnknownMarker => f.write_str("unsupported known_hosts marker"),
            Self::Certificate(problem) => write!(
                f,
                "the server's certificate, signed by the authority on this line, {problem}"
            ),
        }
    }
}

/// What a session channel asked its server for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelRequest {
    Terminal,
    /// An environment variable, by name.
    Variable {
        name: String,
    },
    AgentForwarding,
    X11Forwarding,
    Shell,
    Command,
    /// A subsystem (`sftp`), by name.
    Subsystem {
        name: String,
    },
}

impl fmt::Display for ChannelRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Terminal => f.write_str("a terminal"),
            Self::Variable { name } => write!(f, "the variable {name}"),
            Self::AgentForwarding => f.write_str("agent forwarding"),
            Self::X11Forwarding => f.write_str("X11 forwarding"),
            Self::Shell => f.write_str("a shell"),
            Self::Command => f.write_str("the command"),
            Self::Subsystem { name } => write!(f, "the subsystem {name}"),
        }
    }
}

/// What a connection was doing on a channel when the SSH library failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelStep {
    OpenSession,
    RemoteForward,
    Ask(ChannelRequest),
    Resize,
    Send,
    SendEnd,
}

impl fmt::Display for ChannelStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenSession => f.write_str("could not open a session channel"),
            Self::RemoteForward => f.write_str("the server would not listen for a remote forward"),
            Self::Ask(request) => write!(f, "could not ask for {request}"),
            Self::Resize => f.write_str("could not resize the terminal"),
            Self::Send => f.write_str("could not send"),
            Self::SendEnd => f.write_str("could not send the end of input"),
        }
    }
}

/// What failed at a hop that the transport reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopProblem {
    /// The SSH library's or the server's own words.
    Said { detail: String },
    /// A key file of the hop's.
    Key(KeyProblem),
    /// The certificate the server's file names could not be read: the reader's words.
    CertificateUnreadable { path: PathBuf, detail: String },
    /// The certificate the server's file names certifies another key.
    CertificateNotForKey { certificate: PathBuf, key: PathBuf },
    /// The agent did not sign: its words.
    AgentSigning { detail: String },
    /// A `known_hosts` could not be read: the system's words.
    KnownHostsUnreadable { file: PathBuf, detail: String },
    /// A `known_hosts` line that names the host cannot be used. Its line counts from 1.
    KnownHostsLine {
        file: PathBuf,
        line: usize,
        problem: HostLineProblem,
    },
    /// The fingerprint the person accepted could not be stored: the system's words.
    FingerprintNotStored { file: PathBuf, detail: String },
    /// A channel step failed: the SSH library's words.
    Channel { step: ChannelStep, detail: String },
    /// The server refused what the channel asked for.
    Refused { request: ChannelRequest },
    /// The session channel is closed.
    ChannelClosed,
    /// The server closed the session: what it said.
    ServerClosed { detail: String },
    /// The hop's connection ended.
    ConnectionEnded,
}

impl fmt::Display for HopProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Said { detail } => f.write_str(detail),
            Self::Key(problem) => problem.fmt(f),
            Self::CertificateUnreadable { path, detail } => {
                write!(f, "reading the certificate {}: {detail}", path.display())
            }
            Self::CertificateNotForKey { certificate, key } => write!(
                f,
                "the certificate {} is not for the key {}",
                certificate.display(),
                key.display()
            ),
            Self::AgentSigning { detail } => write!(f, "signing with the agent: {detail}"),
            Self::KnownHostsUnreadable { file, detail } => {
                write!(f, "could not read {}: {detail}", file.display())
            }
            Self::KnownHostsLine {
                file,
                line,
                problem,
            } => write!(f, "{}:{line}: {problem}", file.display()),
            Self::FingerprintNotStored { file, detail } => write!(
                f,
                "could not store the fingerprint in {}: {detail}",
                file.display()
            ),
            Self::Channel { step, detail } => write!(f, "{step}: {detail}"),
            Self::Refused { request } => write!(f, "the server refused {request}"),
            Self::ChannelClosed => f.write_str("the session channel is closed"),
            Self::ServerClosed { detail } => write!(f, "the server closed the session ({detail})"),
            Self::ConnectionEnded => f.write_str("the connection ended"),
        }
    }
}

/// Why a route could not be opened or used, apart from what one of its hops said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteProblem {
    NoHops,
    /// An SSH connection needs a server, and the route has no hops.
    ConnectionNeedsHop,
    NoSession,
    NoX11Cookie,
    /// A hop went down: its number (0-based, as the transport counts), host and why.
    Down {
        hop: usize,
        host: String,
        problem: HopProblem,
    },
    Closed,
    ClosedWhileOpening,
    KnockThroughProxy,
    KnockBeforeCommand,
    CommandBehindProxy,
    CommandNotFirst,
}

impl fmt::Display for RouteProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHops => f.write_str("the route has no hops"),
            Self::ConnectionNeedsHop => {
                f.write_str("a connection needs an SSH server, and the route has no hops")
            }
            Self::NoSession => f.write_str("the connection has no SSH session"),
            Self::NoX11Cookie => f.write_str("no cookie could be made up for X11"),
            Self::Down { hop, host, problem } => {
                write!(f, "the route is down: hop {} ({host}): {problem}", hop + 1)
            }
            Self::Closed => f.write_str("the route is closed"),
            Self::ClosedWhileOpening => f.write_str("the route was closed while it opened"),
            Self::KnockThroughProxy => f.write_str(
                "ports cannot be knocked through a proxy: the knocks would open the port to \
                 everyone behind it",
            ),
            Self::KnockBeforeCommand => f.write_str(
                "ports cannot be knocked before a hop reached by an external command (command)",
            ),
            Self::CommandBehindProxy => f.write_str(
                "the first hop's command already is the way to it: it cannot go through a proxy \
                 too",
            ),
            Self::CommandNotFirst => {
                f.write_str("only the first hop can use an external command (command)")
            }
        }
    }
}

/// The kind of algorithm a handshake found nothing in common for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmKind {
    KeyExchange,
    HostKeyType,
    Cipher,
    Mac,
    Compression,
}

impl fmt::Display for AlgorithmKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyExchange => "key exchange",
            Self::HostKeyType => "host key type",
            Self::Cipher => "cipher",
            Self::Mac => "MAC",
            Self::Compression => "compression",
        })
    }
}

/// Where the server's `legacy_algorithms` switch stands for a hop that offers legacy
/// algorithms (ADR-019): off for the server, or a jump server, which it never reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacySwitch {
    Off,
    JumpServer,
}

/// A handshake with nothing in common: what the server offered, what this app offered, and the
/// legacy algorithms on offer the switch would add, when it would help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoCommonAlgorithm {
    pub kind: AlgorithmKind,
    pub server: Vec<String>,
    pub ours: Vec<String>,
    /// The legacy algorithms the server offers and where the switch stands; `None` when it
    /// offers none, or the switch is on already.
    pub legacy: Option<(Vec<String>, LegacySwitch)>,
}

impl fmt::Display for NoCommonAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no {} in common: the server offers {}; this app offers {}",
            self.kind,
            self.server.join(", "),
            self.ours.join(", ")
        )?;
        match &self.legacy {
            None => Ok(()),
            Some((names, LegacySwitch::Off)) => write!(
                f,
                ". It offers legacy algorithms ({}), which `legacy_algorithms = true` in the \
                 server's file would let this app use",
                names.join(", ")
            ),
            Some((names, LegacySwitch::JumpServer)) => write!(
                f,
                ". It offers legacy algorithms ({}), but it is a jump server, and the \
                 `legacy_algorithms` switch is only for the route's server",
                names.join(", ")
            ),
        }
    }
}

/// Why the first hop's external command (`command`) did not reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandProblem {
    QuoteNotClosed,
    Empty,
    /// The host begins with `-`, which the command would read as an option.
    HostIsOption {
        host: String,
    },
    /// The system did not start it: its words.
    NotLaunched {
        program: String,
        detail: String,
    },
    /// It could not be tied to the session (Windows' job object): the system's words.
    NotTied {
        program: String,
        detail: String,
    },
}

impl fmt::Display for CommandProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuoteNotClosed => f.write_str("a quote is not closed"),
            Self::Empty => f.write_str("the command is empty"),
            Self::HostIsOption { host } => write!(
                f,
                "the host {host:?} begins with '-', which the command would read as an option"
            ),
            Self::NotLaunched { program, detail } => {
                write!(f, "could not launch {program}: {detail}")
            }
            Self::NotTied { program, detail } => {
                write!(f, "could not tie {program} to the session: {detail}")
            }
        }
    }
}

/// Why a hop could not be connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectProblem {
    /// The system's, the SSH library's or the server's own words.
    Said {
        detail: String,
    },
    NoCommonAlgorithm(Box<NoCommonAlgorithm>),
    /// The hop's command.
    Command(CommandProblem),
    /// The handshake through the hop's command failed, and the command said something on its
    /// error output.
    CommandSaid {
        problem: Box<ConnectProblem>,
        said: String,
    },
}

impl ConnectProblem {
    /// The handshake found no host key type both sides have, through a hop's command or not.
    pub(crate) fn no_host_key_type_in_common(&self) -> bool {
        match self {
            Self::NoCommonAlgorithm(nothing) => nothing.kind == AlgorithmKind::HostKeyType,
            Self::CommandSaid { problem, .. } => problem.no_host_key_type_in_common(),
            Self::Said { .. } | Self::Command(_) => false,
        }
    }
}

impl fmt::Display for ConnectProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Said { detail } => f.write_str(detail),
            Self::NoCommonAlgorithm(nothing) => nothing.fmt(f),
            Self::Command(problem) => write!(f, "the hop's command: {problem}"),
            Self::CommandSaid { problem, said } => {
                write!(f, "{problem} — the command said: {said}")
            }
        }
    }
}

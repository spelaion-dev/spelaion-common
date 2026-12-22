//! The person's SSH agents, for the keys page (AUTH-9, SSH-135): which agent answers and the
//! keys it holds, by public fingerprint, and loading one of the person's key files into it.
//!
//! Nothing here starts or installs an agent: on Unix the agent is the one of
//! `$SSH_AUTH_SOCK`; on Windows the OpenSSH agent's named pipe and Pageant. A private key never
//! leaves this module but to the agent it is loaded into, at the person's request: what it
//! returns are algorithms, public fingerprints and the comments the agent keeps.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::keys::HashAlg;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};

use crate::Interaction;
use crate::KeyProblem;
use crate::auth::{KeyLoadError, default_keys, load_key_with, public_key_of};

/// An agent the app can reach on this system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentKind {
    /// The agent of `$SSH_AUTH_SOCK` (Unix).
    SshAgent,
    /// Windows' OpenSSH agent, the `ssh-agent` service, by its named pipe.
    OpenSsh,
    /// PuTTY's Pageant (Windows).
    Pageant,
}

impl AgentKind {
    /// The agents looked for on this system, in the order a connection tries them.
    pub fn on_this_system() -> Vec<AgentKind> {
        if cfg!(windows) {
            vec![AgentKind::OpenSsh, AgentKind::Pageant]
        } else {
            vec![AgentKind::SshAgent]
        }
    }

    /// Whether it can hold a post-quantum hybrid key (ADR-029). Pageant cannot (PuTTY 0.85), so
    /// none is ever sent to it; nor to KeePassXC, which the app never loads keys into. An
    /// OpenSSH agent answers for itself: 10.6 holds one, an older one refuses it.
    pub fn holds_hybrid_keys(self) -> bool {
        match self {
            AgentKind::SshAgent | AgentKind::OpenSsh => true,
            AgentKind::Pageant => false,
        }
    }

    /// Its name, as the person knows it.
    pub fn name(self) -> &'static str {
        match self {
            AgentKind::SshAgent => "ssh-agent",
            AgentKind::OpenSsh => "OpenSSH agent",
            AgentKind::Pageant => "Pageant",
        }
    }
}

/// A key an agent holds: never more than its public part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKey {
    pub algorithm: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    /// What the agent keeps with it (often the file it came from); may be empty.
    pub comment: String,
    /// A certificate, not a plain key.
    pub certificate: bool,
}

/// What an agent said when asked for its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentState {
    Answering {
        keys: Vec<AgentKey>,
    },
    /// Nothing listens where it would be: it is not running (or, on Unix, `$SSH_AUTH_SOCK` is
    /// not set).
    NotRunning {
        why: String,
    },
    /// It is there and did not answer.
    Failed {
        message: String,
    },
}

/// Why a key was not loaded into an agent. Never holds a passphrase or a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// The key file gave no key: why, with its path.
    #[error("transport: {0}")]
    Key(KeyProblem),
    #[error("the passphrase was not given")]
    Cancelled,
    #[error("the {} is not running: {why}", agent.name())]
    NotRunning { agent: AgentKind, why: String },
    #[error("the {} refused the key: {message}", agent.name())]
    Refused { agent: AgentKind, message: String },
    #[error("the {} is not looked for on this system", agent.name())]
    NotHere { agent: AgentKind },
    /// A post-quantum hybrid key (ADR-029) for an agent that cannot hold one: it is not sent.
    #[error(
        "the {} cannot hold a post-quantum hybrid key ({algorithm}): log in with it from its file",
        agent.name()
    )]
    CannotHoldHybrid { agent: AgentKind, algorithm: String },
}

type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>;

/// Reaches `kind`, or says why not.
async fn reach(kind: AgentKind) -> Result<Agent, AgentState> {
    let not_running = |why: String| AgentState::NotRunning { why };
    match kind {
        #[cfg(unix)]
        AgentKind::SshAgent => match AgentClient::connect_env().await {
            Ok(agent) => Ok(agent.dynamic()),
            Err(russh::keys::Error::EnvVar(_)) => {
                Err(not_running("SSH_AUTH_SOCK is not set".into()))
            }
            Err(e) => Err(not_running(format!("could not reach it: {e}"))),
        },
        #[cfg(windows)]
        AgentKind::OpenSsh => {
            match AgentClient::connect_named_pipe(crate::auth::OPENSSH_AGENT_PIPE).await {
                Ok(agent) => Ok(agent.dynamic()),
                Err(e) => Err(not_running(format!("its pipe does not answer: {e}"))),
            }
        }
        #[cfg(windows)]
        AgentKind::Pageant => match AgentClient::connect_pageant().await {
            Ok(agent) => Ok(agent.dynamic()),
            Err(e) => Err(not_running(format!("it does not answer: {e}"))),
        },
        #[allow(unreachable_patterns)]
        other => Err(not_running(format!(
            "{} is not looked for on this system",
            other.name()
        ))),
    }
}

/// A stream to the system's agent, for a forwarded agent channel (SSH-71): `$SSH_AUTH_SOCK`'s;
/// on Windows the OpenSSH agent's pipe, else Pageant. `None` when none answers.
pub(crate) async fn local_agent_stream() -> Option<Box<dyn AgentStream + Send + Unpin + 'static>> {
    for kind in AgentKind::on_this_system() {
        if let Ok(agent) = reach(kind).await {
            return Some(agent.into_inner());
        }
    }
    None
}

/// Whether `kind` answers, and the keys it holds.
pub async fn agent_state(kind: AgentKind) -> AgentState {
    let mut agent = match reach(kind).await {
        Ok(agent) => agent,
        Err(state) => return state,
    };
    match agent.request_identities().await {
        Ok(identities) => AgentState::Answering {
            keys: identities.iter().map(agent_key).collect(),
        },
        Err(e) => AgentState::Failed {
            message: format!("it did not list its keys: {e}"),
        },
    }
}

fn agent_key(identity: &AgentIdentity) -> AgentKey {
    match identity {
        AgentIdentity::PublicKey { key, comment } => AgentKey {
            algorithm: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            comment: comment.clone(),
            certificate: false,
        },
        AgentIdentity::Certificate {
            certificate,
            comment,
        } => {
            let key = russh::keys::PublicKey::from(certificate.public_key().clone());
            AgentKey {
                algorithm: certificate.algorithm().to_string(),
                fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                comment: comment.clone(),
                certificate: true,
            }
        }
    }
}

/// A key file, as the keys page shows it: its public part only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFile {
    /// Its public key could be read: from the `.pub` beside it, an OpenSSH or PuTTY key's own
    /// public part, or the key itself when it has no passphrase.
    Read {
        algorithm: String,
        /// Its type and size, as the person reads them: "Ed25519", "ECDSA P-384", "RSA 3072".
        key_type: String,
        /// `SHA256:…`, as an agent's keys are listed: the same key has the same one.
        fingerprint: String,
        /// A post-quantum hybrid key (ADR-029), which Pageant cannot hold.
        hybrid: bool,
    },
    /// The file does not exist.
    Missing,
    /// It exists, and its public part cannot be read without its passphrase (an encrypted PEM
    /// or PKCS#8 key with no `.pub` beside it), or it is not a key.
    Unreadable,
}

/// What the keys page shows of the key file at `path`. Nothing is asked.
pub fn key_file(path: &Path) -> KeyFile {
    if !path.is_file() {
        return KeyFile::Missing;
    }
    match public_key_of(path) {
        Some(key) => KeyFile::Read {
            algorithm: key.algorithm().to_string(),
            key_type: crate::KeyType::of(&key).to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            hybrid: crate::is_hybrid_key(&key),
        },
        None => KeyFile::Unreadable,
    }
}

/// The key files a connection tries when its server names none (those that exist).
pub fn default_key_files() -> Vec<PathBuf> {
    default_keys()
}

/// Loads the key file at `path` into `kind`, asking `ui` for its passphrase if it has one (a
/// passphrase it keeps, such as a key unlocked until the app closes, is used first). The key
/// goes to that agent alone, with no constraint; nothing of it is kept here.
pub async fn add_key_file(
    kind: AgentKind,
    path: &Path,
    ui: &Arc<dyn Interaction>,
) -> Result<(), AgentError> {
    if !AgentKind::on_this_system().contains(&kind) {
        return Err(AgentError::NotHere { agent: kind });
    }
    // A hybrid key is refused before anything is asked, by its public part.
    if let Some(public) = public_key_of(path) {
        refuse_hybrid(kind, &public)?;
    }
    // The agent first: no passphrase is asked for one that is not there.
    let mut agent = match reach(kind).await {
        Ok(agent) => agent,
        Err(AgentState::NotRunning { why } | AgentState::Failed { message: why }) => {
            return Err(AgentError::NotRunning { agent: kind, why });
        }
        Err(AgentState::Answering { .. }) => unreachable!("reach never answers with keys"),
    };
    let key = load_key_with(path, 0, ui)
        .await
        .map_err(|error| match error {
            KeyLoadError::Cancelled => AgentError::Cancelled,
            KeyLoadError::Problem(problem) => AgentError::Key(problem),
        })?;
    refuse_hybrid(kind, key.public_key())?;
    agent
        .add_identity(&key, &[])
        .await
        .map_err(|e| AgentError::Refused {
            agent: kind,
            message: e.to_string(),
        })
}

/// Refuses a post-quantum hybrid key for an agent that cannot hold one.
fn refuse_hybrid(kind: AgentKind, key: &russh::keys::PublicKey) -> Result<(), AgentError> {
    if crate::is_hybrid_key(key) && !kind.holds_hybrid_keys() {
        return Err(AgentError::CannotHoldHybrid {
            agent: kind,
            algorithm: key.algorithm().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_shows_its_public_part_only() {
        let dir = std::env::temp_dir().join(format!("spelaion-agents-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]),
        );
        let path = dir.join("id_test");
        let text = key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&path, text.as_bytes()).unwrap();
        let expected = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        assert_eq!(
            key_file(&path),
            KeyFile::Read {
                algorithm: "ssh-ed25519".into(),
                key_type: "Ed25519".into(),
                fingerprint: expected,
                hybrid: false,
            }
        );
        assert_eq!(key_file(&dir.join("absent")), KeyFile::Missing);
        std::fs::write(dir.join("not-a-key"), "hello").unwrap();
        assert_eq!(key_file(&dir.join("not-a-key")), KeyFile::Unreadable);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_agents_looked_for_are_the_systems() {
        let kinds = AgentKind::on_this_system();
        if cfg!(windows) {
            assert_eq!(kinds, [AgentKind::OpenSsh, AgentKind::Pageant]);
        } else {
            assert_eq!(kinds, [AgentKind::SshAgent]);
        }
    }

    /// A post-quantum hybrid key (ADR-029) is never sent to Pageant, which cannot hold one; an
    /// OpenSSH agent is left to answer for itself, and a classical key goes to either.
    #[test]
    fn a_hybrid_key_is_never_sent_to_pageant() {
        let mut rng = russh::keys::key::safe_rng();
        let hybrid =
            russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::MlDsa44Ed25519)
                .unwrap();
        let classical =
            russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519).unwrap();
        assert_eq!(
            refuse_hybrid(AgentKind::Pageant, hybrid.public_key()),
            Err(AgentError::CannotHoldHybrid {
                agent: AgentKind::Pageant,
                algorithm: "ssh-mldsa44-ed25519".into()
            })
        );
        for agent in [AgentKind::OpenSsh, AgentKind::SshAgent] {
            assert_eq!(refuse_hybrid(agent, hybrid.public_key()), Ok(()));
        }
        for agent in [AgentKind::Pageant, AgentKind::OpenSsh, AgentKind::SshAgent] {
            assert_eq!(refuse_hybrid(agent, classical.public_key()), Ok(()));
        }
        let said = refuse_hybrid(AgentKind::Pageant, hybrid.public_key())
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("Pageant") && said.contains("from its file"),
            "{said}"
        );

        // The keys page is told which keys are hybrid, from the file's public part.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_mldsa44_ed25519");
        let text = hybrid
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&path, text.as_bytes()).unwrap();
        assert_eq!(
            key_file(&path),
            KeyFile::Read {
                algorithm: "ssh-mldsa44-ed25519".into(),
                key_type: "ML-DSA-44 + Ed25519".into(),
                fingerprint: hybrid.public_key().fingerprint(HashAlg::Sha256).to_string(),
                hybrid: true,
            }
        );
    }

    /// Asking to load a hybrid key into Pageant refuses it before Pageant is reached or a
    /// passphrase is asked.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_hybrid_key_file_is_refused_for_pageant_before_anything_is_asked() {
        struct AsksNothing;
        #[async_trait::async_trait]
        impl Interaction for AsksNothing {
            async fn confirm_unknown_host(&self, _host: &crate::HostInfo) -> bool {
                panic!("nothing is connected");
            }
            async fn ask_secret(&self, _request: &crate::SecretRequest) -> Option<crate::Secret> {
                panic!("no passphrase is asked");
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_mldsa44_ed25519");
        let request = crate::NewKey {
            kind: crate::KeyKind::MlDsa44Ed25519,
            comment: "me@here".into(),
            formats: crate::KeyFormats::default(),
            openssh_kdf: crate::OpensshKdf { rounds: 2 },
            ppk_kdf: crate::PpkKdf::default(),
        };
        crate::generate(&path, Some(&crate::Secret::new("pass")), &request).unwrap();
        let ui: Arc<dyn Interaction> = Arc::new(AsksNothing);
        assert!(matches!(
            add_key_file(AgentKind::Pageant, &path, &ui).await,
            Err(AgentError::CannotHoldHybrid {
                agent: AgentKind::Pageant,
                ..
            })
        ));
    }
}

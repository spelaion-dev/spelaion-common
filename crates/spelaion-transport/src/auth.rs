//! Authentication of a hop with the configured methods, in order.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey};

use crate::hostkeys::is_hybrid;
use crate::log::Log;
use crate::route::HopHandler;
use crate::{
    AuthAttempt, AuthMethod, HopProblem, HopSpec, Interaction, KeyProblem, Login, PasswordHop,
    SecretRequest, TransportError,
};
use crate::{AuthOutcome, LogEvent};
use russh::keys::HashAlg;

/// Keys tried with `AuthMethod::Key` when none is given, like OpenSSH: the post-quantum hybrid
/// key last, as OpenSSH 10.6 tries it (ADR-029).
const DEFAULT_KEYS: &[&str] = &["id_ed25519", "id_ecdsa", "id_rsa", "id_mldsa44_ed25519"];

/// Logs the person in at the hop with its methods, in order, and says how (AUTH-10).
pub(crate) async fn authenticate(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    ui: &Arc<dyn Interaction>,
    log: &Log,
) -> Result<Login, TransportError> {
    let mut tried = Vec::new();
    let said = Said {
        hop,
        log,
        steps: Mutex::new(Vec::new()),
    };
    for method in &spec.auth {
        let ok = match method {
            AuthMethod::Agent => with_agent(session, hop, spec, &mut tried, &said).await?,
            AuthMethod::Key => with_key(session, hop, spec, ui, &mut tried, &said).await?,
            AuthMethod::Password => {
                tried.push(AuthAttempt::Password);
                with_password(session, hop, spec, ui, &said).await?
            }
            AuthMethod::KeyboardInteractive => {
                tried.push(AuthAttempt::KeyboardInteractive);
                with_challenge(session, hop, spec, ui, &said).await?
            }
        };
        if ok {
            // Every method that returns `true` kept the step that logged in: never empty.
            let steps = said.steps.into_inner().expect("lock poisoned");
            return Login::of_steps(steps)
                .ok_or_else(|| ssh_said(hop, spec, "logged in, but by no method this app tried"));
        }
    }
    Err(TransportError::Auth {
        hop,
        host: spec.host.clone(),
        user: spec.user.clone(),
        tried,
    })
}

fn hop_error(hop: usize, spec: &HopSpec, problem: HopProblem) -> TransportError {
    TransportError::Hop {
        hop,
        host: spec.host.clone(),
        problem,
    }
}

/// What the SSH library or the server said at the hop, in their words.
fn ssh_said(hop: usize, spec: &HopSpec, error: impl std::fmt::Display) -> TransportError {
    hop_error(
        hop,
        spec,
        HopProblem::Said {
            detail: error.to_string(),
        },
    )
}

fn accepted(result: &AuthResult) -> bool {
    result.success()
}

/// Whether the server took the method, alone (it logged in) or as one of several it asks for
/// (`partial_success`: it then asks for another).
fn took(result: &AuthResult) -> bool {
    match result {
        AuthResult::Success => true,
        AuthResult::Failure {
            partial_success, ..
        } => *partial_success,
    }
}

/// A login with `key` (ADR-029): post-quantum when it is a hybrid key.
pub(crate) fn key_login(key: &PublicKey) -> Login {
    let algorithm = key.algorithm();
    Login::Key {
        post_quantum: is_hybrid(&algorithm),
        algorithm: algorithm.to_string(),
    }
}

/// A login with `cert`: post-quantum only when its key and its authority's are hybrid keys.
pub(crate) fn certificate_login(cert: &russh::keys::Certificate) -> Login {
    let (algorithm, authority) = (
        cert.public_key().algorithm(),
        cert.signature_key().algorithm(),
    );
    Login::Certificate {
        post_quantum: is_hybrid(&algorithm) && is_hybrid(&authority),
        algorithm: algorithm.to_string(),
        authority: authority.to_string(),
    }
}

/// What the server offers to go on with, after it refused a method.
fn offers(methods: &russh::MethodSet) -> Vec<String> {
    methods
        .iter()
        .map(|method| <&str>::from(method).to_string())
        .collect()
}

/// Tells the connection log how each authentication attempt ended. `method` names the method
/// and, for a key, its path and public fingerprint: never a secret.
struct Said<'a> {
    hop: usize,
    log: &'a Log,
    /// The steps of the login the server took, in order: usually one (AUTH-10).
    steps: Mutex<Vec<Login>>,
}

impl Said<'_> {
    /// Keeps `login` as a step of the login when the server took it.
    fn step(&self, login: impl FnOnce() -> Login, taken: bool) {
        if taken {
            self.steps.lock().expect("lock poisoned").push(login());
        }
    }

    fn result(&self, method: impl Fn() -> String, result: &AuthResult) {
        self.outcome(
            method,
            match result {
                AuthResult::Success => AuthOutcome::Accepted,
                AuthResult::Failure {
                    remaining_methods, ..
                } => AuthOutcome::Refused {
                    server_offers: offers(remaining_methods),
                },
            },
        );
    }

    fn outcome(&self, method: impl Fn() -> String, outcome: AuthOutcome) {
        self.log.emit(|| LogEvent::Authentication {
            hop: self.hop,
            method: method(),
            outcome,
        });
    }
}

// ----------------------------------------------------------------------------- agent

/// Public key of `identity_file`, to filter the agent's keys: from the `.pub` next to it, from
/// an OpenSSH key's own public part (stored unencrypted, even in a key with a passphrase), from
/// the key itself when it is not encrypted, or from a PuTTY key's own public lines, which are
/// never encrypted (Pageant holds `.ppk` keys). Nothing is asked: an encrypted PEM or PKCS#8
/// key with no `.pub` beside it has no public key to read.
pub(crate) fn public_key_of(identity: &Path) -> Option<PublicKey> {
    let mut pub_path = identity.as_os_str().to_owned();
    pub_path.push(".pub");
    russh::keys::load_public_key(PathBuf::from(pub_path))
        .ok()
        .or_else(|| {
            let text = std::fs::read_to_string(identity).ok()?;
            russh::keys::ssh_key::PrivateKey::from_openssh(&text)
                .ok()
                .map(|k| k.public_key().clone())
                .or_else(|| decode_key(&text, None).ok().map(|k| k.public_key().clone()))
                .or_else(|| ppk_public_key(&text))
        })
}

/// Reads a private key, as russh does: every read of one goes through here. An OpenSSH P-256
/// key with a short private scalar (about one in 512) needed a reader of its own while the
/// `ssh-key` under russh refused it (SSH-162); since `ssh-key` 0.7.0-rc.13 it reads them.
pub(crate) fn decode_key(
    text: &str,
    passphrase: Option<&str>,
) -> Result<PrivateKey, russh::keys::Error> {
    russh::keys::decode_secret_key(text, passphrase)
}

/// The Windows OpenSSH agent's named pipe.
#[cfg(windows)]
pub(crate) const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// What one agent said, for the error when nothing logged in.
enum AgentOutcome {
    /// A key of it logged in.
    Accepted,
    /// It could not be reached, or holds nothing to offer: why, in the person's terms.
    Nothing(String),
    /// The server refused this many of its keys, and offers these methods to go on with.
    Refused(usize, Vec<String>),
}

/// Whether `text` is a key in PuTTY's format (`.ppk`, versions 2 and 3).
fn is_ppk(text: &str) -> bool {
    text.trim_start().starts_with("PuTTY-User-Key-File-")
}

/// The value of a PuTTY key's header line `name: value`, among the lines before its public key.
fn ppk_header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .take_while(|line| !line.starts_with("Public-Lines:"))
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

/// Whether `text` is a PuTTY key encrypted with a passphrase. Reading one without its passphrase
/// fails with an error of the PPK reader, not `KeyIsEncrypted`: its `Encryption` header is what
/// says a passphrase is needed (SDB-528).
fn is_encrypted_ppk(text: &str) -> bool {
    is_ppk(text) && ppk_header(text, "Encryption").is_some_and(|value| value != "none")
}

/// Whether `text` is an encrypted PKCS#8 key (`openssl pkcs8`, `ssh-keygen -m PKCS8` with a
/// passphrase). Read without its passphrase it fails as a malformed key, not `KeyIsEncrypted`,
/// so its header is what says a passphrase is needed.
fn is_encrypted_pkcs8(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim() == "-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

/// The cipher of an encrypted PEM key (`Proc-Type: 4,ENCRYPTED`) that `russh` cannot decrypt:
/// it reads AES-128-CBC only, and takes any other (`DES-EDE3-CBC`, `AES-256-CBC`…) for an
/// unencrypted key that then does not parse. `None` for every other file.
fn unsupported_pem_cipher(text: &str) -> Option<String> {
    let mut lines = text.lines().map(str::trim);
    lines.find(|line| *line == "Proc-Type: 4,ENCRYPTED")?;
    let cipher = lines
        .find_map(|line| line.strip_prefix("DEK-Info:"))
        .and_then(|info| info.split(',').next())
        .map(str::trim)
        .unwrap_or("an unnamed cipher");
    (cipher != "AES-128-CBC").then(|| cipher.to_string())
}

/// A PuTTY key's public key, from its `Public-Lines`, which are stored unencrypted.
fn ppk_public_key(text: &str) -> Option<PublicKey> {
    if !is_ppk(text) {
        return None;
    }
    let mut lines = text.lines();
    let count: usize = lines
        .find_map(|line| line.strip_prefix("Public-Lines:"))?
        .trim()
        .parse()
        .ok()?;
    let base64: String = lines.take(count).map(str::trim).collect();
    russh::keys::parse_public_key_base64(&base64).ok()
}

/// Logs in with an agent's keys: on Unix the agent of `$SSH_AUTH_SOCK`; on Windows the OpenSSH
/// agent's named pipe, then Pageant. When the hop names a key (`identity_file`), only that key
/// is offered (AUTH-2): offering every key an agent holds spends the server's `MaxAuthTries`
/// on keys it will refuse. A named key whose public key cannot be read offers none, rather
/// than all. `tried` gets one entry that says what each agent did.
async fn with_agent(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    tried: &mut Vec<AuthAttempt>,
    said: &Said<'_>,
) -> Result<bool, TransportError> {
    let only = match spec.identity_file.as_deref() {
        None => None,
        Some(path) => match public_key_of(path) {
            Some(key) => Some((path, key)),
            None => {
                let why = format!(
                    "no key offered: the public key of {} cannot be read; put its .pub \
                     beside it",
                    path.display()
                );
                said.outcome(|| "agent".into(), AuthOutcome::Skipped { why: why.clone() });
                tried.push(AuthAttempt::Agent { detail: why });
                return Ok(false);
            }
        },
    };
    let only = only.as_ref().map(|(path, key)| (*path, key));
    let mut described = Vec::new();

    #[cfg(unix)]
    {
        let outcome = match AgentClient::connect_env().await {
            Ok(agent) => agent_identities(session, hop, spec, agent, only, said).await?,
            Err(russh::keys::Error::EnvVar(_)) => {
                AgentOutcome::Nothing("SSH_AUTH_SOCK is not set".into())
            }
            Err(e) => AgentOutcome::Nothing(format!("could not reach it: {e}")),
        };
        log_agent(said, "ssh-agent", &outcome);
        match outcome {
            AgentOutcome::Accepted => return Ok(true),
            other => described.push(describe("ssh-agent", other)),
        }
    }
    #[cfg(windows)]
    {
        // First the Windows OpenSSH agent, then Pageant.
        let outcome = match AgentClient::connect_named_pipe(OPENSSH_AGENT_PIPE).await {
            Ok(agent) => agent_identities(session, hop, spec, agent, only, said).await?,
            Err(_) => AgentOutcome::Nothing("not running".into()),
        };
        log_agent(said, "OpenSSH agent", &outcome);
        match outcome {
            AgentOutcome::Accepted => return Ok(true),
            other => described.push(describe("OpenSSH agent", other)),
        }
        let outcome = match AgentClient::connect_pageant().await {
            Ok(agent) => agent_identities(session, hop, spec, agent, only, said).await?,
            Err(_) => AgentOutcome::Nothing("not running".into()),
        };
        log_agent(said, "Pageant", &outcome);
        match outcome {
            AgentOutcome::Accepted => return Ok(true),
            other => described.push(describe("Pageant", other)),
        }
    }
    tried.push(AuthAttempt::Agent {
        detail: described.join("; "),
    });
    Ok(false)
}

/// What an agent did, for the connection log.
fn log_agent(said: &Said<'_>, name: &str, outcome: &AgentOutcome) {
    let method = || format!("agent ({name})");
    said.outcome(
        method,
        match outcome {
            AgentOutcome::Accepted => AuthOutcome::Accepted,
            AgentOutcome::Nothing(why) => AuthOutcome::Skipped { why: why.clone() },
            AgentOutcome::Refused(_, server_offers) => AuthOutcome::Refused {
                server_offers: server_offers.clone(),
            },
        },
    );
}

/// `name: what it did`, for `tried`.
fn describe(name: &str, outcome: AgentOutcome) -> String {
    match outcome {
        AgentOutcome::Accepted => format!("{name}: accepted"),
        AgentOutcome::Nothing(why) => format!("{name}: {why}"),
        AgentOutcome::Refused(1, _) => format!("{name}: 1 key refused"),
        AgentOutcome::Refused(n, _) => format!("{name}: {n} keys refused"),
    }
}

/// Offers the agent's keys (only the named one, if any) until one logs in.
async fn agent_identities<S>(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    mut agent: AgentClient<S>,
    only: Option<(&Path, &PublicKey)>,
    said: &Said<'_>,
) -> Result<AgentOutcome, TransportError>
where
    S: AgentStream + Unpin + Send + 'static,
{
    let identities = match agent.request_identities().await {
        Ok(identities) => identities,
        Err(e) => {
            return Ok(AgentOutcome::Nothing(format!(
                "could not list its keys: {e}"
            )));
        }
    };
    let held = identities.len();
    let offered: Vec<AgentIdentity> = identities
        .into_iter()
        .filter(|identity| {
            only.is_none_or(|(_, key)| identity.public_key().key_data() == key.key_data())
        })
        .collect();
    if offered.is_empty() {
        return Ok(AgentOutcome::Nothing(match only {
            Some((path, _)) => format!("none of its {held} keys is {}", path.display()),
            None => "it holds no key".into(),
        }));
    }
    let hash = session
        .best_supported_rsa_hash()
        .await
        .map_err(|e| ssh_said(hop, spec, e))?
        .flatten();
    let mut refused = 0;
    let mut server_offers = Vec::new();
    for identity in offered {
        let result = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let login = key_login(&key);
                let result = session
                    .authenticate_publickey_with(&spec.user, key, hash, &mut agent)
                    .await;
                if let Ok(result) = &result {
                    said.step(|| login, took(result));
                }
                result
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let login = certificate_login(&certificate);
                let result = session
                    .authenticate_certificate_with(&spec.user, certificate, hash, &mut agent)
                    .await;
                if let Ok(result) = &result {
                    said.step(|| login, took(result));
                }
                result
            }
        };
        match result {
            Ok(r) if accepted(&r) => return Ok(AgentOutcome::Accepted),
            Ok(AuthResult::Failure {
                remaining_methods, ..
            }) => {
                refused += 1;
                server_offers = offers(&remaining_methods);
            }
            Ok(AuthResult::Success) => return Ok(AgentOutcome::Accepted),
            Err(e) => {
                return Err(hop_error(
                    hop,
                    spec,
                    HopProblem::AgentSigning {
                        detail: format!("{e:?}"),
                    },
                ));
            }
        }
    }
    Ok(AgentOutcome::Refused(refused, server_offers))
}

// ------------------------------------------------------------------------------- key

fn key_candidates(spec: &HopSpec) -> Vec<PathBuf> {
    if let Some(path) = &spec.identity_file {
        return vec![path.clone()];
    }
    default_keys()
}

/// The key files tried when a hop names none: `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa` and
/// `id_mldsa44_ed25519`, those that exist.
pub(crate) fn default_keys() -> Vec<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let Some(home) = std::env::var_os(var) else {
        return Vec::new();
    };
    let ssh = PathBuf::from(home).join(".ssh");
    DEFAULT_KEYS
        .iter()
        .map(|k| ssh.join(k))
        .filter(|p| p.is_file())
        .collect()
}

/// Loads a key, asking for the passphrase if it is encrypted (up to three attempts): an
/// OpenSSH or PEM key that says so when read, or a PuTTY or PKCS#8 key whose header says so.
/// The file is read once. A PEM key encrypted with a cipher that cannot be read says so, and
/// how to rewrite it, without asking.
async fn load_key(
    path: &Path,
    hop: usize,
    spec: &HopSpec,
    ui: &Arc<dyn Interaction>,
) -> Result<PrivateKey, TransportError> {
    load_key_with(path, hop, ui)
        .await
        .map_err(|error| match error {
            KeyLoadError::Cancelled => TransportError::Cancelled,
            KeyLoadError::Problem(problem) => hop_error(hop, spec, HopProblem::Key(problem)),
        })
}

/// Why [`load_key_with`] gave no key: the person cancelled the question, or the file.
pub(crate) enum KeyLoadError {
    Cancelled,
    Problem(KeyProblem),
}

/// [`load_key`], with what went wrong as the key file's alone: a hop's error, or (for the keys
/// page, SSH-135) the key file's.
pub(crate) async fn load_key_with(
    path: &Path,
    hop: usize,
    ui: &Arc<dyn Interaction>,
) -> Result<PrivateKey, KeyLoadError> {
    let fail = KeyLoadError::Problem;
    let reading = |e: &dyn std::fmt::Display| {
        fail(KeyProblem::Unreadable {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })
    };
    let text = std::fs::read_to_string(path).map_err(|e| reading(&e))?;
    if let Some(cipher) = unsupported_pem_cipher(&text) {
        return Err(fail(KeyProblem::UnsupportedCipher {
            path: path.to_path_buf(),
            cipher: cipher.to_string(),
        }));
    }
    if !is_encrypted_ppk(&text) && !is_encrypted_pkcs8(&text) {
        match decode_key(&text, None) {
            Ok(key) => return Ok(key),
            Err(russh::keys::Error::KeyIsEncrypted) => {}
            Err(e) => return Err(reading(&e)),
        }
    }
    // A passphrase remembered for this file (SpelaionDB's ADR-090) is tried before anyone is
    // asked; one that no longer decrypts it (the key changed) is forgotten, and the person is
    // asked.
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut retry = false;
    if let Some(remembered) = ui.remembered_passphrase(&canonical).await {
        if let Ok(key) = decode_key(&text, Some(remembered.expose())) {
            return Ok(key);
        }
        ui.forget_passphrase(&canonical).await;
        retry = true;
    }
    let can_remember = ui.passphrases_kept();
    for attempt in 0..PASSPHRASE_ATTEMPTS {
        let request = SecretRequest::KeyPassphrase {
            hop,
            path: path.to_path_buf(),
            retry: retry || attempt > 0,
            can_remember,
        };
        let answer = ui
            .ask_key_passphrase(&request)
            .await
            .ok_or(KeyLoadError::Cancelled)?;
        if let Ok(key) = decode_key(&text, Some(answer.passphrase.expose())) {
            // Only a passphrase that decrypted the key is remembered, and only when asked.
            if answer.remember && can_remember {
                ui.remember_passphrase(&canonical, &answer.passphrase).await;
            }
            return Ok(key);
        }
    }
    Err(fail(KeyProblem::WrongPassphrase {
        path: path.to_path_buf(),
        asked: PASSPHRASE_ATTEMPTS,
    }))
}

/// How many times a key's passphrase is asked before the key is given up.
const PASSPHRASE_ATTEMPTS: u32 = 3;

/// Tries each key file in turn; `tried` gets one entry per file (`key <path>`), or says that
/// there was none, so a rejection names the keys the server refused.
async fn with_key(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    ui: &Arc<dyn Interaction>,
    tried: &mut Vec<AuthAttempt>,
    said: &Said<'_>,
) -> Result<bool, TransportError> {
    let candidates = key_candidates(spec);
    if candidates.is_empty() {
        let why = format!("none of {} in ~/.ssh", DEFAULT_KEYS.join(", "));
        said.outcome(|| "key".into(), AuthOutcome::Skipped { why: why.clone() });
        tried.push(AuthAttempt::Key {
            path: None,
            detail: Some(why),
        });
    }
    for path in candidates {
        tried.push(AuthAttempt::Key {
            path: Some(path.clone()),
            detail: None,
        });
        let key = Arc::new(load_key(&path, hop, spec, ui).await?);
        // The key by its path and its public fingerprint: never more.
        let named = format!(
            "{} {}",
            path.display(),
            key.public_key().fingerprint(HashAlg::Sha256)
        );

        // An RSA key signs with the strongest hash the server announces, with its certificate
        // as without one.
        let hash = session
            .best_supported_rsa_hash()
            .await
            .map_err(|e| ssh_said(hop, spec, e))?
            .flatten();

        // The key's certificate: the one the server's file names, else the one beside the key
        // (`id_ed25519-cert.pub`), like OpenSSH. A named one that cannot be read, or that is
        // not this key's, says so rather than being skipped.
        if let Some(cert) =
            certificate_for(spec, &path, &key).map_err(|problem| hop_error(hop, spec, problem))?
        {
            let (cert, cert_path) = cert;
            let login = certificate_login(&cert);
            let result = session
                .authenticate_openssh_cert(
                    &spec.user,
                    PrivateKeyWithHashAlg::new(key.clone(), hash),
                    cert,
                )
                .await
                .map_err(|e| ssh_said(hop, spec, e))?;
            said.result(
                || format!("certificate {} of key {named}", cert_path.display()),
                &result,
            );
            said.step(|| login, took(&result));
            if accepted(&result) {
                return Ok(true);
            }
        }

        let login = key_login(key.public_key());
        let result = session
            .authenticate_publickey(&spec.user, PrivateKeyWithHashAlg::new(key, hash))
            .await
            .map_err(|e| ssh_said(hop, spec, e))?;
        said.result(|| format!("key {named}"), &result);
        said.step(|| login, took(&result));
        if accepted(&result) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The certificate to offer with `key` (read from `key_path`): the hop's named certificate,
/// else `<key>-cert.pub` beside the key; `None` when there is neither. A named certificate
/// that cannot be read, or that certifies another key, is an error naming its file; one beside
/// the key that cannot be read is ignored, as OpenSSH does.
fn certificate_for(
    spec: &HopSpec,
    key_path: &Path,
    key: &PrivateKey,
) -> Result<Option<(russh::keys::Certificate, PathBuf)>, HopProblem> {
    let (path, named) = match &spec.certificate {
        Some(named) => (named.clone(), true),
        None => {
            let mut beside = key_path.as_os_str().to_owned();
            beside.push("-cert.pub");
            (PathBuf::from(beside), false)
        }
    };
    let cert = match russh::keys::load_openssh_certificate(&path) {
        Ok(cert) => cert,
        Err(_) if !named => return Ok(None),
        Err(e) => {
            return Err(HopProblem::CertificateUnreadable {
                path,
                detail: e.to_string(),
            });
        }
    };
    if cert.public_key() != key.public_key().key_data() {
        if named {
            return Err(HopProblem::CertificateNotForKey {
                certificate: path,
                key: key_path.to_path_buf(),
            });
        }
        return Ok(None);
    }
    Ok(Some((cert, path)))
}

// -------------------------------------------------------------------------- password

async fn with_password(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    ui: &Arc<dyn Interaction>,
    said: &Said<'_>,
) -> Result<bool, TransportError> {
    if let Some(password) = &spec.password {
        // The route's own (the keychain, a variable, a program): never kept in memory.
        let result = session
            .authenticate_password(&spec.user, password.expose())
            .await
            .map_err(|e| ssh_said(hop, spec, e))?;
        said.result(|| "password".into(), &result);
        said.step(|| Login::Password, took(&result));
        return Ok(accepted(&result));
    }
    let typed = PasswordHop {
        hop,
        user: spec.user.clone(),
        host: spec.host.clone(),
    };
    // A password typed for another connection of the same hop, kept while that one is up
    // (ADR-025). Refused, it is forgotten and the person is asked, as with none.
    if let Some(kept) = ui.typed_password(&typed).await {
        let result = session
            .authenticate_password(&spec.user, kept.expose())
            .await
            .map_err(|e| ssh_said(hop, spec, e))?;
        said.result(|| "password (typed for another connection)".into(), &result);
        said.step(|| Login::Password, took(&result));
        if accepted(&result) {
            ui.typed_password_accepted(&typed, &kept).await;
            return Ok(true);
        }
        ui.forget_typed_password(&typed).await;
    }
    // A password asked for may be remembered, and only once the server accepted it: a wrong
    // one is never kept, in the keychain or in memory.
    let can_remember = ui.password_kept(hop);
    let answer = ui
        .ask_password(&SecretRequest::Password {
            hop,
            user: spec.user.clone(),
            host: spec.host.clone(),
            can_remember,
        })
        .await
        .ok_or(TransportError::Cancelled)?;
    let (password, remember) = (answer.password, answer.remember && can_remember);
    let result = session
        .authenticate_password(&spec.user, password.expose())
        .await
        .map_err(|e| ssh_said(hop, spec, e))?;
    said.result(|| "password".into(), &result);
    said.step(|| Login::Password, took(&result));
    let ok = accepted(&result);
    if ok {
        if remember {
            ui.remember_password(hop, &password).await;
        }
        ui.typed_password_accepted(&typed, &password).await;
    }
    Ok(ok)
}

// -------------------------------------------------------------- keyboard-interactive

async fn with_challenge(
    session: &mut Handle<HopHandler>,
    hop: usize,
    spec: &HopSpec,
    ui: &Arc<dyn Interaction>,
    said: &Said<'_>,
) -> Result<bool, TransportError> {
    let mut response = session
        .authenticate_keyboard_interactive_start(&spec.user, None::<String>)
        .await
        .map_err(|e| ssh_said(hop, spec, e))?;
    // A server may chain several rounds (password and then a 2FA code).
    for _ in 0..10 {
        match response {
            KeyboardInteractiveAuthResponse::Success => {
                said.outcome(|| "keyboard-interactive".into(), AuthOutcome::Accepted);
                said.step(|| Login::KeyboardInteractive, true);
                return Ok(true);
            }
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => {
                said.step(|| Login::KeyboardInteractive, partial_success);
                said.outcome(
                    || "keyboard-interactive".into(),
                    AuthOutcome::Refused {
                        server_offers: offers(&remaining_methods),
                    },
                );
                return Ok(false);
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                instructions,
                prompts,
                ..
            } => {
                let mut answers = Vec::with_capacity(prompts.len());
                for prompt in prompts {
                    let request = SecretRequest::Challenge {
                        hop,
                        host: spec.host.clone(),
                        instructions: instructions.clone(),
                        prompt: prompt.prompt,
                        echo: prompt.echo,
                    };
                    answers.push(
                        ui.ask_secret(&request)
                            .await
                            .ok_or(TransportError::Cancelled)?
                            .expose()
                            .to_string(),
                    );
                }
                response = session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| ssh_said(hop, spec, e))?;
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::{HostInfo, KeyPassphraseAnswer, Secret};

    /// PuTTY keys made with puttygen 0.82 (SDB-528): one RSA and one Ed25519 key, each as PPK
    /// version 2 and version 3 (Argon2id), without and with the passphrase `spelaion-test`, and
    /// two of those with Windows line endings, as PuTTYgen on Windows writes them.
    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ppk")
            .join(name)
    }

    const PLAIN: &[(&str, &str)] = &[
        ("ppk_rsa_v2.ppk", "rsa"),
        ("ppk_rsa_v3.ppk", "rsa"),
        ("ppk_ed25519_v2.ppk", "ed25519"),
        ("ppk_ed25519_v3.ppk", "ed25519"),
    ];

    const ENCRYPTED: &[(&str, &str)] = &[
        ("ppk_rsa_v2_pass.ppk", "rsa"),
        ("ppk_rsa_v3_pass.ppk", "rsa"),
        ("ppk_ed25519_v2_pass.ppk", "ed25519"),
        ("ppk_ed25519_v3_pass.ppk", "ed25519"),
        ("ppk_rsa_v2_pass_crlf.ppk", "rsa"),
        ("ppk_ed25519_v3_pass_crlf.ppk", "ed25519"),
    ];

    /// The OpenSSH public key puttygen exported for `algorithm`'s key.
    fn exported(algorithm: &str) -> PublicKey {
        russh::keys::load_public_key(fixture(&format!("ppk_{algorithm}.pub"))).unwrap()
    }

    /// Answers each passphrase question in turn (`None` cancels), and records the questions.
    struct Answers {
        answers: Mutex<VecDeque<Option<&'static str>>>,
        asked: Mutex<Vec<SecretRequest>>,
    }

    impl Answers {
        fn new(answers: &[Option<&'static str>]) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers.iter().copied().collect()),
                asked: Mutex::new(Vec::new()),
            })
        }

        fn retries(&self) -> Vec<bool> {
            self.asked
                .lock()
                .unwrap()
                .iter()
                .map(|request| match request {
                    SecretRequest::KeyPassphrase { retry, .. } => *retry,
                    other => panic!("only a key's passphrase is asked: {other:?}"),
                })
                .collect()
        }
    }

    #[async_trait]
    impl Interaction for Answers {
        async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
            panic!("no host is checked here")
        }

        async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
            self.asked.lock().unwrap().push(request.clone());
            let answer = self.answers.lock().unwrap().pop_front().flatten();
            answer.map(Secret::new)
        }
    }

    fn spec() -> HopSpec {
        HopSpec {
            host: "bastion".into(),
            port: 22,
            user: "spelaion".into(),
            auth: vec![AuthMethod::Key],
            identity_file: None,
            password: None,
            command: None,
            certificate: None,
        }
    }

    async fn load(name: &str, ui: &Arc<Answers>) -> Result<PrivateKey, TransportError> {
        let ui: Arc<dyn Interaction> = ui.clone();
        load_key(&fixture(name), 0, &spec(), &ui).await
    }

    /// Keeps passphrases by key file, as the desktop app's keychain does (SpelaionDB's
    /// ADR-090), and answers each question in turn with a passphrase and whether to remember
    /// it.
    struct Keeper {
        kept: Mutex<std::collections::HashMap<PathBuf, String>>,
        answers: Mutex<VecDeque<(&'static str, bool)>>,
        asked: Mutex<Vec<SecretRequest>>,
    }

    impl Keeper {
        fn new(kept: &[(PathBuf, &str)], answers: &[(&'static str, bool)]) -> Arc<Self> {
            Arc::new(Self {
                kept: Mutex::new(
                    kept.iter()
                        .map(|(path, value)| (path.clone(), value.to_string()))
                        .collect(),
                ),
                answers: Mutex::new(answers.iter().copied().collect()),
                asked: Mutex::new(Vec::new()),
            })
        }

        fn kept(&self, path: &Path) -> Option<String> {
            self.kept.lock().unwrap().get(path).cloned()
        }
    }

    #[async_trait]
    impl Interaction for Keeper {
        async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
            panic!("no host is checked here")
        }

        async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
            panic!("a key's passphrase is asked through ask_key_passphrase")
        }

        async fn ask_key_passphrase(&self, request: &SecretRequest) -> Option<KeyPassphraseAnswer> {
            self.asked.lock().unwrap().push(request.clone());
            let (passphrase, remember) = self.answers.lock().unwrap().pop_front()?;
            Some(KeyPassphraseAnswer {
                passphrase: Secret::new(passphrase.to_string()),
                remember,
            })
        }

        fn passphrases_kept(&self) -> bool {
            true
        }

        async fn remembered_passphrase(&self, key: &Path) -> Option<Secret> {
            self.kept(key).map(Secret::new)
        }

        async fn remember_passphrase(&self, key: &Path, passphrase: &Secret) {
            self.kept
                .lock()
                .unwrap()
                .insert(key.to_path_buf(), passphrase.expose().to_string());
        }

        async fn forget_passphrase(&self, key: &Path) {
            self.kept.lock().unwrap().remove(key);
        }
    }

    fn canonical(name: &str) -> PathBuf {
        std::fs::canonicalize(fixture(name)).unwrap()
    }

    async fn load_with(name: &str, ui: &Arc<Keeper>) -> Result<PrivateKey, TransportError> {
        let ui: Arc<dyn Interaction> = ui.clone();
        load_key(&fixture(name), 0, &spec(), &ui).await
    }

    #[tokio::test]
    async fn a_remembered_passphrase_opens_the_key_without_asking() {
        let name = "ppk_ed25519_v3_pass.ppk";
        let ui = Keeper::new(&[(canonical(name), "spelaion-test")], &[]);
        let key = load_with(name, &ui).await.unwrap();
        assert_eq!(key.public_key().key_data(), exported("ed25519").key_data());
        assert!(ui.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_remembered_passphrase_that_no_longer_works_is_forgotten_and_asked() {
        let name = "ppk_rsa_v2_pass.ppk";
        let ui = Keeper::new(
            &[(canonical(name), "an old one")],
            &[("spelaion-test", false)],
        );
        load_with(name, &ui).await.unwrap();
        let asked = ui.asked.lock().unwrap().clone();
        assert!(
            matches!(
                asked.as_slice(),
                [SecretRequest::KeyPassphrase {
                    retry: true,
                    can_remember: true,
                    ..
                }]
            ),
            "{asked:?}"
        );
        assert_eq!(ui.kept(&canonical(name)), None, "dropped, and not ticked");
    }

    #[tokio::test]
    async fn only_a_passphrase_that_worked_is_remembered_and_only_when_asked() {
        let name = "ppk_ed25519_v2_pass.ppk";
        // Ticked on a wrong one, then on the right one: only the right one is kept.
        let ui = Keeper::new(&[], &[("wrong", true), ("spelaion-test", true)]);
        load_with(name, &ui).await.unwrap();
        assert_eq!(ui.kept(&canonical(name)).as_deref(), Some("spelaion-test"));
        // Not ticked: nothing is kept.
        let ui = Keeper::new(&[], &[("spelaion-test", false)]);
        load_with(name, &ui).await.unwrap();
        assert_eq!(ui.kept(&canonical(name)), None);
        // Three wrong ones, each ticked: nothing is kept.
        let ui = Keeper::new(&[], &[("a", true), ("b", true), ("c", true)]);
        assert!(load_with(name, &ui).await.is_err());
        assert_eq!(ui.kept(&canonical(name)), None);
    }

    #[tokio::test]
    async fn an_interaction_that_keeps_nothing_is_never_offered_to_remember() {
        let ui = Answers::new(&[Some("spelaion-test")]);
        load("ppk_rsa_v3_pass.ppk", &ui).await.unwrap();
        let asked = ui.asked.lock().unwrap().clone();
        assert!(
            matches!(
                asked.as_slice(),
                [SecretRequest::KeyPassphrase {
                    can_remember: false,
                    ..
                }]
            ),
            "{asked:?}"
        );
    }

    #[tokio::test]
    async fn putty_keys_without_a_passphrase_load_without_asking() {
        for (name, algorithm) in PLAIN {
            let ui = Answers::new(&[]);
            let key = load(name, &ui).await.unwrap();
            assert_eq!(
                key.public_key().key_data(),
                exported(algorithm).key_data(),
                "{name}"
            );
            assert!(ui.retries().is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn putty_keys_with_a_passphrase_ask_for_it_again_after_a_wrong_one() {
        for (name, algorithm) in ENCRYPTED {
            let ui = Answers::new(&[Some("wrong"), Some("spelaion-test")]);
            let key = load(name, &ui).await.unwrap();
            assert_eq!(
                key.public_key().key_data(),
                exported(algorithm).key_data(),
                "{name}"
            );
            assert_eq!(ui.retries(), [false, true], "{name}");
        }
    }

    #[tokio::test]
    async fn three_wrong_passphrases_end_with_wrong_passphrase() {
        let ui = Answers::new(&[
            Some("first-wrong"),
            Some("second-wrong"),
            Some("third-wrong"),
            Some("spelaion-test"),
        ]);
        match load("ppk_ed25519_v3_pass.ppk", &ui).await {
            Err(error @ TransportError::Hop { .. }) => {
                let shown = format!("{error} {error:?}");
                assert!(
                    shown.contains("wrong passphrase for ") && shown.contains("asked 3 times"),
                    "{shown}"
                );
                // No passphrase tried is in the error.
                assert!(!shown.contains("-wrong"), "{shown}");
            }
            other => panic!("three attempts at most: {:?}", other.map(|_| ())),
        }
        assert_eq!(ui.retries(), [false, true, true]);
    }

    /// A key file of this test's own, removed afterwards.
    struct TempKey(PathBuf);

    impl TempKey {
        fn new(name: &str, content: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!("spelaion-{name}-{}", std::process::id()));
            std::fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for TempKey {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// An encrypted PKCS#8 key fails to read without its passphrase as a malformed key, not
    /// as an encrypted one: its header is what makes it ask (it used to say "reading" and stop).
    #[tokio::test]
    async fn an_encrypted_pkcs8_key_asks_for_its_passphrase() {
        let key = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[5; 32],
        ));
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem_encrypted(&key, b"spelaion-test", 16, &mut pem).unwrap();
        let file = TempKey::new("pkcs8", &pem);
        let ui = Answers::new(&[Some("wrong"), Some("spelaion-test")]);
        let dyn_ui: Arc<dyn Interaction> = ui.clone();
        let loaded = load_key(&file.0, 0, &spec(), &dyn_ui).await.unwrap();
        assert_eq!(loaded.public_key().key_data(), key.public_key().key_data());
        assert_eq!(ui.retries(), [false, true]);
    }

    /// A PEM key encrypted with a cipher `russh` cannot decrypt is not asked for a passphrase
    /// that could never work: the error names the cipher and the way to rewrite the key.
    #[tokio::test]
    async fn a_pem_key_with_a_cipher_that_cannot_be_read_says_how_to_rewrite_it() {
        for cipher in ["DES-EDE3-CBC", "AES-256-CBC"] {
            let pem = format!(
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                 DEK-Info: {cipher},0011223344556677\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
            );
            let file = TempKey::new("pem-cipher", pem.as_bytes());
            let ui = Answers::new(&[Some("spelaion-test")]);
            let dyn_ui: Arc<dyn Interaction> = ui.clone();
            match load_key(&file.0, 0, &spec(), &dyn_ui).await {
                Err(TransportError::Hop {
                    problem: HopProblem::Key(problem @ KeyProblem::UnsupportedCipher { .. }),
                    ..
                }) => {
                    let message = problem.to_string();
                    assert!(message.contains(cipher), "{message}");
                    assert!(message.contains("ssh-keygen -p -f"), "{message}");
                }
                other => panic!("{cipher}: {:?}", other.map(|_| ())),
            }
            assert!(ui.retries().is_empty(), "{cipher}: nothing asked");
        }
        assert_eq!(
            unsupported_pem_cipher("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n"),
            None
        );
        assert_eq!(
            unsupported_pem_cipher("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n"),
            None,
            "the one russh reads"
        );
        assert!(is_encrypted_pkcs8(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nAAAA\r\n"
        ));
        assert!(!is_encrypted_pkcs8("-----BEGIN PRIVATE KEY-----\nAAAA\n"));
    }

    #[tokio::test]
    async fn cancelling_the_question_cancels() {
        let ui = Answers::new(&[None]);
        let result = load("ppk_rsa_v2_pass.ppk", &ui).await;
        assert!(
            matches!(result, Err(TransportError::Cancelled)),
            "{:?}",
            result.map(|_| ())
        );
    }

    #[tokio::test]
    async fn a_file_that_is_no_key_says_so_without_asking() {
        let ui = Answers::new(&[Some("spelaion-test")]);
        match load("ppk_rsa.pub", &ui).await {
            Err(TransportError::Hop {
                problem: HopProblem::Key(problem @ KeyProblem::Unreadable { .. }),
                ..
            }) => {
                let message = problem.to_string();
                assert!(message.starts_with("reading "), "{message}")
            }
            other => panic!("not a private key: {:?}", other.map(|_| ())),
        }
        assert!(ui.retries().is_empty());
        // A PuTTY key whose header says it is not encrypted, but which cannot be read, is not
        // asked for a passphrase either.
        assert!(!is_encrypted_ppk(
            "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\n"
        ));
        assert!(is_encrypted_ppk(
            "PuTTY-User-Key-File-2: ssh-rsa\r\nEncryption: aes256-cbc\r\n"
        ));
        assert!(!is_encrypted_ppk(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nEncryption: x\n"
        ));
    }

    /// An OpenSSH key with a passphrase and no `.pub` beside it: its public part is stored
    /// unencrypted, so the agent filter knows the key without asking for the passphrase.
    #[test]
    fn the_agent_filter_reads_an_encrypted_openssh_keys_public_key() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/openssh/ed25519_pass");
        let mut beside = path.as_os_str().to_owned();
        beside.push(".pub");
        assert!(!PathBuf::from(beside).exists(), "the fixture has no .pub");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(matches!(
            russh::keys::decode_secret_key(&text, None),
            Err(russh::keys::Error::KeyIsEncrypted)
        ));
        let decrypted = russh::keys::decode_secret_key(&text, Some("spelaion-test")).unwrap();
        let read = public_key_of(&path).expect("read without the passphrase");
        assert_eq!(read.key_data(), decrypted.public_key().key_data());
    }

    fn openssh_fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/openssh")
            .join(name)
    }

    /// SSH-162: an OpenSSH P-256 key whose private scalar is 31 bytes, as OpenSSH writes about
    /// one P-256 key in 512, which the `ssh-key` under russh 0.65 refused (`length invalid`). It
    /// loads, without a passphrase and with one (wrong first, asked again), it is the key its
    /// `.pub` names, and its public part is read without the passphrase. The fixtures were made
    /// for this, so the case no longer depends on a key generated by chance.
    #[tokio::test]
    async fn a_p256_key_with_a_short_scalar_loads() {
        let plain = openssh_fixture("ecdsa_short");
        let text = std::fs::read_to_string(&plain).unwrap();
        let expected = russh::keys::load_public_key(openssh_fixture("ecdsa_short.pub")).unwrap();
        // russh's own reader reads it (`ssh-key` 0.7.0-rc.13), as the same key, with nothing
        // of ours in between; the encrypted one with its passphrase, and with a wrong one or
        // none it is the error that makes the loader ask again.
        let usual = russh::keys::decode_secret_key(&text, None).expect("ssh-key reads it");
        assert_eq!(usual.public_key().key_data(), expected.key_data());
        let encrypted_text = std::fs::read_to_string(openssh_fixture("ecdsa_short_pass")).unwrap();
        let usual = russh::keys::decode_secret_key(&encrypted_text, Some("spelaion-test"))
            .expect("ssh-key reads it with its passphrase");
        assert_eq!(usual.public_key().key_data(), expected.key_data());
        assert!(matches!(
            russh::keys::decode_secret_key(&encrypted_text, None),
            Err(russh::keys::Error::KeyIsEncrypted)
        ));
        assert!(russh::keys::decode_secret_key(&encrypted_text, Some("wrong")).is_err());

        let ui: Arc<dyn Interaction> = Answers::new(&[]);
        let key = load_key(&plain, 0, &spec(), &ui).await.expect("loads");
        assert_eq!(key.public_key().key_data(), expected.key_data());

        let encrypted = openssh_fixture("ecdsa_short_pass");
        let answers = Answers::new(&[Some("wrong"), Some("spelaion-test")]);
        let ui: Arc<dyn Interaction> = answers.clone();
        let key = load_key(&encrypted, 0, &spec(), &ui).await.expect("loads");
        assert_eq!(key.public_key().key_data(), expected.key_data());
        assert_eq!(answers.retries(), [false, true]);
        assert_eq!(
            public_key_of(&encrypted).map(|k| k.key_data().clone()),
            Some(expected.key_data().clone())
        );

        // The same key signs, and its signature verifies with the public key the file names.
        let signed = russh::keys::ssh_key::SshSig::sign(
            &key,
            "spelaion-test",
            russh::keys::HashAlg::Sha256,
            b"message",
        )
        .expect("signs");
        expected
            .verify("spelaion-test", b"message", &signed)
            .expect("verifies with the .pub");
    }

    /// A damaged short key is refused, never read as another key.
    #[test]
    fn a_damaged_short_key_is_refused() {
        let plain = std::fs::read_to_string(openssh_fixture("ecdsa_short")).unwrap();
        let damaged = plain.replacen('A', "B", 3);
        assert!(decode_key(&damaged, None).is_err());
    }

    #[test]
    fn what_each_agent_did_is_said_in_the_persons_terms() {
        assert_eq!(
            describe("Pageant", AgentOutcome::Nothing("not running".into())),
            "Pageant: not running"
        );
        assert_eq!(
            describe("ssh-agent", AgentOutcome::Refused(1, Vec::new())),
            "ssh-agent: 1 key refused"
        );
        assert_eq!(
            describe("OpenSSH agent", AgentOutcome::Refused(3, Vec::new())),
            "OpenSSH agent: 3 keys refused"
        );
    }

    #[test]
    fn the_agent_filter_reads_an_encrypted_putty_keys_public_key() {
        for (name, algorithm) in PLAIN.iter().chain(ENCRYPTED) {
            let key = public_key_of(&fixture(name)).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(key.key_data(), exported(algorithm).key_data(), "{name}");
        }
    }

    // --- how the person logged in (AUTH-10, SSH-221) ----------------------------------------

    fn random(algorithm: russh::keys::Algorithm) -> PrivateKey {
        PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap()
    }

    /// A user certificate of `key`, signed by `authority`.
    fn user_certificate(key: &PrivateKey, authority: &PrivateKey) -> russh::keys::Certificate {
        use russh::keys::ssh_key::certificate::{Builder, CertType};
        let mut builder =
            Builder::new([3u8; 16], key.public_key().key_data().clone(), 0, u64::MAX).unwrap();
        builder.cert_type(CertType::User).unwrap();
        builder.key_id("person").unwrap();
        builder.valid_principal("spelaion").unwrap();
        builder.sign(authority).unwrap()
    }

    const HYBRID: russh::keys::Algorithm = russh::keys::Algorithm::MlDsa44Ed25519;
    const ED25519: russh::keys::Algorithm = russh::keys::Algorithm::Ed25519;

    #[test]
    fn a_key_logs_in_post_quantum_only_when_hybrid() {
        assert_eq!(
            key_login(random(ED25519).public_key()),
            Login::Key {
                algorithm: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
        assert_eq!(
            key_login(random(HYBRID).public_key()),
            Login::Key {
                algorithm: HYBRID.to_string(),
                post_quantum: true,
            }
        );
        // ECDSA and RSA are classical too.
        let ecdsa = random(russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        });
        assert_eq!(key_login(ecdsa.public_key()).post_quantum(), Some(false));
    }

    #[test]
    fn a_certificate_logs_in_post_quantum_only_with_a_hybrid_key_and_authority() {
        let (hybrid, classical) = (random(HYBRID), random(ED25519));
        let (hybrid_ca, classical_ca) = (random(HYBRID), random(ED25519));
        let said =
            |key: &PrivateKey, ca: &PrivateKey| certificate_login(&user_certificate(key, ca));
        assert_eq!(
            said(&hybrid, &hybrid_ca),
            Login::Certificate {
                algorithm: HYBRID.to_string(),
                authority: HYBRID.to_string(),
                post_quantum: true,
            }
        );
        assert_eq!(
            said(&hybrid, &classical_ca),
            Login::Certificate {
                algorithm: HYBRID.to_string(),
                authority: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
        assert_eq!(said(&classical, &hybrid_ca).post_quantum(), Some(false));
        assert_eq!(said(&classical, &classical_ca).post_quantum(), Some(false));
    }

    #[test]
    fn a_password_or_a_challenge_has_no_key_of_the_persons() {
        assert_eq!(Login::Password.post_quantum(), None);
        assert_eq!(Login::KeyboardInteractive.post_quantum(), None);
    }

    /// A login of several steps is said by its weakest key, whatever else was asked with it.
    #[test]
    fn a_login_of_several_steps_is_said_by_its_weakest_key() {
        let hybrid = Login::Key {
            algorithm: HYBRID.to_string(),
            post_quantum: true,
        };
        let classical = Login::Key {
            algorithm: "ssh-ed25519".into(),
            post_quantum: false,
        };
        assert_eq!(Login::of_steps(Vec::new()), None);
        assert_eq!(
            Login::of_steps(vec![Login::Password]),
            Some(Login::Password)
        );
        // A key, then a password: the key.
        for key in [&hybrid, &classical] {
            assert_eq!(
                Login::of_steps(vec![key.clone(), Login::KeyboardInteractive]).as_ref(),
                Some(key)
            );
        }
        // A classical key anywhere decides; with none, the last key.
        assert_eq!(
            Login::of_steps(vec![hybrid.clone(), classical.clone()]),
            Some(classical.clone())
        );
        assert_eq!(
            Login::of_steps(vec![Login::Password, hybrid.clone()]),
            Some(hybrid)
        );
        assert_eq!(
            Login::of_steps(vec![Login::Password, Login::KeyboardInteractive]),
            Some(Login::KeyboardInteractive)
        );
    }
}

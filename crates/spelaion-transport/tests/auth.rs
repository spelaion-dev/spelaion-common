//! Authentication with keys and passwords against the servers in `testing/docker` (its README
//! has the servers, the variables and the keys): every key format a person may have, a
//! passphrase asked at most three times, a wrong passphrase and a wrong password, each with an
//! error that says what failed and holds no secret.
//!
//! Every test goes straight to the target (`SPELAION_TEST_SSH_TARGET`), which accepts keys and
//! the password. Without the variables a test says it was skipped, and skipped is not tested.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use spelaion_testing as env;
use spelaion_transport::{
    AuthAttempt, AuthMethod, Connection, ConnectionState, HopSpec, HostInfo, Interaction,
    KnownHosts, NonInteractive, RouteSpec, Secret, SecretRequest, TransportError, connect,
};

/// How long anything a server does may take here.
const LIMIT: Duration = Duration::from_secs(20);

/// The target, reached directly, with its host key pinned in a `known_hosts` of the test's own.
struct Target {
    host: String,
    port: u16,
    keys: PathBuf,
    dir: PathBuf,
}

impl Target {
    /// `None` (said loudly) without testing/docker's variables.
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SSH_TARGET)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let port: u16 = port.parse().expect("port");
        let dir = std::env::temp_dir().join(format!("spelaion-auth-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host_key =
            std::fs::read_to_string(keys.join("hostkeys/target/ssh_host_ed25519_key.pub"))
                .expect("target's host key");
        let typed: Vec<&str> = host_key.split_whitespace().take(2).collect();
        std::fs::write(
            dir.join("known_hosts"),
            format!("[{host}]:{port} {}\n", typed.join(" ")),
        )
        .unwrap();
        Some(Self {
            host: host.to_string(),
            port,
            keys,
            dir,
        })
    }

    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.dir.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        }
    }

    fn hop(&self, auth: Vec<AuthMethod>) -> HopSpec {
        HopSpec {
            host: self.host.clone(),
            port: self.port,
            user: env::SSH_USER.into(),
            auth,
            identity_file: None,
            password: None,
            command: None,
            certificate: None,
        }
    }

    /// A route of one hop that logs in with the key file at `key`.
    fn with_key(&self, key: PathBuf) -> RouteSpec {
        let mut hop = self.hop(vec![AuthMethod::Key]);
        hop.identity_file = Some(key);
        RouteSpec {
            hops: vec![hop],
            ..Default::default()
        }
    }

    /// A route of one hop that logs in with a password, stored or (`None`) asked.
    fn with_password(&self, password: Option<&str>) -> RouteSpec {
        let mut hop = self.hop(vec![AuthMethod::Password]);
        hop.password = password.map(Secret::new);
        RouteSpec {
            hops: vec![hop],
            ..Default::default()
        }
    }

    async fn open(
        &self,
        route: &RouteSpec,
        person: Arc<dyn Interaction>,
    ) -> Result<Connection, TransportError> {
        tokio::time::timeout(LIMIT, connect(route, &self.known(), person, |_| {}))
            .await
            .expect("connects or fails in time")
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The transport's PuTTY key fixtures, which testing/docker's `authorized_keys` lets in.
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ppk")
        .join(name)
}

/// Answers each question in turn (`None` cancels) and records them. A host is never unknown
/// here.
struct Person {
    answers: Mutex<Vec<Option<String>>>,
    asked: Mutex<Vec<SecretRequest>>,
}

impl Person {
    fn answering(answers: &[Option<&str>]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().rev().map(|a| a.map(String::from)).collect()),
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<SecretRequest> {
        self.asked.lock().unwrap().clone()
    }

    /// Whether each passphrase question was a retry; panics on any other question.
    fn passphrase_retries(&self) -> Vec<bool> {
        self.asked()
            .iter()
            .map(|request| match request {
                SecretRequest::KeyPassphrase { retry, .. } => *retry,
                other => panic!("only a key's passphrase is asked: {other:?}"),
            })
            .collect()
    }
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("the target's key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        self.asked.lock().unwrap().push(request.clone());
        self.answers
            .lock()
            .unwrap()
            .pop()
            .flatten()
            .map(Secret::new)
    }
}

/// The error, displayed and debugged, never holds any of `secrets`.
fn holds_none(error: &TransportError, secrets: &[&str]) {
    let shown = format!("{error} | {error:?}");
    for secret in secrets {
        assert!(
            !shown.contains(secret),
            "{secret:?} is in the error: {shown}"
        );
    }
}

/// Every key format a person may have logs in, asking for a passphrase only when the key has
/// one, once when the first answer is right: OpenSSH's own (Ed25519, RSA, ECDSA, and an
/// encrypted one), the older PEM formats (PKCS#1 encrypted with AES-128-CBC, SEC1, PKCS#8
/// encrypted and not), and PuTTY's (versions 2 and 3, RSA and Ed25519, with and without a
/// passphrase, with Windows line endings too).
#[tokio::test]
async fn every_key_format_logs_in() {
    let Some(target) = Target::new("formats") else {
        return;
    };
    let keys = |name: &str| target.keys.join(name);
    let cases: Vec<(&str, PathBuf, bool)> = vec![
        ("OpenSSH Ed25519", keys("id_ed25519"), false),
        ("OpenSSH RSA", keys("id_rsa"), false),
        ("OpenSSH ECDSA", keys("id_ecdsa"), false),
        ("OpenSSH Ed25519, encrypted", keys("id_ed25519_pass"), true),
        ("PKCS#1 RSA, AES-128-CBC", keys("id_rsa_pem"), true),
        ("PKCS#8 RSA, encrypted", keys("id_rsa_pkcs8"), true),
        ("SEC1 ECDSA", keys("id_ecdsa_pem"), false),
        ("PKCS#8 ECDSA", keys("id_ecdsa_pkcs8"), false),
        ("PuTTY v2 RSA", fixture("ppk_rsa_v2.ppk"), false),
        ("PuTTY v3 RSA", fixture("ppk_rsa_v3.ppk"), false),
        ("PuTTY v2 Ed25519", fixture("ppk_ed25519_v2.ppk"), false),
        ("PuTTY v3 Ed25519", fixture("ppk_ed25519_v3.ppk"), false),
        (
            "PuTTY v2 RSA, encrypted",
            fixture("ppk_rsa_v2_pass.ppk"),
            true,
        ),
        (
            "PuTTY v3 RSA, encrypted",
            fixture("ppk_rsa_v3_pass.ppk"),
            true,
        ),
        (
            "PuTTY v2 Ed25519, encrypted",
            fixture("ppk_ed25519_v2_pass.ppk"),
            true,
        ),
        (
            "PuTTY v3 Ed25519, encrypted",
            fixture("ppk_ed25519_v3_pass.ppk"),
            true,
        ),
        (
            "PuTTY v2 RSA, encrypted, CRLF",
            fixture("ppk_rsa_v2_pass_crlf.ppk"),
            true,
        ),
        (
            "PuTTY v3 Ed25519, encrypted, CRLF",
            fixture("ppk_ed25519_v3_pass_crlf.ppk"),
            true,
        ),
    ];
    for (format, path, encrypted) in cases {
        let person = Person::answering(&[Some(env::KEY_PASSPHRASE)]);
        let connection = target
            .open(&target.with_key(path.clone()), person.clone())
            .await
            .unwrap_or_else(|e| panic!("{format} ({}): {e}", path.display()));
        assert_eq!(connection.state(), ConnectionState::Up, "{format}");
        let expected: &[bool] = if encrypted { &[false] } else { &[] };
        assert_eq!(person.passphrase_retries(), expected, "{format}");
        if let [
            SecretRequest::KeyPassphrase {
                hop, path: asked, ..
            },
        ] = person.asked().as_slice()
        {
            assert_eq!((*hop, asked.as_path()), (0, path.as_path()), "{format}");
        }
        connection.close().await;
    }
}

/// A wrong passphrase is asked again, at most three times in all; then the error says the
/// passphrase was wrong for that file, holds none of the answers, and nothing more is asked.
#[tokio::test]
async fn a_wrong_passphrase_is_asked_three_times_then_named() {
    let Some(target) = Target::new("wrong-passphrase") else {
        return;
    };
    let wrong = ["not-it-1", "not-it-2", "not-it-3"];
    for name in ["id_ed25519_pass", "id_rsa_pem", "id_rsa_pkcs8"] {
        let path = target.keys.join(name);
        let person = Person::answering(&[
            Some(wrong[0]),
            Some(wrong[1]),
            Some(wrong[2]),
            Some(env::KEY_PASSPHRASE),
        ]);
        let error = target
            .open(&target.with_key(path.clone()), person.clone())
            .await
            .expect_err("three wrong passphrases do not log in");
        match &error {
            TransportError::Hop {
                hop: 0, problem, ..
            } => {
                assert_eq!(
                    problem.to_string(),
                    format!("wrong passphrase for {} (asked 3 times)", path.display()),
                    "{name}"
                );
            }
            other => panic!("{name}: expected a wrong passphrase, got {other:?}"),
        }
        assert_eq!(person.passphrase_retries(), [false, true, true], "{name}");
        holds_none(&error, &wrong);
    }

    // Wrong, then right: logged in, asked twice.
    let person = Person::answering(&[Some(wrong[0]), Some(env::KEY_PASSPHRASE)]);
    target
        .open(
            &target.with_key(target.keys.join("id_rsa_pkcs8")),
            person.clone(),
        )
        .await
        .expect("the second answer is right")
        .close()
        .await;
    assert_eq!(person.passphrase_retries(), [false, true]);
}

/// With nobody to ask (the MCP server's interaction), an encrypted key is not read and a
/// password that is not stored is not asked: the opening is refused, never left waiting.
#[tokio::test]
async fn nobody_to_ask_refuses_an_encrypted_key_and_an_unstored_password() {
    let Some(target) = Target::new("headless") else {
        return;
    };
    let headless: Arc<dyn Interaction> = Arc::new(NonInteractive);
    for route in [
        target.with_key(target.keys.join("id_ed25519_pass")),
        target.with_key(target.keys.join("id_rsa_pkcs8")),
        target.with_password(None),
    ] {
        let error = target
            .open(&route, headless.clone())
            .await
            .expect_err("nobody can answer");
        assert!(matches!(error, TransportError::Cancelled), "{error:?}");
    }
}

/// A password: stored or asked, right it logs in; wrong it is refused as an authentication
/// error that names the hop, the user and what was tried, and never holds the password.
#[tokio::test]
async fn a_wrong_password_is_refused_and_never_shown() {
    let Some(target) = Target::new("password") else {
        return;
    };
    let nobody: Arc<dyn Interaction> = Arc::new(NonInteractive);
    target
        .open(
            &target.with_password(Some(env::SSH_PASSWORD)),
            nobody.clone(),
        )
        .await
        .expect("the stored password logs in")
        .close()
        .await;
    let person = Person::answering(&[Some(env::SSH_PASSWORD)]);
    target
        .open(&target.with_password(None), person.clone())
        .await
        .expect("the asked password logs in")
        .close()
        .await;
    assert!(
        matches!(
            person.asked().as_slice(),
            [SecretRequest::Password { hop: 0, user, host, can_remember: false }]
                if user == env::SSH_USER && *host == target.host
        ),
        "{:?}",
        person.asked()
    );

    let refused = |error: &TransportError| match error {
        TransportError::Auth {
            hop: 0,
            host,
            user,
            tried,
        } => {
            assert_eq!(
                (host.as_str(), user.as_str()),
                (target.host.as_str(), env::SSH_USER)
            );
            assert_eq!(tried, &[AuthAttempt::Password]);
            let message = error.to_string();
            assert!(
                message.contains(&format!("{}@{}", env::SSH_USER, target.host))
                    && message.contains("authentication rejected (tried: password)"),
                "{message}"
            );
        }
        other => panic!("expected an authentication error, got {other:?}"),
    };
    let stored = "a-wrong-stored-one";
    let error = target
        .open(&target.with_password(Some(stored)), nobody)
        .await
        .expect_err("a wrong stored password is refused");
    refused(&error);
    holds_none(&error, &[stored]);

    let asked = "a-wrong-asked-one";
    let person = Person::answering(&[Some(asked), Some(env::SSH_PASSWORD)]);
    let error = target
        .open(&target.with_password(None), person.clone())
        .await
        .expect_err("a wrong asked password is refused");
    refused(&error);
    holds_none(&error, &[asked]);
    assert_eq!(person.asked().len(), 1, "asked once: {:?}", person.asked());
}

/// A key the server does not accept, then a password: the error names the key file that was
/// refused, so the person knows which one to fix.
#[tokio::test]
async fn a_refused_key_is_named_in_the_error() {
    let Some(target) = Target::new("refused-key") else {
        return;
    };
    // The host certificate authority's key: a valid key that no authorized_keys lists.
    let stranger = target.keys.join("host_ca");
    let mut route = target.with_key(stranger.clone());
    route.hops[0].auth.push(AuthMethod::Password);
    route.hops[0].password = Some(Secret::new("not-the-password"));
    let error = target
        .open(&route, Arc::new(NonInteractive))
        .await
        .expect_err("neither is accepted");
    match &error {
        TransportError::Auth { tried, .. } => {
            assert_eq!(
                tried,
                &[
                    AuthAttempt::Key {
                        path: Some(stranger.clone()),
                        detail: None
                    },
                    AuthAttempt::Password
                ]
            );
        }
        other => panic!("expected an authentication error, got {other:?}"),
    }
    holds_none(&error, &["not-the-password"]);

    // A key file that does not exist says so, with its path.
    let missing = target.dir.join("no-such-key");
    let error = target
        .open(&target.with_key(missing.clone()), Arc::new(NonInteractive))
        .await
        .expect_err("a missing key file");
    assert!(
        matches!(&error, TransportError::Hop { problem, .. }
            if problem.to_string().starts_with(&format!("reading {}", missing.display()))),
        "{error:?}"
    );
}

/// Answers a password question with `password`, asking to remember it, and records what it was
/// asked and what it was told to remember.
struct Remembering {
    password: &'static str,
    kept: bool,
    asked: Mutex<Vec<SecretRequest>>,
    remembered: Mutex<Vec<(usize, String)>>,
}

impl Remembering {
    fn new(password: &'static str, kept: bool) -> Arc<Self> {
        Arc::new(Self {
            password,
            kept,
            asked: Mutex::new(Vec::new()),
            remembered: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl Interaction for Remembering {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("the target's key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("a password is asked through ask_password: {request:?}");
    }

    async fn ask_password(
        &self,
        request: &SecretRequest,
    ) -> Option<spelaion_transport::PasswordAnswer> {
        self.asked.lock().unwrap().push(request.clone());
        Some(spelaion_transport::PasswordAnswer {
            password: Secret::new(self.password),
            remember: true,
        })
    }

    fn password_kept(&self, _hop: usize) -> bool {
        self.kept
    }

    async fn remember_password(&self, hop: usize, password: &Secret) {
        self.remembered
            .lock()
            .unwrap()
            .push((hop, password.expose().to_owned()));
    }
}

/// A password asked for is remembered only when the interaction keeps that hop's password,
/// the person asked to, and the server accepted it: a wrong one is never kept.
#[tokio::test]
async fn an_asked_password_is_remembered_only_once_accepted() {
    let Some(target) = Target::new("remember") else {
        return;
    };
    let route = target.with_password(None);

    let right = Remembering::new(env::SSH_PASSWORD, true);
    target
        .open(&route, right.clone())
        .await
        .expect("the asked password logs in")
        .close()
        .await;
    assert!(matches!(
        right.asked.lock().unwrap().as_slice(),
        [SecretRequest::Password {
            hop: 0,
            can_remember: true,
            ..
        }]
    ));
    assert_eq!(
        right.remembered.lock().unwrap().as_slice(),
        [(0, env::SSH_PASSWORD.to_owned())]
    );

    let wrong = Remembering::new("not-the-password", true);
    let error = target.open(&route, wrong.clone()).await.unwrap_err();
    assert!(matches!(error, TransportError::Auth { .. }), "{error:?}");
    assert!(wrong.remembered.lock().unwrap().is_empty());

    // An interaction that does not keep it is not offered to, nor told to remember.
    let not_kept = Remembering::new(env::SSH_PASSWORD, false);
    target
        .open(&route, not_kept.clone())
        .await
        .expect("the asked password logs in")
        .close()
        .await;
    assert!(matches!(
        not_kept.asked.lock().unwrap().as_slice(),
        [SecretRequest::Password {
            can_remember: false,
            ..
        }]
    ));
    assert!(not_kept.remembered.lock().unwrap().is_empty());

    // A stored password is never remembered again.
    let stored = Remembering::new("unused", true);
    target
        .open(
            &target.with_password(Some(env::SSH_PASSWORD)),
            stored.clone(),
        )
        .await
        .expect("the stored password logs in")
        .close()
        .await;
    assert!(stored.asked.lock().unwrap().is_empty());
    assert!(stored.remembered.lock().unwrap().is_empty());
}

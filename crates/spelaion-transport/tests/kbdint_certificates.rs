//! Keyboard-interactive and OpenSSH user certificates (AUTH-1). Certificates against
//! testing/docker's target, which trusts `keys/user_ca.pub` (its README); keyboard-interactive
//! against a small SSH server of this test's own, since testing/docker's Alpine sshd has none.
//! Without testing/docker's variables the certificate tests say they were skipped, and skipped
//! is not tested.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, Response};
use spelaion_testing as env;
use spelaion_transport::{
    AuthAttempt, AuthMethod, Connection, HopSpec, HostInfo, Interaction, KnownHosts,
    NonInteractive, RouteSpec, Secret, SecretRequest, TransportError, connect,
};

const LIMIT: Duration = Duration::from_secs(20);

async fn open(
    hop: HopSpec,
    known: &KnownHosts,
    person: Arc<dyn Interaction>,
) -> Result<Connection, TransportError> {
    let route = RouteSpec {
        hops: vec![hop],
        ..Default::default()
    };
    tokio::time::timeout(LIMIT, connect(&route, known, person, |_| {}))
        .await
        .expect("connects or fails in time")
}

// --- Certificates ---------------------------------------------------------------------------

struct Target {
    host: String,
    port: u16,
    keys: PathBuf,
    dir: PathBuf,
}

impl Target {
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SSH_TARGET)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let dir = std::env::temp_dir().join(format!("spelaion-cert-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self {
            host: host.into(),
            port: port.parse().expect("port"),
            keys,
            dir,
        })
    }

    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        }
    }

    fn hop(&self, key: PathBuf, certificate: Option<PathBuf>) -> HopSpec {
        HopSpec {
            host: self.host.clone(),
            port: self.port,
            user: env::SSH_USER.into(),
            auth: vec![AuthMethod::Key],
            identity_file: Some(key),
            password: None,
            command: None,
            certificate,
        }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `id_cert` is in no `authorized_keys`: it logs in only with its certificate, found beside
/// the key, or named for the hop (the server's file's `certificate`) when it is elsewhere.
/// Without a certificate it is refused; a named certificate of another key says so.
#[tokio::test]
async fn a_key_logs_in_with_its_certificate_beside_it_or_named() {
    let Some(target) = Target::new("login") else {
        return;
    };
    let nobody: Arc<dyn Interaction> = Arc::new(NonInteractive);

    // Beside the key, as testing/docker writes them.
    open(
        target.hop(target.keys.join("id_cert"), None),
        &target.known(),
        nobody.clone(),
    )
    .await
    .expect("the certificate beside the key")
    .close()
    .await;

    // The key alone (copied without its certificate): refused.
    let alone = target.dir.join("id_cert");
    std::fs::copy(target.keys.join("id_cert"), &alone).unwrap();
    std::fs::copy(
        target.keys.join("id_cert.pub"),
        target.dir.join("id_cert.pub"),
    )
    .unwrap();
    let error = open(
        target.hop(alone.clone(), None),
        &target.known(),
        nobody.clone(),
    )
    .await
    .expect_err("no certificate, and the key is in no authorized_keys");
    assert!(matches!(error, TransportError::Auth { .. }), "{error:?}");

    // The same key with its certificate named, kept elsewhere.
    let elsewhere = target.dir.join("certificates");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let named = elsewhere.join("spelaion.pub");
    std::fs::copy(target.keys.join("id_cert-cert.pub"), &named).unwrap();
    open(
        target.hop(alone.clone(), Some(named.clone())),
        &target.known(),
        nobody.clone(),
    )
    .await
    .expect("the named certificate")
    .close()
    .await;

    // A named certificate that is not this key's, or not there: said, with its file.
    let other_key = target.keys.join("id_ed25519");
    match open(
        target.hop(other_key.clone(), Some(named.clone())),
        &target.known(),
        nobody.clone(),
    )
    .await
    {
        Err(TransportError::Hop { problem, .. }) => assert!(
            problem.to_string().contains(&format!(
                "the certificate {} is not for the key",
                named.display()
            )),
            "{problem}"
        ),
        other => panic!("expected the certificate refused, got {:?}", other.err()),
    }
    let missing = elsewhere.join("missing.pub");
    match open(
        target.hop(alone, Some(missing.clone())),
        &target.known(),
        nobody,
    )
    .await
    {
        Err(TransportError::Hop { problem, .. }) => assert!(
            problem
                .to_string()
                .starts_with(&format!("reading the certificate {}", missing.display())),
            "{problem}"
        ),
        other => panic!("expected the certificate unread, got {:?}", other.err()),
    }
}

// --- Keyboard-interactive ---------------------------------------------------------------------

/// Asks two questions in one round (a password that is not echoed and a code that is), and
/// accepts the right two answers.
#[derive(Clone)]
struct TwoQuestions;

impl russh::server::Handler for TwoQuestions {
    type Error = russh::Error;

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "Two steps".into(),
                instructions: "Answer both".into(),
                prompts: vec![
                    ("Password: ".into(), false),
                    ("Code from your phone: ".into(), true),
                ]
                .into(),
            }),
            Some(answers) => {
                let given: Vec<Vec<u8>> = answers.map(|answer| answer.to_vec()).collect();
                if given == [b"pass-word".to_vec(), b"424242".to_vec()] {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }
}

/// Answers each question with the next answer, and records the questions.
struct Person {
    answers: Mutex<Vec<&'static str>>,
    asked: Mutex<Vec<SecretRequest>>,
}

impl Person {
    fn answering(answers: &[&'static str]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().rev().copied().collect()),
            asked: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("the server's key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        self.asked.lock().unwrap().push(request.clone());
        self.answers.lock().unwrap().pop().map(Secret::new)
    }
}

/// A two-question exchange: each question is asked through `Interaction` with the server's
/// prompt, its instructions and whether to echo; the right answers log in, a wrong one is
/// refused, and with nobody to answer the opening is cancelled.
#[tokio::test]
async fn a_two_question_exchange_is_answered_through_the_prompts() {
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[11; 32]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key.clone()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, TwoQuestions).await {
                    let _ = session.await;
                }
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("spelaion-kbdint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pinned = host_key.public_key().to_openssh().unwrap();
    let pinned: Vec<&str> = pinned.split_whitespace().take(2).collect();
    std::fs::write(
        dir.join("known_hosts"),
        format!("[127.0.0.1]:{port} {}\n", pinned.join(" ")),
    )
    .unwrap();
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(dir.join("known_hosts")),
        app_file: dir.join("app_known_hosts"),
    };
    let hop = HopSpec {
        host: "127.0.0.1".into(),
        port,
        user: "someone".into(),
        auth: vec![AuthMethod::KeyboardInteractive],
        identity_file: None,
        password: None,
        command: None,
        certificate: None,
    };

    let person = Person::answering(&["pass-word", "424242"]);
    open(hop.clone(), &known, person.clone())
        .await
        .expect("both answers right")
        .close()
        .await;
    let asked = person.asked.lock().unwrap().clone();
    match asked.as_slice() {
        [
            SecretRequest::Challenge {
                hop: 0,
                host,
                instructions,
                prompt: first,
                echo: false,
            },
            SecretRequest::Challenge {
                prompt: second,
                echo: true,
                ..
            },
        ] => {
            assert_eq!(host, "127.0.0.1");
            assert_eq!(instructions, "Answer both");
            assert_eq!(
                (first.as_str(), second.as_str()),
                ("Password: ", "Code from your phone: ")
            );
        }
        other => panic!("two questions, as the server asked them: {other:?}"),
    }

    let error = open(
        hop.clone(),
        &known,
        Person::answering(&["pass-word", "000000"]),
    )
    .await
    .expect_err("a wrong code");
    assert!(
        matches!(&error, TransportError::Auth { tried, .. } if tried == &[AuthAttempt::KeyboardInteractive]),
        "{error:?}"
    );

    let error = open(hop, &known, Arc::new(NonInteractive))
        .await
        .expect_err("nobody to answer");
    assert!(matches!(error, TransportError::Cancelled), "{error:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

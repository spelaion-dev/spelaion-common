//! The connection log (TERM-12): what each hop did, from the transport's own events. Against
//! testing/docker (its README) for keys, passphrases and passwords, and against a small SSH
//! server of this test's own for keyboard-interactive, which testing/docker's Alpine servers do
//! not offer. Every test tries to get a secret into the log, and into the file a person would
//! save it to, and finds none.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, Response};
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, AuthOutcome, HopSpec, HostInfo, HostKeyVerdict, Interaction, KnownHosts, LogEvent,
    NonInteractive, RouteSpec, Secret, SecretRequest, TransportError, Via, connect_logged,
};

const LIMIT: Duration = Duration::from_secs(20);

/// The events a connection told, kept as the core would keep them.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<LogEvent>>>);

impl Kept {
    fn sink(&self) -> impl Fn(LogEvent) + Send + Sync + 'static {
        let kept = self.0.clone();
        move |event| kept.lock().unwrap().push(event)
    }

    fn events(&self) -> Vec<LogEvent> {
        self.0.lock().unwrap().clone()
    }

    /// Writes the log as a person would save it (one line per event), reads it back, and checks
    /// that neither the events nor the file hold any of `secrets`.
    fn holds_none(&self, secrets: &[&str], dir: &std::path::Path) {
        let file = dir.join("connection.log");
        let text: String = self
            .events()
            .iter()
            .map(|event| format!("{event}\n"))
            .collect();
        std::fs::write(&file, &text).unwrap();
        let saved = std::fs::read_to_string(&file).unwrap();
        let debugged = format!("{:?}", self.events());
        for secret in secrets {
            assert!(
                !saved.contains(secret),
                "{secret:?} is in the file:\n{saved}"
            );
            assert!(!debugged.contains(secret), "{secret:?} is in the events");
        }
    }
}

/// Answers whatever is asked with the next answer, and records the questions.
struct Person {
    answers: Mutex<Vec<String>>,
}

impl Person {
    fn answering(answers: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().rev().map(ToString::to_string).collect()),
        })
    }
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host is pinned: {host:?}");
    }

    async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
        self.answers.lock().unwrap().pop().map(Secret::new)
    }
}

struct Docker {
    bastion1: (String, u16),
    target: (String, u16),
    keys: PathBuf,
    dir: PathBuf,
}

impl Docker {
    fn new(name: &str) -> Option<Self> {
        let bastion1 = env::address(env::SSH_BASTION)?;
        let target = env::address(env::SSH_TARGET)?;
        let keys = env::keys()?;
        let split = |addr: String| {
            let (host, port) = addr.rsplit_once(':').expect("host:port");
            (host.to_string(), port.parse::<u16>().expect("port"))
        };
        let dir = std::env::temp_dir().join(format!("spelaion-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self {
            bastion1: split(bastion1),
            target: split(target),
            keys,
            dir,
        })
    }

    fn hop(&self, host: &str, port: u16, auth: Vec<AuthMethod>, key: Option<&str>) -> HopSpec {
        HopSpec {
            host: host.into(),
            port,
            user: env::SSH_USER.into(),
            auth,
            identity_file: key.map(|key| self.keys.join(key)),
            password: None,
            command: None,
            certificate: None,
        }
    }

    async fn open(
        &self,
        hops: Vec<HopSpec>,
        person: Arc<dyn Interaction>,
        kept: &Kept,
    ) -> Result<spelaion_transport::Connection, TransportError> {
        let route = RouteSpec {
            hops,
            ..Default::default()
        };
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        };
        tokio::time::timeout(
            LIMIT,
            connect_logged(&route, &known, person, |_| {}, kept.sink()),
        )
        .await
        .expect("connects or fails in time")
    }
}

impl Drop for Docker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A login that fails at the second of two hops: the log shows each hop in order (how it was
/// reached, what it agreed, its host key and the line that trusted it), which hop refused, what
/// was tried there and what the server offers, and that hop's failure. The password tried is
/// in neither the log nor its file.
#[tokio::test]
async fn a_failed_login_through_two_hops_shows_which_hop_refused_and_what_was_tried() {
    let Some(docker) = Docker::new("two-hops") else {
        return;
    };
    let (bastion2, port2) = env::inside::BASTION2.rsplit_once(':').expect("host:port");
    let password = "log-test-password-never-shown";
    let mut second = docker.hop(
        bastion2,
        port2.parse().expect("port"),
        vec![AuthMethod::Key, AuthMethod::Password],
        Some("id_ed25519"),
    );
    second.user = "nobody".into();
    second.password = Some(Secret::new(password));
    let kept = Kept::default();
    let error = docker
        .open(
            vec![
                docker.hop(
                    &docker.bastion1.0,
                    docker.bastion1.1,
                    vec![AuthMethod::Key],
                    Some("id_ed25519"),
                ),
                second,
            ],
            Arc::new(NonInteractive),
            &kept,
        )
        .await
        .expect_err("nobody is not a user of bastion2");
    assert!(
        matches!(error, TransportError::Auth { hop: 1, .. }),
        "{error:?}"
    );
    let events = kept.events();
    let of = |hop: usize| -> Vec<&LogEvent> {
        events
            .iter()
            .filter(|event| match event {
                LogEvent::Reaching { hop: h, .. }
                | LogEvent::Negotiated { hop: h, .. }
                | LogEvent::HostKey { hop: h, .. }
                | LogEvent::Authentication { hop: h, .. }
                | LogEvent::HopUp { hop: h }
                | LogEvent::HopFailed { hop: h, .. } => *h == hop,
                LogEvent::ChannelOpened { .. } => false,
            })
            .collect()
    };
    // Hop 1: reached over TCP, agreed, trusted by testing/docker's known_hosts, logged in.
    let first = of(0);
    assert!(
        matches!(first[0], LogEvent::Reaching { via: Via::Tcp, .. }),
        "{first:?}"
    );
    assert!(
        first.iter().any(|e| matches!(e, LogEvent::Negotiated { server, .. } if server.starts_with("SSH-2.0-OpenSSH"))),
        "{first:?}"
    );
    assert!(
        first.iter().any(|e| matches!(e, LogEvent::HostKey { verdict: HostKeyVerdict::Trusted { file, line }, .. }
            if *file == docker.keys.join("known_hosts") && *line > 0)),
        "{first:?}"
    );
    assert!(
        first.iter().any(|e| matches!(e, LogEvent::Authentication { method, outcome: AuthOutcome::Accepted, .. } if method.starts_with("key "))),
        "{first:?}"
    );
    assert!(
        matches!(first.last(), Some(LogEvent::HopUp { hop: 0 })),
        "{first:?}"
    );
    // Hop 2: reached through hop 1, refused: the key, then the password, each refused with
    // what the server offers; then the hop's failure.
    let second = of(1);
    assert!(
        matches!(
            second[0],
            LogEvent::Reaching {
                via: Via::PreviousHop,
                ..
            }
        ),
        "{second:?}"
    );
    let tried: Vec<(&str, &AuthOutcome)> = second
        .iter()
        .filter_map(|e| match e {
            LogEvent::Authentication {
                method, outcome, ..
            } => Some((method.as_str(), outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(tried.len(), 2, "{tried:?}");
    assert!(
        tried[0].0.starts_with("key ") && tried[0].0.contains("SHA256:"),
        "{tried:?}"
    );
    assert_eq!(tried[1].0, "password");
    for (method, outcome) in &tried {
        assert!(
            matches!(outcome, AuthOutcome::Refused { server_offers } if server_offers.contains(&"publickey".to_string())),
            "{method}: {outcome:?}"
        );
    }
    assert!(
        matches!(second.last(), Some(LogEvent::HopFailed { hop: 1, message }) if message.contains("nobody@")),
        "{second:?}"
    );
    // The lines a person reads say the same.
    let text: Vec<String> = events.iter().map(ToString::to_string).collect();
    assert!(
        text.iter().any(|line| line
            .starts_with("hop 2: authentication password: refused (the server offers publickey")),
        "{text:#?}"
    );
    kept.holds_none(&[password], &docker.dir);
}

/// A key's passphrase, wrong then right, and a password, wrong then right: none of them in
/// the log or its file, though each attempt is.
#[tokio::test]
async fn passphrases_and_passwords_never_reach_the_log() {
    let Some(docker) = Docker::new("secrets") else {
        return;
    };
    let kept = Kept::default();
    let (host, port) = docker.target.clone();
    let wrong = "log-test-wrong-passphrase";
    let connection = docker
        .open(
            vec![docker.hop(&host, port, vec![AuthMethod::Key], Some("id_ed25519_pass"))],
            Person::answering(&[wrong, env::KEY_PASSPHRASE]),
            &kept,
        )
        .await
        .expect("the second passphrase is right");
    connection.close().await;

    let wrong_password = "log-test-wrong-password";
    let mut hop = docker.hop(&host, port, vec![AuthMethod::Password], None);
    hop.password = Some(Secret::new(wrong_password));
    docker
        .open(vec![hop.clone()], Arc::new(NonInteractive), &kept)
        .await
        .expect_err("a wrong password");
    hop.password = None;
    docker
        .open(vec![hop], Person::answering(&[env::SSH_PASSWORD]), &kept)
        .await
        .expect("the asked password is right")
        .close()
        .await;
    let passwords: Vec<AuthOutcome> = kept
        .events()
        .into_iter()
        .filter_map(|e| match e {
            LogEvent::Authentication {
                method, outcome, ..
            } if method == "password" => Some(outcome),
            _ => None,
        })
        .collect();
    assert!(
        matches!(
            passwords.as_slice(),
            [AuthOutcome::Refused { .. }, AuthOutcome::Accepted]
        ),
        "{passwords:?}"
    );
    kept.holds_none(
        &[
            wrong,
            env::KEY_PASSPHRASE,
            wrong_password,
            env::SSH_PASSWORD,
        ],
        &docker.dir,
    );
}

// --- Keyboard-interactive, against a server of this test's own ---------------------------

/// Asks one question and accepts `answer`.
#[derive(Clone)]
struct Questions {
    answer: &'static str,
}

impl russh::server::Handler for Questions {
    type Error = russh::Error;

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("One-time code: ".into(), false)].into(),
            }),
            Some(mut answers) => {
                let given = answers.next();
                if given.as_deref() == Some(self.answer.as_bytes()) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }
}

/// A one-question keyboard-interactive login, answered wrong and then right: the answers are
/// in neither the log nor its file, though both attempts are.
#[tokio::test]
async fn keyboard_interactive_answers_never_reach_the_log() {
    let answer = "log-test-one-time-code";
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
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
                if let Ok(session) =
                    russh::server::run_stream(config, socket, Questions { answer }).await
                {
                    let _ = session.await;
                }
            });
        }
    });

    let dir = std::env::temp_dir().join(format!("spelaion-log-ki-{}", std::process::id()));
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
    let route = RouteSpec {
        hops: vec![HopSpec {
            host: "127.0.0.1".into(),
            port,
            user: "someone".into(),
            auth: vec![AuthMethod::KeyboardInteractive],
            identity_file: None,
            password: None,
            command: None,
            certificate: None,
        }],
        ..Default::default()
    };
    let kept = Kept::default();
    let wrong = "log-test-wrong-code";
    let refused = tokio::time::timeout(
        LIMIT,
        connect_logged(
            &route,
            &known,
            Person::answering(&[wrong]),
            |_| {},
            kept.sink(),
        ),
    )
    .await
    .expect("in time");
    assert!(
        matches!(refused, Err(TransportError::Auth { .. })),
        "{:?}",
        refused.err()
    );
    let connection = tokio::time::timeout(
        LIMIT,
        connect_logged(
            &route,
            &known,
            Person::answering(&[answer]),
            |_| {},
            kept.sink(),
        ),
    )
    .await
    .expect("in time")
    .expect("the right answer");
    connection.close().await;
    let outcomes: Vec<AuthOutcome> = kept
        .events()
        .into_iter()
        .filter_map(|e| match e {
            LogEvent::Authentication {
                method, outcome, ..
            } if method == "keyboard-interactive" => Some(outcome),
            _ => None,
        })
        .collect();
    assert!(
        matches!(
            outcomes.as_slice(),
            [AuthOutcome::Refused { .. }, AuthOutcome::Accepted]
        ),
        "{outcomes:?}"
    );
    kept.holds_none(&[answer, wrong], &dir);
    let _ = std::fs::remove_dir_all(&dir);
}

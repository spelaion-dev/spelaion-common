//! Post-quantum hybrid host keys (ADR-029): a host whose `known_hosts` pins its
//! `ssh-mldsa44-ed25519` key is asked for that key alone and blocks without it, a known
//! classical host is reached exactly as before, and a new host is asked for its hybrid key
//! first, confirmed with it and pinned by it.
//!
//! Against testing/docker's hybrid server (its README): OpenSSH 10.6 with only the hybrid host
//! key (and its certificate from the classical host authority), with the hybrid and a classical
//! one, and with only the classical one. Each test writes its own `known_hosts` from the
//! server's keys in `keys/hostkeys/hybrid`. Without testing/docker's variables they say they
//! were skipped, and skipped is not tested.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, Connection, HopSpec, HostInfo, HostKeyVerdict, Interaction, KnownHosts, LogEvent,
    NonInteractive, RouteSpec, Secret, SecretRequest, TransportError, connect_logged,
};

const LIMIT: Duration = Duration::from_secs(20);

/// A server of testing/docker's hybrid container, as a route reaches it.
struct Server {
    host: String,
    port: u16,
    keys: PathBuf,
}

impl Server {
    fn at(var: &str) -> Option<Self> {
        let addr = env::address(var)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        Some(Self {
            host: host.into(),
            port: port.parse().expect("port"),
            keys,
        })
    }

    fn route(&self) -> RouteSpec {
        RouteSpec {
            hops: vec![HopSpec {
                host: self.host.clone(),
                port: self.port,
                user: env::SSH_USER.into(),
                auth: vec![AuthMethod::Key],
                identity_file: Some(self.keys.join("id_ed25519")),
                password: None,
                command: None,
                certificate: None,
            }],
            ..Default::default()
        }
    }

    /// The host as a `known_hosts` names it.
    fn name(&self) -> String {
        format!("[{}]:{}", self.host, self.port)
    }

    /// `type base64` of one of the hybrid server's host keys (`ssh_host_<kind>_key.pub`).
    fn host_key(&self, kind: &str) -> String {
        let file = self
            .keys
            .join("hostkeys")
            .join("hybrid")
            .join(format!("ssh_host_{kind}_key.pub"));
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("{}: {e} (has hybrid-keys run?)", file.display()));
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The `known_hosts` line that pins the server's hybrid key.
    fn hybrid_line(&self) -> String {
        format!("{} {}\n", self.name(), self.host_key("mldsa44_ed25519"))
    }

    /// The `known_hosts` line that pins the server's classical key.
    fn classical_line(&self) -> String {
        format!("{} {}\n", self.name(), self.host_key("ed25519"))
    }
}

/// A folder of its own for one test's `known_hosts` files, removed at the end.
struct Files(PathBuf);

impl Files {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("spelaion-hybrid-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn user(&self) -> PathBuf {
        self.0.join("user_known_hosts")
    }

    fn app(&self) -> PathBuf {
        self.0.join("app").join("known_hosts")
    }

    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.user()),
            app_file: self.app(),
        }
    }

    fn write(file: &Path, content: &str) {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }

    fn read(file: &Path) -> Option<String> {
        std::fs::read_to_string(file).ok()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The person: answers an unknown host as told, and keeps what it was asked.
#[derive(Default)]
struct Person {
    accepts: bool,
    asked: Mutex<Vec<HostInfo>>,
}

impl Person {
    fn asked(&self) -> Vec<HostInfo> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        self.asked.lock().unwrap().push(host.clone());
        self.accepts
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("nothing should be asked here: {request:?}");
    }
}

/// What a connection attempt gave, and the connection log's host key decision, if one was made.
struct Attempt {
    result: Result<Connection, TransportError>,
    host_key: Option<(String, HostKeyVerdict)>,
}

async fn open(server: &Server, known: &KnownHosts, person: Arc<dyn Interaction>) -> Attempt {
    let told: Arc<Mutex<Vec<LogEvent>>> = Arc::default();
    let sink = {
        let told = told.clone();
        move |event| told.lock().unwrap().push(event)
    };
    let result = tokio::time::timeout(
        LIMIT,
        connect_logged(&server.route(), known, person, |_| {}, sink),
    )
    .await
    .expect("connects or fails in time");
    let host_key = told.lock().unwrap().iter().find_map(|event| match event {
        LogEvent::HostKey {
            algorithm, verdict, ..
        } => Some((algorithm.clone(), verdict.clone())),
        _ => None,
    });
    Attempt { result, host_key }
}

/// Connects, and says which host key type the server proved itself with.
async fn connected_with(server: &Server, known: &KnownHosts, person: Arc<Person>) -> String {
    let attempt = open(server, known, person).await;
    let connection = attempt
        .result
        .unwrap_or_else(|e| panic!("connects to {}: {e}", server.name()));
    connection.close().await;
    let (algorithm, verdict) = attempt.host_key.expect("the host key is in the log");
    assert!(
        matches!(
            verdict,
            HostKeyVerdict::Trusted { .. } | HostKeyVerdict::Accepted { .. }
        ),
        "{verdict:?}"
    );
    algorithm
}

/// A host whose file pins only its hybrid key connects with it, asking nothing.
#[tokio::test]
async fn a_pinned_hybrid_key_is_used() {
    let Some(server) = Server::at(env::SSH_HYBRID) else {
        return;
    };
    let files = Files::new("pinned");
    Files::write(&files.user(), &server.hybrid_line());
    let person = Arc::new(Person::default());
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-mldsa44-ed25519"
    );
    assert!(person.asked().is_empty());
    assert_eq!(Files::read(&files.app()), None);
}

/// The person's `known_hosts` as an OpenSSH 10.6 client leaves it: the classical key it was
/// first shown, then the hybrid key it learned. The hybrid key is the one asked for and used,
/// though the server would show either.
#[tokio::test]
async fn the_hybrid_key_beside_a_classical_one_is_the_one_used() {
    let Some(server) = Server::at(env::SSH_HYBRID_BOTH) else {
        return;
    };
    let files = Files::new("both");
    let content = format!("{}{}", server.classical_line(), server.hybrid_line());
    Files::write(&files.user(), &content);
    let person = Arc::new(Person::default());
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-mldsa44-ed25519"
    );
    assert!(person.asked().is_empty());
    assert_eq!(
        Files::read(&files.user()).as_deref(),
        Some(content.as_str())
    );
    assert_eq!(Files::read(&files.app()), None);
}

/// The downgrade (ADR-029): a host whose file pins its hybrid key, and whose server shows only
/// its classical key, is blocked as a changed key is, naming the hybrid line. The classical
/// line beside it, which pins the very key the server shows, does not let it through; no
/// question is asked and nothing is written. The same from the app's own file.
#[tokio::test]
async fn a_pinned_hybrid_host_that_shows_only_its_classical_key_blocks() {
    let Some(server) = Server::at(env::SSH_HYBRID_CLASSICAL) else {
        return;
    };
    let files = Files::new("downgrade");
    let content = format!("{}{}", server.classical_line(), server.hybrid_line());
    for (file, other) in [(files.user(), files.app()), (files.app(), files.user())] {
        Files::write(&file, &content);
        let person = Arc::new(Person {
            accepts: true,
            ..Default::default()
        });
        let attempt = open(&server, &files.known(), person.clone()).await;
        match attempt.result {
            Err(TransportError::HybridHostKeyMissing {
                hop: 0,
                file: named,
                line: 2,
                ..
            }) => assert_eq!(named, file),
            Err(other) => panic!("expected the missing hybrid key to block, got {other}"),
            Ok(_) => panic!("a pinned hybrid host connected without its hybrid key"),
        }
        assert!(person.asked().is_empty(), "nothing is asked about it");
        assert_eq!(Files::read(&file).as_deref(), Some(content.as_str()));
        assert_eq!(Files::read(&other), None, "nothing is written");
        std::fs::remove_file(&file).unwrap();
    }
}

/// A file pinning another hybrid key than the server's: a changed key, blocking.
#[tokio::test]
async fn another_hybrid_key_is_a_changed_key() {
    let Some(server) = Server::at(env::SSH_HYBRID) else {
        return;
    };
    let files = Files::new("changed");
    let fixture = include_str!("fixtures/openssh/mldsa44_ed25519_1.pub");
    let typed_key = fixture.split_whitespace().take(2).collect::<Vec<_>>();
    Files::write(
        &files.user(),
        &format!("{} {}\n", server.name(), typed_key.join(" ")),
    );
    let attempt = open(&server, &files.known(), Arc::new(Person::default())).await;
    assert!(
        matches!(
            attempt.result,
            Err(TransportError::HostKeyChanged { line: 1, .. })
        ),
        "{:?}",
        attempt.result.err()
    );
}

/// A known classical host keeps its classical key (ADR-029): its server also has a hybrid key,
/// and is never asked for it, so it never reads as a changed key.
#[tokio::test]
async fn a_known_classical_host_is_reached_as_before() {
    let Some(server) = Server::at(env::SSH_HYBRID_BOTH) else {
        return;
    };
    let files = Files::new("classical");
    Files::write(&files.user(), &server.classical_line());
    let person = Arc::new(Person::default());
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-ed25519"
    );
    assert!(person.asked().is_empty());
    assert_eq!(Files::read(&files.app()), None);
}

/// A new host whose server has a hybrid key and a classical one is confirmed with the hybrid
/// key, and that key alone is stored, as the line SpelaionDB reads (ADR-029, point 2). The line
/// written then does what any hybrid pin does: the next connection asks nothing, and the host
/// is blocked once its server shows only its classical key.
#[tokio::test]
async fn a_new_host_is_confirmed_and_pinned_with_its_hybrid_key() {
    let (Some(server), Some(downgraded)) = (
        Server::at(env::SSH_HYBRID_BOTH),
        Server::at(env::SSH_HYBRID_CLASSICAL),
    ) else {
        return;
    };
    let files = Files::new("new");
    let person = Arc::new(Person {
        accepts: true,
        ..Default::default()
    });
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-mldsa44-ed25519"
    );
    let asked = person.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].algorithm, "ssh-mldsa44-ed25519");
    assert!(asked[0].post_quantum);
    let written = Files::read(&files.app()).expect("the key is stored");
    assert_eq!(written, server.hybrid_line());
    assert_eq!(Files::read(&files.user()), None, "the user's file is not");

    // Known now: the same key, and no question.
    let person = Arc::new(Person::default());
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-mldsa44-ed25519"
    );
    assert!(person.asked().is_empty());

    // The very line the app wrote, for the listener with only the classical key.
    let line = written.replace(&server.name(), &downgraded.name());
    Files::write(&files.app(), &line);
    let person = Arc::new(Person {
        accepts: true,
        ..Default::default()
    });
    let attempt = open(&downgraded, &files.known(), person.clone()).await;
    match attempt.result {
        Err(TransportError::HybridHostKeyMissing { file, line: 1, .. }) => {
            assert_eq!(file, files.app());
        }
        Err(other) => panic!("expected the missing hybrid key to block, got {other}"),
        Ok(_) => panic!("a host pinned by its hybrid key connected with its classical one"),
    }
    assert!(person.asked().is_empty());
    assert_eq!(Files::read(&files.app()).as_deref(), Some(line.as_str()));
}

/// A new host whose server has only a hybrid key is reached, confirmed and pinned by it.
#[tokio::test]
async fn a_new_host_with_only_a_hybrid_key_is_reached() {
    let Some(server) = Server::at(env::SSH_HYBRID) else {
        return;
    };
    let files = Files::new("new-hybrid-only");
    let person = Arc::new(Person {
        accepts: true,
        ..Default::default()
    });
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-mldsa44-ed25519"
    );
    assert_eq!(person.asked().len(), 1);
    assert_eq!(
        Files::read(&files.app()).as_deref(),
        Some(server.hybrid_line().as_str())
    );
}

/// A new host whose server has no hybrid key is reached as before: asked for the hybrid type
/// first, it shows its classical key, which is confirmed, not called post-quantum, and stored.
#[tokio::test]
async fn a_new_host_without_a_hybrid_key_is_pinned_by_its_classical_one() {
    let Some(server) = Server::at(env::SSH_HYBRID_CLASSICAL) else {
        return;
    };
    let files = Files::new("new-classical");
    let person = Arc::new(Person {
        accepts: true,
        ..Default::default()
    });
    assert_eq!(
        connected_with(&server, &files.known(), person.clone()).await,
        "ssh-ed25519"
    );
    let asked = person.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].algorithm, "ssh-ed25519");
    assert!(!asked[0].post_quantum);
    assert_eq!(
        Files::read(&files.app()).as_deref(),
        Some(server.classical_line().as_str())
    );
}

/// Nothing hybrid is stored without the person: not when they refuse the key, and not on a
/// connection with nobody to ask, which is what an agent's is (ADR-011).
#[tokio::test]
async fn a_new_hosts_hybrid_key_is_stored_only_when_a_person_accepts_it() {
    let Some(server) = Server::at(env::SSH_HYBRID_BOTH) else {
        return;
    };
    let files = Files::new("new-refused");
    let refusing = Arc::new(Person::default());
    let nobody: Arc<dyn Interaction> = Arc::new(NonInteractive);
    for nobody_accepts in [refusing.clone(), nobody] {
        let attempt = open(&server, &files.known(), nobody_accepts).await;
        assert!(
            matches!(
                attempt.result,
                Err(TransportError::HostKeyRejected { hop: 0, .. })
            ),
            "{:?}",
            attempt.result.err()
        );
        assert_eq!(Files::read(&files.app()), None);
        assert_eq!(Files::read(&files.user()), None);
    }
    let asked = refusing.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].algorithm, "ssh-mldsa44-ed25519");
}

/// A hybrid key's host certificate, signed by testing/docker's classical host authority, is
/// trusted by the file's `@cert-authority` line once the file pins the hybrid key (which asks
/// for hybrid keys and their certificates alone). That it is not post-quantum is the padlock's
/// to say (SSH-221).
#[tokio::test]
async fn a_hybrid_certificate_from_a_classical_authority_is_trusted() {
    let Some(server) = Server::at(env::SSH_HYBRID) else {
        return;
    };
    let authority = std::fs::read_to_string(server.keys.join("host_ca.pub")).unwrap();
    let authority = authority
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let files = Files::new("certificate");
    let content = format!(
        "@cert-authority {} {authority}\n{}",
        server.name(),
        server.hybrid_line()
    );
    Files::write(&files.user(), &content);
    let attempt = open(&server, &files.known(), Arc::new(Person::default())).await;
    attempt
        .result
        .unwrap_or_else(|e| panic!("connects with the certificate: {e}"))
        .close()
        .await;
    let (algorithm, verdict) = attempt.host_key.expect("the host key is in the log");
    assert_eq!(algorithm, "ssh-mldsa44-ed25519");
    assert_eq!(
        verdict,
        HostKeyVerdict::Trusted {
            file: files.user(),
            line: 1
        },
        "trusted by the authority's line, not the pin"
    );
}

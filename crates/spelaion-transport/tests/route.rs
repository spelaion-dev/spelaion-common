//! Routes against the servers in `testing/docker` (its README has the servers, the variables
//! and the keys): `docker compose -f testing/docker/compose.yaml up -d --build --wait`, then
//! load `testing/docker/test.env`. Without its variables a test says it was skipped, and
//! skipped is not tested.
//!
//! Chain: host → bastion1 (`SPELAION_TEST_SSH_BASTION`) → `bastion2:22` → `target:22`.
//!
//! Brought from SpelaionDB's `crates/spelaion-ssh/tests/tunnel.rs`, where the chain ended at a
//! database reached through a local port. Here the end of a stream is an SSH server's greeting
//! or the targets' echo service, read from a [`ByteStream`] the route hands over.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ByteStream, ConnectOptions, ConnectionState, HopSpec, HostInfo, Interaction,
    KnownHosts, NonInteractive, ProxyKind, ProxySpec, Route, RouteSpec, Secret, SecretRequest,
    Target, TeamFile, TransportError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The first bastion, once the keys are there too; `None` (said loudly) when either is not.
fn bastion() -> Option<(String, u16)> {
    let addr = env::address(env::SSH_BASTION)?;
    env::keys()?;
    Some(host_port(&addr))
}

fn host_port(addr: &str) -> (String, u16) {
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    (host.to_string(), port.parse().expect("port"))
}

/// `name:port` as a [`Target`] (the names only resolve inside the environment).
fn inside(addr: &str) -> Target {
    let (host, port) = host_port(addr);
    Target { host, port }
}

/// A file of testing/docker's keys. Tests that reach a server have checked the folder with
/// [`bastion`]; the others only name a key they never read.
fn key(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::env::var_os(env::KEYS)
        .map_or_else(|| root.join("testing/docker/keys"), |keys| root.join(keys))
        .join(name)
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ppk")
        .join(name)
}

/// Our own known_hosts in a temporary directory, without reading the user's.
struct TempKnownHosts(PathBuf);

impl TempKnownHosts {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("spelaion-transport-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: None,
            app_file: self.0.join("known_hosts"),
        }
    }

    /// With a team folder's file next to ours.
    fn with_team(&self, content: &str) -> KnownHosts {
        let team = self.0.join("team_known_hosts");
        std::fs::write(&team, content).unwrap();
        KnownHosts {
            team_files: vec![TeamFile {
                file: team,
                text: content.to_owned(),
            }],
            ..self.known()
        }
    }
}

impl Drop for TempKnownHosts {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Test interface: accepts (or not) new hosts and answers questions from a queue.
#[derive(Default)]
struct TestUi {
    accept_hosts: bool,
    hosts_asked: AtomicUsize,
    answers: Mutex<VecDeque<Option<Secret>>>,
    questions: Mutex<Vec<SecretRequest>>,
}

impl TestUi {
    fn accepting() -> Arc<Self> {
        Arc::new(Self {
            accept_hosts: true,
            ..Default::default()
        })
    }

    fn answering(answers: Vec<Option<&str>>) -> Arc<Self> {
        Arc::new(Self {
            accept_hosts: true,
            answers: Mutex::new(answers.into_iter().map(|a| a.map(Secret::new)).collect()),
            ..Default::default()
        })
    }
}

#[async_trait]
impl Interaction for TestUi {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        assert!(host.fingerprint.starts_with("SHA256:"), "{host:?}");
        self.hosts_asked.fetch_add(1, Ordering::SeqCst);
        self.accept_hosts
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        self.questions.lock().unwrap().push(request.clone());
        self.answers.lock().unwrap().pop_front().flatten()
    }
}

fn hop(host: &str, port: u16, identity: &str) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: env::SSH_USER.into(),
        auth: vec![AuthMethod::Key],
        identity_file: Some(key(identity)),
        password: None,
        command: None,
        certificate: None,
    }
}

/// bastion1, then bastion2.
fn two_hops(host: &str, port: u16) -> RouteSpec {
    let bastion2 = inside(env::inside::BASTION2);
    RouteSpec {
        hops: vec![
            hop(host, port, "id_ed25519"),
            hop(&bastion2.host, bastion2.port, "id_ed25519"),
        ],
        ..Default::default()
    }
}

/// The target's SSH server, as bastion2 and the proxies reach it.
fn target() -> Target {
    inside(env::inside::TARGET)
}

/// The first bytes an SSH server sends through `stream`: its greeting.
async fn greeting(mut stream: ByteStream) -> [u8; 7] {
    let mut banner = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut banner))
        .await
        .expect("the server greets in time")
        .expect("the server greets");
    banner
}

/// The target's SSH server greets through a stream of the route.
async fn reaches_the_target(route: &Route) {
    let stream = route
        .stream(&target())
        .await
        .expect("a stream to the target");
    assert_eq!(&greeting(stream).await, b"SSH-2.0");
}

#[tokio::test]
async fn two_hops_reach_the_target_and_remember_hosts() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("two-hops");
    let ui = TestUi::accepting();

    let route = Route::connect(&two_hops(&host, port), &known.known(), ui.clone())
        .await
        .unwrap();
    assert_eq!(*route.state().borrow(), ConnectionState::Up);
    assert_eq!(
        ui.hosts_asked.load(Ordering::SeqCst),
        2,
        "should ask about both bastions"
    );

    // Several streams at once through the same route.
    let a = route.stream(&target()).await.unwrap();
    let b = route.stream(&target()).await.unwrap();
    assert_eq!(&greeting(b).await, b"SSH-2.0");
    assert_eq!(&greeting(a).await, b"SSH-2.0");
    route.close().await;

    // The second time the fingerprints are already stored: nothing is asked.
    let again = Route::connect(&two_hops(&host, port), &known.known(), ui.clone())
        .await
        .unwrap();
    assert_eq!(ui.hosts_asked.load(Ordering::SeqCst), 2);
    reaches_the_target(&again).await;
    again.close().await;
}

/// Not in SpelaionDB's tests, which ended at a database: bytes go both ways, unchanged,
/// through three hops to the echo service only the target's own loopback reaches.
#[tokio::test]
async fn three_hops_carry_bytes_both_ways() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("three-hops");
    let mut spec = two_hops(&host, port);
    let target = target();
    spec.hops.push(hop(&target.host, target.port, "id_ed25519"));
    let route = Route::connect(&spec, &known.known(), TestUi::accepting())
        .await
        .unwrap();
    let mut echo = route.stream(&inside(env::inside::ECHO)).await.unwrap();
    let sent: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let mut received = vec![0u8; sent.len()];
    let (mut read, mut write) = tokio::io::split(&mut echo);
    let (written, read) = tokio::join!(write.write_all(&sent), read.read_exact(&mut received));
    written.unwrap();
    read.unwrap();
    assert!(received == sent, "the echo came back changed");
    route.close().await;
}

#[tokio::test]
async fn unknown_hosts_are_rejected_without_interaction() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("unknown");
    match Route::connect(
        &two_hops(&host, port),
        &known.known(),
        Arc::new(NonInteractive),
    )
    .await
    {
        Err(TransportError::HostKeyRejected { hop: 0, .. }) => {}
        other => panic!("expected HostKeyRejected at hop 1: {:?}", other.err()),
    }
    assert!(!known.known().app_file.exists(), "nothing was learnt");
}

#[tokio::test]
async fn a_changed_host_key_blocks_the_route() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("changed");
    // Another ed25519 key registered for the bastion: simulates an impersonated server.
    let other_key = std::fs::read_to_string(key("id_ed25519_pass.pub")).unwrap();
    let mut parts = other_key.split_whitespace();
    let line = format!(
        "[{host}]:{port} {} {}\n",
        parts.next().unwrap(),
        parts.next().unwrap()
    );
    std::fs::write(&known.known().app_file, &line).unwrap();

    let ui = TestUi::accepting();
    match Route::connect(&two_hops(&host, port), &known.known(), ui.clone()).await {
        Err(
            error @ TransportError::HostKeyChanged {
                hop: 0, line: 1, ..
            },
        ) => {
            assert!(
                error.to_string().contains("THE SERVER KEY HAS CHANGED"),
                "{error}"
            );
        }
        other => panic!("expected HostKeyChanged: {:?}", other.err()),
    }
    assert_eq!(
        ui.hosts_asked.load(Ordering::SeqCst),
        0,
        "a changed key is never asked about: it is blocked"
    );
    assert_eq!(
        std::fs::read_to_string(&known.known().app_file).unwrap(),
        line,
        "the old key is not replaced"
    );
}

/// Not in SpelaionDB's tests: the key is checked at every hop, not only the first. bastion2
/// pinned with another key blocks at hop 2, after bastion1 was verified, and a person who would
/// accept anything is never asked.
#[tokio::test]
async fn a_changed_key_at_a_later_hop_blocks_too() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("changed-later");
    let pinned = std::fs::read_to_string(key("known_hosts")).unwrap();
    let other_key = std::fs::read_to_string(key("id_ed25519_pass.pub")).unwrap();
    let other: Vec<&str> = other_key.split_whitespace().take(2).collect();
    let tampered: String = pinned
        .lines()
        .map(|line| {
            if line.starts_with("bastion2 ") {
                format!("bastion2 {}\n", other.join(" "))
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    assert_ne!(tampered, pinned, "known_hosts pins bastion2");
    let ui = TestUi::accepting();
    match Route::connect(
        &two_hops(&host, port),
        &known.with_team(&tampered),
        ui.clone(),
    )
    .await
    {
        Err(TransportError::HostKeyChanged { hop: 1, host, .. }) => {
            assert_eq!(host, "bastion2");
        }
        other => panic!("expected HostKeyChanged at hop 2: {:?}", other.err()),
    }
    assert_eq!(ui.hosts_asked.load(Ordering::SeqCst), 0);
    // The environment's own known_hosts, untouched, verifies every hop without a question.
    let route = Route::connect(
        &two_hops(&host, port),
        &known.with_team(&pinned),
        Arc::new(NeverAsked),
    )
    .await
    .unwrap();
    reaches_the_target(&route).await;
    route.close().await;
}

#[tokio::test]
async fn host_pins_cover_different_algorithms_and_all_approved_keys() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519")],
        ..Default::default()
    };
    let learned = TempKnownHosts::new("algorithms-learned");
    let route = Route::connect(&spec, &learned.known(), TestUi::accepting())
        .await
        .unwrap();
    route.close().await;
    let correct = std::fs::read_to_string(&learned.known().app_file).unwrap();
    let other = std::fs::read_to_string(key("id_ed25519.pub")).unwrap();
    let other = other
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let known = TempKnownHosts::new("algorithms-team");
    let team = format!("[{host}]:{port} {WRONG_ECDSA}\n");
    let known_files = KnownHosts {
        user_file: Some(learned.known().app_file),
        ..known.with_team(&team)
    };
    let ui = TestUi::accepting();
    match Route::connect(&spec, &known_files, ui.clone()).await {
        Err(TransportError::HostKeyChanged {
            hop: 0, line: 1, ..
        }) => {}
        other => panic!(
            "a key of another algorithm must be blocked: {:?}",
            other.map(|_| ())
        ),
    }
    assert_eq!(ui.hosts_asked.load(Ordering::SeqCst), 0);
    assert!(!known_files.app_file.exists());

    let team = format!("[{host}]:{port} {other}\n{correct}");
    let route = Route::connect(&spec, &known.with_team(&team), Arc::new(NeverAsked))
        .await
        .unwrap();
    route.close().await;
}

#[tokio::test]
async fn encrypted_keys_ask_for_the_passphrase() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("passphrase");
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519_pass")],
        ..Default::default()
    };

    let ui = TestUi::answering(vec![Some("mal"), Some(env::KEY_PASSPHRASE)]);
    let route = Route::connect(&spec, &known.known(), ui.clone())
        .await
        .unwrap();
    let questions = ui.questions.lock().unwrap().clone();
    assert!(
        matches!(
            questions.as_slice(),
            [
                SecretRequest::KeyPassphrase { retry: false, .. },
                SecretRequest::KeyPassphrase { retry: true, .. }
            ]
        ),
        "{questions:?}"
    );
    route.close().await;

    // Cancelling the question cancels the opening.
    let ui = TestUi::answering(vec![None]);
    let result = Route::connect(&spec, &known.known(), ui).await;
    assert!(
        matches!(result, Err(TransportError::Cancelled)),
        "{:?}",
        result.err()
    );
}

/// PuTTY keys (`.ppk`, SpelaionDB's SDB-528) as puttygen writes them, RSA and Ed25519,
/// versions 2 and 3 (Argon2id), with Windows line endings too: each logs in to the bastion, and
/// one with a passphrase asks for it as an OpenSSH key does, again after a wrong one.
#[tokio::test]
async fn putty_keys_log_in_and_ask_for_their_passphrase() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("putty");
    for name in [
        "ppk_rsa_v2.ppk",
        "ppk_rsa_v3.ppk",
        "ppk_ed25519_v2.ppk",
        "ppk_ed25519_v3.ppk",
        "ppk_rsa_v2_pass.ppk",
        "ppk_rsa_v3_pass.ppk",
        "ppk_ed25519_v2_pass.ppk",
        "ppk_ed25519_v3_pass.ppk",
        "ppk_rsa_v2_pass_crlf.ppk",
        "ppk_ed25519_v3_pass_crlf.ppk",
    ] {
        let encrypted = name.contains("_pass");
        let mut first = hop(&host, port, "id_ed25519");
        first.identity_file = Some(fixture(name));
        let spec = RouteSpec {
            hops: vec![first],
            ..Default::default()
        };
        let ui = TestUi::answering(if encrypted {
            vec![Some("wrong"), Some("spelaion-test")]
        } else {
            Vec::new()
        });
        let route = Route::connect(&spec, &known.known(), ui.clone())
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let questions = ui.questions.lock().unwrap().clone();
        let retries: Vec<bool> = questions
            .iter()
            .map(|q| match q {
                SecretRequest::KeyPassphrase { retry, .. } => *retry,
                other => panic!("{name}: only the key's passphrase is asked: {other:?}"),
            })
            .collect();
        let expected: &[bool] = if encrypted { &[false, true] } else { &[] };
        assert_eq!(retries, expected, "{name}");
        route.close().await;
    }
}

/// Keeps passphrases by key file as the desktop app's keychain does (SpelaionDB's ADR-090),
/// and answers each passphrase question with a passphrase and whether to remember it.
#[derive(Default)]
struct KeepingUi {
    kept: Mutex<std::collections::HashMap<PathBuf, String>>,
    answers: Mutex<VecDeque<(&'static str, bool)>>,
    asked: AtomicUsize,
}

#[async_trait]
impl Interaction for KeepingUi {
    async fn confirm_unknown_host(&self, _host: &HostInfo) -> bool {
        true
    }

    async fn ask_secret(&self, _request: &SecretRequest) -> Option<Secret> {
        panic!("a key's passphrase is asked through ask_key_passphrase")
    }

    async fn ask_key_passphrase(
        &self,
        _request: &SecretRequest,
    ) -> Option<spelaion_transport::KeyPassphraseAnswer> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let (passphrase, remember) = self.answers.lock().unwrap().pop_front()?;
        Some(spelaion_transport::KeyPassphraseAnswer {
            passphrase: Secret::new(passphrase),
            remember,
        })
    }

    fn passphrases_kept(&self) -> bool {
        true
    }

    async fn remembered_passphrase(&self, key: &std::path::Path) -> Option<Secret> {
        self.kept.lock().unwrap().get(key).cloned().map(Secret::new)
    }

    async fn remember_passphrase(&self, key: &std::path::Path, passphrase: &Secret) {
        self.kept
            .lock()
            .unwrap()
            .insert(key.to_path_buf(), passphrase.expose().to_string());
    }

    async fn forget_passphrase(&self, key: &std::path::Path) {
        self.kept.lock().unwrap().remove(key);
    }
}

/// A remembered passphrase (SpelaionDB's ADR-090) opens an encrypted key's route without
/// asking, through the same interaction the route's timing wraps; one that no longer works is
/// dropped and the person is asked again. SpelaionDB's used an encrypted PuTTY key; this one
/// uses testing/docker's OpenSSH key with a passphrase, which the bastions let in.
#[tokio::test]
async fn a_remembered_passphrase_opens_the_route_without_asking() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("remembered");
    let file = key("id_ed25519_pass");
    let canonical = std::fs::canonicalize(&file).unwrap();
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519_pass")],
        ..Default::default()
    };

    // First time: asked, ticked, remembered.
    let ui = Arc::new(KeepingUi::default());
    ui.answers
        .lock()
        .unwrap()
        .push_back((env::KEY_PASSPHRASE, true));
    let route = Route::connect(&spec, &known.known(), ui.clone())
        .await
        .unwrap();
    route.close().await;
    assert_eq!(ui.asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        ui.kept.lock().unwrap().get(&canonical).map(String::as_str),
        Some(env::KEY_PASSPHRASE)
    );

    // Next time: nobody is asked.
    let route = Route::connect(&spec, &known.known(), ui.clone())
        .await
        .unwrap();
    route.close().await;
    assert_eq!(ui.asked.load(Ordering::SeqCst), 1, "not asked again");

    // A remembered one that no longer works is dropped, and the person is asked.
    ui.kept
        .lock()
        .unwrap()
        .insert(canonical.clone(), "an old passphrase".into());
    ui.answers
        .lock()
        .unwrap()
        .push_back((env::KEY_PASSPHRASE, false));
    let route = Route::connect(&spec, &known.known(), ui.clone())
        .await
        .unwrap();
    route.close().await;
    assert_eq!(ui.asked.load(Ordering::SeqCst), 2);
    assert!(ui.kept.lock().unwrap().get(&canonical).is_none());
}

#[tokio::test]
async fn auth_failures_say_which_hop_and_what_was_tried() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("auth");
    let mut spec = two_hops(&host, port);
    spec.hops[1].user = "nobody".into();
    spec.hops[1].auth = vec![AuthMethod::Key, AuthMethod::Password];
    spec.hops[1].password = Some(Secret::new("not-the-password"));
    match Route::connect(&spec, &known.known(), TestUi::accepting()).await {
        Err(
            ref error @ TransportError::Auth {
                hop: 1,
                ref user,
                ref tried,
                ..
            },
        ) => {
            assert_eq!(user, "nobody");
            // Each key file tried is named, so the person knows which one was refused.
            let tried: Vec<String> = tried.iter().map(ToString::to_string).collect();
            let key_tried = format!("key {}", key("id_ed25519").display());
            assert_eq!(tried, [key_tried.as_str(), "password"]);
            // The password is never in the error.
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains("not-the-password"), "{shown}");
        }
        other => panic!(
            "expected an authentication error at hop 2: {:?}",
            other.err()
        ),
    }
}

/// bastion2's listener on 2200 offers only `hmac-sha1` and `hmac-md5`, as an old server does,
/// and its listener on 2201 only `hmac-md5` (SpelaionDB's testing/docker; SDB-562, its
/// ADR-097).
fn through_bastion2_on(host: &str, port: u16, bastion2_port: u16) -> RouteSpec {
    let mut spec = two_hops(host, port);
    spec.hops[1].port = bastion2_port;
    spec
}

#[tokio::test]
async fn a_server_that_offers_only_sha1_macs_is_reached() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("sha1-macs");
    let route = Route::connect(
        &through_bastion2_on(&host, port, 2200),
        &known.known(),
        TestUi::accepting(),
    )
    .await
    .expect("a hop whose server has only hmac-sha1 and hmac-md5");
    assert_eq!(*route.state().borrow(), ConnectionState::Up);
    // Its ciphers are AES-CTR alone, which need the MAC.
    let used = route.algorithms().expect("a key exchange was made");
    assert_eq!(used.cipher, "aes256-ctr", "{used:?}");
    assert_eq!(used.mac.as_deref(), Some("hmac-sha1"), "{used:?}");
    assert_eq!(used.server_mac, used.mac, "in each direction: {used:?}");
    reaches_the_target(&route).await;
    route.close().await;
}

#[tokio::test]
async fn a_server_with_no_mac_in_common_names_both_sides() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("md5-macs");
    match Route::connect(
        &through_bastion2_on(&host, port, 2201),
        &known.known(),
        TestUi::accepting(),
    )
    .await
    {
        Err(TransportError::Connect {
            hop: 1, problem, ..
        }) => {
            let message = problem.to_string();
            // Its MACs and ours, so the person sees what the server would need.
            assert!(
                message.starts_with("no MAC in common: the server offers"),
                "{message}"
            );
            assert!(message.contains("hmac-md5"), "{message}");
            assert!(message.contains("hmac-sha2-256"), "{message}");
            assert!(message.contains("hmac-sha1"), "{message}");
        }
        other => panic!(
            "expected no common MAC at hop 2: {:?}",
            other.map(|_| ()).err()
        ),
    }
}

#[tokio::test]
async fn unreachable_hops_are_reported() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("unreachable");
    let mut spec = two_hops(&host, port);
    spec.hops[1].host = "does-not-exist".into();
    match Route::connect(&spec, &known.known(), TestUi::accepting()).await {
        // Hop 1 is up, and cannot open the channel to hop 2 (SSH-206: typed apart from a
        // connection refused at hop 2 itself).
        Err(TransportError::Tunnel { hop: 1, host, .. }) => assert_eq!(host, "does-not-exist"),
        other => panic!("expected hop 1 not to reach hop 2: {:?}", other.err()),
    }
}

/// Not in SpelaionDB's tests, whose chain always skipped nothing: a route that skips a hop
/// fails at the hop that cannot see the next one (bastion1 does not resolve `target`).
#[tokio::test]
async fn a_route_that_skips_a_hop_fails_there() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("skips");
    let target = target();
    let spec = RouteSpec {
        hops: vec![
            hop(&host, port, "id_ed25519"),
            hop(&target.host, target.port, "id_ed25519"),
        ],
        ..Default::default()
    };
    match Route::connect(&spec, &known.known(), TestUi::accepting()).await {
        Err(TransportError::Tunnel { hop: 1, host, .. }) => assert_eq!(host, "target"),
        other => panic!("expected hop 1 not to reach hop 2: {:?}", other.err()),
    }
}

/// SpelaionDB's `closing_marks_down_and_frees_the_port`, without the port: closing marks the
/// route closed, its streams end, and it opens no more.
#[tokio::test]
async fn closing_marks_closed_and_ends_its_streams() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("close");
    let route = Route::connect(&two_hops(&host, port), &known.known(), TestUi::accepting())
        .await
        .unwrap();
    let mut open = route.stream(&target()).await.unwrap();
    let mut banner = [0u8; 7];
    open.read_exact(&mut banner).await.unwrap();
    let mut state = route.state();
    route.close().await;
    assert_eq!(*state.borrow_and_update(), ConnectionState::Closed);
    // The open stream ends instead of hanging.
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), open.read_to_end(&mut rest)).await;
    assert!(
        ended.is_ok(),
        "a stream of a closed route must end, not hang"
    );
    assert!(
        matches!(route.stream(&target()).await, Err(TransportError::Route(m)) if m.to_string().contains("closed")),
        "a closed route opens no stream"
    );
}

#[tokio::test]
async fn first_hop_can_be_an_external_command() {
    let Some((host, port)) = bastion() else {
        return;
    };
    if std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("no ssh client in PATH: test skipped");
        return;
    }
    let known = TempKnownHosts::new("command");
    // Temporary known_hosts for the system ssh. Do not use NUL: Windows OpenSSH ends up
    // creating a file with that reserved name in the current directory.
    let ssh_known = known.0.join("ssh_known_hosts");
    // The key in a file only we can read: testing/docker's may be readable by everyone, which
    // OpenSSH's client refuses.
    let private = known.0.join("id_ed25519");
    std::fs::copy(key("id_ed25519"), &private).unwrap();
    restrict_to_owner(&private);
    // The system ssh acts as ProxyCommand up to bastion2; russh speaks SSH with bastion2.
    let command = format!(
        "ssh -i \"{}\" -o StrictHostKeyChecking=no -o UserKnownHostsFile=\"{}\" -o IdentitiesOnly=yes -o BatchMode=yes -p {port} -W %h:%p spelaion@{host}",
        private.display(),
        ssh_known.display()
    );
    let bastion2 = inside(env::inside::BASTION2);
    let mut first = hop(&bastion2.host, bastion2.port, "id_ed25519");
    first.command = Some(command);
    let spec = RouteSpec {
        hops: vec![first],
        ..Default::default()
    };
    let route = Route::connect(&spec, &known.known(), TestUi::accepting())
        .await
        .unwrap();
    reaches_the_target(&route).await;
    route.close().await;
}

/// Leaves `path` readable by its owner only, as OpenSSH's client wants a private key.
fn restrict_to_owner(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").expect("USERNAME");
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{user}:F"))
            .output()
            .expect("icacls");
        assert!(status.status.success(), "{status:?}");
    }
}

#[tokio::test]
async fn only_the_first_hop_may_use_a_command() {
    let known = TempKnownHosts::new("command-rule");
    let mut spec = two_hops("127.0.0.1", 1);
    spec.hops[1].command = Some("ssh -W %h:%p x".into());
    let result = Route::connect(&spec, &known.known(), Arc::new(NonInteractive)).await;
    assert!(matches!(result, Err(TransportError::Route(m)) if m.to_string().contains("first hop")));
}

/// A real SSH agent with testing/docker's agent key loaded
/// (`ssh-add testing/docker/keys/id_agent`). Only with `SPELAION_TEST_SSH_AGENT=1`. It also
/// checks that `identity_file` filters the agent's keys: if others were loaded, they are not
/// tried.
#[tokio::test]
async fn agent_auth_uses_only_the_configured_identity() {
    let Some((host, port)) = bastion() else {
        return;
    };
    if std::env::var("SPELAION_TEST_SSH_AGENT").is_err() {
        eprintln!("SPELAION_TEST_SSH_AGENT not set: test skipped");
        return;
    }
    let known = TempKnownHosts::new("agent");
    let mut spec = two_hops(&host, port);
    for hop in &mut spec.hops {
        hop.auth = vec![AuthMethod::Agent];
        hop.identity_file = Some(key("id_agent"));
    }
    let route = Route::connect(&spec, &known.known(), TestUi::accepting())
        .await
        .unwrap();
    reaches_the_target(&route).await;
    route.close().await;
}

/// Several targets over the same chain of sessions.
#[tokio::test]
async fn one_chain_serves_several_targets() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("targets");
    let route = Route::connect(&two_hops(&host, port), &known.known(), TestUi::accepting())
        .await
        .unwrap();
    let target = route.stream(&target()).await.unwrap();
    let nosftp = route
        .stream(&inside(env::inside::TARGET_NOSFTP))
        .await
        .unwrap();
    // bastion2's own sshd, from itself.
    let itself = route
        .stream(&Target {
            host: "localhost".into(),
            port: 22,
        })
        .await
        .unwrap();
    for stream in [target, nosftp, itself] {
        assert_eq!(&greeting(stream).await, b"SSH-2.0");
    }
    // A target bastion2 cannot reach is that target's error; the route stays up.
    match route
        .stream(&Target {
            host: "does-not-exist".into(),
            port: 22,
        })
        .await
    {
        Err(TransportError::Target { host, .. }) => assert_eq!(host, "does-not-exist"),
        other => panic!("expected a target error: {:?}", other.err()),
    }
    assert_eq!(*route.state().borrow(), ConnectionState::Up);
    reaches_the_target(&route).await;
    route.close().await;
    assert!(
        route.stream(&self::target()).await.is_err(),
        "a closed route opens no stream"
    );
}

/// `probe` reaches a target and closes at once, and names a target it cannot reach.
#[tokio::test]
async fn probing_says_whether_the_target_is_reached() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("probe");
    let route = Route::connect(&two_hops(&host, port), &known.known(), TestUi::accepting())
        .await
        .unwrap();
    route
        .probe(&target(), Duration::from_secs(5))
        .await
        .unwrap();
    let nowhere = Target {
        host: "does-not-exist".into(),
        port: 22,
    };
    match route.probe(&nowhere, Duration::from_secs(5)).await {
        Err(error @ TransportError::Target { .. }) => {
            assert!(
                error
                    .to_string()
                    .starts_with("could not reach does-not-exist:22"),
                "{error}"
            );
        }
        other => panic!("expected a target error: {other:?}"),
    }
    route.close().await;
}

/// A UI that must not be asked about any host.
struct NeverAsked;

#[async_trait]
impl Interaction for NeverAsked {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("the team's known_hosts should have verified {host:?}");
    }

    async fn ask_secret(&self, _: &SecretRequest) -> Option<Secret> {
        None
    }
}

#[tokio::test]
async fn the_teams_known_hosts_verifies_the_first_connection_and_blocks_a_different_key() {
    let Some((host, port)) = bastion() else {
        return;
    };
    // Someone on the team learnt both bastions' keys; that file is what the repository holds.
    let learnt = TempKnownHosts::new("team-learn");
    let route = Route::connect(&two_hops(&host, port), &learnt.known(), TestUi::accepting())
        .await
        .unwrap();
    route.close().await;
    let team = std::fs::read_to_string(learnt.0.join("known_hosts")).unwrap();
    assert_eq!(
        team.lines().filter(|l| !l.trim().is_empty()).count(),
        2,
        "{team}"
    );

    // A newcomer with nothing of their own: verified by the team's file, nothing asked.
    let newcomer = TempKnownHosts::new("team-newcomer");
    let route = Route::connect(
        &two_hops(&host, port),
        &newcomer.with_team(&team),
        Arc::new(NeverAsked),
    )
    .await
    .unwrap();
    route.close().await;
    assert!(
        !newcomer.0.join("known_hosts").exists(),
        "nothing was learnt"
    );

    // The team's file says another key for the first bastion: blocked, even though the
    // user's own file has the right one, and the error names the team's file.
    let first = team
        .lines()
        .find(|l| l.contains(&format!(":{port}")))
        .unwrap();
    let mut fields: Vec<&str> = first.split_whitespace().collect();
    assert_eq!(fields[1], "ssh-ed25519", "{first}");
    let other = std::fs::read_to_string(key("id_ed25519.pub")).unwrap();
    let other_key = other.split_whitespace().nth(1).unwrap().to_string();
    fields[2] = &other_key;
    let tampered = team.replace(first, &fields.join(" "));
    let known = KnownHosts {
        user_file: Some(learnt.0.join("known_hosts")),
        ..newcomer.with_team(&tampered)
    };
    match Route::connect(&two_hops(&host, port), &known, Arc::new(NeverAsked)).await {
        Err(TransportError::HostKeyChanged { hop, file, .. }) => {
            assert_eq!(hop, 0);
            assert_eq!(file, newcomer.0.join("team_known_hosts"));
        }
        other => panic!("expected a blocking key change: {:?}", other.map(|_| ())),
    }
}

/// The bastion's own host key of one type, as `known_hosts` writes it (`type base64`): the
/// bastion is asked for that type only, and the handshake stops once it shows the key.
async fn bastion_key(host: &str, port: u16, algorithm: Algorithm) -> String {
    struct Capture(Arc<Mutex<Option<String>>>);

    impl russh::client::Handler for Capture {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
                let line = key.to_openssh().expect("an OpenSSH public key");
                let fields: Vec<&str> = line.split_whitespace().take(2).collect();
                *self.0.lock().unwrap() = Some(fields.join(" "));
            }
            Ok(false)
        }
    }

    let seen = Arc::new(Mutex::new(None));
    let config = Arc::new(russh::client::Config {
        preferred: russh::Preferred {
            key: vec![algorithm.clone()].into(),
            ..russh::Preferred::DEFAULT
        },
        ..Default::default()
    });
    let _ = russh::client::connect(config, (host, port), Capture(seen.clone())).await;
    let key = seen.lock().unwrap().take();
    key.unwrap_or_else(|| panic!("the bastion has no {algorithm} host key"))
}

const P256: Algorithm = Algorithm::Ecdsa {
    curve: EcdsaCurve::NistP256,
};
const RSA_SHA512: Algorithm = Algorithm::Rsa {
    hash: Some(HashAlg::Sha512),
};
/// Keys of the right types that are not the bastion's.
const WRONG_ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHwf2HMM5TRXvo2SQJjsNkiDD5KqiiNjrGVv3UUh+mMT5RHxiRtOnlqvjhQtBq0VpmpCV/PwUdhOig4vkbqAcEc=";
const WRONG_RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCySqTyc8K7tJAp7upw9csSH1ewI4S+kZWeuwRaL+xCgT58/V/hMJx2OxV93QahNyijbOUoVnn8T+5b1SdIDXNuKF0tEs+gB6xJTYtpfktOpzHgO3MKwBuQ0adf2HOP9/qGX3pK4Mcv8LtP0w77LLiFvuFdMBGNh2Sy6ecyyFhbuxizA3wJkBfH+9OZpvbTtP5QQmMPBGf116Ua+OrPGyqeT6UhOnc9lXZIwsyVrfVVN096y0rxyl0HI5sHSv2q/c3RZfANdxy1FYviUnTlzg9ppy2kaLyx7BgO9HsQOZkUVq/Xg8FZ2AmXBVm6Zg8ehV5UzTYgTMRCmqszB052zqAn";

/// A `known_hosts` that pins only one of a server's keys (the one `ssh` first negotiated,
/// or `ssh-keyscan -t rsa`) verifies it: the server is asked for the pinned type first.
#[tokio::test]
async fn a_host_pinned_with_one_key_type_is_verified_without_a_dialog() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519")],
        ..Default::default()
    };
    for algorithm in [P256, RSA_SHA512] {
        let pin = bastion_key(&host, port, algorithm.clone()).await;
        assert!(!pin.starts_with("ssh-ed25519"), "{pin}");
        let known = TempKnownHosts::new(&format!("pinned-{}", pin.split(' ').next().unwrap()));
        let line = format!("[{host}]:{port} {pin}\n");
        std::fs::write(&known.known().app_file, &line).unwrap();
        let route = Route::connect(&spec, &known.known(), Arc::new(NeverAsked))
            .await
            .unwrap_or_else(|e| panic!("{algorithm} pinned: {e}"));
        route.close().await;
        assert_eq!(
            std::fs::read_to_string(&known.known().app_file).unwrap(),
            line,
            "nothing was learnt"
        );
    }

    // Each hop asks for its own types: the second bastion, with no entry, is asked about
    // with the default order (an Ed25519 key) and learnt.
    let pin = bastion_key(&host, port, P256).await;
    let known = TempKnownHosts::new("pinned-two-hops");
    std::fs::write(&known.known().app_file, format!("[{host}]:{port} {pin}\n")).unwrap();
    let ui = TestUi::accepting();
    let route = Route::connect(&two_hops(&host, port), &known.known(), ui.clone())
        .await
        .unwrap();
    route.close().await;
    assert_eq!(ui.hosts_asked.load(Ordering::SeqCst), 1);
    let learnt = std::fs::read_to_string(&known.known().app_file).unwrap();
    assert!(
        learnt
            .lines()
            .any(|l| l.starts_with("bastion2 ssh-ed25519 ")),
        "{learnt}"
    );
}

/// Asking for the pinned type first changes which key the server shows, never the check: a
/// pin of the right type with another key still blocks.
#[tokio::test]
async fn a_pinned_type_with_another_key_still_blocks() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519")],
        ..Default::default()
    };
    for wrong in [WRONG_RSA, WRONG_ECDSA] {
        let known = TempKnownHosts::new(&format!("pinned-wrong-{}", &wrong[..7]));
        std::fs::write(
            &known.known().app_file,
            format!("[{host}]:{port} {wrong}\n"),
        )
        .unwrap();
        let ui = TestUi::accepting();
        match Route::connect(&spec, &known.known(), ui.clone()).await {
            Err(TransportError::HostKeyChanged {
                hop: 0, line: 1, ..
            }) => {}
            other => panic!("{wrong}: expected HostKeyChanged: {:?}", other.map(|_| ())),
        }
        assert_eq!(ui.hosts_asked.load(Ordering::SeqCst), 0);
    }
}

/// The second half of SpelaionDB's `a_pinned_type_with_another_key_still_blocks`, which needs
/// a bastion with ECDSA and RSA host keys.
#[tokio::test]
async fn of_two_pinned_types_the_one_the_server_shows_must_match() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let spec = RouteSpec {
        hops: vec![hop(&host, port, "id_ed25519")],
        ..Default::default()
    };
    // Two types pinned, one of them right: the server is asked for the pinned types in the
    // usual order (ECDSA before RSA, whatever the lines' order), and the key it shows must
    // match. With the right ECDSA key it is accepted through it...
    let ecdsa = bastion_key(&host, port, P256).await;
    let known = TempKnownHosts::new("pinned-two-types");
    let team = format!("[{host}]:{port} {WRONG_RSA}\n[{host}]:{port} {ecdsa}\n");
    let route = Route::connect(&spec, &known.with_team(&team), Arc::new(NeverAsked))
        .await
        .unwrap();
    route.close().await;
    // ... and with the right RSA key but a wrong ECDSA one, the ECDSA key it shows blocks.
    let rsa = bastion_key(&host, port, RSA_SHA512).await;
    let team = format!("[{host}]:{port} {rsa}\n[{host}]:{port} {WRONG_ECDSA}\n");
    match Route::connect(&spec, &known.with_team(&team), Arc::new(NeverAsked)).await {
        Err(TransportError::HostKeyChanged { hop: 0, .. }) => {}
        other => panic!("expected HostKeyChanged: {:?}", other.map(|_| ())),
    }
}

/// A TCP relay to the bastion that can be frozen: both sockets stay open but no byte goes
/// through any more, as when a NAT or firewall forgets an idle session without telling either
/// side. Routes open through it with its address as their first hop.
struct Relay {
    port: u16,
    frozen: Arc<std::sync::atomic::AtomicBool>,
    /// The copies of every connection it carries, so they can be cut.
    pipes: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Relay {
    async fn to(host: &str, port: u16) -> Relay {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap().port();
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pipes = Arc::new(Mutex::new(Vec::new()));
        let upstream = format!("{host}:{port}");
        let flag = frozen.clone();
        let carried = pipes.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                    continue;
                };
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                let up = tokio::spawn(pipe(client_read, server_write, flag.clone()));
                let down = tokio::spawn(pipe(server_read, client_write, flag.clone()));
                carried
                    .lock()
                    .unwrap()
                    .extend([up.abort_handle(), down.abort_handle()]);
            }
        });
        Relay {
            port: local,
            frozen,
            pipes,
        }
    }

    fn freeze(&self) {
        self.frozen.store(true, Ordering::SeqCst);
    }

    /// Closes every connection it carries, as a bastion that restarts or a network that drops
    /// does: the client sees its session end.
    fn cut(&self) {
        for pipe in self.pipes.lock().unwrap().drain(..) {
            pipe.abort();
        }
    }
}

/// Copies until either side closes; frozen, it reads and drops, so neither side sees an error.
async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    frozen: Arc<std::sync::atomic::AtomicBool>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(n) = from.read(&mut buf).await {
        if n == 0 {
            break;
        }
        if !frozen.load(Ordering::SeqCst) && to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
}

async fn down_within(route: &Route, limit: Duration) -> Option<String> {
    let mut state = route.state();
    let down = tokio::time::timeout(
        limit,
        state.wait_for(|s| matches!(s, ConnectionState::Down { .. })),
    )
    .await;
    match down {
        Ok(Ok(state)) => match &*state {
            ConnectionState::Down { reason } => Some(reason.clone()),
            ConnectionState::Up | ConnectionState::Closed => None,
        },
        Ok(Err(_)) | Err(_) => None,
    }
}

#[tokio::test]
async fn keepalives_notice_a_session_a_firewall_dropped() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("keepalive");
    let relay = Relay::to(&host, port).await;
    let mut spec = two_hops("127.0.0.1", relay.port);
    spec.options = ConnectOptions {
        keepalive_interval: Some(Duration::from_secs(1)),
        keepalive_count: 2,
        ..Default::default()
    };
    let route = Route::connect(&spec, &known.known(), TestUi::accepting())
        .await
        .unwrap();
    let mut open = route.stream(&target()).await.unwrap();
    let mut banner = [0u8; 7];
    open.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0");

    relay.freeze();
    let reason = down_within(&route, Duration::from_secs(15))
        .await
        .expect("the keep-alives must take the route down");
    assert!(reason.contains("hop "), "{reason}");
    // Down means down: whoever reads the stream sees it end at once instead of hanging, and
    // the route opens no more.
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), open.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "a stream of a dead route must end, not hang");
    assert!(
        matches!(route.stream(&target()).await, Err(TransportError::Route(m)) if m.to_string().contains("down")),
        "a route that is down opens no stream"
    );
}

#[tokio::test]
async fn without_keepalives_a_dropped_session_goes_unnoticed() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("no-keepalive");
    let relay = Relay::to(&host, port).await;
    let mut spec = two_hops("127.0.0.1", relay.port);
    spec.options = ConnectOptions {
        keepalive_interval: None,
        keepalive_count: 2,
        ..Default::default()
    };
    let route = Route::connect(&spec, &known.known(), TestUi::accepting())
        .await
        .unwrap();
    relay.freeze();
    // What the setting is for: with them off, nothing finds out.
    assert_eq!(down_within(&route, Duration::from_secs(5)).await, None);
    route.close().await;
}

#[tokio::test]
async fn a_server_that_never_answers_times_out_as_configured() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("connect-timeout");
    // Accepts the connection but nothing ever comes back, like a firewall that drops packets.
    let relay = Relay::to(&host, port).await;
    relay.freeze();
    let mut spec = two_hops("127.0.0.1", relay.port);
    spec.options.connect_timeout = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let result = Route::connect(&spec, &known.known(), TestUi::accepting()).await;
    let elapsed = started.elapsed();
    match result {
        Err(error @ TransportError::Timeout { hop: 0, after, .. }) => {
            assert_eq!(after, Duration::from_secs(1));
            assert!(error.to_string().contains("no response in 1 s"), "{error}");
        }
        other => panic!("expected a timeout at hop 1: {:?}", other.err()),
    }
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

/// Accepts the first hop's key at once and keeps the second hop's question open until it is
/// given up, as a person who has not answered yet.
#[derive(Default)]
struct HoldsTheSecondHop {
    asked: tokio::sync::Notify,
    given_up: Arc<std::sync::atomic::AtomicBool>,
}

/// Marks the question given up when it is dropped unanswered.
struct GivenUp(Arc<std::sync::atomic::AtomicBool>);

impl Drop for GivenUp {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Interaction for HoldsTheSecondHop {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        if host.hop == 0 {
            return true;
        }
        let _open = GivenUp(self.given_up.clone());
        self.asked.notify_one();
        std::future::pending::<bool>().await
    }
    async fn ask_secret(&self, _: &SecretRequest) -> Option<Secret> {
        None
    }
}

/// SpelaionDB's SDB-366: the first hop lost while the second one waits for the person fails
/// the opening with the first hop's reason, at once. It is never reported as up, and the second
/// hop's question is given up with it (its dialog closes). Nothing is reopened.
#[tokio::test]
async fn a_hop_lost_while_the_next_one_waits_fails_the_open() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("lost-while-opening");
    let relay = Relay::to(&host, port).await;
    let spec = two_hops("127.0.0.1", relay.port);
    let person = Arc::new(HoldsTheSecondHop::default());
    let opening = tokio::spawn({
        let known = known.known();
        let person = person.clone();
        async move { Route::connect(&spec, &known, person).await }
    });
    tokio::time::timeout(Duration::from_secs(20), person.asked.notified())
        .await
        .expect("the second hop asks about its key");
    relay.cut();
    let result = tokio::time::timeout(Duration::from_secs(15), opening)
        .await
        .expect("losing the first hop must end the opening, not leave it waiting")
        .unwrap();
    match result {
        Err(error @ TransportError::Hop { hop: 0, .. }) => {
            assert!(
                error.to_string().starts_with("hop 1 (127.0.0.1): "),
                "{error}"
            );
        }
        Err(other) => panic!("expected the first hop's loss: {other}"),
        Ok(_) => panic!("a route whose first hop was lost was reported as open"),
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !person.given_up.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the second hop's question is given up with the opening");
}

/// SpelaionDB's SDB-366: closing a route that was already lost keeps the reason it went down.
#[tokio::test]
async fn closing_a_lost_route_keeps_its_reason() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("lost-then-closed");
    let relay = Relay::to(&host, port).await;
    let route = Route::connect(
        &two_hops("127.0.0.1", relay.port),
        &known.known(),
        TestUi::accepting(),
    )
    .await
    .unwrap();
    relay.cut();
    let reason = down_within(&route, Duration::from_secs(10))
        .await
        .expect("cutting the first hop takes the route down");
    assert!(reason.starts_with("hop "), "{reason}");
    route.close().await;
    assert_eq!(
        *route.state().borrow(),
        ConnectionState::Down { reason },
        "closing keeps why it went down"
    );
}

/// A person who takes `delay` to compare each fingerprint, then accepts it.
struct SlowToAnswer {
    delay: Duration,
    asked: AtomicUsize,
}

#[async_trait]
impl Interaction for SlowToAnswer {
    async fn confirm_unknown_host(&self, _: &HostInfo) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        true
    }
    async fn ask_secret(&self, _: &SecretRequest) -> Option<Secret> {
        None
    }
}

/// The unknown-host question waits for the person, and that wait is not part of the hop's
/// connect timeout; the network part keeps it.
#[tokio::test]
async fn answering_the_unknown_host_question_slowly_is_not_a_timeout() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("slow-fingerprint");
    let mut spec = two_hops(&host, port);
    spec.options.connect_timeout = Duration::from_secs(1);
    let person = Arc::new(SlowToAnswer {
        delay: Duration::from_secs(3),
        asked: AtomicUsize::new(0),
    });
    let started = std::time::Instant::now();
    let route = Route::connect(&spec, &known.known(), person.clone())
        .await
        .unwrap();
    // Both bastions were asked about, each answered after three times the timeout.
    assert_eq!(person.asked.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_secs(6));
    assert_eq!(*route.state().borrow(), ConnectionState::Up);
    reaches_the_target(&route).await;
    route.close().await;

    // A server that never answers still times out as configured: nobody is asked anything,
    // so the clock never stops, however slow the person would be.
    let relay = Relay::to(&host, port).await;
    relay.freeze();
    let mut spec = two_hops("127.0.0.1", relay.port);
    spec.options.connect_timeout = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let fresh = TempKnownHosts::new("slow-fingerprint-frozen");
    match Route::connect(&spec, &fresh.known(), person.clone()).await {
        Err(TransportError::Timeout { hop: 0, after, .. }) => {
            assert_eq!(after, Duration::from_secs(1))
        }
        other => panic!("expected a timeout at hop 1: {:?}", other.err()),
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(person.asked.load(Ordering::SeqCst), 2);
}

/// A changed key is still refused at once, without asking and without waiting: the pause
/// only covers a question to the person.
#[tokio::test]
async fn a_changed_key_is_still_refused_with_a_slow_person() {
    let Some((host, port)) = bastion() else {
        return;
    };
    let known = TempKnownHosts::new("slow-changed");
    // Another ed25519 key registered for the bastion, as in `a_changed_host_key_blocks_the_route`.
    let other_key = std::fs::read_to_string(key("id_ed25519_pass.pub")).unwrap();
    let mut parts = other_key.split_whitespace();
    std::fs::write(
        &known.known().app_file,
        format!(
            "[{host}]:{port} {} {}\n",
            parts.next().unwrap(),
            parts.next().unwrap()
        ),
    )
    .unwrap();
    let mut spec = two_hops(&host, port);
    spec.options.connect_timeout = Duration::from_secs(1);
    let person = Arc::new(SlowToAnswer {
        delay: Duration::from_secs(3),
        asked: AtomicUsize::new(0),
    });
    match Route::connect(&spec, &known.known(), person.clone()).await {
        Err(TransportError::HostKeyChanged { hop: 0, .. }) => {}
        other => panic!("expected a changed key at hop 1: {:?}", other.err()),
    }
    assert_eq!(person.asked.load(Ordering::SeqCst), 0);
}

fn proxy_from(var: &str, kind: ProxyKind) -> Option<ProxySpec> {
    let (host, port) = host_port(&env::address(var)?);
    Some(ProxySpec {
        kind,
        host,
        port,
        user: Some(env::PROXY_USER.into()),
        password: Some(Secret::new(env::PROXY_PASSWORD)),
    })
}

fn proxies() -> Vec<ProxySpec> {
    [
        proxy_from(env::SOCKS, ProxyKind::Socks5),
        proxy_from(env::HTTP_PROXY, ProxyKind::Http),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[tokio::test]
async fn a_proxy_alone_reaches_the_target_by_name() {
    for proxy in proxies() {
        let known = TempKnownHosts::new("proxy-only");
        let spec = RouteSpec {
            proxy: Some(proxy.clone()),
            ..Default::default()
        };
        // `target` only resolves on the proxy's side.
        let route = Route::connect(&spec, &known.known(), Arc::new(NeverAsked))
            .await
            .unwrap_or_else(|e| panic!("{:?}: {e}", proxy.kind));
        // Several streams share it, each through its own proxy connection.
        let first = route.stream(&target()).await.unwrap();
        let second = route.stream(&target()).await.unwrap();
        assert_eq!(&greeting(first).await, b"SSH-2.0", "{:?}", proxy.kind);
        assert_eq!(&greeting(second).await, b"SSH-2.0", "{:?}", proxy.kind);
        route
            .probe(&target(), Duration::from_secs(5))
            .await
            .unwrap();
        route.close().await;
    }
}

#[tokio::test]
async fn the_first_ssh_hop_goes_through_the_proxy() {
    if bastion().is_none() {
        return;
    }
    for proxy in proxies() {
        let known = TempKnownHosts::new("proxy-hop");
        // bastion2 is not reachable from the host: only through the proxy.
        let bastion2 = inside(env::inside::BASTION2);
        let spec = RouteSpec {
            hops: vec![hop(&bastion2.host, bastion2.port, "id_ed25519")],
            proxy: Some(proxy.clone()),
            ..Default::default()
        };
        let route = Route::connect(&spec, &known.known(), TestUi::accepting())
            .await
            .unwrap_or_else(|e| panic!("{:?}: {e}", proxy.kind));
        reaches_the_target(&route).await;
        route.close().await;
    }
}

#[tokio::test]
async fn a_wrong_proxy_password_is_reported_as_such() {
    if bastion().is_none() {
        return;
    }
    for mut proxy in proxies() {
        proxy.password = Some(Secret::new("wrong"));
        let known = TempKnownHosts::new("proxy-wrong");
        // SOCKS5 refuses it when the route opens; HTTP on the first CONNECT (the hop's).
        let bastion2 = inside(env::inside::BASTION2);
        let spec = RouteSpec {
            hops: vec![hop(&bastion2.host, bastion2.port, "id_ed25519")],
            proxy: Some(proxy.clone()),
            ..Default::default()
        };
        match Route::connect(&spec, &known.known(), TestUi::accepting()).await {
            Err(error @ TransportError::Proxy { .. }) => {
                assert!(
                    error
                        .to_string()
                        .contains("rejected the username or password"),
                    "{error}"
                );
                assert!(!format!("{error} {error:?}").contains("wrong"), "{error:?}");
            }
            other => panic!(
                "{:?}: expected a proxy error: {:?}",
                proxy.kind,
                other.err()
            ),
        }
        let alone = RouteSpec {
            proxy: Some(proxy.clone()),
            ..Default::default()
        };
        if proxy.kind == ProxyKind::Socks5 {
            assert!(matches!(
                Route::connect(&alone, &known.known(), TestUi::accepting()).await,
                Err(TransportError::Proxy { .. })
            ));
        } else {
            let route = Route::connect(&alone, &known.known(), TestUi::accepting())
                .await
                .unwrap();
            match route.stream(&target()).await {
                Err(TransportError::Proxy { message, .. }) => assert!(
                    message.contains("rejected the username or password"),
                    "{message}"
                ),
                other => panic!(
                    "expected an HTTP proxy authentication error: {:?}",
                    other.err()
                ),
            }
        }
    }
}

struct SlowProxyPassword;

#[async_trait]
impl Interaction for SlowProxyPassword {
    async fn confirm_unknown_host(&self, _: &HostInfo) -> bool {
        true
    }
    async fn ask_secret(&self, _: &SecretRequest) -> Option<Secret> {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        Some(Secret::new(env::PROXY_PASSWORD))
    }
}

#[tokio::test]
async fn proxy_password_prompt_is_not_subject_to_connect_timeout() {
    if bastion().is_none() {
        return;
    }
    let Some(mut proxy) = proxy_from(env::SOCKS, ProxyKind::Socks5) else {
        return;
    };
    proxy.password = None;
    let known = TempKnownHosts::new("slow-proxy-password");
    let bastion2 = inside(env::inside::BASTION2);
    let spec = RouteSpec {
        hops: vec![hop(&bastion2.host, bastion2.port, "id_ed25519")],
        proxy: Some(proxy),
        options: ConnectOptions {
            connect_timeout: Duration::from_secs(1),
            ..Default::default()
        },
        knock: None,
        legacy_algorithms: false,
    };
    let route = Route::connect(&spec, &known.known(), Arc::new(SlowProxyPassword))
        .await
        .unwrap();
    route.close().await;
}

#[tokio::test]
async fn a_missing_proxy_password_is_asked_once() {
    for mut proxy in proxies() {
        proxy.password = None;
        let known = TempKnownHosts::new("proxy-ask");
        let ui = TestUi::answering(vec![Some(env::PROXY_PASSWORD)]);
        let spec = RouteSpec {
            proxy: Some(proxy.clone()),
            ..Default::default()
        };
        let route = Route::connect(&spec, &known.known(), ui.clone())
            .await
            .unwrap();
        reaches_the_target(&route).await;
        reaches_the_target(&route).await;
        assert_eq!(
            *ui.questions.lock().unwrap(),
            vec![SecretRequest::ProxyPassword {
                user: env::PROXY_USER.into(),
                host: proxy.host.clone()
            }],
            "{:?}",
            proxy.kind
        );
        route.close().await;
    }
}

#[tokio::test]
async fn a_proxy_and_a_command_hop_do_not_mix() {
    let known = TempKnownHosts::new("proxy-command");
    let mut first = hop("bastion2", 22, "id_ed25519");
    first.command = Some("ssh -W %h:%p jump".into());
    let spec = RouteSpec {
        hops: vec![first],
        proxy: Some(ProxySpec {
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            user: None,
            password: None,
        }),
        ..Default::default()
    };
    assert!(matches!(
        Route::connect(&spec, &known.known(), Arc::new(NonInteractive)).await,
        Err(TransportError::Route(m)) if m.to_string().contains("proxy")
    ));
}

/// A hop command that fails at once: what it wrote to its error output is in the error, on
/// every system. `sh` exits before the handshake notices, faster than `cmd`, so this checks
/// the output is waited for rather than read too early. Needs no server.
#[tokio::test]
async fn a_failing_hop_command_says_why() {
    let known = TempKnownHosts::new("failing-command");
    let said = "no-route-to-the-bastion-from-here";
    let mut first = hop("bastion.example", 22, "id_ed25519");
    // The command runs without a shell (SSH-30): one that needs a shell names it.
    first.command = Some(if cfg!(windows) {
        format!("cmd /C \"echo {said} 1>&2 & exit 1\"")
    } else {
        format!("sh -c \"echo {said} 1>&2; exit 1\"")
    });
    let spec = RouteSpec {
        hops: vec![first],
        ..Default::default()
    };
    // Many at once, as under a busy test run, where the output task is scheduled late.
    let known = known.known();
    let attempts = (0..20).map(|_| Route::connect(&spec, &known, Arc::new(NonInteractive)));
    for (attempt, result) in futures_util::future::join_all(attempts)
        .await
        .into_iter()
        .enumerate()
    {
        match result {
            Err(TransportError::Connect {
                hop: 0, problem, ..
            }) => assert!(
                problem
                    .to_string()
                    .contains(&format!("the command said: {said}")),
                "attempt {attempt}: {problem}"
            ),
            other => panic!("expected a connection error at hop 1: {:?}", other.err()),
        }
    }
}

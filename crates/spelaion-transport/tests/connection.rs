//! The connection the core uses (`connect`, `Connection`, `SessionChannel`), against the servers
//! in `testing/docker` (its README has the servers, the variables and the keys):
//! `docker compose -f testing/docker/compose.yaml up -d --build --wait`, then load
//! `testing/docker/test.env`. Without its variables a test says it was skipped, and skipped is
//! not tested.
//!
//! Most tests go straight to the target (`SPELAION_TEST_SSH_TARGET`): a route of one hop and no
//! proxy. Each writes its own `known_hosts` from the server's host key in the keys folder,
//! under the address it reaches the server by, so they do not depend on the published ports.
//!
//! Every refused or changed host key here is a connection dropped before authenticating, which
//! OpenSSH 9.8 and later penalise by source address (`PerSourcePenalties`); testing/docker
//! turns that off, so these tests can run back to back. The tests that try to get around the
//! host-key barrier go to the target without SFTP (`SPELAION_TEST_SSH_NOSFTP`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::HashAlg;
use spelaion_testing as env;
use spelaion_transport::{
    AnotherConnection, AuthMethod, ChannelEvent, Connection, ConnectionState, HopSpec, HostInfo,
    Interaction, KnownHosts, NonInteractive, RouteSpec, RouteStage, Secret, SecretRequest, Sent,
    SessionChannel, Signal, Target, TeamFile, TransportError, connect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long anything a server does may take here.
const LIMIT: Duration = Duration::from_secs(10);

/// The target, reached directly, once the keys are there too; `None` (said loudly) when
/// either is not.
fn direct() -> Option<Server> {
    server(env::SSH_TARGET, "target")
}

/// The target without SFTP, reached directly: the same kind of server, for the tests that
/// leave many connections unauthenticated.
fn direct_nosftp() -> Option<Server> {
    server(env::SSH_NOSFTP, "target-nosftp")
}

fn server(var: &str, keys_name: &'static str) -> Option<Server> {
    let addr = env::address(var)?;
    let keys = env::keys()?;
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    Some(Server {
        host: host.to_string(),
        port: port.parse().expect("port"),
        keys,
        keys_name,
    })
}

struct Server {
    host: String,
    port: u16,
    keys: PathBuf,
    /// Its folder in the keys' `hostkeys`.
    keys_name: &'static str,
}

impl Server {
    /// A route of one hop, the target, with testing/docker's key.
    fn route(&self) -> RouteSpec {
        RouteSpec {
            hops: vec![hop(&self.host, self.port, &self.keys)],
            ..Default::default()
        }
    }

    /// The name `known_hosts` gives the target as this test reaches it.
    fn name(&self) -> String {
        if self.port == 22 {
            self.host.clone()
        } else {
            format!("[{}]:{}", self.host, self.port)
        }
    }

    /// `ssh-ed25519 AAAA…` of `server`'s host key (`target`, `bastion1`…).
    fn host_key(&self, server: &str) -> String {
        let path = self
            .keys
            .join("hostkeys")
            .join(server)
            .join("ssh_host_ed25519_key.pub");
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut fields = text.split_whitespace();
        format!(
            "{} {}",
            fields.next().expect("key type"),
            fields.next().expect("key")
        )
    }

    /// `ssh-ed25519 AAAA…` of this server's own host key.
    fn own_key(&self) -> String {
        self.host_key(self.keys_name)
    }

    /// A `known_hosts` line that pins the server's real key.
    fn right(&self) -> String {
        format!("{} {}\n", self.name(), self.own_key())
    }

    /// A `known_hosts` line that pins another server's key for this one: a changed key.
    fn wrong(&self) -> String {
        format!("{} {}\n", self.name(), self.host_key("bastion1"))
    }

    /// The `SHA256:…` fingerprint of the server's key, as OpenSSH shows it.
    fn fingerprint(&self) -> String {
        let key = self.own_key();
        let encoded = key.split_whitespace().nth(1).expect("key");
        russh::keys::parse_public_key_base64(encoded)
            .expect("a public key")
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }
}

fn hop(host: &str, port: u16, keys: &Path) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: env::SSH_USER.into(),
        auth: vec![AuthMethod::Key],
        identity_file: Some(keys.join("id_ed25519")),
        password: None,
        command: None,
        certificate: None,
    }
}

/// A folder of `known_hosts` files for one test: the user's, the app's and a team's.
struct Files(PathBuf);

impl Files {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("spelaion-connection-{name}-{}", std::process::id()));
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

    fn team(&self) -> PathBuf {
        self.0.join("team_known_hosts")
    }

    fn write(&self, path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    /// The user's file and ours, as the app passes them.
    fn known(&self) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.user()),
            app_file: self.app(),
        }
    }

    fn with_team(&self) -> KnownHosts {
        KnownHosts {
            team_files: vec![TeamFile {
                text: Self::read(&self.team()).unwrap_or_default(),
                file: self.team(),
            }],
            ..self.known()
        }
    }

    fn read(path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The person: accepts unknown hosts or not, and records what they were asked. Questions of
/// secrets are a mistake here (the key has no passphrase).
#[derive(Default)]
struct Person {
    accepts: bool,
    asked: Mutex<Vec<HostInfo>>,
}

impl Person {
    fn accepting() -> Arc<Self> {
        Arc::new(Self {
            accepts: true,
            ..Default::default()
        })
    }

    fn refusing() -> Arc<Self> {
        Arc::new(Self::default())
    }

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

async fn open(
    server: &Server,
    known: &KnownHosts,
    person: Arc<dyn Interaction>,
) -> Result<Connection, TransportError> {
    tokio::time::timeout(LIMIT, connect(&server.route(), known, person, |_| {}))
        .await
        .expect("connects or fails in time")
}

/// What a command printed on its standard output, and its exit status.
async fn run(connection: &Connection, command: &str) -> (String, Option<u32>) {
    let mut channel = connection.open_session().await.expect("a session channel");
    channel.exec(command).await.expect("the command starts");
    let mut out = Vec::new();
    let mut status = None;
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = channel.next().await {
            match event {
                ChannelEvent::Data(data) => out.extend_from_slice(&data),
                ChannelEvent::ExitStatus(code) => status = Some(code),
                ChannelEvent::Stderr(_) | ChannelEvent::Eof | ChannelEvent::ExitSignal { .. } => {}
            }
        }
    })
    .await
    .expect("the command ends in time");
    (String::from_utf8_lossy(&out).into_owned(), status)
}

/// Reads a channel's output until it contains `needle`.
async fn read_until(channel: &mut SessionChannel, needle: &str) -> String {
    let mut seen = String::new();
    tokio::time::timeout(LIMIT, async {
        while !seen.contains(needle) {
            match channel.next().await {
                Some(ChannelEvent::Data(data)) => seen.push_str(&String::from_utf8_lossy(&data)),
                Some(_) => {}
                None => panic!("the channel closed before {needle:?}; it said {seen:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {needle:?} in time; it said {seen:?}"));
    seen
}

// --- Host keys --------------------------------------------------------------------------------

/// A host the user's `known_hosts` pins: connected, nothing asked, nothing written anywhere.
#[tokio::test]
async fn a_known_host_connects_without_asking_and_writes_nothing() {
    let Some(server) = direct() else { return };
    let files = Files::new("known");
    let user = format!("# my hosts\n\n{}", server.right());
    files.write(&files.user(), &user);
    let person = Person::refusing();
    let stages = Arc::new(Mutex::new(Vec::new()));
    let seen = stages.clone();

    let connection = connect(
        &server.route(),
        &files.known(),
        person.clone(),
        move |stage| {
            seen.lock().unwrap().push(stage);
        },
    )
    .await
    .expect("a known host connects");

    assert_eq!(connection.state(), ConnectionState::Up);
    assert_eq!(*stages.lock().unwrap(), [RouteStage::Hop(0)]);
    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
    assert_eq!(Files::read(&files.user()).as_deref(), Some(user.as_str()));
    assert_eq!(Files::read(&files.app()), None, "nothing to learn");
    connection.close().await;
}

/// A host no file names: its fingerprint is asked; accepted, it is learned into the app's own
/// file (never the user's), and the next connection needs no question.
#[tokio::test]
async fn a_new_host_accepted_is_learned_into_our_file_only() {
    let Some(server) = direct() else { return };
    let files = Files::new("accepted");
    let user = format!("elsewhere {}\n", server.own_key());
    files.write(&files.user(), &user);
    let person = Person::accepting();

    let connection = open(&server, &files.known(), person.clone())
        .await
        .expect("an accepted host connects");
    assert_eq!(connection.state(), ConnectionState::Up);
    assert_eq!(
        person.asked(),
        [HostInfo {
            hop: 0,
            host: server.host.clone(),
            port: server.port,
            algorithm: "ssh-ed25519".into(),
            fingerprint: server.fingerprint(),
            post_quantum: false,
        }]
    );
    connection.close().await;

    assert_eq!(Files::read(&files.user()).as_deref(), Some(user.as_str()));
    let learned = Files::read(&files.app()).expect("the key is learned into our file");
    assert!(
        learned
            .lines()
            .any(|line| line.trim() == server.right().trim()),
        "{learned:?}"
    );

    // Learned: headless, with nobody to ask, it connects.
    let again = open(&server, &files.known(), Arc::new(NonInteractive))
        .await
        .expect("a learned host connects without asking");
    again.close().await;
}

/// A host no file names, refused (or with nobody to ask): not connected, nothing learned.
#[tokio::test]
async fn a_new_host_refused_is_neither_connected_nor_learned() {
    let Some(server) = direct() else { return };
    let files = Files::new("refused");
    let person = Person::refusing();

    let error = open(&server, &files.known(), person.clone())
        .await
        .expect_err("a refused host is not connected");
    assert!(
        matches!(&error, TransportError::HostKeyRejected { hop: 0, host } if *host == server.host),
        "{error:?}"
    );
    assert_eq!(person.asked().len(), 1);
    assert_eq!(Files::read(&files.app()), None);

    let error = open(&server, &files.known(), Arc::new(NonInteractive))
        .await
        .expect_err("headless refuses unknown hosts");
    assert!(
        matches!(error, TransportError::HostKeyRejected { .. }),
        "{error:?}"
    );
    assert_eq!(Files::read(&files.app()), None);
}

/// A changed key: blocked, with the file and the line of the old key (comments and blank lines
/// counted), and no question that could accept it.
#[tokio::test]
async fn a_changed_key_blocks_with_its_file_and_line() {
    let Some(server) = direct() else { return };
    let files = Files::new("changed");
    files.write(
        &files.user(),
        &format!("# one\n\n# three\n{}", server.wrong()),
    );
    let person = Person::accepting();

    let error = open(&server, &files.known(), person.clone())
        .await
        .expect_err("a changed key blocks");
    match &error {
        TransportError::HostKeyChanged {
            hop,
            host,
            file,
            line,
        } => {
            assert_eq!((*hop, host.as_str()), (0, server.host.as_str()));
            assert_eq!(file, &files.user());
            assert_eq!(*line, 4);
        }
        other => panic!("expected a changed key, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("THE SERVER KEY HAS CHANGED"), "{message}");
    assert!(
        message.contains(&format!("{}:4", files.user().display())),
        "{message}"
    );
    assert!(person.asked().is_empty(), "a changed key is never asked");
    assert_eq!(Files::read(&files.app()), None, "nothing learned");

    // Trying again changes nothing: nothing was learned that lets it through.
    let again = open(&server, &files.known(), person.clone()).await;
    assert!(
        matches!(again, Err(TransportError::HostKeyChanged { line: 4, .. })),
        "{again:?}"
    );
}

/// The ways around a changed key that a file layout could offer, each still blocked, and none
/// asks the person (who would accept anything).
#[tokio::test]
async fn a_changed_key_cannot_be_got_around() {
    let Some(server) = direct_nosftp() else {
        return;
    };
    let person = Person::accepting();
    let blocked_in =
        |result: Result<Connection, TransportError>, path: &Path, at: usize| match result {
            Err(TransportError::HostKeyChanged { file, line, .. }) => {
                assert_eq!((file.as_path(), line), (path, at));
            }
            other => panic!(
                "expected a changed key in {}:{at}, got {other:?}",
                path.display()
            ),
        };

    // Our own file pins the right key, the user's another: the user's comes first and blocks.
    let files = Files::new("around-app");
    files.write(&files.user(), &server.wrong());
    files.write(&files.app(), &server.right());
    blocked_in(
        open(&server, &files.known(), person.clone()).await,
        &files.user(),
        1,
    );

    // Only our file names the host, with a key that has changed since it was learned.
    let files = Files::new("around-learned");
    files.write(&files.app(), &format!("\n{}", server.wrong()));
    blocked_in(
        open(&server, &files.known(), person.clone()).await,
        &files.app(),
        2,
    );

    // A team pins another key: the user's and our files pinning the right one do not outvote it.
    let files = Files::new("around-team");
    files.write(&files.team(), &server.wrong());
    files.write(&files.user(), &server.right());
    files.write(&files.app(), &server.right());
    blocked_in(
        open(&server, &files.with_team(), person.clone()).await,
        &files.team(),
        1,
    );

    // The right key pinned too, on a later line of the same file, does not hide the other.
    let files = Files::new("around-two-lines");
    files.write(
        &files.user(),
        &format!("{}{}", server.wrong(), server.right()),
    );
    let both = open(&server, &files.known(), person.clone()).await;
    // Every pin of a file is a key the host may present: one that matches is trusted (as
    // OpenSSH does), so this connects. What it must not do is ask, or learn.
    both.expect("a host may have several approved keys")
        .close()
        .await;
    assert_eq!(Files::read(&files.app()), None);

    // A wildcard that pins another key covers the host too.
    let files = Files::new("around-wildcard");
    files.write(
        &files.user(),
        &format!("*  {}\n", server.host_key("bastion1")),
    );
    blocked_in(
        open(&server, &files.known(), person.clone()).await,
        &files.user(),
        1,
    );

    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
}

/// A post-quantum hybrid host key that an OpenSSH 10.6 client wrote beside the server's
/// classical one (ADR-029): the host is asked for that key alone, and this server (OpenSSH 10.0,
/// which has none) is blocked, naming the hybrid line. The classical key beside it, though it
/// pins the very key the server shows, does not let it through: that would be the downgrade the
/// hybrid key is there to stop. Alone, beside another key, or in a team's file that the user's
/// and the app's files do not outvote: the same. The person (who would accept anything) is never
/// asked, and nothing is learned. testing/docker's hybrid server is `tests/hybrid_host_keys.rs`.
#[tokio::test]
async fn a_hybrid_key_line_pins_its_host_to_that_key_alone() {
    let Some(server) = direct_nosftp() else {
        return;
    };
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/openssh/mldsa44_ed25519_1.pub"
    );
    let hybrid = std::fs::read_to_string(fixture).expect("the hybrid key's fixture");
    let hybrid = format!("{} {}\n", server.name(), hybrid.trim_end());
    let person = Person::accepting();
    let blocked_in =
        |result: Result<Connection, TransportError>, path: &Path, at: usize| match result {
            Err(TransportError::HybridHostKeyMissing { file, line, .. }) => {
                assert_eq!((file.as_path(), line), (path, at));
            }
            other => panic!(
                "expected the missing hybrid key of {}:{at} to block, got {other:?}",
                path.display()
            ),
        };

    for (name, user, at) in [
        ("hybrid-before", format!("{hybrid}{}", server.right()), 1),
        ("hybrid-after", format!("{}{hybrid}", server.right()), 2),
        ("hybrid-alone", hybrid.clone(), 1),
        ("hybrid-and-wrong", format!("{hybrid}{}", server.wrong()), 1),
    ] {
        let files = Files::new(name);
        files.write(&files.user(), &user);
        blocked_in(
            open(&server, &files.known(), person.clone()).await,
            &files.user(),
            at,
        );
        assert_eq!(Files::read(&files.user()).as_deref(), Some(user.as_str()));
        assert_eq!(Files::read(&files.app()), None, "nothing learned");
    }

    // A team's file that names only the hybrid key: the user's and our files pinning the
    // classical one do not outvote it.
    let files = Files::new("hybrid-team");
    files.write(&files.team(), &hybrid);
    files.write(&files.user(), &server.right());
    files.write(&files.app(), &server.right());
    blocked_in(
        open(&server, &files.with_team(), person.clone()).await,
        &files.team(),
        1,
    );

    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
}

/// Trust does not leak from another name or port, and a file that cannot be read, or a revoked
/// key, never turns into "unknown, ask the person": a revoked key is its own blocking error,
/// with the file and line that revoke it.
#[tokio::test]
async fn trust_is_not_borrowed_and_unreadable_files_do_not_ask() {
    let Some(server) = direct_nosftp() else {
        return;
    };

    // The right key, pinned for the same host on another port: unknown here.
    let files = Files::new("other-port");
    let other_port = if server.port == 2222 { 2223 } else { 2222 };
    files.write(
        &files.user(),
        &format!("[{}]:{other_port} {}\n", server.host, server.own_key()),
    );
    let error = open(&server, &files.known(), Arc::new(NonInteractive))
        .await
        .expect_err("another port's pin is not this one's");
    assert!(
        matches!(error, TransportError::HostKeyRejected { .. }),
        "{error:?}"
    );

    // The user's known_hosts is a folder (it cannot be read): an error, no question.
    let files = Files::new("unreadable");
    std::fs::create_dir_all(files.user()).unwrap();
    files.write(&files.app(), &server.right());
    let person = Person::accepting();
    let error = open(&server, &files.known(), person.clone())
        .await
        .expect_err("an unreadable known_hosts stops the connection");
    assert!(
        matches!(&error, TransportError::Hop { hop: 0, problem, .. } if problem.to_string().contains("could not read")),
        "{error:?}"
    );

    // The key presented is revoked in the user's file: refused, though our file trusts it.
    let files = Files::new("revoked");
    files.write(
        &files.user(),
        &format!(
            "# revoked
@revoked {}",
            server.right()
        ),
    );
    files.write(&files.app(), &server.right());
    let error = open(&server, &files.known(), person.clone())
        .await
        .expect_err("a revoked key is refused");
    match &error {
        TransportError::HostKeyRevoked {
            hop: 0, file, line, ..
        } => assert_eq!((file, *line), (&files.user(), 2)),
        other => panic!("expected a revoked key, got {other:?}"),
    }
    assert!(error.to_string().contains("REVOKED"), "{error}");
    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
}

// --- Host certificates ------------------------------------------------------------------------
//
// testing/docker's target has a host certificate from `keys/host_ca`, for 127.0.0.1 among
// other names. It shows it only to a client that asks for certificates, which ours does when a
// `known_hosts` trusts an authority for the host.

impl Server {
    /// `ssh-ed25519 AAAA…` of the authority that signed target's host certificate.
    fn host_authority(&self) -> String {
        let path = self.keys.join("host_ca.pub");
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A `@cert-authority` line that trusts `authority` for this server.
    fn authority_line(&self, authority: &str) -> String {
        format!(
            "@cert-authority {} {authority}
",
            self.name()
        )
    }
}

/// A server whose certificate an authority trusted for it signed: connected with no question,
/// whatever the file pins for it (an old key is not a changed key), and nothing is learned.
/// Only a certificate gets it through: with nobody to ask, the plain key would be refused.
#[tokio::test]
async fn a_certificate_from_a_trusted_authority_connects_without_asking() {
    let Some(server) = direct() else { return };
    let person = Person::refusing();
    let authority = server.authority_line(&server.host_authority());

    for (name, user, team) in [
        (
            "cert-user",
            format!(
                "# our servers
{authority}"
            ),
            None,
        ),
        (
            "cert-old-pin",
            format!("{}{authority}", server.wrong()),
            None,
        ),
        ("cert-team", String::new(), Some(authority.clone())),
    ] {
        let files = Files::new(name);
        files.write(&files.user(), &user);
        let known = match &team {
            Some(team) => {
                files.write(&files.team(), team);
                files.with_team()
            }
            None => files.known(),
        };
        let connection = open(&server, &known, person.clone())
            .await
            .unwrap_or_else(|e| panic!("{name}: a trusted certificate connects: {e:?}"));
        let (said, status) = run(&connection, "echo certified").await;
        assert_eq!((said.trim(), status), ("certified", Some(0)), "{name}");
        connection.close().await;
        assert_eq!(Files::read(&files.app()), None, "{name}: nothing to learn");
    }
    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
}

/// An authority that did not sign the server's certificate: the certificate counts as the key
/// in it, unknown, so it is asked (with that key's fingerprint) and, accepted, that key is
/// learned. With nobody to ask, it is refused.
#[tokio::test]
async fn a_certificate_from_another_authority_is_asked_as_its_key() {
    let Some(server) = direct() else { return };
    let files = Files::new("cert-stranger");
    // Another key as the authority: the client's own, which signed nothing.
    let stranger = std::fs::read_to_string(server.keys.join("id_ed25519.pub")).unwrap();
    let stranger = stranger
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    files.write(&files.user(), &server.authority_line(&stranger));

    let error = open(&server, &files.known(), Arc::new(NonInteractive))
        .await
        .expect_err("another authority's certificate is unknown");
    assert!(
        matches!(error, TransportError::HostKeyRejected { hop: 0, .. }),
        "{error:?}"
    );
    assert_eq!(Files::read(&files.app()), None);

    let person = Person::accepting();
    let connection = open(&server, &files.known(), person.clone())
        .await
        .expect("accepted, it connects");
    connection.close().await;
    let asked = person.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(
        (asked[0].algorithm.as_str(), asked[0].fingerprint.as_str()),
        ("ssh-ed25519", server.fingerprint().as_str())
    );
    let learned = Files::read(&files.app()).expect("the key is learned into our file");
    assert_eq!(
        learned.trim(),
        server.right().trim(),
        "the plain key is learned"
    );
}

/// A certificate whose authority is revoked in another file is refused, though a team trusts
/// the authority; with the file and line of the revocation, and nothing asked.
#[tokio::test]
async fn a_revoked_authority_refuses_its_certificates() {
    let Some(server) = direct() else { return };
    let files = Files::new("cert-revoked");
    let authority = server.host_authority();
    files.write(&files.team(), &server.authority_line(&authority));
    files.write(
        &files.user(),
        &format!(
            "@revoked * {authority}
"
        ),
    );
    let person = Person::accepting();

    let error = open(&server, &files.with_team(), person.clone())
        .await
        .expect_err("a revoked authority's certificate is refused");
    match &error {
        TransportError::HostKeyRevoked { file, line, .. } => {
            assert_eq!((file, *line), (&files.user(), 1));
        }
        other => panic!("expected a revoked key, got {other:?}"),
    }
    assert!(person.asked().is_empty(), "asked {:?}", person.asked());
    assert_eq!(Files::read(&files.app()), None);
}

// --- Channels ---------------------------------------------------------------------------------

/// A known connection for the channel tests.
async fn connected(server: &Server, name: &str) -> (Connection, Files) {
    let files = Files::new(name);
    files.write(&files.user(), &server.right());
    let connection = open(server, &files.known(), Arc::new(NonInteractive))
        .await
        .expect("connects");
    (connection, files)
}

#[tokio::test]
async fn a_command_runs_on_a_session_channel() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "command").await;

    let (out, status) = run(&connection, "echo hello; echo oops >&2; exit 3").await;
    assert_eq!(out, "hello\n");
    assert_eq!(status, Some(3));

    // Several channels of one connection, one after another and at once.
    let (a, b) = tokio::join!(run(&connection, "echo a"), run(&connection, "echo b"));
    assert_eq!((a.0.as_str(), b.0.as_str()), ("a\n", "b\n"));
    connection.close().await;
}

#[tokio::test]
async fn a_shell_with_a_terminal_runs_and_resizes() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "shell").await;

    let mut shell = connection.open_session().await.expect("a session channel");
    shell
        .request_pty("xterm-256color", 80, 24)
        .await
        .expect("a terminal");
    shell.shell().await.expect("a shell");
    shell.write(b"stty size; echo do''ne\n").await.unwrap();
    let said = read_until(&mut shell, "done").await;
    assert!(said.contains("24 80"), "{said:?}");

    shell.resize(100, 40).await.expect("resized");
    shell.write(b"stty size; echo resi''zed\n").await.unwrap();
    let said = read_until(&mut shell, "resized").await;
    assert!(said.contains("40 100"), "{said:?}");

    shell.write(b"exit 0\n").await.unwrap();
    let mut status = None;
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = shell.next().await {
            if let ChannelEvent::ExitStatus(code) = event {
                status = Some(code);
            }
        }
    })
    .await
    .expect("the shell exits");
    assert_eq!(status, Some(0));
    connection.close().await;
}

/// A `direct-tcpip` channel to the target's own echo service, through the connection.
#[tokio::test]
async fn a_direct_tcpip_channel_carries_bytes_both_ways() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "forward").await;
    let (host, port) = env::inside::ECHO.rsplit_once(':').unwrap();
    let echo = Target {
        host: host.into(),
        port: port.parse().unwrap(),
    };
    let mut stream = connection
        .open_direct_tcpip(&echo)
        .await
        .expect("a forward");
    stream.write_all(b"ping through ssh").await.unwrap();
    let mut back = [0u8; 16];
    tokio::time::timeout(LIMIT, stream.read_exact(&mut back))
        .await
        .expect("echoed in time")
        .unwrap();
    assert_eq!(&back, b"ping through ssh");

    let nowhere = Target {
        host: "127.0.0.1".into(),
        port: 1,
    };
    let error = connection
        .open_direct_tcpip(&nowhere)
        .await
        .err()
        .expect("nothing listens there");
    assert!(
        matches!(error, TransportError::Target { port: 1, .. }),
        "{error:?}"
    );
    assert_eq!(connection.state(), ConnectionState::Up);
    connection.close().await;
}

/// testing/docker's target keeps OpenSSH's `MaxSessions` (10). The eleventh session channel
/// is refused with its own error; the connection stays up and usable; and a channel dropped
/// without being closed gives its session back (the transport closes it).
#[tokio::test]
async fn one_session_too_many_is_its_own_error_and_the_connection_stays_usable() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "max-sessions").await;

    let mut open = Vec::new();
    for n in 1..=10 {
        open.push(connection.open_session().await.expect("within MaxSessions"));
        assert_eq!(connection.sessions_open(), n);
    }
    let refused = connection
        .open_session()
        .await
        .expect_err("the eleventh session is refused");
    // It says how many were open: the limit the core learns for this connection (ADR-021).
    assert!(
        matches!(&refused, TransportError::SessionRefused { hop: 0, host, open: 10, .. } if *host == server.host),
        "{refused:?}"
    );
    let message = refused.to_string();
    assert!(
        message.contains("with 10 open") && message.contains("MaxSessions"),
        "{message}"
    );
    assert_eq!(connection.state(), ConnectionState::Up);
    assert_eq!(connection.sessions_open(), 10, "a refusal holds nothing");
    // What the person would be asked: the last hop, as the route reaches it, and the limit.
    assert_eq!(
        connection.another_connection(10),
        AnotherConnection {
            host: server.host.clone(),
            port: server.port,
            user: env::SSH_USER.into(),
            limit: 10,
        }
    );

    // Still usable: a forward is not a session.
    let (host, port) = env::inside::ECHO.rsplit_once(':').unwrap();
    let mut stream = connection
        .open_direct_tcpip(&Target {
            host: host.into(),
            port: port.parse().unwrap(),
        })
        .await
        .expect("a forward still opens");
    stream.write_all(b"alive").await.unwrap();
    let mut back = [0u8; 5];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"alive");
    assert_eq!(connection.sessions_open(), 10, "a forward is not counted");

    // Dropped, not closed: the session comes back all the same.
    drop(open.pop());
    assert_eq!(connection.sessions_open(), 9);
    let again = reopen(&connection).await;
    open.push(again);
    assert_eq!(connection.sessions_open(), 10);
    // Closed explicitly: the same.
    open.pop().expect("one").close().await;
    assert_eq!(connection.sessions_open(), 9);
    open.push(reopen(&connection).await);

    // Every one dropped: ten fit again, and the next is refused again.
    open.clear();
    let mut fresh = Vec::new();
    for _ in 0..10 {
        fresh.push(reopen(&connection).await);
    }
    assert!(matches!(
        connection.open_session().await,
        Err(TransportError::SessionRefused { .. })
    ));
    drop(fresh);
    assert_eq!(connection.sessions_open(), 0);
    let (out, _) = run_when_free(&connection, "echo still here").await;
    assert_eq!(out, "still here\n");
    connection.close().await;
}

/// A program's exit status comes after its last output, and OpenSSH sends the end of file first:
/// whoever reads a channel as a stream still learns it, and the channel counts until then.
#[tokio::test]
async fn a_channel_read_as_a_stream_tells_how_its_program_ended() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "program-end").await;
    let start = async |command: &str| {
        let mut channel = connection.open_session().await.unwrap();
        channel.exec(command).await.unwrap();
        channel.into_stream_and_end().unwrap()
    };
    let limit = Duration::from_secs(20);

    // What it reads and writes arrives whole.
    let (mut stream, end) = start("cat; exit 3").await;
    let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let mut got = vec![0; sent.len()];
    let (mut reading, mut writing) = tokio::io::split(&mut stream);
    let (read, written) = tokio::time::timeout(limit, async {
        tokio::join!(reading.read_exact(&mut got), async {
            writing.write_all(&sent).await?;
            writing.shutdown().await
        })
    })
    .await
    .expect("in time");
    read.unwrap();
    written.unwrap();
    assert!(got == sent, "the same bytes");
    let mut rest = Vec::new();
    tokio::time::timeout(limit, stream.read_to_end(&mut rest))
        .await
        .expect("it ends")
        .unwrap();
    assert!(rest.is_empty());
    drop(stream);
    assert_eq!(connection.sessions_open(), 1, "its end is still to be read");
    let status = tokio::time::timeout(limit, end.exit_status()).await;
    assert_eq!(status.expect("told in time"), Some(3));
    assert_eq!(connection.sessions_open(), 0);

    // A stream let go before it was read to its end.
    let (stream, end) = start("exit 127").await;
    drop(stream);
    let status = tokio::time::timeout(limit, end.exit_status()).await;
    assert_eq!(status.expect("told in time"), Some(127));

    // Ended by a signal: it has no status.
    let (mut stream, end) = start("kill -9 $$").await;
    tokio::time::timeout(limit, stream.read_to_end(&mut rest))
        .await
        .expect("it ends")
        .unwrap();
    let status = tokio::time::timeout(limit, end.exit_status()).await;
    assert_eq!(status.expect("told in time"), None);
    drop(stream);

    // With nobody to ask, the channel goes with its stream, whatever runs on it.
    let (stream, end) = start("cat").await;
    drop(end);
    assert_eq!(connection.sessions_open(), 1);
    drop(stream);
    assert_eq!(connection.sessions_open(), 0);
    connection.close().await;
}

/// What a program goes on writing once its stream was dropped is read and thrown away while its
/// end is kept, asked for or not: unread, it would fill the channel's buffer and stop every
/// channel of the connection. Once the end is dropped too, nothing goes on reading.
#[tokio::test]
async fn an_end_that_is_kept_and_not_asked_for_does_not_stop_the_connection() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "program-end-kept").await;
    let limit = Duration::from_secs(20);
    let start = async |command: &str| {
        let mut channel = connection.open_session().await.unwrap();
        channel.exec(command).await.unwrap();
        let (mut stream, end) = channel.into_stream_and_end().unwrap();
        // It is writing.
        let mut first = [0; 1];
        let read = tokio::time::timeout(limit, stream.read_exact(&mut first)).await;
        read.expect("in time").unwrap();
        (stream, end)
    };
    let others_work = async |when: &str| {
        // Time for a buffer that nobody empties to fill.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let other = tokio::time::timeout(limit, run_when_free(&connection, "echo works")).await;
        let (out, _) = other.unwrap_or_else(|_| panic!("the connection stopped {when}"));
        assert_eq!(out, "works\n");
    };

    // Far more than what a channel's buffer holds, and its status is still told.
    let (stream, end) = start("head -c 50000000 /dev/zero; exit 3").await;
    drop(stream);
    others_work("with an end that nobody asked").await;
    let status = tokio::time::timeout(limit, end.exit_status()).await;
    assert_eq!(status.expect("told in time"), Some(3));
    assert_eq!(connection.sessions_open(), 0);

    // One that never stops writing, let go before it ended, and while its end was awaited.
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    for asked in [false, true] {
        let before = tasks();
        let (stream, end) = start("cat /dev/zero").await;
        drop(stream);
        others_work("with a program that never ends").await;
        if asked {
            let status = tokio::time::timeout(Duration::from_millis(200), end.exit_status()).await;
            assert!(status.is_err(), "it has not ended");
        } else {
            drop(end);
        }
        assert_eq!(connection.sessions_open(), 0);
        let ended = tokio::time::timeout(limit, async {
            while tasks() > before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        ended.await.expect("nothing goes on reading");
        others_work("after its end was dropped").await;
    }
    connection.close().await;
}

/// A running command is interrupted as Ctrl+C would, and one that does not catch the signal
/// ends by it; what runs on another channel of the connection goes on.
#[tokio::test]
async fn a_running_command_is_signalled_and_no_other() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "signals").await;
    let start = async |command: &str| {
        let mut channel = connection.open_session().await.unwrap();
        channel.exec(command).await.unwrap();
        channel
    };
    // Without what the shell says on its error output of the `sleep` the signal also ended.
    let next = async |channel: &mut SessionChannel| loop {
        let event = tokio::time::timeout(LIMIT, channel.next()).await;
        let event = event.expect("in time").expect("the channel is open");
        if !matches!(event, ChannelEvent::Stderr(_)) {
            return event;
        }
    };
    let mut other = start("cat").await;

    // One that catches it goes on, and says so.
    let mut catches = start(
        "trap 'echo caught' INT; trap 'echo bye; exit 7' TERM; echo ready; \
         while :; do sleep 0.05; done",
    )
    .await;
    assert_eq!(
        next(&mut catches).await,
        ChannelEvent::Data(b"ready\n".to_vec())
    );
    for (signal, said) in [
        (Signal::Interrupt, "caught\n"),
        (Signal::Interrupt, "caught\n"),
        (Signal::Terminate, "bye\n"),
    ] {
        catches.signal(signal).await.unwrap();
        assert_eq!(
            next(&mut catches).await,
            ChannelEvent::Data(said.as_bytes().to_vec())
        );
    }
    let mut ended = Vec::new();
    while let Some(event) = tokio::time::timeout(LIMIT, catches.next()).await.unwrap() {
        ended.push(event);
    }
    assert!(ended.contains(&ChannelEvent::ExitStatus(7)), "{ended:?}");

    // As a stream, with its input full: the command reads none of it, and the signal is not
    // stuck behind what waits for room.
    let (mut stream, end) = start("echo ready; exec sleep 600")
        .await
        .into_stream_and_end()
        .unwrap();
    let mut ready = [0; 6];
    let read = tokio::time::timeout(LIMIT, stream.read_exact(&mut ready)).await;
    read.expect("in time").unwrap();
    let (mut reading, mut writing) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        let _ = writing.write_all(&vec![0; 16 << 20]).await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!writer.is_finished(), "the input is full");
    end.signal(Signal::Kill).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(LIMIT, reading.read_to_end(&mut rest)).await;
    read.expect("it ended").unwrap();
    writer.abort();

    // The other never noticed.
    other.write(b"still here").await.unwrap();
    assert_eq!(
        next(&mut other).await,
        ChannelEvent::Data(b"still here".to_vec())
    );
    connection.close().await;
}

/// `sessions_open` follows every way a session channel ends: a command the server finished and
/// closed, a channel closed or dropped here, and an SFTP stream made from a channel, which
/// counts until the stream is dropped. Forwards never count.
#[tokio::test]
async fn sessions_open_follows_channels_and_streams() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "sessions-open").await;
    assert_eq!(connection.sessions_open(), 0);

    // A command: counted while it runs, freed when the server closes its channel.
    let mut command = connection.open_session().await.unwrap();
    assert_eq!(connection.sessions_open(), 1);
    command.exec("true").await.unwrap();
    while command.next().await.is_some() {}
    assert_eq!(connection.sessions_open(), 0, "the server closed it");
    drop(command);
    assert_eq!(
        connection.sessions_open(),
        0,
        "dropping it frees nothing twice"
    );

    // A channel made into a stream: the stream holds the session until it is dropped.
    let mut sftp = connection.open_session().await.unwrap();
    sftp.subsystem("sftp").await.unwrap();
    let stream = sftp.into_stream().unwrap();
    assert_eq!(connection.sessions_open(), 1);
    assert_eq!(
        connection.clone().sessions_open(),
        1,
        "every handle counts the same channels"
    );
    drop(stream);
    assert_eq!(connection.sessions_open(), 0);

    // Closed, and dropped.
    let a = connection.open_session().await.unwrap();
    let b = connection.open_session().await.unwrap();
    assert_eq!(connection.sessions_open(), 2);
    a.close().await;
    assert_eq!(connection.sessions_open(), 1);
    drop(b);
    assert_eq!(connection.sessions_open(), 0);

    // A forward is not a session.
    let (host, port) = env::inside::ECHO.rsplit_once(':').unwrap();
    let _forward = connection
        .open_direct_tcpip(&Target {
            host: host.into(),
            port: port.parse().unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(connection.sessions_open(), 0);
    connection.close().await;
}

/// A session channel, once the server has freed one (closing is asynchronous on its side).
async fn reopen(connection: &Connection) -> SessionChannel {
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        match connection.open_session().await {
            Ok(channel) => return channel,
            Err(TransportError::SessionRefused { .. })
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("no session came back: {error:?}"),
        }
    }
}

async fn run_when_free(connection: &Connection, command: &str) -> (String, Option<u32>) {
    drop(reopen(connection).await);
    // The slot just seen free may be the one this run takes; wait for it again if needed.
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let mut channel = match connection.open_session().await {
            Ok(channel) => channel,
            Err(TransportError::SessionRefused { .. })
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(error) => panic!("{error:?}"),
        };
        channel.exec(command).await.expect("starts");
        let mut out = Vec::new();
        let mut status = None;
        while let Some(event) = tokio::time::timeout(LIMIT, channel.next()).await.unwrap() {
            match event {
                ChannelEvent::Data(data) => out.extend_from_slice(&data),
                ChannelEvent::ExitStatus(code) => status = Some(code),
                ChannelEvent::Stderr(_) | ChannelEvent::Eof | ChannelEvent::ExitSignal { .. } => {}
            }
        }
        return (String::from_utf8_lossy(&out).into_owned(), status);
    }
}

// --- Closing ----------------------------------------------------------------------------------

/// The server's process for `connection` (the parent of the shell its commands run in).
async fn server_process(connection: &Connection) -> u32 {
    let (out, status) = run(connection, "echo $PPID").await;
    assert_eq!(status, Some(0));
    out.trim().parse().expect("a process id")
}

/// Whether process `pid` still runs on the server, asked over `witness`, and what it is.
async fn process_on_server(witness: &Connection, pid: u32) -> Option<String> {
    let (out, _) = run(
        witness,
        &format!("test -d /proc/{pid} && tr '\\0' ' ' < /proc/{pid}/cmdline"),
    )
    .await;
    (!out.is_empty()).then_some(out)
}

/// Waits until process `pid` is gone from the server.
async fn gone_from_server(witness: &Connection, pid: u32) {
    let deadline = tokio::time::Instant::now() + LIMIT;
    while let Some(what) = process_on_server(witness, pid).await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the server still runs the session of a closed connection: {pid} {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn closing_the_connection_leaves_no_session_on_the_server() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "close").await;
    let (witness, _witness_files) = connected(&server, "close-witness").await;

    let pid = server_process(&connection).await;
    let what = process_on_server(&witness, pid)
        .await
        .expect("the connection's process runs on the server");
    assert!(what.contains("sshd"), "{pid} is {what:?}");
    // A command left running, and a handle shared with someone else.
    let mut cat = connection.open_session().await.unwrap();
    cat.exec("cat").await.unwrap();
    let shared = connection.clone();

    connection.close().await;
    assert_eq!(connection.state(), ConnectionState::Closed);
    assert_eq!(shared.state(), ConnectionState::Closed);
    let ended = tokio::time::timeout(LIMIT, shared.ended())
        .await
        .expect("ended resolves once closed");
    assert_eq!(ended, ConnectionState::Closed);
    let end = tokio::time::timeout(LIMIT, async { while cat.next().await.is_some() {} }).await;
    assert!(end.is_ok(), "the channel of a closed connection ends");
    assert!(cat.write(b"more\n").await.is_err());

    gone_from_server(&witness, pid).await;

    // Closed is closed: nothing opens on it, and closing again changes nothing.
    assert!(connection.open_session().await.is_err());
    let (host, port) = env::inside::ECHO.rsplit_once(':').unwrap();
    let target = Target {
        host: host.into(),
        port: port.parse().unwrap(),
    };
    assert!(connection.open_direct_tcpip(&target).await.is_err());
    connection.close().await;
    assert_eq!(connection.state(), ConnectionState::Closed);
    witness.close().await;
}

/// Dropping every handle and channel closes the connection too.
#[tokio::test]
async fn dropping_the_last_handle_leaves_no_session_on_the_server() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "drop").await;
    let (witness, _witness_files) = connected(&server, "drop-witness").await;

    let pid = server_process(&connection).await;
    let mut cat = connection.open_session().await.unwrap();
    cat.exec("cat").await.unwrap();
    let shared = connection.clone();
    drop(connection);
    // A handle and a channel left: the connection is still up.
    assert_eq!(shared.state(), ConnectionState::Up);
    assert!(process_on_server(&witness, pid).await.is_some());
    drop(shared);
    drop(cat);

    gone_from_server(&witness, pid).await;
    witness.close().await;
}

// --- Routes ------------------------------------------------------------------------------------

/// A route with no SSH hop has nothing to connect to.
#[tokio::test]
async fn a_route_without_hops_is_not_a_connection() {
    let error = connect(
        &RouteSpec::default(),
        &KnownHosts {
            team_files: Vec::new(),
            user_file: None,
            app_file: std::env::temp_dir().join("spelaion-connection-never-written"),
        },
        Arc::new(NonInteractive),
        |_| {},
    )
    .await
    .expect_err("no hops");
    assert!(matches!(error, TransportError::Route(_)), "{error:?}");
}

/// The connection is to the route's last hop: through the two bastions, its channels run on
/// the target.
#[tokio::test]
async fn through_two_bastions_the_channels_run_on_the_target() {
    let Some(addr) = env::address(env::SSH_BASTION) else {
        return;
    };
    let Some(server) = direct() else { return };
    let (host, port) = addr.rsplit_once(':').unwrap();
    let (bastion2, bastion2_port) = env::inside::BASTION2.rsplit_once(':').unwrap();
    let (target, target_port) = env::inside::TARGET.rsplit_once(':').unwrap();
    let route = RouteSpec {
        hops: vec![
            hop(host, port.parse().unwrap(), &server.keys),
            hop(bastion2, bastion2_port.parse().unwrap(), &server.keys),
            hop(target, target_port.parse().unwrap(), &server.keys),
        ],
        ..Default::default()
    };
    let files = Files::new("chain");
    let person = Person::accepting();
    let stages = Arc::new(Mutex::new(Vec::new()));
    let seen = stages.clone();
    let connection = tokio::time::timeout(
        LIMIT,
        connect(&route, &files.known(), person.clone(), move |stage| {
            seen.lock().unwrap().push(stage);
        }),
    )
    .await
    .expect("in time")
    .expect("three hops connect");
    assert_eq!(
        *stages.lock().unwrap(),
        [RouteStage::Hop(0), RouteStage::Hop(1), RouteStage::Hop(2)]
    );
    assert_eq!(person.asked().len(), 3, "every hop's key is checked");

    // The bastions have no shell: a command that runs ran on the target.
    let (out, status) = run(&connection, "echo on the target").await;
    assert_eq!((out.as_str(), status), ("on the target\n", Some(0)));
    connection.close().await;
}

/// A command that ends before it has read its input (SSH-228): `send` stops when the command
/// ends, with what it said kept for `next`, instead of waiting forever for room in a window
/// that no one will open again. 8 MiB is far more than one window.
#[tokio::test]
async fn sending_to_a_command_that_ends_early_stops_when_it_ends() {
    let Some(server) = direct() else { return };
    let (connection, _files) = connected(&server, "send-ends-early").await;
    let mut channel = connection.open_session().await.unwrap();
    channel
        .exec("head -c 100 > /dev/null; echo read-enough >&2; exit 3")
        .await
        .unwrap();
    let data = vec![b'x'; 8 * 1024 * 1024];
    let sent = tokio::time::timeout(LIMIT, channel.send(&data))
        .await
        .expect("send stops in time")
        .unwrap();
    assert_eq!(sent, Sent::FarEnded);
    let (mut err, mut status) = (Vec::new(), None);
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = channel.next().await {
            match event {
                ChannelEvent::Stderr(bytes) => err.extend(bytes),
                ChannelEvent::ExitStatus(code) => status = Some(code),
                ChannelEvent::Data(_) | ChannelEvent::Eof | ChannelEvent::ExitSignal { .. } => {}
            }
        }
    })
    .await
    .expect("the channel ends in time");
    assert_eq!(status, Some(3));
    assert_eq!(
        String::from_utf8_lossy(&err),
        "read-enough
"
    );

    // A command that reads it all: everything is sent, and it says how much it got.
    let mut channel = connection.open_session().await.unwrap();
    channel.exec("wc -c").await.unwrap();
    let sent = tokio::time::timeout(LIMIT, channel.send(&data))
        .await
        .expect("send ends in time")
        .unwrap();
    assert_eq!(sent, Sent::All);
    channel.eof().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = channel.next().await {
            if let ChannelEvent::Data(bytes) = event {
                out.extend(bytes);
            }
        }
    })
    .await
    .expect("the command ends in time");
    assert_eq!(String::from_utf8_lossy(&out).trim(), data.len().to_string());
    connection.close().await;
}

//! A known host gains a post-quantum hybrid host key it proves (ADR-029, SSH-219), and only one
//! it proves: [`Connection::proven_host_keys`] and [`ProvenHostKey::add`].
//!
//! Most of these tests try to get a key in without a proof. No SSH server of a library lies as
//! they need, so they run against one of their own ([`Liar`]): just enough of the protocol
//! (curve25519, AES-GCM, any login) to announce any key at any moment and answer the proof
//! with anything. The honest way in is also tried against testing/docker's hybrid server
//! (OpenSSH 10.6, its README); without its variables that test says it was skipped, and skipped
//! is not tested.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ring::{aead, agreement, digest, rand};
use russh::keys::signature::Signer;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::Signature;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, Connection, ConnectionState, HopSpec, HostInfo, HostKeyPlace, Interaction,
    KnownHosts, KnownHostsError, LogEvent, NonInteractive, ProvenHostKey, RouteSpec, Secret,
    SecretRequest, TeamFile, TransportError, connect, connect_logged,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const LIMIT: Duration = Duration::from_secs(20);
/// How long a test gives something that must not happen, once the server knows the client has
/// read all it sent.
const QUIET: Duration = Duration::from_millis(300);
const HYBRID: Algorithm = Algorithm::MlDsa44Ed25519;

fn random(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap()
}

/// `type base64` of a public key.
fn typed(key: &PublicKey) -> String {
    let line = key.to_openssh().unwrap();
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

// --- The server ---------------------------------------------------------------------------

/// What the server answers when asked to prove the hybrid key it announced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proof {
    /// The key's own signature over this connection.
    Valid,
    /// That it will not.
    Refused,
    /// Nothing at all.
    Silent,
    /// Success, with no signature in it.
    Empty,
    /// What was to be signed, signed by another hybrid key.
    ByAnotherKey,
    /// A right proof of another hybrid key, not the one asked for.
    OfAnotherKey,
    /// Signed by the classical host key the connection was authenticated with: what somebody
    /// who can forge that key, and has no hybrid one, can make.
    ByTheClassicalKey,
    /// The key's own signature, over another connection's session id: a proof replayed.
    ForAnotherSession,
    /// The key's own signature over the session id and the key without the request's name.
    ForAnotherPurpose,
    /// The right signature with one bit changed.
    Tampered,
}

/// When the server announces its host keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Announces {
    BeforeTheLogin,
    AfterTheLogin,
    /// After the login and, once it answered for the first key, another key.
    TwoTimes,
}

/// A server that shows its classical key, takes any login, and announces `hybrid`.
struct Liar {
    port: u16,
    classical: PrivateKey,
    hybrid: PrivateKey,
    /// The key blobs of each proof it was asked for.
    asked: Arc<Mutex<Vec<Vec<u8>>>>,
    /// How many times the client has read everything it was sent: the announcement first, then
    /// the answer to a proof.
    read: watch::Receiver<usize>,
    dir: Dir,
}

impl Liar {
    async fn start(proof: Proof, announces: Announces) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (classical, hybrid) = (random(Algorithm::Ed25519), random(HYBRID));
        let asked: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let (reads, read) = watch::channel(0);
        let serve = {
            let (classical, hybrid, asked) = (classical.clone(), hybrid.clone(), asked.clone());
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let (classical, hybrid) = (classical.clone(), hybrid.clone());
                    let (asked, reads) = (asked.clone(), reads.clone());
                    tokio::spawn(async move {
                        // It ends when the client leaves.
                        let _ =
                            lie(socket, classical, hybrid, proof, announces, asked, reads).await;
                    });
                }
            }
        };
        tokio::spawn(serve);
        Self {
            port,
            classical,
            hybrid,
            asked,
            read,
            dir: Dir::new(),
        }
    }

    fn name(&self) -> String {
        format!("[127.0.0.1]:{}", self.port)
    }

    /// The `known_hosts` line that pins its classical key.
    fn classical_line(&self) -> String {
        format!("{} {}\n", self.name(), typed(self.classical.public_key()))
    }

    fn hybrid_line(&self) -> String {
        format!("{} {}\n", self.name(), typed(self.hybrid.public_key()))
    }

    fn route(&self) -> RouteSpec {
        route("127.0.0.1", self.port, AuthMethod::Password, None)
    }

    /// Waits until the client has read all it was sent `times` times.
    async fn read(&self, times: usize) {
        let mut read = self.read.clone();
        tokio::time::timeout(LIMIT, read.wait_for(|read| *read >= times))
            .await
            .expect("the client reads what it is sent")
            .unwrap();
    }

    fn asked(&self) -> Vec<Vec<u8>> {
        self.asked.lock().unwrap().clone()
    }
}

fn route(host: &str, port: u16, auth: AuthMethod, key: Option<PathBuf>) -> RouteSpec {
    RouteSpec {
        hops: vec![HopSpec {
            host: host.into(),
            port,
            user: env::SSH_USER.into(),
            auth: vec![auth],
            identity_file: key,
            password: Some(Secret::new("anything")),
            command: None,
            certificate: None,
        }],
        ..Default::default()
    }
}

/// An SSH string.
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// The first SSH string of `bytes`, and what follows it.
fn read_string(bytes: &[u8]) -> (&[u8], &[u8]) {
    let (length, rest) = bytes.split_at(4);
    rest.split_at(u32::from_be_bytes(length.try_into().unwrap()) as usize)
}

/// A positive SSH mpint.
fn mpint(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let mut number = bytes[first..].to_vec();
    if number.first().is_some_and(|b| b & 0x80 != 0) {
        number.insert(0, 0);
    }
    string(&number)
}

fn signed(key: &PrivateKey, data: &[u8]) -> Vec<u8> {
    let signature: Signature = key.try_sign(data).unwrap();
    let mut bytes = Vec::new();
    signature.encode(&mut bytes).unwrap();
    bytes
}

/// One direction's `aes256-gcm@openssh.com`.
struct Gcm {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
}

impl Gcm {
    fn new(key: &[u8], nonce: &[u8]) -> Self {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, key).unwrap();
        Self {
            key: aead::LessSafeKey::new(key),
            nonce: nonce.try_into().unwrap(),
        }
    }

    fn nonce(&mut self) -> aead::Nonce {
        let nonce = aead::Nonce::assume_unique_for_key(self.nonce);
        let count = u64::from_be_bytes(self.nonce[4..].try_into().unwrap());
        self.nonce[4..].copy_from_slice(&(count + 1).to_be_bytes());
        nonce
    }
}

/// The packets of one connection, plain until the keys are changed.
struct Wire {
    socket: TcpStream,
    /// To the client, and from it.
    keys: Option<(Gcm, Gcm)>,
}

impl Wire {
    async fn send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        // The length is outside the encryption, and so outside the block.
        let (block, outside) = match self.keys {
            Some(_) => (16, 1),
            None => (8, 5),
        };
        let mut padding = block - (payload.len() + outside) % block;
        if padding < 4 {
            padding += block;
        }
        let mut packet = vec![u8::try_from(padding).unwrap()];
        packet.extend_from_slice(payload);
        packet.resize(packet.len() + padding, 0);
        let length = u32::try_from(packet.len()).unwrap().to_be_bytes();
        if let Some((key, _)) = &mut self.keys {
            let nonce = key.nonce();
            key.key
                .seal_in_place_append_tag(nonce, aead::Aad::from(length), &mut packet)
                .unwrap();
        }
        self.socket.write_all(&length).await?;
        self.socket.write_all(&packet).await
    }

    async fn receive(&mut self) -> std::io::Result<Vec<u8>> {
        let mut length = [0; 4];
        self.socket.read_exact(&mut length).await?;
        let size = u32::from_be_bytes(length) as usize;
        let tag = if self.keys.is_some() { 16 } else { 0 };
        let mut packet = vec![0; size + tag];
        self.socket.read_exact(&mut packet).await?;
        if let Some((_, key)) = &mut self.keys {
            let nonce = key.nonce();
            key.key
                .open_in_place(nonce, aead::Aad::from(length), &mut packet)
                .expect("the client's packets open");
        }
        Ok(packet[1..size - packet[0] as usize].to_vec())
    }

    /// The next message that is not one of the transport's own notes.
    async fn message(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            let message = self.receive().await?;
            // IGNORE, UNIMPLEMENTED, DEBUG, EXT_INFO.
            if !matches!(message[0], 2..=4 | 7) {
                return Ok(message);
            }
        }
    }
}

/// `hostkeys-00@openssh.com` with these keys, then a question the client answers once it has
/// read them.
async fn announce(wire: &mut Wire, keys: &[&PublicKey]) -> std::io::Result<()> {
    let mut message = vec![80];
    message.extend(string(b"hostkeys-00@openssh.com"));
    message.push(0);
    for key in keys {
        message.extend(string(&key.to_bytes().unwrap()));
    }
    wire.send(&message).await?;
    ask_if_read(wire).await
}

/// A keepalive of the server's: the client's answer says it has read all that came before.
async fn ask_if_read(wire: &mut Wire) -> std::io::Result<()> {
    let mut message = vec![80];
    message.extend(string(b"keepalive@openssh.com"));
    message.push(1);
    wire.send(&message).await
}

async fn lie(
    mut socket: TcpStream,
    classical: PrivateKey,
    hybrid: PrivateKey,
    proof: Proof,
    announces: Announces,
    asked: Arc<Mutex<Vec<Vec<u8>>>>,
    reads: watch::Sender<usize>,
) -> std::io::Result<()> {
    const OURS: &[u8] = b"SSH-2.0-Liar";
    socket.write_all(OURS).await?;
    socket.write_all(b"\r\n").await?;
    let mut theirs = Vec::new();
    while !theirs.ends_with(b"\n") {
        theirs.push(socket.read_u8().await?);
    }
    while theirs.last().is_some_and(|b| matches!(b, b'\r' | b'\n')) {
        theirs.pop();
    }

    let mut wire = Wire { socket, keys: None };
    let mut our_init = vec![20];
    our_init.extend([7; 16]);
    for names in [
        "curve25519-sha256",
        "ssh-ed25519",
        "aes256-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        our_init.extend(string(names.as_bytes()));
    }
    our_init.extend([0; 5]);
    wire.send(&our_init).await?;
    let their_init = wire.message().await?;
    let exchange = wire.message().await?;
    let (their_point, _) = read_string(&exchange[1..]);

    let random = rand::SystemRandom::new();
    let ours = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &random).unwrap();
    let our_point = ours.compute_public_key().unwrap();
    let their_key = agreement::UnparsedPublicKey::new(&agreement::X25519, their_point);
    let shared = agreement::agree_ephemeral(ours, &their_key, mpint).unwrap();
    let host_key = classical.public_key().to_bytes().unwrap();
    let mut hashed = Vec::new();
    for part in [
        &theirs[..],
        OURS,
        &their_init,
        &our_init,
        &host_key,
        their_point,
        our_point.as_ref(),
    ] {
        hashed.extend(string(part));
    }
    hashed.extend_from_slice(&shared);
    let session = digest::digest(&digest::SHA256, &hashed).as_ref().to_vec();
    let mut reply = vec![31];
    reply.extend(string(&host_key));
    reply.extend(string(our_point.as_ref()));
    reply.extend(string(&signed(&classical, &session)));
    wire.send(&reply).await?;
    wire.send(&[21]).await?;
    assert_eq!(wire.message().await?, [21], "the client changes keys");
    let derived = |letter: u8, size: usize| {
        let mut data = shared.clone();
        data.extend_from_slice(&session);
        data.push(letter);
        data.extend_from_slice(&session);
        digest::digest(&digest::SHA256, &data).as_ref()[..size].to_vec()
    };
    wire.keys = Some((
        Gcm::new(&derived(b'D', 32), &derived(b'B', 12)),
        Gcm::new(&derived(b'C', 32), &derived(b'A', 12)),
    ));

    let keys = [classical.public_key(), hybrid.public_key()];
    if announces == Announces::BeforeTheLogin {
        announce(&mut wire, &keys).await?;
    }
    let other = PrivateKey::random(&mut russh::keys::key::safe_rng(), HYBRID).unwrap();
    loop {
        let message = wire.message().await?;
        match message[0] {
            // SERVICE_REQUEST
            5 => {
                let mut accept = vec![6];
                accept.extend(string(b"ssh-userauth"));
                wire.send(&accept).await?;
            }
            // USERAUTH_REQUEST: come in.
            50 => {
                wire.send(&[52]).await?;
                if announces != Announces::BeforeTheLogin {
                    announce(&mut wire, &keys).await?;
                }
            }
            // The answer to `ask_if_read`.
            81 | 82 => reads.send_modify(|reads| *reads += 1),
            // GLOBAL_REQUEST
            80 => {
                let (name, rest) = read_string(&message[1..]);
                if name != b"hostkeys-prove-00@openssh.com" {
                    // The client's keepalive.
                    wire.send(&[82]).await?;
                    continue;
                }
                let blobs = rest[1..].to_vec();
                let first = {
                    let mut asked = asked.lock().unwrap();
                    asked.push(blobs.clone());
                    asked.len() == 1
                };
                if let Some(answer) =
                    answer(proof, name, &session, &blobs, &classical, &hybrid, &other)
                {
                    wire.send(&answer).await?;
                }
                if first && announces == Announces::TwoTimes {
                    announce(&mut wire, &[other.public_key()]).await?;
                } else {
                    ask_if_read(&mut wire).await?;
                }
            }
            _ => {}
        }
    }
}

fn answer(
    proof: Proof,
    name: &[u8],
    session: &[u8],
    blobs: &[u8],
    classical: &PrivateKey,
    hybrid: &PrivateKey,
    other: &PrivateKey,
) -> Option<Vec<u8>> {
    let (blob, _) = read_string(blobs);
    let over = |name: &[u8], session: &[u8], blob: &[u8]| {
        [string(name), string(session), string(blob)].concat()
    };
    let right = over(name, session, blob);
    let signature = match proof {
        Proof::Valid => signed(hybrid, &right),
        Proof::Refused => return Some(vec![82]),
        Proof::Silent => return None,
        Proof::Empty => return Some(vec![81]),
        Proof::ByAnotherKey => signed(other, &right),
        Proof::OfAnotherKey => {
            let blob = other.public_key().to_bytes().unwrap();
            signed(other, &over(name, session, &blob))
        }
        Proof::ByTheClassicalKey => signed(classical, &right),
        Proof::ForAnotherSession => signed(hybrid, &over(name, &[9; 32], blob)),
        Proof::ForAnotherPurpose => signed(hybrid, &[string(session), string(blob)].concat()),
        Proof::Tampered => {
            let mut signature = signed(hybrid, &right);
            *signature.last_mut().unwrap() ^= 1;
            signature
        }
    };
    Some([vec![81], string(&signature)].concat())
}

// --- The person's side --------------------------------------------------------------------

/// A folder of its own for one test's `known_hosts` files, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let call = CALLS.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("spelaion-gained-{call}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.path(name)).ok()
    }

    /// Files of a team, of the person and of the app that read this; absent when `None`.
    fn known(&self, team: Option<&str>, user: Option<&str>, app: Option<&str>) -> KnownHosts {
        for (name, content) in [("team", team), ("user", user), ("app", app)] {
            if let Some(content) = content {
                std::fs::write(self.path(name), content).unwrap();
            }
        }
        KnownHosts {
            team_files: team
                .map(|text| TeamFile {
                    file: self.path("team"),
                    text: text.to_owned(),
                })
                .into_iter()
                .collect(),
            user_file: Some(self.path("user")),
            app_file: self.path("app"),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The person at the window: offered a proven key. Nothing else is asked here.
struct Person;

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        panic!("nothing should be asked here: {request:?}");
    }

    fn gains_host_keys(&self) -> bool {
        true
    }
}

async fn open(
    route: &RouteSpec,
    known: &KnownHosts,
    ui: Arc<dyn Interaction>,
) -> Result<Connection, TransportError> {
    tokio::time::timeout(LIMIT, connect(route, known, ui, |_| {}))
        .await
        .expect("connects or fails in time")
}

/// The first key the connection's servers prove.
async fn proven(connection: &Connection) -> ProvenHostKey {
    let mut keys = connection.proven_host_keys();
    let keys = tokio::time::timeout(LIMIT, keys.wait_for(|keys| !keys.is_empty()))
        .await
        .expect("a key is proved in time")
        .unwrap();
    keys[0].clone()
}

// --- Trying to get a key in without its proof ---------------------------------------------

/// Whatever the server answers but the key's own signature over this very connection, the key
/// is not offered and nothing is written; and it is asked for once, that key alone.
async fn is_never_offered(proof: Proof) {
    let server = Liar::start(proof, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let known = server.dir.known(None, None, Some(&line));
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects with the pinned key");
    server.read(2).await;
    tokio::time::sleep(QUIET).await;
    assert!(
        connection.proven_host_keys().borrow().is_empty(),
        "{proof:?} proved a key"
    );
    let hybrid = string(&server.hybrid.public_key().to_bytes().unwrap());
    assert_eq!(server.asked(), [hybrid], "{proof:?}: the hybrid key alone");
    assert_eq!(server.dir.read("app").as_ref(), Some(&line), "{proof:?}");
    assert_eq!(server.dir.read("user"), None);
    connection.close().await;
}

#[tokio::test]
async fn a_key_its_server_does_not_prove_is_never_offered() {
    for proof in [Proof::Refused, Proof::Silent, Proof::Empty] {
        is_never_offered(proof).await;
    }
}

#[tokio::test]
async fn a_proof_of_or_by_another_key_is_no_proof() {
    for proof in [
        Proof::ByAnotherKey,
        Proof::OfAnotherKey,
        Proof::ByTheClassicalKey,
    ] {
        is_never_offered(proof).await;
    }
}

#[tokio::test]
async fn a_proof_signed_for_another_session_or_purpose_is_no_proof() {
    for proof in [
        Proof::ForAnotherSession,
        Proof::ForAnotherPurpose,
        Proof::Tampered,
    ] {
        is_never_offered(proof).await;
    }
}

/// A server that failed to prove one key gets no second try with another.
#[tokio::test]
async fn a_server_is_asked_for_one_proof() {
    let server = Liar::start(Proof::Refused, Announces::TwoTimes).await;
    let known = server.dir.known(None, None, Some(&server.classical_line()));
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects");
    server.read(2).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(server.asked().len(), 1);
    assert!(connection.proven_host_keys().borrow().is_empty());
    connection.close().await;
}

/// Announced before the person has logged in: the connection is not used at all, the key is
/// not asked for and nothing is written.
#[tokio::test]
async fn an_announcement_before_the_login_gets_nothing_in() {
    let server = Liar::start(Proof::Valid, Announces::BeforeTheLogin).await;
    let line = server.classical_line();
    let known = server.dir.known(None, None, Some(&line));
    let result = open(&server.route(), &known, Arc::new(Person)).await;
    assert!(result.is_err(), "a server that does this is not SSH");
    tokio::time::sleep(QUIET).await;
    assert!(server.asked().is_empty());
    assert_eq!(server.dir.read("app"), Some(line));
}

/// An agent's connection, or the command line's, has nobody to offer a key to: the server, that
/// would prove it, is not even asked.
#[tokio::test]
async fn a_connection_with_no_person_gains_nothing() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let known = server.dir.known(None, None, Some(&line));
    let connection = open(&server.route(), &known, Arc::new(NonInteractive))
        .await
        .expect("connects");
    server.read(1).await;
    tokio::time::sleep(QUIET).await;
    assert!(server.asked().is_empty());
    assert!(connection.proven_host_keys().borrow().is_empty());
    assert_eq!(server.dir.read("app"), Some(line));
    connection.close().await;
}

/// A host the files do not leave to be gained is not even asked for a proof.
#[tokio::test]
async fn files_that_leave_nothing_to_gain_ask_for_no_proof() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let revoked = format!("@revoked * {}\n", typed(server.hybrid.public_key()));
    let cases = [
        // The person's own file decides: it is never written, and the app's would not decide.
        (None, Some(line.clone()), None),
        (None, Some(line.clone()), Some(line.clone())),
        // A key that a file revokes.
        (None, Some(revoked.clone()), Some(line.clone())),
        (Some(revoked.clone()), None, Some(line.clone())),
    ];
    for (round, (team, user, app)) in cases.into_iter().enumerate() {
        let dir = Dir::new();
        let known = dir.known(team.as_deref(), user.as_deref(), app.as_deref());
        let connection = open(&server.route(), &known, Arc::new(Person))
            .await
            .unwrap_or_else(|e| panic!("case {round} connects: {e}"));
        server.read(round + 1).await;
        tokio::time::sleep(QUIET).await;
        assert!(server.asked().is_empty(), "case {round}");
        assert!(connection.proven_host_keys().borrow().is_empty());
        assert_eq!(
            [dir.read("team"), dir.read("user"), dir.read("app")],
            [team, user, app],
            "case {round}"
        );
        connection.close().await;
    }
}

// --- A key its server proves --------------------------------------------------------------

/// A proven key is offered and nothing more: it is written only when the person adds it, beside
/// the old line, once.
#[tokio::test]
async fn a_proven_key_is_written_only_when_the_person_adds_it() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    // With a comment and no line end, as a file edited by hand may be.
    let line = format!("{} mine", server.classical_line().trim_end());
    let known = server.dir.known(None, None, Some(&line));
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects");
    let key = proven(&connection).await;
    assert_eq!(key.hop(), 0);
    assert_eq!((key.host(), key.port()), ("127.0.0.1", server.port));
    assert_eq!(key.place(), &HostKeyPlace::AppFile);
    assert_eq!(format!("{}\n", key.line()), server.hybrid_line());
    assert_eq!(
        key.fingerprint(),
        server
            .hybrid
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );
    assert!(key.still_offered());
    assert_eq!(server.dir.read("app").as_ref(), Some(&line), "only offered");

    key.add().expect("the person adds it");
    let both = format!("{line}\n{}", server.hybrid_line());
    assert_eq!(server.dir.read("app").as_ref(), Some(&both));
    assert!(!key.still_offered(), "it is pinned now");
    key.add().expect("already there");
    assert_eq!(server.dir.read("app").as_ref(), Some(&both), "added once");
    assert_eq!(server.dir.read("user"), None);
    connection.close().await;

    // This server has no hybrid key to show in a key exchange: now that is a missing key.
    match open(&server.route(), &known, Arc::new(Person)).await {
        Err(TransportError::HybridHostKeyMissing { line: 2, .. }) => {}
        Err(other) => panic!("expected the missing hybrid key to block, got {other}"),
        Ok(_) => panic!("connected without the hybrid key that was added"),
    }
}

/// A team's file decides: the key is told for the team to pin, and adding it writes nothing.
#[tokio::test]
async fn a_teams_host_gives_the_line_and_is_never_written() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let known = server.dir.known(Some(&line), None, Some(&line));
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects");
    let key = proven(&connection).await;
    assert_eq!(
        key.place(),
        &HostKeyPlace::TeamFile {
            file: server.dir.path("team")
        }
    );
    assert_eq!(format!("{}\n", key.line()), server.hybrid_line());
    assert!(matches!(key.add(), Err(KnownHostsError::NotOffered)));
    assert_eq!(server.dir.read("team").as_ref(), Some(&line));
    assert_eq!(server.dir.read("app").as_ref(), Some(&line));
    connection.close().await;
}

/// Between the proof and the person's click the files may change: they are read again, and a
/// key they no longer leave to be gained is not written.
#[tokio::test]
async fn a_key_the_files_have_since_refused_is_not_added() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let known = server.dir.known(None, None, Some(&line));
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects");
    let key = proven(&connection).await;
    let another = format!("{} {}\n", server.name(), typed(random(HYBRID).public_key()));
    let changes = [
        // Revoked by the person's own file.
        (
            Some(format!(
                "@revoked * {}\n",
                typed(server.hybrid.public_key())
            )),
            line.clone(),
        ),
        // The person's own file decides now.
        (Some(line.clone()), line.clone()),
        // Forgotten, changed, or already with another hybrid key.
        (None, String::new()),
        (
            None,
            format!(
                "{} {}\n",
                server.name(),
                typed(random(Algorithm::Ed25519).public_key())
            ),
        ),
        (None, format!("{line}{another}")),
    ];
    for (user, app) in changes {
        let _ = std::fs::remove_file(server.dir.path("user"));
        server.dir.known(None, user.as_deref(), Some(&app));
        assert!(!key.still_offered(), "{user:?} {app}");
        assert!(
            matches!(key.add(), Err(KnownHostsError::NotOffered)),
            "{user:?} {app}"
        );
        assert_eq!(server.dir.read("app"), Some(app));
        assert_eq!(server.dir.read("user"), user);
    }
    connection.close().await;
}

/// The app's own file being the person's (a link, or a setting) makes it theirs: not offered.
#[tokio::test]
async fn the_persons_file_is_never_written_as_the_apps() {
    let server = Liar::start(Proof::Valid, Announces::AfterTheLogin).await;
    let line = server.classical_line();
    let known = KnownHosts {
        app_file: server.dir.path("user"),
        ..server.dir.known(None, Some(&line), None)
    };
    let connection = open(&server.route(), &known, Arc::new(Person))
        .await
        .expect("connects");
    server.read(1).await;
    tokio::time::sleep(QUIET).await;
    assert!(server.asked().is_empty());
    assert_eq!(server.dir.read("user"), Some(line));
    connection.close().await;
}

// --- The connection that gained it --------------------------------------------------------

struct AnyLogin;

impl russh::server::Handler for AnyLogin {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }
}

/// The connection the key was gained on goes on: its later key exchanges show the classical key
/// it was opened with, which the files no longer take from a new connection.
#[tokio::test]
async fn the_connection_that_gained_a_key_goes_on_exchanging_keys() {
    let host_key = random(Algorithm::Ed25519);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key.clone()],
        limits: russh::Limits {
            rekey_time_limit: Duration::from_millis(500),
            ..Default::default()
        },
        ..Default::default()
    });
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, AnyLogin).await {
                    let _ = session.await;
                }
            });
        }
    });
    let name = format!("[127.0.0.1]:{port}");
    let line = format!("{name} {}\n", typed(host_key.public_key()));
    let gained = format!("{name} {}\n", typed(random(HYBRID).public_key()));
    let dir = Dir::new();
    let known = dir.known(None, None, Some(&line));
    let (exchanges, mut seen) = watch::channel(0);
    let route = route("127.0.0.1", port, AuthMethod::Password, None);
    let connection = tokio::time::timeout(
        LIMIT,
        connect_logged(
            &route,
            &known,
            Arc::new(Person),
            |_| {},
            move |event| {
                if let LogEvent::Negotiated { .. } = event {
                    exchanges.send_modify(|seen| *seen += 1);
                }
            },
        ),
    )
    .await
    .expect("in time")
    .expect("connects");
    std::fs::write(dir.path("app"), format!("{line}{gained}")).unwrap();
    let before = *seen.borrow();
    tokio::time::timeout(LIMIT, seen.wait_for(|seen| *seen >= before + 3))
        .await
        .expect("keys are exchanged again")
        .unwrap();
    assert_eq!(connection.state(), ConnectionState::Up);
    connection.close().await;
    assert!(matches!(
        open(&route, &known, Arc::new(Person)).await,
        Err(TransportError::HybridHostKeyMissing { line: 2, .. })
    ));
}

// --- OpenSSH ------------------------------------------------------------------------------

/// The whole way against OpenSSH 10.6: a host known by its classical key proves its hybrid one,
/// the person adds it, and from then on it is asked for that key alone: a server that shows
/// only the classical one is blocked.
#[tokio::test]
async fn openssh_proves_its_key_and_is_asked_for_it_from_then_on() {
    let (Some(both), Some(classical), Some(keys)) = (
        env::address(env::SSH_HYBRID_BOTH),
        env::address(env::SSH_HYBRID_CLASSICAL),
        env::keys(),
    ) else {
        return;
    };
    let host_key = |kind: &str| {
        let file = keys.join(format!("hostkeys/hybrid/ssh_host_{kind}_key.pub"));
        typed(&PublicKey::from_openssh(&std::fs::read_to_string(file).unwrap()).unwrap())
    };
    let named = |address: &str| {
        let (host, port) = address.rsplit_once(':').unwrap();
        (host.to_owned(), port.parse::<u16>().unwrap())
    };
    let ((host, port), (_, downgraded)) = (named(&both), named(&classical));
    let login = Some(keys.join("id_ed25519"));
    let dir = Dir::new();
    let known = dir.known(
        None,
        None,
        Some(&format!("[{host}]:{port} {}\n", host_key("ed25519"))),
    );
    let connection = open(
        &route(&host, port, AuthMethod::Key, login.clone()),
        &known,
        Arc::new(Person),
    )
    .await
    .expect("connects with the classical key");
    let key = proven(&connection).await;
    let line = format!("[{host}]:{port} {}", host_key("mldsa44_ed25519"));
    assert_eq!(key.line(), line);
    key.add().expect("the person adds it");
    connection.close().await;

    let again = open(
        &route(&host, port, AuthMethod::Key, login.clone()),
        &known,
        Arc::new(Person),
    )
    .await
    .expect("connects with the hybrid key");
    let hop_keys = again.hop_keys();
    assert!(
        format!("{hop_keys:?}").contains("ssh-mldsa44-ed25519"),
        "{hop_keys:?}"
    );
    again.close().await;

    // The same two lines for the listener that shows only the classical key.
    let app = dir.read("app").unwrap();
    std::fs::write(
        dir.path("app"),
        app.replace(&format!("]:{port} "), &format!("]:{downgraded} ")),
    )
    .unwrap();
    match open(
        &route(&host, downgraded, AuthMethod::Key, login),
        &known,
        Arc::new(Person),
    )
    .await
    {
        Err(TransportError::HybridHostKeyMissing { line: 2, .. }) => {}
        Err(other) => panic!("expected the missing hybrid key to block, got {other}"),
        Ok(_) => panic!("connected without the hybrid key that was added"),
    }
}

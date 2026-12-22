//! What each hop's host key proves and how the person logged in there, as the padlock says it
//! (AUTH-10, ADR-029): [`Connection::hop_keys`].
//!
//! The person's own keys against a small SSH server of this test's own, whose host key is a
//! post-quantum hybrid one: testing/docker has no server that takes a hybrid user key yet.
//! The host keys against testing/docker's hybrid server and its targets (its README); without
//! their variables those tests say they were skipped, and skipped is not tested.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use russh::server::{Auth, Response, VerifiedPublicKey};
use russh::{MethodKind, MethodSet};
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, Connection, HopKeys, HopSpec, HostInfo, HostKeyProof, Interaction, KnownHosts,
    Login, RouteSpec, Secret, SecretRequest, TransportError, connect,
};

const LIMIT: Duration = Duration::from_secs(20);
const HYBRID: Algorithm = Algorithm::MlDsa44Ed25519;
const PASSWORD: &str = "pass-word";

fn random(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap()
}

/// `type base64` of a key's public half.
fn public(key: &PrivateKey) -> String {
    let line = key.public_key().to_openssh().unwrap();
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A folder of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        // Each call its own, however many a test makes: the tests run at the same time.
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let call = CALLS.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "spelaion-hop-keys-{name}-{call}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    /// `known_hosts` files that read `user` (the person's) and nothing else.
    fn known(&self, user: &str) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.write("user_known_hosts", user)),
            app_file: self.0.join("app_known_hosts"),
        }
    }

    /// `key` as a private key file with no passphrase, and `certificate` beside it.
    fn key_file(&self, name: &str, key: &PrivateKey, certificate: Option<&Certificate>) -> PathBuf {
        let path = self.write(name, &key.to_openssh(LineEnding::LF).unwrap());
        if let Some(cert) = certificate {
            self.write(&format!("{name}-cert.pub"), &cert.to_openssh().unwrap());
        }
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Asks nothing: the host keys are pinned, and the password, if any, is the hop's own.
struct Nobody;

#[async_trait]
impl Interaction for Nobody {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host key is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        match request {
            SecretRequest::Challenge { .. } => Some(Secret::new(PASSWORD)),
            other => panic!("nothing should be asked here: {other:?}"),
        }
    }
}

async fn open(route: &RouteSpec, known: &KnownHosts) -> Result<Connection, TransportError> {
    tokio::time::timeout(LIMIT, connect(route, known, Arc::new(Nobody), |_| {}))
        .await
        .expect("connects or fails in time")
}

/// Connects, says what each hop proved, and closes.
async fn proved(route: &RouteSpec, known: &KnownHosts) -> Vec<HopKeys> {
    let connection = open(route, known)
        .await
        .unwrap_or_else(|e| panic!("connects: {e}"));
    let keys = connection.hop_keys();
    connection.close().await;
    keys.into_iter()
        .map(|hop| hop.expect("every hop of an open route proved its key"))
        .collect()
}

// --- The person's key, against a server of this test's own --------------------------------

/// Takes any key or certificate, the password `pass-word`, and that same password by
/// keyboard-interactive. With `key_then_password` a key is only a first step: the password
/// must follow (OpenSSH's `AuthenticationMethods publickey,password`).
#[derive(Clone)]
struct Doorman {
    key_then_password: bool,
    key_taken: bool,
}

impl Doorman {
    fn key_taken(&mut self) -> Auth {
        if !self.key_then_password {
            return Auth::Accept;
        }
        self.key_taken = true;
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
            partial_success: true,
        }
    }
}

impl russh::server::Handler for Doorman {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.key_taken())
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        _certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        Ok(self.key_taken())
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        let right = password == PASSWORD && (self.key_taken || !self.key_then_password);
        Ok(if right { Auth::Accept } else { Auth::reject() })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "Password".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            }),
            Some(mut answers) => Ok(match answers.next() {
                Some(answer) if answer == PASSWORD.as_bytes() => Auth::Accept,
                _ => Auth::reject(),
            }),
        }
    }
}

/// A server of this test's own, with a post-quantum hybrid host key that `known_hosts` pins.
struct OwnServer {
    port: u16,
    known: KnownHosts,
    dir: Dir,
}

impl OwnServer {
    async fn start(name: &str, key_then_password: bool) -> Self {
        let host_key = random(HYBRID);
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
                let doorman = Doorman {
                    key_then_password,
                    key_taken: false,
                };
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, socket, doorman).await {
                        let _ = session.await;
                    }
                });
            }
        });
        let dir = Dir::new(name);
        let known = dir.known(&format!("[127.0.0.1]:{port} {}\n", public(&host_key)));
        Self { port, known, dir }
    }

    fn route(&self, auth: Vec<AuthMethod>, identity_file: Option<PathBuf>) -> RouteSpec {
        RouteSpec {
            hops: vec![HopSpec {
                host: "127.0.0.1".into(),
                port: self.port,
                user: "someone".into(),
                auth,
                identity_file,
                password: Some(Secret::new(PASSWORD)),
                command: None,
                certificate: None,
            }],
            ..Default::default()
        }
    }

    /// How the person logged in with these methods and this key.
    async fn login(&self, auth: Vec<AuthMethod>, identity_file: Option<PathBuf>) -> Login {
        let hops = proved(&self.route(auth, identity_file), &self.known).await;
        let [hop] = hops.as_slice() else {
            panic!("one hop: {hops:?}");
        };
        // The server's pinned hybrid key, with no authority trusted for it.
        assert_eq!(
            hop.host_key,
            HostKeyProof::Key {
                algorithm: HYBRID.to_string(),
                post_quantum: true,
            }
        );
        hop.login.clone()
    }
}

fn user_certificate(key: &PrivateKey, authority: &PrivateKey) -> Certificate {
    let mut builder =
        Builder::new([5u8; 16], key.public_key().key_data().clone(), 0, u64::MAX).unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.key_id("person").unwrap();
    builder.valid_principal("someone").unwrap();
    builder.sign(authority).unwrap()
}

/// A hybrid key logs in post-quantum; a classical one does not.
#[tokio::test]
async fn the_persons_hybrid_key_is_post_quantum_and_a_classical_one_is_not() {
    let server = OwnServer::start("keys", false).await;
    let hybrid = server.dir.key_file("id_hybrid", &random(HYBRID), None);
    assert_eq!(
        server.login(vec![AuthMethod::Key], Some(hybrid)).await,
        Login::Key {
            algorithm: HYBRID.to_string(),
            post_quantum: true,
        }
    );
    let classical = server
        .dir
        .key_file("id_ed25519", &random(Algorithm::Ed25519), None);
    assert_eq!(
        server.login(vec![AuthMethod::Key], Some(classical)).await,
        Login::Key {
            algorithm: "ssh-ed25519".into(),
            post_quantum: false,
        }
    );
}

/// A user certificate is post-quantum only when its key and its authority's are both hybrid.
#[tokio::test]
async fn the_persons_certificate_is_post_quantum_only_with_a_hybrid_authority() {
    let server = OwnServer::start("certificates", false).await;
    let key = random(HYBRID);
    let (hybrid_ca, classical_ca) = (random(HYBRID), random(Algorithm::Ed25519));
    let by_hybrid = user_certificate(&key, &hybrid_ca);
    let file = server.dir.key_file("id_by_hybrid", &key, Some(&by_hybrid));
    assert_eq!(
        server.login(vec![AuthMethod::Key], Some(file)).await,
        Login::Certificate {
            algorithm: HYBRID.to_string(),
            authority: HYBRID.to_string(),
            post_quantum: true,
        }
    );
    let by_classical = user_certificate(&key, &classical_ca);
    let file = server
        .dir
        .key_file("id_by_classical", &key, Some(&by_classical));
    assert_eq!(
        server.login(vec![AuthMethod::Key], Some(file)).await,
        Login::Certificate {
            algorithm: HYBRID.to_string(),
            authority: "ssh-ed25519".into(),
            post_quantum: false,
        }
    );
}

/// A password or keyboard-interactive login has no key of the person's.
#[tokio::test]
async fn a_password_login_has_no_key_of_the_persons() {
    let server = OwnServer::start("password", false).await;
    assert_eq!(
        server.login(vec![AuthMethod::Password], None).await,
        Login::Password
    );
    assert_eq!(
        server
            .login(vec![AuthMethod::KeyboardInteractive], None)
            .await,
        Login::KeyboardInteractive
    );
}

/// A server that takes a key only as a first step, then a password: the key is what is said,
/// since it is the part that could be forged.
#[tokio::test]
async fn a_key_then_a_password_is_said_by_the_key() {
    let server = OwnServer::start("two-steps", true).await;
    for (name, algorithm, post_quantum) in [
        ("id_hybrid", HYBRID, true),
        ("id_ed25519", Algorithm::Ed25519, false),
    ] {
        let file = server.dir.key_file(name, &random(algorithm.clone()), None);
        assert_eq!(
            server
                .login(vec![AuthMethod::Key, AuthMethod::Password], Some(file))
                .await,
            Login::Key {
                algorithm: algorithm.to_string(),
                post_quantum,
            }
        );
    }
}

// --- Host keys, against testing/docker ------------------------------------------------------

/// A server of testing/docker, as a route reaches it with the classical `id_ed25519`.
struct Docker {
    host: String,
    port: u16,
    keys: PathBuf,
}

impl Docker {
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

    fn hop(&self, host: &str, port: u16, key: &str) -> HopSpec {
        HopSpec {
            host: host.into(),
            port,
            user: env::SSH_USER.into(),
            auth: vec![AuthMethod::Key],
            identity_file: Some(self.keys.join(key)),
            password: None,
            command: None,
            certificate: None,
        }
    }

    fn route(&self) -> RouteSpec {
        RouteSpec {
            hops: vec![self.hop(&self.host, self.port, "id_ed25519")],
            ..Default::default()
        }
    }

    /// The host as a `known_hosts` names it.
    fn name(&self) -> String {
        format!("[{}]:{}", self.host, self.port)
    }

    /// `type base64` of a `.pub` file of the keys folder.
    fn public(&self, file: &Path) -> String {
        let text = std::fs::read_to_string(self.keys.join(file))
            .unwrap_or_else(|e| panic!("{}: {e} (has hybrid-keys run?)", file.display()));
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn hybrid_line(&self) -> String {
        let key = self.public(Path::new(
            "hostkeys/hybrid/ssh_host_mldsa44_ed25519_key.pub",
        ));
        format!("{} {key}\n", self.name())
    }

    fn classical_line(&self) -> String {
        let key = self.public(Path::new("hostkeys/hybrid/ssh_host_ed25519_key.pub"));
        format!("{} {key}\n", self.name())
    }

    /// The `@cert-authority` line of testing/docker's host authority (classical, Ed25519),
    /// which signed the hybrid server's certificate.
    fn host_authority(&self) -> String {
        format!(
            "@cert-authority {} {}\n",
            self.name(),
            self.public(Path::new("host_ca.pub"))
        )
    }

    /// What its one hop proved, with the person's file holding `known`.
    async fn host_key(&self, known: &str) -> HostKeyProof {
        let dir = Dir::new(&format!("docker-{}", self.port));
        let hops = proved(&self.route(), &dir.known(known)).await;
        let [hop] = hops.as_slice() else {
            panic!("one hop: {hops:?}");
        };
        // testing/docker's id_ed25519 is classical.
        assert_eq!(
            hop.login,
            Login::Key {
                algorithm: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
        hop.host_key.clone()
    }
}

/// The hybrid server's pinned hybrid key is post-quantum; its classical key is not.
#[tokio::test]
async fn a_pinned_hybrid_host_key_is_post_quantum_and_a_classical_one_is_not() {
    if let Some(server) = Docker::at(env::SSH_HYBRID) {
        assert_eq!(
            server.host_key(&server.hybrid_line()).await,
            HostKeyProof::Key {
                algorithm: HYBRID.to_string(),
                post_quantum: true,
            }
        );
    }
    if let Some(server) = Docker::at(env::SSH_HYBRID_CLASSICAL) {
        assert_eq!(
            server.host_key(&server.classical_line()).await,
            HostKeyProof::Key {
                algorithm: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
    }
}

/// The hybrid server's certificate, signed by testing/docker's classical host authority, is
/// not post-quantum though its key is hybrid.
#[tokio::test]
async fn a_hybrid_host_certificate_from_a_classical_authority_is_not_post_quantum() {
    let Some(server) = Docker::at(env::SSH_HYBRID) else {
        return;
    };
    let known = format!("{}{}", server.host_authority(), server.hybrid_line());
    assert_eq!(
        server.host_key(&known).await,
        HostKeyProof::Certificate {
            algorithm: HYBRID.to_string(),
            authority: "ssh-ed25519".into(),
            post_quantum: false,
        }
    );
}

/// The pinned hybrid key, presented, while a classical authority (another than the one that
/// signed the server's certificate) is trusted for the host: not post-quantum, since that
/// authority could vouch for any key.
#[tokio::test]
async fn a_pinned_hybrid_host_key_under_a_classical_authority_is_not_post_quantum() {
    let Some(server) = Docker::at(env::SSH_HYBRID) else {
        return;
    };
    let other_authority = random(Algorithm::Ed25519);
    let known = format!(
        "@cert-authority {} {}\n{}",
        server.name(),
        public(&other_authority),
        server.hybrid_line()
    );
    assert_eq!(
        server.host_key(&known).await,
        HostKeyProof::ClassicalAuthorityTrusted {
            algorithm: HYBRID.to_string(),
        }
    );
}

/// testing/docker's `id_cert` logs in with its certificate from the classical `user_ca`.
#[tokio::test]
async fn a_classical_user_certificate_is_not_post_quantum() {
    let Some(target) = Docker::at(env::SSH_TARGET) else {
        return;
    };
    let route = RouteSpec {
        hops: vec![target.hop(&target.host, target.port, "id_cert")],
        ..Default::default()
    };
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(target.keys.join("known_hosts")),
        app_file: Dir::new("user-cert").0.join("app_known_hosts"),
    };
    let hops = proved(&route, &known).await;
    assert_eq!(
        hops.iter().map(|hop| hop.login.clone()).collect::<Vec<_>>(),
        [Login::Certificate {
            algorithm: "ssh-ed25519".into(),
            authority: "ssh-ed25519".into(),
            post_quantum: false,
        }]
    );
}

/// Each hop of a route says its own: bastion1, bastion2 and the target, each with the
/// classical key testing/docker's `known_hosts` pins and the classical `id_ed25519`.
#[tokio::test]
async fn each_hop_says_its_own_keys() {
    let Some(bastion) = Docker::at(env::SSH_BASTION) else {
        return;
    };
    let inside = |addr: &str| {
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        bastion.hop(host, port.parse().expect("port"), "id_ed25519")
    };
    let route = RouteSpec {
        hops: vec![
            bastion.hop(&bastion.host, bastion.port, "id_ed25519"),
            inside(env::inside::BASTION2),
            inside(env::inside::TARGET),
        ],
        ..Default::default()
    };
    let dir = Dir::new("three-hops");
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(bastion.keys.join("known_hosts")),
        app_file: dir.0.join("app_known_hosts"),
    };
    let hops = proved(&route, &known).await;
    assert_eq!(hops.len(), 3, "{hops:?}");
    for hop in &hops {
        assert!(!hop.host_key.post_quantum(), "{hop:?}");
        assert_eq!(hop.login.post_quantum(), Some(false), "{hop:?}");
    }
}

//! Which key exchange a connection agrees, and whether it says it is post-quantum (AUTH-10);
//! and the MAC of each direction, or none where its cipher authenticates itself.
//!
//! Against testing/docker (its README): the target as it is (OpenSSH 10, whose first choice is
//! `mlkem768x25519-sha256`), the same server offering only `sntrup761x25519-sha512` (as
//! OpenSSH 9.0 to 9.8, which have no ML-KEM) and only `curve25519-sha256` (classical). OpenSSH
//! has neither NIST hybrid nor offers the older sntrup name alone in testing/docker, so those
//! are tried against an SSH server of this test's own that offers only that one exchange.
//! Without testing/docker's variables those tests say they were skipped, and skipped is not
//! tested.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::Auth;
use spelaion_testing as env;
use spelaion_transport::{
    Algorithms, AuthMethod, HopSpec, KnownHosts, LogEvent, NonInteractive, RouteSpec, Secret,
    connect_logged,
};

const LIMIT: Duration = Duration::from_secs(20);

/// A folder of its own for one test's `known_hosts` files, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("spelaion-kex-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// Known hosts that trust `user_file` and write learned keys nowhere that matters.
    fn known(&self, user_file: &Path) -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(user_file.to_path_buf()),
            app_file: self.0.join("app_known_hosts"),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Connects along `route` and gives what the last hop agreed, and the connection log's line
/// for it.
async fn agreed(route: &RouteSpec, known: &KnownHosts) -> (Algorithms, String) {
    let told: Arc<Mutex<Vec<LogEvent>>> = Arc::default();
    let sink = {
        let told = told.clone();
        move |event| told.lock().unwrap().push(event)
    };
    let connection = tokio::time::timeout(
        LIMIT,
        connect_logged(route, known, Arc::new(NonInteractive), |_| {}, sink),
    )
    .await
    .expect("connects in time")
    .unwrap_or_else(|e| panic!("connects to {}: {e}", route.hops[0].port));
    let algorithms = connection.algorithms().expect("a key exchange was made");
    connection.close().await;
    let line = told
        .lock()
        .unwrap()
        .iter()
        .find(|event| matches!(event, LogEvent::Negotiated { .. }))
        .expect("the key exchange is in the log")
        .to_string();
    (algorithms, line)
}

/// testing/docker's target at `var`, with the client key, its host key pinned by
/// testing/docker's `known_hosts`.
fn docker_route(var: &str) -> Option<(RouteSpec, PathBuf)> {
    let addr = env::address(var)?;
    let keys = env::keys()?;
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    let route = RouteSpec {
        hops: vec![HopSpec {
            host: host.into(),
            port: port.parse().expect("port"),
            user: env::SSH_USER.into(),
            auth: vec![AuthMethod::Key],
            identity_file: Some(keys.join("id_ed25519")),
            password: None,
            command: None,
            certificate: None,
        }],
        ..Default::default()
    };
    Some((route, keys.join("known_hosts")))
}

fn assert_post_quantum(algorithms: &Algorithms, line: &str, kex: &str) {
    assert_eq!(algorithms.kex, kex, "{algorithms:?}");
    assert!(algorithms.post_quantum_key_exchange(), "{algorithms:?}");
    assert!(algorithms.legacy().is_empty(), "{algorithms:?}");
    assert!(
        line.contains(&format!("key exchange {kex},"))
            && line.ends_with("(post-quantum key exchange)"),
        "{line}"
    );
}

/// The target as it is offers OpenSSH 10's default: the first in this app's order. Its cipher
/// authenticates itself, so no MAC is told.
#[tokio::test]
async fn a_current_openssh_agrees_ml_kem_with_x25519() {
    let Some((route, known_hosts)) = docker_route(env::SSH_TARGET) else {
        return;
    };
    let dir = Dir::new("mlkem");
    let (algorithms, line) = agreed(&route, &dir.known(&known_hosts)).await;
    assert_post_quantum(&algorithms, &line, "mlkem768x25519-sha256");
    assert_eq!(
        algorithms.cipher, "chacha20-poly1305@openssh.com",
        "{algorithms:?}"
    );
    assert_eq!(algorithms.mac, None, "{algorithms:?}");
    assert_eq!(algorithms.server_mac, None, "{algorithms:?}");
    assert!(!line.contains("MAC"), "{line}");
}

/// A server whose only post-quantum exchange is sntrup761 (OpenSSH 9.0 to 9.8) gets it, not a
/// classical one, and the connection says it is post-quantum.
#[tokio::test]
async fn an_openssh_9_server_agrees_sntrup761() {
    let Some((route, known_hosts)) = docker_route(env::SSH_SNTRUP) else {
        return;
    };
    let dir = Dir::new("sntrup");
    let (algorithms, line) = agreed(&route, &dir.known(&known_hosts)).await;
    assert_post_quantum(&algorithms, &line, "sntrup761x25519-sha512");
}

/// A server with no post-quantum exchange connects as before, and the connection says its
/// exchange is not post-quantum.
#[tokio::test]
async fn a_server_with_no_post_quantum_exchange_still_connects() {
    let Some((route, known_hosts)) = docker_route(env::SSH_CLASSICAL_KEX) else {
        return;
    };
    let dir = Dir::new("classical");
    let (algorithms, line) = agreed(&route, &dir.known(&known_hosts)).await;
    assert_eq!(algorithms.kex, "curve25519-sha256", "{algorithms:?}");
    assert!(!algorithms.post_quantum_key_exchange(), "{algorithms:?}");
    assert!(algorithms.legacy().is_empty(), "{algorithms:?}");
    assert!(line.ends_with("(key exchange not post-quantum)"), "{line}");
}

// --- The exchanges OpenSSH does not have, against a server of this test's own --------------

/// Lets anyone in with a password: what is tried here is the key exchange.
#[derive(Clone)]
struct Open;

impl russh::server::Handler for Open {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
}

/// A russh server on this machine that offers `preferred`, the route to it, and the
/// `known_hosts` file that pins its host key, written in `dir`.
async fn server_offering(preferred: russh::Preferred, dir: &Dir) -> (RouteSpec, PathBuf) {
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key.clone()],
        preferred,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, Open).await {
                    let _ = session.await;
                }
            });
        }
    });
    let public = host_key.public_key().to_openssh().unwrap();
    let public: Vec<&str> = public.split_whitespace().take(2).collect();
    let file = dir.0.join(format!("known_hosts_{port}"));
    std::fs::write(&file, format!("[127.0.0.1]:{port} {}\n", public.join(" "))).unwrap();
    let route = RouteSpec {
        hops: vec![HopSpec {
            host: "127.0.0.1".into(),
            port,
            user: "someone".into(),
            auth: vec![AuthMethod::Password],
            identity_file: None,
            password: Some(Secret::new("anything")),
            command: None,
            certificate: None,
        }],
        ..Default::default()
    };
    (route, file)
}

/// Each post-quantum exchange this app offers that testing/docker's OpenSSH does not offer on
/// its own is agreed with a server that offers only it, and said to be post-quantum.
#[tokio::test]
async fn every_post_quantum_exchange_openssh_lacks_is_agreed_on_its_own() {
    let dir = Dir::new("own");
    for kex in [
        russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
        russh::kex::MLKEM768NISTP256_SHA256,
        russh::kex::MLKEM1024NISTP384_SHA384,
    ] {
        let preferred = russh::Preferred {
            kex: vec![kex].into(),
            ..russh::Preferred::DEFAULT
        };
        let (route, known_hosts) = server_offering(preferred, &dir).await;
        let (algorithms, line) = agreed(&route, &dir.known(&known_hosts)).await;
        assert_post_quantum(&algorithms, &line, kex.as_ref());
    }
}

/// A server that offers only `cipher` and `mac`, connected to: what was agreed and the log's
/// line for it.
async fn agreed_with(
    dir: &Dir,
    cipher: russh::cipher::Name,
    mac: russh::mac::Name,
) -> (Algorithms, String) {
    let preferred = russh::Preferred {
        cipher: vec![cipher].into(),
        mac: vec![mac].into(),
        ..russh::Preferred::DEFAULT
    };
    let (route, known_hosts) = server_offering(preferred, dir).await;
    let (algorithms, line) = agreed(&route, &dir.known(&known_hosts)).await;
    assert_eq!(algorithms.cipher, cipher.as_ref(), "{algorithms:?}");
    assert_eq!(algorithms.server_cipher, cipher.as_ref(), "{algorithms:?}");
    (algorithms, line)
}

/// The MAC of each direction is told where the cipher needs one. No server here, nor
/// OpenSSH's, takes a list for each direction, so two that differ are only tried in the log's
/// text (`route.rs`).
#[tokio::test]
async fn the_mac_of_each_direction_is_told() {
    let dir = Dir::new("mac");
    for cipher in [
        russh::cipher::AES_128_CTR,
        russh::cipher::AES_192_CTR,
        russh::cipher::AES_256_CTR,
    ] {
        let (algorithms, line) = agreed_with(&dir, cipher, russh::mac::HMAC_SHA512).await;
        let hmac = Some("hmac-sha2-512");
        assert_eq!(algorithms.mac.as_deref(), hmac, "{algorithms:?}");
        assert_eq!(algorithms.server_mac.as_deref(), hmac, "{algorithms:?}");
        let said = format!("cipher {}, MAC hmac-sha2-512 (", cipher.as_ref());
        assert!(line.contains(&said), "{line}");
    }
}

/// A cipher that authenticates itself uses no MAC, so none is told, although russh names the
/// one both lists share. That it uses none is seen too: with no MAC in common the connection
/// is made all the same, which a cipher that needs one refuses.
#[tokio::test]
async fn no_mac_is_told_with_a_cipher_that_authenticates_itself() {
    let dir = Dir::new("aead");
    for cipher in [
        russh::cipher::CHACHA20_POLY1305,
        russh::cipher::AES_256_GCM,
        russh::cipher::AES_128_GCM,
    ] {
        for mac in [russh::mac::HMAC_SHA256_ETM, russh::mac::NONE] {
            let (algorithms, line) = agreed_with(&dir, cipher, mac).await;
            assert_eq!(algorithms.mac, None, "{algorithms:?}");
            assert_eq!(algorithms.server_mac, None, "{algorithms:?}");
            let said = format!("cipher {} (", cipher.as_ref());
            assert!(line.contains(&said) && !line.contains("MAC"), "{line}");
        }
    }
}

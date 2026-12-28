//! The `legacy_algorithms` switch (ADR-019) against testing/docker's bastion2 listeners that
//! speak only legacy algorithms (its README): 2210 only the legacy key exchanges and ciphers,
//! 2211 to 2213 one legacy key exchange each, 2214 to 2217 one legacy cipher each. Each is the
//! last hop of a route through bastion1, the route's server; bastion1 stays modern.
//!
//! These tests are ADR-019's evidence of what `russh` on the `ring` backend can really offer.
//! Without testing/docker's variables they say they were skipped, and skipped is not tested.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, Connection, HopSpec, KnownHosts, NonInteractive, RouteSpec, TransportError, connect,
};

const LIMIT: Duration = Duration::from_secs(20);

struct Setup {
    bastion1: (String, u16),
    keys: PathBuf,
    app_file: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SSH_BASTION)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let app_file = std::env::temp_dir()
            .join(format!("spelaion-legacy-{name}-{}", std::process::id()))
            .join("known_hosts");
        Some(Self {
            bastion1: (host.to_string(), port.parse().expect("port")),
            keys,
            app_file,
        })
    }

    fn hop(&self, host: &str, port: u16) -> HopSpec {
        HopSpec {
            host: host.into(),
            port,
            user: env::SSH_USER.into(),
            auth: vec![AuthMethod::Key],
            identity_file: Some(self.keys.join("id_ed25519")),
            password: None,
            command: None,
            certificate: None,
        }
    }

    /// bastion1, then bastion2 on `port`, the route's server; with the switch or not.
    fn route(&self, port: u16, legacy: bool) -> RouteSpec {
        RouteSpec {
            hops: vec![
                self.hop(&self.bastion1.0, self.bastion1.1),
                self.hop("bastion2", port),
            ],
            legacy_algorithms: legacy,
            ..Default::default()
        }
    }

    /// testing/docker's `known_hosts` pins every host here: nobody is asked anything.
    async fn open(&self, route: &RouteSpec) -> Result<Connection, TransportError> {
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.app_file.clone(),
        };
        tokio::time::timeout(
            LIMIT,
            connect(route, &known, Arc::new(NonInteractive), |_| {}),
        )
        .await
        .expect("connects or fails in time")
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        if let Some(dir) = self.app_file.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Without the switch nothing legacy is offered, though the server would accept it: the
/// connection fails, naming what the server offered and saying the switch would help. With
/// the switch it connects, and says which legacy algorithms it used.
#[tokio::test]
async fn a_legacy_only_server_needs_the_switch_and_says_what_it_used() {
    let Some(setup) = Setup::new("only") else {
        return;
    };
    let error = setup
        .open(&setup.route(2210, false))
        .await
        .expect_err("nothing legacy is offered without the switch");
    match &error {
        TransportError::Connect {
            hop: 1, problem, ..
        } => {
            let message = problem.to_string();
            assert!(
                message.starts_with("no key exchange in common: the server offers"),
                "{message}"
            );
            assert!(message.contains("diffie-hellman-group14-sha1"), "{message}");
            assert!(
                message.contains("`legacy_algorithms = true` in the server's file"),
                "{message}"
            );
        }
        other => panic!("expected no common key exchange at hop 2, got {other:?}"),
    }

    let connection = setup
        .open(&setup.route(2210, true))
        .await
        .expect("the switch reaches it");
    let used = connection.algorithms().expect("a key exchange was made");
    assert_eq!(
        used.legacy(),
        ["diffie-hellman-group14-sha1", "aes256-cbc"],
        "the first legacy ones in this app's order: {used:?}"
    );
    // Each hop is a connection of its own and says its own key exchange (AUTH-10): bastion1's
    // is post-quantum, the old server's is not.
    let hops = connection.hop_algorithms();
    assert_eq!(hops.len(), 2, "{hops:?}");
    let first = hops[0].as_ref().expect("hop 1 exchanged keys");
    assert_eq!(first.kex, "mlkem768x25519-sha256");
    assert!(first.post_quantum_key_exchange());
    let last = hops[1].as_ref().expect("hop 2 exchanged keys");
    assert_eq!(last.kex, "diffie-hellman-group14-sha1");
    assert!(!last.post_quantum_key_exchange());
    assert_eq!(hops[1], Some(used), "the last hop's is the server's");
    connection.close().await;
}

/// Each legacy key exchange and cipher on its own: the switch reaches a server that offers
/// only that one, and the connection says it used it. This is what `russh` on `ring` can
/// really offer (ADR-019's evidence).
#[tokio::test]
async fn every_legacy_algorithm_is_reached_on_its_own() {
    let Some(setup) = Setup::new("each") else {
        return;
    };
    for (port, kex) in [
        (2211, "diffie-hellman-group14-sha1"),
        (2212, "diffie-hellman-group-exchange-sha1"),
        (2213, "diffie-hellman-group1-sha1"),
    ] {
        let connection = setup
            .open(&setup.route(port, true))
            .await
            .unwrap_or_else(|e| panic!("{kex} on {port}: {e}"));
        let used = connection.algorithms().expect("a key exchange was made");
        assert_eq!(used.kex, kex, "{used:?}");
        assert_eq!(used.legacy(), [kex], "{used:?}");
        connection.close().await;
    }
    for (port, cipher) in [
        (2214, "aes256-cbc"),
        (2215, "aes192-cbc"),
        (2216, "aes128-cbc"),
        (2217, "3des-cbc"),
    ] {
        let connection = setup
            .open(&setup.route(port, true))
            .await
            .unwrap_or_else(|e| panic!("{cipher} on {port}: {e}"));
        let used = connection.algorithms().expect("a key exchange was made");
        assert_eq!(used.cipher, cipher, "{used:?}");
        assert!(used.mac.is_some(), "a CBC cipher needs a MAC: {used:?}");
        assert_eq!(used.server_mac, used.mac, "in each direction: {used:?}");
        assert_eq!(used.legacy(), [cipher], "{used:?}");
        connection.close().await;
    }
}

/// With the switch on, a server that offers anything modern gets the modern algorithms:
/// nothing legacy is used, and nothing is said.
#[tokio::test]
async fn the_switch_uses_nothing_legacy_with_a_modern_server() {
    let Some(setup) = Setup::new("modern") else {
        return;
    };
    for legacy in [false, true] {
        let connection = setup
            .open(&setup.route(22, legacy))
            .await
            .expect("a modern server");
        let used = connection.algorithms().expect("a key exchange was made");
        assert!(used.legacy().is_empty(), "switch {legacy}: {used:?}");
        connection.close().await;
    }
}

/// The switch is for the route's server alone: a legacy-only jump server before it is never
/// offered a legacy algorithm, and the error says why.
#[tokio::test]
async fn the_switch_never_reaches_a_jump_server() {
    let Some(setup) = Setup::new("jump") else {
        return;
    };
    let (target_host, target_port) = env::inside::TARGET.rsplit_once(':').expect("host:port");
    let mut route = setup.route(2210, true);
    route
        .hops
        .push(setup.hop(target_host, target_port.parse().expect("port")));
    let error = setup
        .open(&route)
        .await
        .expect_err("a legacy-only jump server is not reached");
    match &error {
        TransportError::Connect {
            hop: 1, problem, ..
        } => {
            let message = problem.to_string();
            assert!(message.contains("jump server"), "{message}");
            assert!(!message.contains("= true"), "{message}");
        }
        other => panic!("expected no common key exchange at hop 2, got {other:?}"),
    }
}

/// Host keys keep their rules with the switch on: a changed key blocks, with its line.
#[tokio::test]
async fn a_changed_key_still_blocks_with_the_switch() {
    let Some(setup) = Setup::new("changed") else {
        return;
    };
    let pinned = std::fs::read_to_string(setup.keys.join("known_hosts")).expect("known_hosts");
    let bastion1_key = std::fs::read_to_string(
        setup
            .keys
            .join("hostkeys/bastion1/ssh_host_ed25519_key.pub"),
    )
    .expect("bastion1's key");
    let other: Vec<&str> = bastion1_key.split_whitespace().take(2).collect();
    // Every line as it is, but bastion2's on 2210 pins another key.
    let user_file = setup.app_file.with_file_name("user_known_hosts");
    std::fs::create_dir_all(user_file.parent().expect("a folder")).unwrap();
    let mut changed_line = 0;
    let lines: Vec<String> = pinned
        .lines()
        .enumerate()
        .map(|(index, line)| {
            if line.starts_with("[bastion2]:2210 ") {
                changed_line = index + 1;
                format!("[bastion2]:2210 {}", other.join(" "))
            } else {
                line.to_string()
            }
        })
        .collect();
    assert!(changed_line > 0, "testing/docker pins [bastion2]:2210");
    std::fs::write(&user_file, lines.join("\n") + "\n").unwrap();
    let known = KnownHosts {
        team_files: Vec::new(),
        user_file: Some(user_file.clone()),
        app_file: setup.app_file.clone(),
    };
    let result = tokio::time::timeout(
        LIMIT,
        connect(
            &setup.route(2210, true),
            &known,
            Arc::new(NonInteractive),
            |_| {},
        ),
    )
    .await
    .expect("fails in time");
    match result {
        Err(TransportError::HostKeyChanged {
            hop: 1, file, line, ..
        }) => assert_eq!((file, line), (user_file, changed_line)),
        other => panic!("expected a changed key at hop 2, got {:?}", other.err()),
    }
}

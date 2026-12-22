//! Chains of hops (ROUTE-1, ROUTE-5, AUTH-3, ADR-006) against testing/docker (its README):
//! host → bastion1 → bastion2 → target, and one more to target-nosftp. Each hop is reached over
//! a `direct-tcpip` channel of the one before it, with its own authentication and host key;
//! the bastions give no shell (their `ForceCommand`), so a route that asked one of them for
//! anything but `direct-tcpip` would not get through. A failure names its hop, counted from 1.
//!
//! Without testing/docker's variables a test says it was skipped, and skipped is not tested.
//! The agent hop runs with `SPELAION_TEST_SSH_AGENT` and testing/docker's `id_agent` loaded in
//! the agent the transport reaches (CI's servers job has both).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, ChannelEvent, Connection, HopSpec, HostInfo, Interaction, KnownHosts,
    NonInteractive, RouteSpec, Secret, SecretRequest, TransportError, connect,
};

const LIMIT: Duration = Duration::from_secs(20);

struct Chain {
    bastion1: (String, u16),
    keys: PathBuf,
    dir: PathBuf,
}

impl Chain {
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SSH_BASTION)?;
        let keys = env::keys()?;
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let dir =
            std::env::temp_dir().join(format!("spelaion-chains-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self {
            bastion1: (host.to_string(), port.parse().expect("port")),
            keys,
            dir,
        })
    }

    /// A hop that logs in with the key file `key` of testing/docker.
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

    fn inside(&self, addr: &str, key: &str) -> HopSpec {
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        self.hop(host, port.parse().expect("port"), key)
    }

    /// bastion1, bastion2 and the target, each with testing/docker's plain key.
    fn three_hops(&self) -> Vec<HopSpec> {
        vec![
            self.hop(&self.bastion1.0, self.bastion1.1, "id_ed25519"),
            self.inside(env::inside::BASTION2, "id_ed25519"),
            self.inside(env::inside::TARGET, "id_ed25519"),
        ]
    }

    /// testing/docker's `known_hosts` pins every host of the chain.
    async fn open(
        &self,
        hops: Vec<HopSpec>,
        person: Arc<dyn Interaction>,
    ) -> Result<Connection, TransportError> {
        let route = RouteSpec {
            hops,
            ..Default::default()
        };
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        };
        tokio::time::timeout(LIMIT, connect(&route, &known, person, |_| {}))
            .await
            .expect("connects or fails in time")
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What `command` printed on the connection's server.
async fn run(connection: &Connection, command: &str) -> String {
    let mut channel = connection.open_session().await.expect("a session channel");
    channel.exec(command).await.expect("runs");
    let mut out = Vec::new();
    while let Some(event) = channel.next().await {
        if let ChannelEvent::Data(data) = event {
            out.extend_from_slice(&data);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Answers key passphrases with testing/docker's, and records each question.
#[derive(Default)]
struct Person {
    asked: Mutex<Vec<SecretRequest>>,
}

#[async_trait]
impl Interaction for Person {
    async fn confirm_unknown_host(&self, host: &HostInfo) -> bool {
        panic!("every host of the chain is pinned: {host:?}");
    }

    async fn ask_secret(&self, request: &SecretRequest) -> Option<Secret> {
        self.asked.lock().unwrap().push(request.clone());
        Some(Secret::new(env::KEY_PASSPHRASE))
    }
}

/// Every hop logs in its own way: bastion1 with a key, bastion2 with a key that has a
/// passphrase (asked once, naming hop 2), and the target with the password, then with the
/// agent. A command runs on the target: the bastions give no shell, so it ran there.
#[tokio::test]
async fn each_hop_logs_in_its_own_way_and_the_command_runs_on_the_target() {
    let Some(chain) = Chain::new("own-way") else {
        return;
    };
    let mut hops = chain.three_hops();
    hops[1].identity_file = Some(chain.keys.join("id_ed25519_pass"));
    hops[2].auth = vec![AuthMethod::Password];
    hops[2].identity_file = None;
    hops[2].password = Some(Secret::new(env::SSH_PASSWORD));
    let person = Arc::new(Person::default());
    let connection = chain
        .open(hops.clone(), person.clone())
        .await
        .expect("a key, a passphrase and a password, one per hop");
    assert_eq!(
        run(&connection, "echo on-the-target").await,
        "on-the-target\n"
    );
    connection.close().await;
    let asked = person.asked.lock().unwrap().clone();
    assert!(
        matches!(asked.as_slice(), [SecretRequest::KeyPassphrase { hop: 1, path, .. }]
            if *path == chain.keys.join("id_ed25519_pass")),
        "{asked:?}"
    );

    if std::env::var("SPELAION_TEST_SSH_AGENT").is_err() {
        eprintln!("SPELAION_TEST_SSH_AGENT not set: the agent hop is skipped");
        return;
    }
    hops[2].auth = vec![AuthMethod::Agent];
    hops[2].identity_file = Some(chain.keys.join("id_agent"));
    hops[2].password = None;
    let connection = chain
        .open(hops, Arc::new(Person::default()))
        .await
        .expect("the target with the agent");
    assert_eq!(run(&connection, "echo by-agent").await, "by-agent\n");
    connection.close().await;
}

/// Any number of hops: a fourth, from the target to the target without SFTP, each over a
/// channel of the one before it. The connection is to the fourth: it has no SFTP subsystem.
#[tokio::test]
async fn four_hops_reach_the_fourth_server() {
    let Some(chain) = Chain::new("four") else {
        return;
    };
    let mut hops = chain.three_hops();
    hops.push(chain.inside(env::inside::TARGET_NOSFTP, "id_ed25519"));
    let connection = chain
        .open(hops, Arc::new(NonInteractive))
        .await
        .expect("four hops");
    assert_eq!(run(&connection, "echo fourth").await, "fourth\n");
    let mut sftp = connection.open_session().await.expect("a session channel");
    assert!(
        sftp.subsystem("sftp").await.is_err(),
        "the fourth server is the one without SFTP"
    );
    connection.close().await;
}

/// A failure at each hop in turn names that hop (counted from 1) and its host: a user the hop
/// refuses, and a hop that cannot be reached (a closed port for the first, a name the previous
/// hop cannot resolve for the others).
#[tokio::test]
async fn a_failure_at_each_hop_in_turn_names_that_hop() {
    let Some(chain) = Chain::new("each-hop") else {
        return;
    };
    for at in 0..3 {
        let mut hops = chain.three_hops();
        hops[at].user = "nobody".into();
        let host = hops[at].host.clone();
        match chain.open(hops, Arc::new(NonInteractive)).await {
            Err(error @ TransportError::Auth { .. }) => {
                let TransportError::Auth {
                    hop,
                    host: named,
                    user,
                    ..
                } = &error
                else {
                    unreachable!()
                };
                assert_eq!(
                    (*hop, named.as_str(), user.as_str()),
                    (at, host.as_str(), "nobody")
                );
                let message = error.to_string();
                assert!(
                    message.starts_with(&format!("hop {} (nobody@{host})", at + 1)),
                    "{message}"
                );
            }
            other => panic!(
                "hop {}: expected a refused user, got {:?}",
                at + 1,
                other.err()
            ),
        }

        let mut hops = chain.three_hops();
        if at == 0 {
            hops[0].port = 1;
        } else {
            hops[at].host = "no-such-host".into();
        }
        match chain.open(hops, Arc::new(NonInteractive)).await {
            // The first hop is refused itself; a later one is not reached through the hop
            // before it (SSH-206).
            Err(TransportError::Connect { hop, host, .. }) if at == 0 => {
                assert_eq!(hop, at, "{host}");
            }
            Err(TransportError::Tunnel { hop, host, .. }) if at > 0 => {
                assert_eq!(hop, at, "{host}");
            }
            other => panic!(
                "hop {}: expected unreachable, got {:?}",
                at + 1,
                other.err()
            ),
        }
    }
}

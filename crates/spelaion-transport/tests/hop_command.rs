//! A hop reached through an external command (ROUTE-3), against testing/docker: OpenSSH's own
//! client as `ssh -W %h:%p` to bastion1, and russh speaking SSH with bastion2 over its input and
//! output. The command runs without a shell (the owner's decision for SSH-30): `%h` and `%p`
//! are substituted into its arguments one by one, so a host name can never reach a shell or
//! become an option; and the command, with everything it started, ends with the route.
//!
//! Needs OpenSSH's client in `PATH`, and testing/docker's variables; without them a test says
//! it was skipped, and skipped is not tested.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, HopSpec, KnownHosts, NonInteractive, Route, RouteSpec, Target, TransportError,
};
use tokio::io::AsyncReadExt;

const LIMIT: Duration = Duration::from_secs(20);

struct Setup {
    bastion1: (String, u16),
    keys: PathBuf,
    /// This test's own folder; its name is unique, and is in every command line the test
    /// starts, so the processes can be found by it.
    dir: PathBuf,
    marker: String,
}

impl Setup {
    fn new(name: &str) -> Option<Self> {
        let addr = env::address(env::SSH_BASTION)?;
        let keys = env::keys()?;
        if std::process::Command::new("ssh")
            .arg("-V")
            .output()
            .is_err()
        {
            eprintln!("SKIPPED: no OpenSSH client in PATH");
            return None;
        }
        let (host, port) = addr.rsplit_once(':').expect("host:port");
        let marker = format!("spelaion-hopcmd-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(&marker);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // OpenSSH's client refuses a key others can read.
        let private = dir.join("id_ed25519");
        std::fs::copy(keys.join("id_ed25519"), &private).unwrap();
        restrict_to_owner(&private);
        Some(Self {
            bastion1: (host.to_string(), port.parse().expect("port")),
            keys,
            dir,
            marker,
        })
    }

    /// `ssh … -W %h:%p spelaion@bastion1`, as words of the hop's command. Paths have no spaces,
    /// but are quoted all the same, as a person's would be.
    fn ssh_words(&self) -> String {
        format!(
            "ssh -i \"{}\" -o StrictHostKeyChecking=no -o UserKnownHostsFile=\"{}\" -o IdentitiesOnly=yes -o BatchMode=yes -p {} -W %h:%p spelaion@{}",
            self.dir.join("id_ed25519").display(),
            self.dir.join("ssh_known_hosts").display(),
            self.bastion1.1,
            self.bastion1.0,
        )
    }

    /// The same, started by a shell the command names itself, so OpenSSH's client is not the
    /// command but a process it started: what must end with the route too.
    fn wrapped_ssh_words(&self) -> String {
        if cfg!(windows) {
            format!("cmd /C {}", self.ssh_words())
        } else {
            format!("sh -c 'ssh \"$@\"; exit $?' sh{}", &self.ssh_words()[3..])
        }
    }

    fn route(&self, host: &str, command: String) -> RouteSpec {
        RouteSpec {
            hops: vec![HopSpec {
                host: host.into(),
                port: 22,
                user: env::SSH_USER.into(),
                auth: vec![AuthMethod::Key],
                identity_file: Some(self.keys.join("id_ed25519")),
                password: None,
                command: Some(command),
                certificate: None,
            }],
            ..Default::default()
        }
    }

    async fn open(&self, route: &RouteSpec) -> Result<Route, TransportError> {
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(self.keys.join("known_hosts")),
            app_file: self.dir.join("app_known_hosts"),
        };
        tokio::time::timeout(
            LIMIT,
            Route::connect(route, &known, Arc::new(NonInteractive)),
        )
        .await
        .expect("connects or fails in time")
    }

    /// How many processes have this test's marker in their command line.
    fn processes(&self) -> usize {
        Self::count(&self.marker)
    }

    #[cfg(windows)]
    fn count(marker: &str) -> usize {
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!(
                "@(Get-CimInstance Win32_Process | Where-Object {{ $_.ProcessId -ne $PID -and $_.CommandLine -like '*{marker}*' }}).Count"
            ))
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("a count: {output:?}"))
    }

    /// `pgrep` straight, not through a shell: a shell running it would have the marker in its
    /// own command line, and be counted. `pgrep` never counts itself.
    #[cfg(not(windows))]
    fn count(marker: &str) -> usize {
        let output = std::process::Command::new("pgrep")
            .args(["-f", marker])
            .output()
            .expect("pgrep");
        String::from_utf8_lossy(&output.stdout).lines().count()
    }

    /// Waits until no process of this test is left; panics after a while.
    async fn none_left(&self, what: &str) {
        for _ in 0..50 {
            if self.processes() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what}: processes are left: {}", self.processes());
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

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

fn bastion2() -> String {
    env::inside::BASTION2
        .rsplit_once(':')
        .expect("host:port")
        .0
        .to_string()
}

/// The target's greeting through the route.
async fn reaches_the_target(route: &Route) {
    let (host, port) = env::inside::TARGET.rsplit_once(':').expect("host:port");
    let mut stream = route
        .stream(&Target {
            host: host.into(),
            port: port.parse().expect("port"),
        })
        .await
        .expect("a stream to the target");
    let mut greeting = [0u8; 7];
    tokio::time::timeout(LIMIT, stream.read_exact(&mut greeting))
        .await
        .expect("in time")
        .expect("reads");
    assert_eq!(&greeting, b"SSH-2.0");
}

/// `ssh -W` as the first hop reaches bastion2 and the target behind it, run directly and run
/// by a shell the command names; closing the route, or dropping it, leaves no process of it,
/// OpenSSH's client included when it was started by the command and not the command itself.
#[tokio::test]
async fn ssh_w_as_a_hop_ends_with_the_route_and_leaves_no_process() {
    let Some(setup) = Setup::new("tree") else {
        return;
    };
    for (how, command) in [
        ("ssh itself", setup.ssh_words()),
        ("ssh started by a shell", setup.wrapped_ssh_words()),
    ] {
        let route = setup
            .open(&setup.route(&bastion2(), command.clone()))
            .await
            .unwrap_or_else(|e| panic!("{how}: {e}"));
        reaches_the_target(&route).await;
        assert!(setup.processes() > 0, "{how}: the command runs");
        route.close().await;
        setup.none_left(&format!("{how}, closed")).await;

        let route = setup
            .open(&setup.route(&bastion2(), command))
            .await
            .unwrap_or_else(|e| panic!("{how}: {e}"));
        assert!(setup.processes() > 0, "{how}: the command runs");
        drop(route);
        setup.none_left(&format!("{how}, dropped")).await;
    }
}

/// A host name never reaches a shell: one that would run a command in `sh -c` or `cmd /C`
/// (the way SpelaionDB's code ran it) is one argument of `ssh -W`, which fails to reach it,
/// and nothing runs. A host that begins with `-` is refused before anything is started.
#[tokio::test]
async fn a_host_name_cannot_inject_a_command_or_an_option() {
    let Some(setup) = Setup::new("inject") else {
        return;
    };
    let witness = setup.dir.join("injected");
    let hostile = if cfg!(windows) {
        format!("x&type nul>\"{}\"&", witness.display())
    } else {
        format!("x;touch '{}';", witness.display())
    };
    let error = setup
        .open(&setup.route(&hostile, setup.ssh_words()))
        .await
        .err()
        .expect("no such host behind bastion1");
    assert!(
        matches!(error, TransportError::Connect { hop: 0, .. }),
        "{error:?}"
    );
    assert!(!witness.exists(), "the host name ran as a command");
    setup.none_left("after the failed hop").await;

    let error = setup
        .open(&setup.route("-oProxyCommand=touch", setup.ssh_words()))
        .await
        .err()
        .expect("refused before starting anything");
    match error {
        TransportError::Connect {
            hop: 0, problem, ..
        } => {
            let message = problem.to_string();
            assert!(message.contains("begins with '-'"), "{message}")
        }
        other => panic!("expected the host refused, got {other:?}"),
    }
}

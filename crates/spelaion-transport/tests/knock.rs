//! Port knocking (ROUTE-7): the sequence, in order and with its pauses, against local
//! listeners; the routes that cannot knock; and testing/docker's knock host, which opens its
//! SSH port only after the sequence (`SPELAION_TEST_SSH_KNOCK`, see its README).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use spelaion_testing as env;
use spelaion_transport::{
    AuthMethod, HopSpec, Knock, KnockProtocol, KnockSequence, KnownHosts, NonInteractive,
    ProxyKind, ProxySpec, Route, RouteSpec, TransportError, connect, knock,
};
use tokio::net::{TcpListener, UdpSocket};

fn tcp(port: u16) -> Knock {
    Knock {
        port,
        protocol: KnockProtocol::Tcp,
    }
}

fn udp(port: u16) -> Knock {
    Knock {
        port,
        protocol: KnockProtocol::Udp,
    }
}

/// When each local port heard its knock, on tokio's clock, by its place in the sequence.
type Heard = Arc<Mutex<Vec<(usize, tokio::time::Instant)>>>;

/// How long a knock on this machine may take to be heard.
const LIMIT: Duration = Duration::from_secs(20);

/// Held by each test that knocks or listens on a local port. Tests run at once, and one knocks
/// a port it bound and let go of: another could bind that same port for a listener of its own
/// and hear the knock (CI heard `[2, 0, 1, 2, 3]`).
static LOCAL_PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn listen_tcp(place: usize, heard: Heard) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((_, _)) = listener.accept().await {
            heard
                .lock()
                .unwrap()
                .push((place, tokio::time::Instant::now()));
        }
    });
    port
}

async fn listen_udp(place: usize, heard: Heard) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buffer = [0u8; 16];
        while socket.recv_from(&mut buffer).await.is_ok() {
            heard
                .lock()
                .unwrap()
                .push((place, tokio::time::Instant::now()));
        }
    });
    port
}

/// Runs `wait` with tokio's paused clock stopped: it does not move on by itself while a
/// blocking task runs (tokio's `pause`, "Preventing auto-advance").
async fn with_the_clock_stopped(wait: impl FnOnce() + Send + 'static) {
    tokio::task::spawn_blocking(wait).await.unwrap();
}

/// On tokio's paused clock, which moves on only once the last knock sent was heard. So a
/// machine that is slow to say that a knock came changes no time here: CI read 59 µs between
/// two knocks sent 150 ms apart.
#[tokio::test(start_paused = true)]
async fn the_ports_are_knocked_in_order_with_the_pause_after_each() {
    let _ports = LOCAL_PORTS.lock().await;
    let heard: Heard = Arc::default();
    let first = listen_tcp(0, heard.clone()).await;
    let second = listen_udp(1, heard.clone()).await;
    let third = listen_tcp(2, heard.clone()).await;
    let fourth = listen_udp(3, heard.clone()).await;
    let pause = Duration::from_millis(150);
    let sequence = KnockSequence {
        knocks: vec![tcp(first), udp(second), tcp(third), udp(fourth)],
        pause,
    };
    // What reached a listener before the sequence started came from something else.
    heard.lock().unwrap().clear();
    let started = tokio::time::Instant::now();
    let knocking = tokio::spawn(async move {
        knock("127.0.0.1", &sequence).await;
        started.elapsed()
    });
    for knocks in 1..=4 {
        let heard = heard.clone();
        with_the_clock_stopped(move || {
            let since = Instant::now();
            while heard.lock().unwrap().len() < knocks {
                assert!(since.elapsed() < LIMIT, "knock {knocks} was not heard");
                std::thread::sleep(Duration::from_millis(1));
            }
        })
        .await;
        tokio::time::sleep_until(started + pause * knocks as u32).await;
    }
    // The pause follows the last knock too, so the host has time to open its port.
    assert_eq!(knocking.await.unwrap(), pause * 4);

    // Time for a knock too many to be heard.
    with_the_clock_stopped(|| std::thread::sleep(Duration::from_millis(100))).await;
    let heard: Vec<(usize, Duration)> = heard
        .lock()
        .unwrap()
        .iter()
        .map(|(place, at)| (*place, *at - started))
        .collect();
    assert_eq!(
        heard,
        [
            (0, Duration::ZERO),
            (1, pause),
            (2, pause * 2),
            (3, pause * 3)
        ],
        "each port once, in order, the pause after each"
    );
}

#[tokio::test]
async fn a_knock_waits_for_no_answer_and_nothing_fails() {
    let _ports = LOCAL_PORTS.lock().await;
    // A closed port refuses the TCP knock and ignores the UDP one; an address that drops
    // packets never answers: each takes the pause, and no more.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let pause = Duration::from_millis(100);
    for host in ["127.0.0.1", "192.0.2.1", "no-such-host.invalid"] {
        let started = Instant::now();
        knock(
            host,
            &KnockSequence {
                knocks: vec![tcp(closed), udp(closed)],
                pause,
            },
        )
        .await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(3), "{host}: {took:?}");
    }
    // No knocks: nothing to wait for.
    let started = Instant::now();
    knock(
        "127.0.0.1",
        &KnockSequence {
            knocks: Vec::new(),
            pause: Duration::from_secs(5),
        },
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(1));
}

fn hop(host: &str, port: u16, keys: Option<&PathBuf>) -> HopSpec {
    HopSpec {
        host: host.into(),
        port,
        user: env::SSH_USER.into(),
        auth: vec![AuthMethod::Key],
        identity_file: keys.map(|keys| keys.join("id_ed25519")),
        password: None,
        command: None,
        certificate: None,
    }
}

fn nowhere() -> KnownHosts {
    KnownHosts {
        team_files: Vec::new(),
        user_file: None,
        app_file: std::env::temp_dir().join(format!(
            "spelaion-knock-nowhere-{}/known_hosts",
            std::process::id()
        )),
    }
}

#[tokio::test]
async fn a_route_that_does_not_reach_its_first_hop_itself_cannot_knock() {
    let _ports = LOCAL_PORTS.lock().await;
    // A listener that would hear any knock, any connection, or the proxy being tried.
    let heard: Heard = Arc::default();
    let port = listen_tcp(0, heard.clone()).await;
    let sequence = KnockSequence {
        knocks: vec![tcp(port)],
        pause: Duration::from_millis(10),
    };
    let through_proxy = RouteSpec {
        proxy: Some(ProxySpec {
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port,
            user: None,
            password: None,
        }),
        hops: vec![hop("127.0.0.1", port, None)],
        knock: Some(sequence.clone()),
        ..Default::default()
    };
    let proxy_alone = RouteSpec {
        hops: Vec::new(),
        ..through_proxy.clone()
    };
    let mut by_command = hop("127.0.0.1", port, None);
    by_command.command = Some("never-run %h %p".into());
    let by_command = RouteSpec {
        hops: vec![by_command],
        knock: Some(sequence),
        ..Default::default()
    };
    for (what, route, expected) in [
        (
            "through a proxy",
            through_proxy,
            "the knocks would open the port to everyone behind it",
        ),
        ("a proxy alone", proxy_alone, "through a proxy"),
        ("a command", by_command, "external command"),
    ] {
        // `Route::connect` is what knocks, for a connection and for a stream (Telnet) alike.
        let Err(error) = Route::connect(&route, &nowhere(), Arc::new(NonInteractive)).await else {
            panic!("{what}: the route opened");
        };
        let message = error.to_string();
        assert!(message.contains(expected), "{what}: {message}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        heard.lock().unwrap().is_empty(),
        "nothing was knocked nor connected to"
    );
}

/// testing/docker's knock host: `(host, port, keys)`, or `None` (said loudly).
fn knock_host() -> Option<(String, u16, PathBuf)> {
    let addr = env::address(env::SSH_KNOCK)?;
    let keys = env::keys()?;
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    Some((host.to_owned(), port.parse().expect("port"), keys))
}

/// A `known_hosts` that pins the knock host's key (the target's) under its address.
fn known_hosts_for(host: &str, port: u16, keys: &std::path::Path, name: &str) -> KnownHosts {
    let dir = std::env::temp_dir().join(format!("spelaion-knock-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = std::fs::read_to_string(keys.join("hostkeys/target/ssh_host_ed25519_key.pub"))
        .expect("the target's host key");
    let mut fields = key.split_whitespace();
    let line = format!(
        "[{host}]:{port} {} {}\n",
        fields.next().unwrap(),
        fields.next().unwrap()
    );
    let user = dir.join("known_hosts");
    std::fs::write(&user, line).unwrap();
    KnownHosts {
        team_files: Vec::new(),
        user_file: Some(user),
        app_file: dir.join("app_known_hosts"),
    }
}

/// The knock host's sequence, the three ports after its SSH port `port`.
fn sequence_of_the_environment(port: u16, pause: Duration) -> KnockSequence {
    KnockSequence {
        knocks: env::knock_sequence(port)
            .iter()
            .map(|&(port, is_udp)| if is_udp { udp(port) } else { tcp(port) })
            .collect(),
        pause,
    }
}

#[tokio::test]
async fn the_knock_host_opens_only_after_its_sequence() {
    let Some((host, port, keys)) = knock_host() else {
        return;
    };
    let known = known_hosts_for(&host, port, &keys, "host");
    let route = |knock: Option<KnockSequence>| RouteSpec {
        hops: vec![hop(&host, port, Some(&keys))],
        options: spelaion_transport::ConnectOptions {
            connect_timeout: Duration::from_secs(5),
            ..Default::default()
        },
        knock,
        proxy: None,
        legacy_algorithms: false,
    };
    let refused = |knock: Option<KnockSequence>| {
        let route = route(knock);
        let known = known.clone();
        async move {
            match connect(&route, &known, Arc::new(NonInteractive), |_| {}).await {
                Ok(_) => panic!("the port opened"),
                Err(error) => error,
            }
        }
    };

    // Without the sequence the port does not let the connection through, and the error names
    // the address that did not answer.
    let error = refused(None).await;
    assert!(
        matches!(&error, TransportError::Connect { hop: 0, host: named, .. } if *named == host),
        "{error:?}"
    );
    assert!(error.to_string().contains(&host), "{error}");

    // The right ports in the wrong order open nothing.
    let mut wrong = sequence_of_the_environment(port, Duration::from_millis(150));
    wrong.knocks.reverse();
    refused(Some(wrong)).await;

    // With it, the connection goes through and authenticates.
    let connection = connect(
        &route(Some(sequence_of_the_environment(
            port,
            Duration::from_millis(150),
        ))),
        &known,
        Arc::new(NonInteractive),
        |_| {},
    )
    .await
    .unwrap_or_else(|error| panic!("with the sequence: {error}"));
    connection.close().await;

    // A sequence opens one connection: the next one needs it again.
    refused(None).await;
    let _ = std::fs::remove_dir_all(known.app_file.parent().unwrap());
}

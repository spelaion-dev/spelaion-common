//! Port knocking (ROUTE-7): before the first address of a route is connected to, a sequence of
//! TCP and UDP packets to closed ports, for hosts whose firewall opens the SSH port only after
//! it. WinSSHTerm's "Port Knock" launch tool, built in: no external program.
//!
//! A knock waits for no answer and its failure is not an error: a host that knocking opens
//! answers nothing to the knocks themselves, and the connection attempt that follows says what
//! happened.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until, timeout};

/// How a knock is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnockProtocol {
    /// A connection attempt: its first packet (SYN) is the knock. It is dropped at once, or
    /// once the pause is over if the port does not answer.
    Tcp,
    /// One datagram of one byte.
    Udp,
}

/// One port of a sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Knock {
    pub port: u16,
    pub protocol: KnockProtocol,
}

/// The ports to knock, in order, and the pause after each one, the last included, so the host
/// has time to open its port before the connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KnockSequence {
    pub knocks: Vec<Knock>,
    pub pause: Duration,
}

impl KnockSequence {
    /// The pause when none is given.
    pub const DEFAULT_PAUSE: Duration = Duration::from_millis(200);
}

/// Knocks `sequence` at `host`, from this machine. The name is looked up once, before the
/// first knock; if it does not resolve, nothing is sent and the connection that follows says
/// so. Nothing here fails: an unanswered or refused knock is what knocking is.
pub async fn knock(host: &str, sequence: &KnockSequence) {
    let Some(ip) = resolve(host).await else {
        return;
    };
    for step in &sequence.knocks {
        let started = Instant::now();
        let address = SocketAddr::new(ip, step.port);
        match step.protocol {
            KnockProtocol::Tcp => {
                // The SYN leaves on the first poll; the answer, if any, is not waited for
                // beyond the pause.
                let _ = timeout(sequence.pause, TcpStream::connect(address)).await;
            }
            KnockProtocol::Udp => {
                let local = match ip {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                if let Ok(socket) = UdpSocket::bind(local).await {
                    let _ = socket.send_to(&[0], address).await;
                }
            }
        }
        sleep_until(started + sequence.pause).await;
    }
}

async fn resolve(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    tokio::net::lookup_host((host, 0))
        .await
        .ok()?
        .next()
        .map(|address| address.ip())
}

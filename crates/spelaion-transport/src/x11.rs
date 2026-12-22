//! X11 forwarding (SSH-72, TERM-7) to the person's own X server.
//!
//! The server is given a made-up `MIT-MAGIC-COOKIE-1`, never the display's real one: a program
//! on the server must present it in its connection's first packet, and one that does not is
//! dropped before anything reaches the display. The packet that goes on to the display carries
//! the display's own cookie instead, read from the person's `.Xauthority` (or none, for a server
//! such as VcXsrv run without access control). The app brings no X server.

use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Secret;

/// The authentication protocol the server is asked to use.
const PROTOCOL: &[u8] = b"MIT-MAGIC-COOKIE-1";
/// The most a connection's first packet may announce for its authentication, in bytes.
const MAX_AUTH: usize = 1024;

/// An X display, as `DISPLAY` writes it: `:0`, `:0.1`, `localhost:10.0`, `host:2`,
/// `unix:0`, or macOS's `/path/to/socket:0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    target: Target,
    number: u32,
    screen: u32,
    text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// TCP to `host`, port 6000 + the display's number.
    Tcp { host: String, port: u16 },
    /// A local socket (Unix): `/tmp/.X11-unix/X<number>`, or the path `DISPLAY` names.
    Socket(PathBuf),
}

impl X11Display {
    /// Reads a display name. `:<n>` is the local display: its socket on Linux and macOS, TCP
    /// port 6000 + n on `127.0.0.1` on Windows (where VcXsrv and Xming listen).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (host, rest) = text
            .rsplit_once(':')
            .ok_or_else(|| format!("`{text}` is not a display: it has no `:<number>`"))?;
        let (number, screen) = match rest.split_once('.') {
            Some((number, screen)) => (number, screen),
            None => (rest, "0"),
        };
        let number: u32 = number
            .parse()
            .map_err(|_| format!("`{text}`: `{number}` is not a display number"))?;
        let screen: u32 = screen
            .parse()
            .map_err(|_| format!("`{text}`: `{screen}` is not a screen number"))?;
        let port = 6000u32
            .checked_add(number)
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| format!("`{text}`: display {number} is out of range"))?;
        let target = if host.starts_with('/') {
            Target::Socket(PathBuf::from(host))
        } else if host.is_empty() || host == "unix" {
            if cfg!(windows) {
                Target::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                }
            } else {
                Target::Socket(PathBuf::from(format!("/tmp/.X11-unix/X{number}")))
            }
        } else {
            Target::Tcp {
                host: host.trim_start_matches('[').trim_end_matches(']').into(),
                port,
            }
        };
        Ok(Self {
            target,
            number,
            screen,
            text: text.to_owned(),
        })
    }

    /// The screen a program opens by default (`:0.1` is screen 1).
    pub fn screen(&self) -> u32 {
        self.screen
    }

    /// Whether an X server answers there: it is reached within `limit`. Nothing is sent.
    pub async fn answers(&self, limit: Duration) -> Result<(), String> {
        match tokio::time::timeout(limit, self.connect()).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(format!("nothing answers at {}: {error}", self.text)),
            Err(_) => Err(format!("nothing answered at {} in time", self.text)),
        }
    }

    async fn connect(&self) -> std::io::Result<Box<dyn Stream>> {
        match &self.target {
            Target::Tcp { host, port } => {
                let stream = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
                stream.set_nodelay(true)?;
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Target::Socket(path) => Ok(Box::new(tokio::net::UnixStream::connect(path).await?)),
            #[cfg(not(unix))]
            Target::Socket(path) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "{} is a local socket, which this system has not",
                    path.display()
                ),
            )),
        }
    }
}

impl std::fmt::Display for X11Display {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// What a route's X11 forwarding needs: the made-up cookie the server was given, the display,
/// and the display's own cookie, if it has one.
pub(crate) struct X11Forwarding {
    fake: [u8; 16],
    display: X11Display,
    /// `(protocol, data)` from `.Xauthority`; the data is kept as a [`Secret`] (hex).
    real: Option<(Vec<u8>, Secret)>,
}

impl X11Forwarding {
    /// `None` when the system's random generator fails: no cookie is made up then.
    pub(crate) fn new(display: X11Display) -> Option<Self> {
        let mut fake = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut fake).ok()?;
        let real = real_cookie(&display);
        Some(Self {
            fake,
            display,
            real,
        })
    }

    /// The made-up cookie as the `x11-req` writes it: 32 hex digits.
    pub(crate) fn fake_hex(&self) -> String {
        hex(&self.fake)
    }

    pub(crate) fn screen(&self) -> u32 {
        self.display.screen
    }

    /// Joins an `x11` channel the server opened to the display: its first packet is read and
    /// checked, and dropped (and the channel with it) unless it carries the made-up cookie.
    pub(crate) async fn serve<S>(&self, mut channel: S)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin,
    {
        let Ok(first) = read_setup(&mut channel).await else {
            return;
        };
        let real = self
            .real
            .as_ref()
            .map(|(name, data)| (name.clone(), unhex(data.expose()).unwrap_or_default()));
        let Some(rewritten) = rewrite_setup(&first, &self.fake, real.as_ref()) else {
            return;
        };
        let Ok(mut display) = self.display.connect().await else {
            return;
        };
        if display.write_all(&rewritten).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut channel, &mut display).await;
    }
}

/// Reads an X11 connection's first packet: its 12-byte header, then the authentication's name
/// and data, each padded to 4 bytes.
async fn read_setup<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut packet = vec![0u8; 12];
    stream.read_exact(&mut packet).await?;
    let (name, data) = lengths(&packet).ok_or(std::io::ErrorKind::InvalidData)?;
    if name > MAX_AUTH || data > MAX_AUTH {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut rest = vec![0u8; pad(name) + pad(data)];
    stream.read_exact(&mut rest).await?;
    packet.extend(rest);
    Ok(packet)
}

/// The authentication's name and data lengths, in the byte order the packet's first byte says
/// (`B` big-endian, `l` little-endian).
fn lengths(header: &[u8]) -> Option<(usize, usize)> {
    let read = |at: usize| -> Option<usize> {
        let bytes = [*header.get(at)?, *header.get(at + 1)?];
        Some(usize::from(match header.first()? {
            b'B' => u16::from_be_bytes(bytes),
            b'l' => u16::from_le_bytes(bytes),
            _ => return None,
        }))
    };
    Some((read(6)?, read(8)?))
}

fn pad(length: usize) -> usize {
    length.div_ceil(4) * 4
}

/// `packet` with its authentication checked and replaced: `None` unless it is the made-up
/// cookie, exactly; with it, the display's own (`real`), or no authentication.
fn rewrite_setup(
    packet: &[u8],
    fake: &[u8; 16],
    real: Option<&(Vec<u8>, Vec<u8>)>,
) -> Option<Vec<u8>> {
    let (name_len, data_len) = lengths(packet)?;
    let name = packet.get(12..12 + name_len)?;
    let data_at = 12 + pad(name_len);
    let data = packet.get(data_at..data_at + data_len)?;
    if name != PROTOCOL || data != fake {
        return None;
    }
    let big = packet[0] == b'B';
    let put = |value: usize| -> [u8; 2] {
        let value = u16::try_from(value).unwrap_or(0);
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let (new_name, new_data): (&[u8], &[u8]) = match real {
        Some((name, data)) => (name, data),
        None => (&[], &[]),
    };
    let mut out = packet[..6].to_vec();
    out.extend(put(new_name.len()));
    out.extend(put(new_data.len()));
    out.extend(&packet[10..12]);
    out.extend(new_name);
    out.resize(12 + pad(new_name.len()), 0);
    out.extend(new_data);
    out.resize(12 + pad(new_name.len()) + pad(new_data.len()), 0);
    Some(out)
}

/// The display's own `MIT-MAGIC-COOKIE-1` from `$XAUTHORITY` or `~/.Xauthority`, when there is
/// one for its number; `None` when there is no such file or entry.
fn real_cookie(display: &X11Display) -> Option<(Vec<u8>, Secret)> {
    let file = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| home().map(|home| home.join(".Xauthority")))?;
    let bytes = std::fs::read(file).ok()?;
    let number = display.number.to_string();
    entries(&bytes)
        .into_iter()
        .find(|entry| entry.number == number.as_bytes() && entry.name == PROTOCOL)
        .map(|entry| (entry.name.to_vec(), Secret::new(hex(entry.data))))
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

struct Entry<'a> {
    number: &'a [u8],
    name: &'a [u8],
    data: &'a [u8],
}

/// `.Xauthority`'s entries: family (2 bytes), then address, number, name and data, each a
/// 2-byte big-endian length and its bytes. A file cut short ends the list.
fn entries(bytes: &[u8]) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let field = |at: &mut usize| -> Option<&[u8]> {
        let length = usize::from(u16::from_be_bytes([*bytes.get(*at)?, *bytes.get(*at + 1)?]));
        let value = bytes.get(*at + 2..*at + 2 + length)?;
        *at += 2 + length;
        Some(value)
    };
    loop {
        if bytes.get(at..at + 2).is_none() {
            break;
        }
        at += 2;
        let (Some(_address), Some(number), Some(name), Some(data)) = (
            field(&mut at),
            field(&mut at),
            field(&mut at),
            field(&mut at),
        ) else {
            break;
        };
        out.push(Entry { number, name, data });
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(order: u8, name: &[u8], data: &[u8]) -> Vec<u8> {
        let put = |v: usize| {
            let v = v as u16;
            if order == b'B' {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut p = vec![order, 0];
        p.extend(put(11));
        p.extend(put(0));
        p.extend(put(name.len()));
        p.extend(put(data.len()));
        p.extend([0, 0]);
        p.extend(name);
        p.resize(12 + pad(name.len()), 0);
        p.extend(data);
        p.resize(12 + pad(name.len()) + pad(data.len()), 0);
        p
    }

    #[test]
    fn a_display_name_is_read() {
        let tcp = X11Display::parse("localhost:10.0").unwrap();
        assert_eq!(
            tcp.target,
            Target::Tcp {
                host: "localhost".into(),
                port: 6010
            }
        );
        assert_eq!(X11Display::parse("host:2.1").unwrap().screen(), 1);
        let local = X11Display::parse(":0").unwrap();
        if cfg!(windows) {
            assert_eq!(
                local.target,
                Target::Tcp {
                    host: "127.0.0.1".into(),
                    port: 6000
                }
            );
        } else {
            assert_eq!(local.target, Target::Socket("/tmp/.X11-unix/X0".into()));
        }
        assert_eq!(
            X11Display::parse("/private/tmp/xquartz:0").unwrap().target,
            Target::Socket("/private/tmp/xquartz".into())
        );
        for wrong in ["", "host", ":x", ":0.y", ":70000"] {
            assert!(X11Display::parse(wrong).is_err(), "{wrong:?}");
        }
    }

    /// The barrier: only the made-up cookie, exactly, opens the display; with it, the packet
    /// carries the display's own cookie, or none.
    #[test]
    fn only_the_made_up_cookie_passes_and_it_is_replaced() {
        let fake = [7u8; 16];
        let real = (PROTOCOL.to_vec(), vec![9u8; 16]);
        for order in *b"Bl" {
            let good = setup(order, PROTOCOL, &fake);
            let out = rewrite_setup(&good, &fake, Some(&real)).expect("the right cookie");
            assert_eq!(out, setup(order, PROTOCOL, &[9u8; 16]));
            let out = rewrite_setup(&good, &fake, None).expect("no cookie on the display");
            assert_eq!(out, setup(order, b"", b""));

            let mut wrong = fake;
            wrong[15] ^= 1;
            assert!(rewrite_setup(&setup(order, PROTOCOL, &wrong), &fake, Some(&real)).is_none());
            assert!(rewrite_setup(&setup(order, PROTOCOL, &fake[..15]), &fake, None).is_none());
            assert!(rewrite_setup(&setup(order, b"", b""), &fake, None).is_none());
            assert!(
                rewrite_setup(&setup(order, b"XDM-AUTHORIZATION-1", &fake), &fake, None).is_none()
            );
        }
        assert!(rewrite_setup(b"x", &fake, None).is_none());
        let mut bad_order = setup(b'B', PROTOCOL, &fake);
        bad_order[0] = b'Z';
        assert!(rewrite_setup(&bad_order, &fake, None).is_none());
    }

    #[test]
    fn xauthority_entries_are_read() {
        let mut file = Vec::new();
        for (number, data) in [("1", [1u8; 16]), ("0", [2u8; 16])] {
            file.extend(256u16.to_be_bytes());
            for field in [b"myhost" as &[u8], number.as_bytes(), PROTOCOL, &data] {
                file.extend((field.len() as u16).to_be_bytes());
                file.extend(field);
            }
        }
        let read = entries(&file);
        assert_eq!(read.len(), 2);
        assert_eq!(read[1].number, b"0");
        assert_eq!(read[1].data, [2u8; 16]);
        // Cut short: what was whole is kept.
        assert_eq!(entries(&file[..file.len() - 3]).len(), 1);
        assert_eq!(unhex(&hex(&[0, 255, 16])).unwrap(), [0, 255, 16]);
    }
}

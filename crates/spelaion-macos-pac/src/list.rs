//! Reading macOS's list, strictly: what is not understood is an error, and never left out.

use crate::{PacError, Proxy, is_name};

/// An entry of the list, as it comes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub kind: Kind,
    pub host: Option<String>,
    pub port: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Directly,
    Http,
    Socks,
    /// Any other, or none.
    Other,
}

pub(crate) fn read(entries: Vec<Entry>) -> Result<Vec<Proxy>, PacError> {
    if entries.is_empty() {
        return Err(PacError::NotUnderstood);
    }
    entries.into_iter().map(proxy).collect()
}

fn proxy(entry: Entry) -> Result<Proxy, PacError> {
    match entry.kind {
        Kind::Directly => Ok(Proxy::Directly),
        Kind::Http => {
            let (host, port) = place(entry)?;
            Ok(Proxy::Http { host, port })
        }
        Kind::Socks => {
            let (host, port) = place(entry)?;
            Ok(Proxy::Socks5 { host, port })
        }
        Kind::Other => Err(PacError::NotUnderstood),
    }
}

/// macOS cuts what the file wrote at its first `:` and checks neither half: `[::1]:3128` comes as
/// the host `[` and the port 0.
fn place(entry: Entry) -> Result<(String, u16), PacError> {
    let host = entry.host.filter(|host| is_name(host));
    let port = entry
        .port
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0);
    host.zip(port).ok_or(PacError::NotUnderstood)
}

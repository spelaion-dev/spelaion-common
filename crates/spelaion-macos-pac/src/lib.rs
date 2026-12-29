//! What the automatic proxy file (PAC) of macOS says for one server.
//!
//! A PAC file is a script that names the proxies for each address. macOS downloads and runs it in
//! a process of its own (`CFNetworkAgent`), and tells what it said through one function of
//! CFNetwork, a library in C. This crate asks that function, and is the only one of the repository
//! with `unsafe`: all of it is in `cfnetwork.rs`. It has code only on macOS.
//!
//! - **Only the server is told**: a [`Server`] has a scheme, a host and a port, and no place for a
//!   path, a query or a password.
//! - **Nobody waits past the limit** the caller gives. [`ask`] returns at once, and
//!   [`Answer::wait`] is where to wait. One thread serves every question, however many there are.
//! - **A failure is an error, never [`Proxy::Directly`]**: a file that cannot be downloaded, that
//!   fails or that never ends. So is one that names something that is not understood, as far as
//!   macOS lets it be seen: the first two points below say where it does not.
//!
//! # What macOS does not say
//! - It leaves out of the list what it does not know (`HTTPS`, `SOCKS5`, a misspelt word) without
//!   saying so. When nothing is left, that is an error here. When the file also said something it
//!   knows, only that is seen: `HTTPS proxy.test:443; DIRECT` comes as [`Proxy::Directly`] alone.
//! - It cuts the address of a proxy at its first `:`, and reads the port as far as its digits go.
//!   What that makes of an IPv6 proxy, or of one with a password, is almost always an error here,
//!   and never "directly", but it can be another proxy. `fd00:470::1:3128` comes as the host `fd00`
//!   and the port 470, and `me:1234secret@proxy.test:3128` as the host `me` and the port 1234:
//!   **the start of a password**. Whoever shows or writes a [`Proxy`] has to count on that.
//! - It does not stop a file that never ends when nobody waits for it any more: its own process
//!   goes on running it, and keeps about 2 KiB in this one for each question left without an
//!   answer.
//! - It keeps a file it has downloaded for a while, so a change in it is not seen at once.

#[cfg(target_os = "macos")]
mod asking;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod cfnetwork;
#[cfg(any(target_os = "macos", test))]
mod list;
#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "macos")]
pub use asking::{Answer, ask};

/// How the server is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

/// The server a request is for, which is all that macOS and the file are told of it.
///
/// It is written as they see it: `https://api.test/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Server {
    scheme: Scheme,
    /// A name, or an address; an IPv6 one, in brackets.
    host: String,
    port: u16,
}

impl Server {
    /// `host` is a name in ASCII (an international one, in its `xn--` form) or an address, and
    /// nothing else: with a path, a password or a port in it, it is an error.
    pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self, PacError> {
        let bare = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        let host = match bare.unwrap_or(host).parse::<Ipv6Addr>() {
            Ok(address) => format!("[{address}]"),
            // As a browser tells it: files compare text.
            Err(_) if is_name(host) => host.to_ascii_lowercase(),
            Err(_) => return Err(PacError::NotAServer),
        };
        if port == 0 {
            return Err(PacError::NotAServer);
        }
        Ok(Self { scheme, host, port })
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, usual) = match self.scheme {
            Scheme::Http => ("http", 80),
            Scheme::Https => ("https", 443),
        };
        write!(f, "{scheme}://{}", self.host)?;
        // As a browser writes it, which is what files compare.
        if self.port != usual {
            write!(f, ":{}", self.port)?;
        }
        write!(f, "/")
    }
}

/// Whether it is the name of a host or an IPv4 address, with nothing that could end it early in an
/// address. What ends in a number is an address or nothing, as in any URL.
fn is_name(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let is_number = !last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit());
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
        && (!is_number || host.parse::<Ipv4Addr>().is_ok())
}

/// One of the ways the file names, which are tried in its order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Proxy {
    /// With no proxy, because the file says so.
    Directly,
    /// An HTTP proxy, spoken to in the clear, whatever the scheme of the server is. When the file
    /// names no port, macOS says 80.
    Http { host: String, port: u16 },
    /// A SOCKS proxy. macOS takes `SOCKS` for version 5.
    Socks5 { host: String, port: u16 },
}

/// Why there is no answer. None of them means that a request may go directly.
///
/// The address of the file is not in the message, because it may have a password in it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacError {
    #[error("the server is not a host name or an address, with a port")]
    NotAServer,
    #[error("the address of the automatic proxy file is not valid")]
    NotAnAddress,
    #[error("the automatic proxy file could not be downloaded (macOS error {code})")]
    NotDownloaded { code: isize },
    #[error("the automatic proxy file asks for a password to be downloaded")]
    NeedsPassword,
    /// macOS gives the same error for a server that says 404 as for a script that fails.
    #[error("the automatic proxy file is not there, or it fails when it is run")]
    Failed,
    #[error("the automatic proxy file does not name a proxy that macOS understands")]
    NotUnderstood,
    #[error("the automatic proxy file took too long to answer")]
    TookTooLong,
    #[error("macOS did not run the automatic proxy file")]
    NotRun,
}

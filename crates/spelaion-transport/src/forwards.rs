//! Which remote forward a connection the server announces is for (SSH-67).

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::route::ByteStream;

/// The remote forwards of a route, by the address and port the server was asked to listen on:
/// two may share the port. One that closed stays until the server confirms it stopped
/// listening, so what it still announces for it is refused and not taken for another's.
#[derive(Default)]
pub(crate) struct Forwards(Mutex<HashMap<(String, u32), UnboundedSender<ByteStream>>>);

impl Forwards {
    /// Adds a forward the server granted; its connections arrive at what this returns, and
    /// dropping that closes it.
    pub(crate) fn add(&self, address: &str, port: u32) -> UnboundedReceiver<ByteStream> {
        let (sender, incoming) = unbounded_channel();
        self.0
            .lock()
            .expect("lock poisoned")
            .insert((address.to_owned(), port), sender);
        incoming
    }

    /// The open forward a connection to `address`:`port` is for. A server names the address as
    /// it was asked for (RFC 4254, OpenSSH), but one may name it in another way: the port's only
    /// forward gets it then, and nobody when there are several, since whose it is cannot be known.
    pub(crate) fn find(&self, address: &str, port: u32) -> Option<UnboundedSender<ByteStream>> {
        let forwards = self.0.lock().expect("lock poisoned");
        let sender = forwards.get(&(address.to_owned(), port)).or_else(|| {
            let mut on_port = forwards.iter().filter(|((_, listens), _)| *listens == port);
            match (on_port.next(), on_port.next()) {
                (Some((_, only)), None) => Some(only),
                (Some(_), Some(_)) | (None, _) => None,
            }
        });
        sender.filter(|sender| !sender.is_closed()).cloned()
    }

    /// Forgets a forward that closed, once the server no longer listens for it. One asked for
    /// again meanwhile, with the same address and port, is open and stays.
    pub(crate) fn forget_closed(&self, address: &str, port: u32) {
        let key = (address.to_owned(), port);
        let mut forwards = self.0.lock().expect("lock poisoned");
        if forwards.get(&key).is_some_and(UnboundedSender::is_closed) {
            forwards.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_forward_is_kept_until_it_is_forgotten_and_an_open_one_never_is() {
        let forwards = Forwards::default();
        let first = forwards.add("a", 1);
        let _second = forwards.add("b", 1);
        drop(first);
        // Neither under its own name nor as the port's only one.
        assert!(forwards.find("a", 1).is_none());
        assert!(forwards.find("c", 1).is_none());
        forwards.forget_closed("a", 1);
        assert!(forwards.find("c", 1).is_some(), "only `b` is left");
        // Asked for again before the first one's cancel was confirmed.
        let _again = forwards.add("a", 1);
        forwards.forget_closed("a", 1);
        assert!(forwards.find("a", 1).is_some());
        assert!(forwards.find("a", 2).is_none());
    }
}

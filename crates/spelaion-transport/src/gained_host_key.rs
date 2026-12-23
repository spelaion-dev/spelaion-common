//! A known host gains a post-quantum hybrid host key it proves (ADR-029, SSH-219).
//!
//! A server announces its other host keys (`hostkeys-00@openssh.com`) once the person has logged
//! in, over a connection its accepted key authenticated. An announcement proves nothing: for a
//! hybrid key nothing pins yet, the server is asked to sign this very connection with it
//! (`hostkeys-prove-00@openssh.com`), and only then is there a [`ProvenHostKey`]. This module is
//! the only place that makes one, so nothing else can put a key forward, and
//! [`ProvenHostKey::add`], which the person asks for, is the only way it reaches a file.
//!
//! It is not `hostkeys::verify`'s work, which never stores a known host's hybrid key: a key a
//! server merely presents is a changed key.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use russh::client::Handle;
use russh::keys::{HashAlg, PublicKey};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::hostkeys::{self, KnownHosts, Presented};
use crate::known_hosts_page::{self, KnownHostsError};
use crate::route::HopHandler;

/// Which file decides for a host that may gain a hybrid key (ADR-029): what may be done with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPlace {
    /// The app's own: the person may add the key to it ([`ProvenHostKey::add`]).
    AppFile,
    /// A team folder's `known_hosts`, which the app never writes: its line is for the team to
    /// review and pin (ADR-014).
    TeamFile { file: PathBuf },
}

/// A post-quantum hybrid host key that a hop's server proved it holds, over a connection its
/// accepted key authenticated, and that nothing pins yet. Only a proof makes one.
#[derive(Debug, Clone)]
pub struct ProvenHostKey {
    hop: usize,
    host: String,
    port: u16,
    /// The key the connection was authenticated with, as the server presented it.
    accepted: Arc<Presented>,
    key: PublicKey,
    place: HostKeyPlace,
    known: Arc<KnownHosts>,
}

impl ProvenHostKey {
    /// The hop whose server proved it (0-based).
    pub fn hop(&self) -> usize {
        self.hop
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `SHA256:…`, as OpenSSH shows it.
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }

    /// The file that decides for the host, and so what may be done with the key.
    pub fn place(&self) -> &HostKeyPlace {
        &self.place
    }

    /// Its `known_hosts` line, `host key-type key`: what [`ProvenHostKey::add`] writes, and what
    /// a team pins.
    pub fn line(&self) -> String {
        // A key that was read and proved is one that can be written.
        hostkeys::pin_line(&self.host, self.port, &self.key).unwrap_or_default()
    }

    /// Whether `other` is the same key of the same host.
    pub fn same_key(&self, other: &Self) -> bool {
        self.host == other.host
            && self.port == other.port
            && self.key.key_data() == other.key.key_data()
    }

    /// Whether the files, read now, still leave it to be gained in the same place: nothing has
    /// pinned or revoked it, or changed the accepted key, since it was proved.
    pub fn still_offered(&self) -> bool {
        self.place_now().as_ref() == Some(&self.place)
    }

    fn place_now(&self) -> Option<HostKeyPlace> {
        hostkeys::place_to_gain(
            &self.known,
            &self.host,
            self.port,
            &self.accepted,
            &self.key,
        )
    }

    /// Adds it to the app's own file, beside the line of the accepted key, which stays. From the
    /// next connection on the host is asked for it alone (ADR-029). Called only because the
    /// person asked. The files are read again first: a key that a team's file or the person's
    /// own decides, that is revoked, or whose accepted key is no longer pinned is
    /// [`KnownHostsError::NotOffered`], and nothing is written. One already added is not added
    /// twice.
    pub fn add(&self) -> Result<(), KnownHostsError> {
        let file = &self.known.app_file;
        let _writing = known_hosts_page::writing();
        if hostkeys::app_file_pins(&self.known, &self.host, self.port, &self.key) {
            return Ok(());
        }
        match self.place_now() {
            Some(HostKeyPlace::AppFile) => {
                hostkeys::append_pin(file, &self.host, self.port, &self.key).map_err(|source| {
                    KnownHostsError::Io {
                        file: file.clone(),
                        source,
                    }
                })
            }
            Some(HostKeyPlace::TeamFile { .. }) | None => Err(KnownHostsError::NotOffered),
        }
    }
}

/// The proven keys of a route, in the order they were proved.
pub(crate) type Proven = Arc<watch::Sender<Vec<ProvenHostKey>>>;

/// A task that ends with the route it serves.
pub(crate) struct Asking(JoinHandle<()>);

impl Drop for Asking {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The key a connection was accepted with, as its server presented it.
pub(crate) type Accepted = Arc<Mutex<Option<Arc<Presented>>>>;

/// A hop whose server may announce a hybrid key.
pub(crate) struct Announcing {
    pub(crate) hop: usize,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) known: Arc<KnownHosts>,
    /// The key the connection was authenticated with; set by the handler before the login.
    pub(crate) accepted: Accepted,
    /// The first hybrid key the server announces.
    pub(crate) announced: oneshot::Receiver<PublicKey>,
}

/// Waits for `hop`'s server to announce a hybrid key, asks for its proof if it is one the host
/// may gain, and puts it in `proven` once proved. One key, asked for once: a server gets no
/// second try. A task of its own, since awaiting the proof in the handler that hears the
/// announcement would wait for itself. It does not hold `session` while it waits, and it is
/// started only once the hop has logged in.
pub(crate) fn ask(session: Weak<Handle<HopHandler>>, from: Announcing, proven: Proven) -> Asking {
    Asking(tokio::spawn(async move {
        let Announcing {
            hop,
            host,
            port,
            known,
            accepted,
            announced,
        } = from;
        let Ok(key) = announced.await else {
            return;
        };
        let Some(accepted) = accepted.lock().expect("lock poisoned").clone() else {
            return;
        };
        let place =
            |known: &KnownHosts| hostkeys::place_to_gain(known, &host, port, &accepted, &key);
        if place(&known).is_none() {
            return;
        }
        let Some(session) = session.upgrade() else {
            return;
        };
        // Exactly this key: russh answers `Ok` to an empty list without asking the server, and
        // one bad signature fails a whole list. The signature it checks is over this
        // connection's session id, so one made for another connection does not verify.
        if session.hostkeys_prove(vec![key.clone()]).await.is_err() {
            return;
        }
        drop(session);
        // Read again: the proof took a round trip.
        let Some(place) = place(&known) else {
            return;
        };
        proven.send_modify(|proven| {
            proven.push(ProvenHostKey {
                hop,
                host: host.clone(),
                port,
                accepted: accepted.clone(),
                key: key.clone(),
                place,
                known: known.clone(),
            });
        });
    }))
}

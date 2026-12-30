//! The system's keychain: the Credential Manager on Windows, the login keychain on macOS and
//! the Secret Service on Linux.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::Secret;
use crate::keychain_names::KEYCHAIN_SERVICE;

/// Why the keychain could not be used. No message holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    /// There is none here. What else the person can do is the product's to say.
    #[error(
        "no system keychain is available here (on Linux, a Secret Service such as GNOME \
         Keyring, KWallet or KeePassXC must be running)"
    )]
    Unavailable,

    /// It answered with an error: locked, refused…
    #[error("the system keychain could not use the entry {entry}: {message}")]
    Failed { entry: String, message: String },

    /// It accepted a write and does not hold the value afterwards: nothing is reported as
    /// saved that was not.
    #[error(
        "the system keychain accepted the secret for {entry} but does not have it, so nothing \
         was saved: check the keychain (on Linux, that the Secret Service's default collection \
         exists and is unlocked) and try again"
    )]
    NotKept { entry: String },

    /// It said that an entry was deleted and has it afterwards: nothing is reported as forgotten
    /// that was not.
    #[error(
        "the system keychain said that it deleted {entry} but still has it: try again, and check \
         the keychain if it goes on"
    )]
    NotForgotten { entry: String },
}

/// A keychain: the system's ([`SystemKeychain`]), or a test's. Entries are named as
/// [`crate::keychain_names`] says.
pub trait Keychain: Send + Sync {
    /// Whether there is one at all. One that exists and fails (locked, refused) is available,
    /// and fails.
    fn available(&self) -> bool;
    /// `Ok(None)` when there is no such entry.
    fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError>;
    /// Writes an entry. Callers go through [`remember`], which reads it back.
    fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError>;
    /// [`Self::set`] of what [`read_or_move`] takes from an older entry: nobody saves it now, so it
    /// is not for [`Self::saved_at`].
    fn set_moved(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
        self.set(entry, secret)
    }
    /// Deletes an entry; one that does not exist is not an error. Callers go through [`forget`]
    /// or [`forget_all`], which look for it afterwards.
    fn delete(&self, entry: &str) -> Result<(), KeychainError>;
    /// [`Self::delete`], unless this program saved `entry` after `asked` ([`Self::saved_at`]):
    /// whether it was deleted. A keychain whose calls wait for each other looks when its turn
    /// comes, or what is saved while it waits would be deleted.
    fn delete_if_older(&self, entry: &str, asked: Instant) -> Result<bool, KeychainError> {
        if self.saved_at(entry).is_some_and(|at| at > asked) {
            return Ok(false);
        }
        self.delete(entry).map(|()| true)
    }
    /// How long after `entry` is written or deleted now a [`Self::get`] can still answer as if it
    /// had not been done, or as if it had when it was not: [`remember`] and [`forget`] look again
    /// then. No time at all, unless the system is known for it.
    fn settles_in(&self, _entry: &str) -> Duration {
        Duration::ZERO
    }

    /// When this program last saved `entry`, if it was a moment ago and the keychain keeps count:
    /// [`forget`] leaves alone what is saved once it was asked.
    fn saved_at(&self, _entry: &str) -> Option<Instant> {
        None
    }
}

/// Writes `secret` in `entry` and reads it back: a keychain that answers a write with success
/// and holds nothing, or something else, afterwards is [`KeychainError::NotKept`]. Every write
/// of a secret goes through here.
pub fn remember(
    keychain: &dyn Keychain,
    entry: &str,
    secret: &Secret,
) -> Result<(), KeychainError> {
    write(keychain, entry, secret, || keychain.set(entry, secret))
}

fn write(
    keychain: &dyn Keychain,
    entry: &str,
    secret: &Secret,
    set: impl FnOnce() -> Result<(), KeychainError>,
) -> Result<(), KeychainError> {
    if !keychain.available() {
        return Err(KeychainError::Unavailable);
    }
    let settles_in = keychain.settles_in(entry);
    set()?;
    let kept = || matches!(keychain.get(entry), Ok(Some(kept)) if kept == *secret);
    if kept() {
        return Ok(());
    }
    if !settles_in.is_zero() {
        std::thread::sleep(settles_in);
        if kept() {
            return Ok(());
        }
    }
    Err(KeychainError::NotKept {
        entry: entry.to_owned(),
    })
}

/// How many times an entry that comes back is deleted.
const DELETIONS: usize = 3;

/// Forgets `entry` and the entries `older` it was named before, the same ones [`read_or_move`]
/// reads: one left behind would come back on the next read. All are tried even if one fails,
/// which is an error. With no keychain there is nothing to forget, which is not one.
///
/// It blocks while the keychain settles, if any was there: not with a lock held, and for several
/// entries [`forget_all`], which waits once.
pub fn forget(keychain: &dyn Keychain, entry: &str, older: &[String]) -> Result<(), KeychainError> {
    let names: Vec<String> = std::iter::once(entry.to_owned())
        .chain(older.iter().cloned())
        .collect();
    match forget_all(keychain, &names).into_iter().next() {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

/// Forgets every one of `entries`, whatever happens with the others, and gives those that may
/// still be there, each with why. Every deletion a person is told of goes through here or through
/// [`forget`].
///
/// They are looked for afterwards, once the keychain settles ([`Keychain::settles_in`]), which is
/// waited for once for all of them, as long as the slowest needs: one that is there again is
/// deleted again, and one that stays is [`KeychainError::NotForgotten`]. Nothing is waited for if
/// none was there.
///
/// What this program saves in one of them meanwhile stays ([`Keychain::saved_at`]). What another
/// program does is deleted: it cannot be told from what comes back, which may be an older value
/// than the one that was there.
pub fn forget_all(keychain: &dyn Keychain, entries: &[String]) -> Vec<(String, KeychainError)> {
    if !keychain.available() {
        return Vec::new();
    }
    let asked = Instant::now();
    let mut may_remain = Vec::new();
    let mut left: Vec<&String> = entries.iter().collect();
    for _ in 0..DELETIONS {
        let settles_in = left.iter().map(|entry| to_wait_for(keychain, entry)).max();
        left.retain(|entry| match keychain.delete_if_older(entry, asked) {
            Ok(deleted) => deleted,
            Err(error) => {
                may_remain.push(((*entry).clone(), error));
                false
            }
        });
        if left.is_empty() {
            break;
        }
        std::thread::sleep(settles_in.unwrap_or_default());
        left.retain(|entry| match keychain.get(entry) {
            Ok(None) => false,
            Ok(Some(_)) => keychain.saved_at(entry).is_none_or(|at| at <= asked),
            Err(error) => {
                may_remain.push(((*entry).clone(), not_checked(entry, error)));
                false
            }
        });
        if left.is_empty() {
            break;
        }
    }
    may_remain.extend(left.into_iter().map(|entry| {
        let entry = entry.clone();
        (entry.clone(), KeychainError::NotForgotten { entry })
    }));
    may_remain
}

/// How long to wait after `entry` is deleted now. No time if it is not there: Windows never said so
/// of one that was, in 54 million reads while other programs used the keychain without a pause. One
/// that this program just saved is waited for all the same.
fn to_wait_for(keychain: &dyn Keychain, entry: &str) -> Duration {
    let settles_in = keychain.settles_in(entry);
    // It is not read where it makes no difference: macOS may ask the person before it gives one.
    if settles_in.is_zero()
        || keychain.saved_at(entry).is_some()
        || !matches!(keychain.get(entry), Ok(None))
    {
        settles_in
    } else {
        Duration::ZERO
    }
}

/// It was deleted, as far as the keychain says, and `error` is why it is not known.
fn not_checked(entry: &str, error: KeychainError) -> KeychainError {
    let why = match error {
        KeychainError::Failed { message, .. } => message,
        KeychainError::Unavailable
        | KeychainError::NotKept { .. }
        | KeychainError::NotForgotten { .. } => error.to_string(),
    };
    KeychainError::Failed {
        entry: entry.to_owned(),
        message: format!("it says that it deleted it, but that could not be checked: {why}"),
    }
}

/// The secret of `entry`, and the one of `older` it is still under, if it is.
fn find<'a>(
    keychain: &dyn Keychain,
    entry: &str,
    older: &'a [String],
) -> Result<Option<(Secret, Option<&'a str>)>, KeychainError> {
    if let Some(secret) = keychain.get(entry)? {
        return Ok(Some((secret, None)));
    }
    for name in older {
        if let Some(secret) = keychain.get(name)? {
            return Ok(Some((secret, Some(name))));
        }
    }
    if older.is_empty() {
        return Ok(None);
    }
    // Another product, or another window of this one, may have moved it meanwhile.
    Ok(keychain.get(entry)?.map(|secret| (secret, None)))
}

/// What [`read_or_move`] would give, with nothing moved.
pub fn look(
    keychain: &dyn Keychain,
    entry: &str,
    older: &[String],
) -> Result<Option<Secret>, KeychainError> {
    Ok(find(keychain, entry, older)?.map(|(secret, _)| secret))
}

/// Reads `entry` or, when there is none, the first there is of the entries `older` it was named
/// before, in their order ([`crate::keychain_names::older_name`], and a product's own that
/// [`crate::keychain_names::only_this_folder`] accepts). That one is then moved to its name of
/// today. A move that fails leaves it where it was, read the same way the next time.
pub fn read_or_move(
    keychain: &dyn Keychain,
    entry: &str,
    older: &[String],
) -> Result<Option<Secret>, KeychainError> {
    let Some((secret, under)) = find(keychain, entry, older)? else {
        return Ok(None);
    };
    if let Some(under) = under {
        let moved = write(keychain, entry, &secret, || {
            keychain.set_moved(entry, &secret)
        });
        match moved {
            // One that is not deleted is not read again: today's name comes first.
            Ok(()) => {
                let _ = keychain.delete(under);
            }
            // What was kept in its place would be read before the good one the next time.
            Err(KeychainError::NotKept { .. }) => {
                let _ = forget(keychain, entry, &[]);
            }
            Err(
                KeychainError::Unavailable
                | KeychainError::Failed { .. }
                | KeychainError::NotForgotten { .. },
            ) => {}
        }
    }
    Ok(Some(secret))
}

/// The system's keychain, in [`KEYCHAIN_SERVICE`]. Its calls block: not on an async runtime's
/// thread. On Windows, one that does not answer makes the others of this program wait.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemKeychain;

/// How long Windows takes to give back an entry that it said it had deleted, or to give one that
/// it said it had written, while another program uses it. Measured on Windows Server 2022 and 2025
/// and on Windows 11, with one that did not stop: always in less than 50 ms, but for an entry
/// written lately ([`WRITE_SETTLES_IN`]).
#[cfg(windows)]
const SETTLES_IN: Duration = Duration::from_millis(300);

/// How long after an entry is written its deletion can be undone much later than that, and much
/// more often: between 4 and 5 s after the write at most, where it was measured, and the rest is
/// margin.
#[cfg(any(windows, test))]
const WRITE_SETTLES_IN: Duration = Duration::from_secs(8);

/// How long a write is noted for: more than a [`forget`] that waits as long as it can, every time.
const NOTED_FOR: Duration = Duration::from_secs(30);

/// The entries this program wrote lately. Windows knows when each was written, but the library
/// does not say.
#[derive(Default)]
struct Written(BTreeMap<String, Write>);

struct Write {
    /// The last one, even if it failed: it is not known what was written.
    at: Instant,
    /// The last one that was done and saved something, not one that moved it.
    saved: Option<Instant>,
}

impl Written {
    fn note(&mut self, entry: &str, now: Instant, saved: bool) {
        self.0
            .retain(|_, write| now.saturating_duration_since(write.at) < NOTED_FOR);
        let saved = if saved {
            Some(now)
        } else {
            self.saved_at(entry)
        };
        self.0.insert(entry.to_owned(), Write { at: now, saved });
    }

    fn saved_at(&self, entry: &str) -> Option<Instant> {
        self.0.get(entry)?.saved
    }

    #[cfg(windows)]
    fn settles_in(&self, entry: &str, now: Instant) -> Duration {
        let left = self
            .0
            .get(entry)
            .map(|write| WRITE_SETTLES_IN.saturating_sub(now.saturating_duration_since(write.at)));
        left.unwrap_or_default().max(SETTLES_IN)
    }
}

fn written() -> MutexGuard<'static, Written> {
    static WRITTEN: Mutex<Written> = Mutex::new(Written(BTreeMap::new()));
    WRITTEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One call to Windows' keychain at a time. With two at once, of any two entries and even if one
/// of them only reads, now and then a deletion that is answered as done leaves the entry in place:
/// it is there again a moment later, for good. Another program's calls do not take this turn, which
/// is why [`forget`] looks again.
#[cfg(windows)]
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Picks the platform's store. Only a success is kept: a Secret Service started after the app
/// (or unlocked later) is found on the next use, without restarting.
fn ensure_store() -> Result<(), String> {
    static STORE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if STORE.get().is_some() {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    let store = windows_native_keyring_store::Store::new();
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new();
    #[cfg(all(unix, not(target_os = "macos")))]
    let store = dbus_secret_service_keyring_store::Store::new();
    let store = store.map_err(|error| error.to_string())?;
    // Two threads may both get here first: they set the same kind of store, harmlessly.
    keyring_core::set_default_store(store);
    let _ = STORE.set(());
    Ok(())
}

fn system_entry(entry: &str) -> Result<keyring_core::Entry, KeychainError> {
    ensure_store().map_err(|_| KeychainError::Unavailable)?;
    keyring_core::Entry::new(KEYCHAIN_SERVICE, entry).map_err(|error| failed(entry, &error))
}

/// A keychain's error names what failed; `keyring_core` never puts the value in one.
fn failed(entry: &str, error: &keyring_core::Error) -> KeychainError {
    KeychainError::Failed {
        entry: entry.to_owned(),
        message: error.to_string(),
    }
}

fn write_in_the_system(entry: &str, secret: &Secret, saves: bool) -> Result<(), KeychainError> {
    let system = system_entry(entry)?;
    #[cfg(windows)]
    let _turn = turn();
    let set = system.set_password(secret.expose());
    // Within the turn: who sees what was saved sees when, too.
    written().note(entry, Instant::now(), saves && set.is_ok());
    set.map_err(|error| failed(entry, &error))
}

/// Whether it was deleted: not if it was saved after `asked`, up to when the turn comes.
fn delete_in_the_system(entry: &str, asked: Option<Instant>) -> Result<bool, KeychainError> {
    let system = system_entry(entry)?;
    #[cfg(windows)]
    let _turn = turn();
    let saved_at = written().saved_at(entry);
    if asked.is_some_and(|asked| saved_at.is_some_and(|at| at > asked)) {
        return Ok(false);
    }
    match system.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(true),
        Err(error) => Err(failed(entry, &error)),
    }
}

impl Keychain for SystemKeychain {
    fn available(&self) -> bool {
        ensure_store().is_ok()
    }

    fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
        let system = system_entry(entry)?;
        #[cfg(windows)]
        let _turn = turn();
        match system.get_password() {
            Ok(value) => Ok(Some(Secret::new(value))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(failed(entry, &error)),
        }
    }

    fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
        write_in_the_system(entry, secret, true)
    }

    fn set_moved(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
        write_in_the_system(entry, secret, false)
    }

    fn delete(&self, entry: &str) -> Result<(), KeychainError> {
        delete_in_the_system(entry, None).map(|_| ())
    }

    fn delete_if_older(&self, entry: &str, asked: Instant) -> Result<bool, KeychainError> {
        delete_in_the_system(entry, Some(asked))
    }

    #[cfg(windows)]
    fn settles_in(&self, entry: &str) -> Duration {
        written().settles_in(entry, Instant::now())
    }

    fn saved_at(&self, entry: &str) -> Option<Instant> {
        written().saved_at(entry)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::*;

    /// A keychain in memory. `keeps: false` accepts writes and drops them.
    pub(crate) struct Memory {
        pub entries: Mutex<BTreeMap<String, String>>,
        pub available: bool,
        pub keeps: bool,
        /// What it keeps in place of what it is given.
        pub alters: Option<&'static str>,
        /// An entry it refuses to delete.
        pub stuck: Option<&'static str>,
        /// An entry it says that it deletes, and does not.
        pub stays: Option<&'static str>,
    }

    fn older(names: &[&str]) -> Vec<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    impl Memory {
        pub(crate) fn with(entries: &[(&str, &str)]) -> Self {
            Self {
                entries: Mutex::new(
                    entries
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                available: true,
                keeps: true,
                alters: None,
                stuck: None,
                stays: None,
            }
        }

        fn names(&self) -> Vec<String> {
            self.entries.lock().unwrap().keys().cloned().collect()
        }
    }

    impl Keychain for Memory {
        fn available(&self) -> bool {
            self.available
        }
        fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
            Ok(self.entries.lock().unwrap().get(entry).map(Secret::new))
        }
        fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
            if self.keeps {
                self.entries.lock().unwrap().insert(
                    entry.to_owned(),
                    self.alters.unwrap_or(secret.expose()).to_owned(),
                );
            }
            Ok(())
        }
        fn delete(&self, entry: &str) -> Result<(), KeychainError> {
            if self.stuck == Some(entry) {
                return Err(KeychainError::Failed {
                    entry: entry.to_owned(),
                    message: "locked".into(),
                });
            }
            if self.stays != Some(entry) {
                self.entries.lock().unwrap().remove(entry);
            }
            Ok(())
        }
    }

    /// Windows' keychain while another program uses it: what it was just asked is not seen at
    /// once, and an entry that was deleted, and not seen, is there again a moment later.
    struct Busy {
        keychain: Memory,
        /// How many deletions of `back` are undone.
        undone: AtomicU32,
        back: &'static str,
        /// An entry that was written a moment ago: it takes longer to settle.
        lately: &'static str,
        /// How many times it was asked to delete after it was asked what it has.
        rounds: AtomicU32,
        looked: AtomicBool,
        /// What appears when it is looked for from then on.
        later: Mutex<Vec<(Instant, String, String)>>,
        /// When each entry was saved here.
        saved: Mutex<BTreeMap<String, Instant>>,
    }

    impl Busy {
        const SETTLES_IN: Duration = Duration::from_millis(30);

        fn with(entries: &[(&str, &str)], back: &'static str, undone: u32) -> Self {
            Self {
                keychain: Memory::with(entries),
                undone: AtomicU32::new(undone),
                back,
                lately: "",
                rounds: AtomicU32::new(0),
                looked: AtomicBool::new(true),
                later: Mutex::default(),
                saved: Mutex::default(),
            }
        }

        fn appears(&self, entry: &str, value: &str) {
            let at = Instant::now() + self.settles_in(entry) / 3;
            let later = (at, entry.to_owned(), value.to_owned());
            self.later.lock().unwrap().push(later);
        }

        /// The entries there are once nothing else is going on.
        fn names(&self) -> Vec<String> {
            std::thread::sleep(self.settles_in(self.lately));
            self.settle();
            self.keychain.names()
        }

        fn settle(&self) {
            self.later.lock().unwrap().retain(|(at, entry, value)| {
                let waits = Instant::now() < *at;
                if !waits {
                    let mut entries = self.keychain.entries.lock().unwrap();
                    entries.insert(entry.clone(), value.clone());
                }
                waits
            });
        }
    }

    impl Keychain for Busy {
        fn available(&self) -> bool {
            true
        }
        fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
            self.settle();
            self.looked.store(true, Ordering::Relaxed);
            self.keychain.get(entry)
        }
        fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
            self.appears(entry, secret.expose());
            let mut saved = self.saved.lock().unwrap();
            saved.insert(entry.to_owned(), Instant::now());
            Ok(())
        }
        fn delete(&self, entry: &str) -> Result<(), KeychainError> {
            self.settle();
            if self.looked.swap(false, Ordering::Relaxed) {
                self.rounds.fetch_add(1, Ordering::Relaxed);
            }
            let had = self.keychain.entries.lock().unwrap().remove(entry);
            let left = self.undone.load(Ordering::Relaxed);
            if let Some(value) = had.filter(|_| entry == self.back && left > 0) {
                self.undone.store(left - 1, Ordering::Relaxed);
                self.appears(entry, &value);
            }
            Ok(())
        }
        fn settles_in(&self, entry: &str) -> Duration {
            Self::SETTLES_IN * if entry == self.lately { 10 } else { 1 }
        }
        fn saved_at(&self, entry: &str) -> Option<Instant> {
            self.saved.lock().unwrap().get(entry).copied()
        }
    }

    /// A keychain that notes what it is asked, of which some fails or is done by others meanwhile.
    struct Noting {
        keychain: Memory,
        settles_in: Duration,
        asked: Mutex<Vec<String>>,
        /// Whether it can be read before something is deleted, and after.
        reads: (bool, bool),
        /// What is saved before a look, once it was deleted so many times, and whether this
        /// program did it.
        meanwhile: Mutex<Option<(usize, &'static str, bool)>>,
        saved: Mutex<Option<Instant>>,
    }

    impl Noting {
        fn with(entries: &[(&str, &str)], settles_in: Duration) -> Self {
            Self {
                keychain: Memory::with(entries),
                settles_in,
                asked: Mutex::default(),
                reads: (true, true),
                meanwhile: Mutex::default(),
                saved: Mutex::default(),
            }
        }

        fn note(&self, what: &str, entry: &str) {
            self.asked.lock().unwrap().push(format!("{what} {entry}"));
        }

        fn deletions(&self) -> usize {
            let asked = self.asked.lock().unwrap();
            let deletions = asked.iter().filter(|asked| asked.starts_with("delete"));
            deletions.count()
        }
    }

    impl Keychain for Noting {
        fn available(&self) -> bool {
            true
        }
        fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
            let deletions = self.deletions();
            self.note("get", entry);
            let saves = |saved: &mut (usize, _, _)| saved.0 == deletions;
            if let Some((_, value, ours)) = self.meanwhile.lock().unwrap().take_if(saves) {
                self.keychain.set(entry, &Secret::new(value))?;
                *self.saved.lock().unwrap() = ours.then(Instant::now);
            }
            let reads = if deletions > 0 {
                self.reads.1
            } else {
                self.reads.0
            };
            if reads {
                self.keychain.get(entry)
            } else {
                Err(KeychainError::Failed {
                    entry: entry.to_owned(),
                    message: "it is locked".into(),
                })
            }
        }
        fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
            self.note("set", entry);
            *self.saved.lock().unwrap() = Some(Instant::now());
            self.keychain.set(entry, secret)
        }
        fn set_moved(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
            self.note("move", entry);
            self.keychain.set(entry, secret)
        }
        fn delete(&self, entry: &str) -> Result<(), KeychainError> {
            self.note("delete", entry);
            self.keychain.delete(entry)
        }
        fn settles_in(&self, _entry: &str) -> Duration {
            self.settles_in
        }
        fn saved_at(&self, _entry: &str) -> Option<Instant> {
            *self.saved.lock().unwrap()
        }
    }

    #[test]
    fn an_entry_that_comes_back_is_deleted_again() {
        for back in ["new", "old"] {
            let keychain = Busy::with(&[("new", "a"), ("old", "b"), ("other", "c")], back, 1);
            assert_eq!(forget(&keychain, "new", &older(&["old"])), Ok(()), "{back}");
            assert_eq!(keychain.names(), ["other"], "{back}");
        }
    }

    /// The others settle long before it does.
    #[test]
    fn an_entry_written_a_moment_ago_is_waited_for() {
        for lately in ["a", "b", "c"] {
            let mut keychain = Busy::with(&[("a", "1"), ("b", "2"), ("c", "3")], lately, 1);
            keychain.lately = lately;
            // What was saved before it was asked to forget it is what it forgets.
            let saved = keychain.saved.get_mut().unwrap();
            saved.insert(lately.to_owned(), Instant::now());
            assert_eq!(forget_all(&keychain, &older(&["a", "b", "c"])), []);
            assert!(keychain.names().is_empty(), "{lately} is back");
        }
    }

    /// Most of what is forgotten was never saved: a server with no password that is deleted, or
    /// that moves with its folder.
    #[test]
    fn what_is_not_there_is_not_waited_for() {
        let keychain = Noting::with(&[("other", "c")], Duration::from_secs(20));
        let start = Instant::now();
        assert_eq!(forget(&keychain, "new", &older(&["old"])), Ok(()));
        assert!(start.elapsed() < Duration::from_secs(10), "it waited");
        // Asked all the same: it is told as forgotten.
        let asked = keychain.asked.lock().unwrap().join(", ");
        assert!(asked.contains("delete new") && asked.contains("delete old"));
        assert_eq!(keychain.keychain.names(), ["other"]);
    }

    /// One this program saved a moment ago, and one whose deletion another program was told of,
    /// when there is something to wait for.
    #[test]
    fn what_cannot_be_seen_yet_is_waited_for() {
        let keychain = Busy::with(&[], "", 0);
        keychain.set("new", &Secret::new("hunter2")).unwrap();
        assert_eq!(forget(&keychain, "new", &[]), Ok(()));
        assert!(keychain.names().is_empty(), "it was not waited for");

        let keychain = Busy::with(&[("new", "a")], "", 0);
        keychain.appears("old", "b");
        assert_eq!(forget(&keychain, "new", &older(&["old"])), Ok(()));
        assert!(keychain.names().is_empty(), "the older one is back");
    }

    /// Where nothing settles, a read before the deletion says nothing, and macOS may ask the
    /// person for it.
    #[test]
    fn it_is_read_first_only_where_it_has_to_settle() {
        for (settles_in, asked) in [
            (Duration::ZERO, "delete a, get a"),
            (Duration::from_millis(1), "get a, delete a, get a"),
        ] {
            let keychain = Noting::with(&[("a", "1")], settles_in);
            assert_eq!(forget(&keychain, "a", &[]), Ok(()));
            assert_eq!(keychain.asked.lock().unwrap().join(", "), asked);
        }
    }

    /// What this program saves while it waits is told as saved, so it stays, the same value too:
    /// a folder that is renamed and renamed back. Another program's cannot be told from what comes
    /// back, which may be an older value than the one that was deleted.
    #[test]
    fn what_is_saved_here_meanwhile_stays() {
        for value in ["hunter2", "another"] {
            for (ours, stays) in [(true, Some(value)), (false, None)] {
                for settles_in in [Duration::ZERO, Duration::from_millis(1)] {
                    let keychain = Noting::with(&[("a", "hunter2")], settles_in);
                    *keychain.meanwhile.lock().unwrap() = Some((1, value, ours));
                    assert_eq!(forget(&keychain, "a", &[]), Ok(()));
                    let there = keychain.keychain.get("a").unwrap();
                    assert_eq!(there, stays.map(Secret::new), "{value}, ours: {ours}");
                }
            }
        }
        // Just before it is deleted, and while it waits for the last time.
        for deletions in [0, DELETIONS] {
            let mut keychain = Noting::with(&[("a", "hunter2")], Duration::from_millis(1));
            keychain.keychain.stays = (deletions > 0).then_some("a");
            *keychain.meanwhile.lock().unwrap() = Some((deletions, "another", true));
            assert_eq!(forget(&keychain, "a", &[]), Ok(()), "{deletions}");
            assert_eq!(keychain.deletions(), deletions);
            assert_eq!(keychain.keychain.get("a"), Ok(Some(Secret::new("another"))));
        }
    }

    /// A read that moves an older entry while it is being forgotten saves nothing new: it is
    /// forgotten under its new name too.
    #[test]
    fn what_is_moved_meanwhile_is_forgotten() {
        let keychain = Noting::with(&[("old", "hunter2")], Duration::ZERO);
        let read = read_or_move(&keychain, "new", &older(&["old"])).unwrap();
        assert_eq!(read, Some(Secret::new("hunter2")));
        assert_eq!(keychain.keychain.names(), ["new"]);
        let asked = keychain.asked.lock().unwrap().join(", ");
        assert!(asked.contains("move new"), "{asked}");
        assert_eq!(keychain.saved_at("new"), None);
        remember(&keychain, "new", &Secret::new("hunter2")).unwrap();
        assert!(keychain.saved_at("new").is_some());
    }

    /// It is not known whether it is there: neither told as forgotten nor as one that stays.
    #[test]
    fn a_deletion_that_cannot_be_checked_is_told_as_it_is() {
        for settles_in in [Duration::ZERO, Duration::from_millis(1)] {
            let mut keychain = Noting::with(&[("a", "hunter2")], settles_in);
            keychain.reads = (true, false);
            let error = forget(&keychain, "a", &[]).unwrap_err().to_string();
            assert!(
                error.contains("could not be checked") && error.contains("it is locked"),
                "{error}"
            );
            assert!(!error.contains("hunter2"));
        }
        // One that could not be read before is deleted, and waited for.
        let mut keychain = Noting::with(&[("a", "hunter2")], Duration::from_millis(50));
        keychain.reads = (false, true);
        let start = Instant::now();
        assert_eq!(forget(&keychain, "a", &[]), Ok(()));
        assert!(start.elapsed() >= keychain.settles_in, "not waited for");
        assert!(keychain.keychain.names().is_empty());
    }

    /// Only the entry, only for a while, and always as long as any other.
    #[cfg(windows)]
    #[test]
    fn what_this_program_wrote_settles_later() {
        let (start, moment) = (Instant::now(), Duration::from_millis(1));
        let mut written = Written::default();
        assert_eq!(written.settles_in("a", start), SETTLES_IN);
        written.note("a", start, true);
        assert_eq!(written.settles_in("b", start), SETTLES_IN);
        assert_eq!(written.settles_in("a", start), WRITE_SETTLES_IN);
        assert_eq!(
            written.settles_in("a", start + moment),
            WRITE_SETTLES_IN - moment
        );
        // Written again, or perhaps: it counts from then.
        written.note("a", start + moment, false);
        assert_eq!(written.settles_in("a", start + moment), WRITE_SETTLES_IN);
        let settled = start + moment + WRITE_SETTLES_IN;
        assert_eq!(written.settles_in("a", settled), SETTLES_IN);
        assert_eq!(written.settles_in("a", settled - moment), SETTLES_IN);
    }

    #[test]
    fn what_this_program_saved_is_noted_for_a_while() {
        let (start, moment) = (Instant::now(), Duration::from_millis(1));
        let mut written = Written::default();
        written.note("a", start, false);
        assert_eq!(written.saved_at("a"), None, "it was not saved");
        written.note("a", start + moment, true);
        assert_eq!(written.saved_at("a"), Some(start + moment));
        assert_eq!(written.saved_at("b"), None);
        // One that fails later does not undo it.
        written.note("a", start + 2 * moment, false);
        assert_eq!(written.saved_at("a"), Some(start + moment));
        // As long as the longest `forget`, and not for ever.
        let longest = WRITE_SETTLES_IN * u32::try_from(DELETIONS).unwrap();
        written.note("b", start + longest, true);
        assert_eq!(written.saved_at("a"), Some(start + moment));
        written.note("b", start + 2 * moment + NOTED_FOR, true);
        assert_eq!(written.0.keys().collect::<Vec<_>>(), ["b"]);
    }

    /// The system's own notes what it writes, and what it says is what is waited for. With a
    /// secret so long that the library refuses it before it asks Windows, so nothing is written.
    #[cfg(windows)]
    #[test]
    fn a_write_that_is_refused_is_noted_too() {
        let entry = format!("~/spelaion-files-test-{}/refused", std::process::id());
        assert_eq!(SystemKeychain.settles_in(&entry), SETTLES_IN);
        let refused = SystemKeychain.set(&entry, &Secret::new("x".repeat(100_000)));
        assert!(
            matches!(refused, Err(KeychainError::Failed { .. })),
            "{refused:?}"
        );
        let settles_in = SystemKeychain.settles_in(&entry);
        assert!(settles_in > WRITE_SETTLES_IN / 2, "{settles_in:?}");
        assert_eq!(SystemKeychain.saved_at(&entry), None);
        let other = format!("{entry}-other");
        assert_eq!(SystemKeychain.settles_in(&other), SETTLES_IN);
    }

    /// While the deletion waits for its turn, another call saves. Nothing is asked of Windows.
    #[cfg(windows)]
    #[test]
    fn what_is_saved_before_its_turn_comes_is_not_deleted() {
        let entry = format!("~/spelaion-files-test-{}/its-turn", std::process::id());
        let asked = Instant::now();
        let turn = turn();
        let deletes = {
            let entry = entry.clone();
            std::thread::spawn(move || SystemKeychain.delete_if_older(&entry, asked))
        };
        std::thread::sleep(Duration::from_millis(200));
        written().note(&entry, Instant::now(), true);
        drop(turn);
        assert_eq!(deletes.join().unwrap(), Ok(false));
    }

    /// Or no secret could be read, saved or deleted until the app is started again.
    #[cfg(windows)]
    #[test]
    fn a_panic_does_not_leave_the_keychain_unusable() {
        let panicked = std::thread::spawn(|| {
            let _turn = turn();
            let _written = written();
            panic!("on purpose, in a test");
        })
        .join();
        assert!(panicked.is_err());
        drop(turn());
        written().note("after a panic", Instant::now(), true);
        assert!(SystemKeychain.saved_at("after a panic").is_some());
    }

    /// Never told as forgotten, whether it can be seen at once or only a moment later.
    #[test]
    fn an_entry_that_stays_is_told() {
        let told = |back: &str| {
            Err(KeychainError::NotForgotten {
                entry: back.to_owned(),
            })
        };
        for (back, other) in [("new", "old"), ("old", "new")] {
            let entries = [("new", "hunter2"), ("old", "hunter2")];
            let busy = Busy::with(&entries, back, u32::MAX);
            assert_eq!(forget(&busy, "new", &older(&["old"])), told(back));
            assert_eq!(busy.names(), [back], "{other} was forgotten");

            let mut lies = Memory::with(&entries);
            lies.stays = Some(back);
            assert_eq!(forget(&lies, "new", &older(&["old"])), told(back));
            assert_eq!(lies.names(), [back], "{other} was forgotten");
        }
        let error = told("new").unwrap_err();
        assert!(!format!("{error} {error:?}").contains("hunter2"));
    }

    /// Each that may remain is told, with why, and the others go all the same, however many.
    #[test]
    fn of_several_only_those_that_may_remain_are_told() {
        let mut keychain = Memory::with(&[("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")]);
        keychain.stuck = Some("a");
        keychain.stays = Some("c");
        let left = forget_all(&keychain, &older(&["a", "b", "c", "none"]));
        assert!(
            matches!(
                left.as_slice(),
                [(a, KeychainError::Failed { .. }), (c, KeychainError::NotForgotten { .. })]
                    if a == "a" && c == "c"
            ),
            "{left:?}"
        );
        assert_eq!(keychain.names(), ["a", "c", "d"]);
        assert_eq!(forget_all(&keychain, &[]), []);
        keychain.available = false;
        assert_eq!(forget_all(&keychain, &older(&["a"])), []);

        // One wait is enough for all: those that come back are deleted again together.
        let names: Vec<String> = (0..20).map(|at| at.to_string()).collect();
        let entries: Vec<_> = names.iter().map(|name| (name.as_str(), "a")).collect();
        let busy = Busy::with(&entries, "7", 1);
        assert_eq!(forget_all(&busy, &names), []);
        assert_eq!(busy.rounds.load(Ordering::Relaxed), 2);
        assert!(busy.names().is_empty());
    }

    #[test]
    fn a_secret_not_seen_at_once_was_kept() {
        let keychain = Busy::with(&[], "", 0);
        let secret = Secret::new("hunter2");
        assert_eq!(remember(&keychain, "a", &secret), Ok(()));
        assert_eq!(keychain.names(), ["a"]);
    }

    #[test]
    fn a_write_that_is_not_kept_is_told() {
        let secret = Secret::new("hunter2");
        let mut keychain = Memory::with(&[]);
        assert_eq!(remember(&keychain, "a", &secret), Ok(()));
        keychain.keeps = false;
        let error = remember(&keychain, "b", &secret).unwrap_err();
        assert_eq!(error, KeychainError::NotKept { entry: "b".into() });
        assert!(!format!("{error} {error:?}").contains("hunter2"));
        // An older value there is not taken for the new one.
        let error = remember(&keychain, "a", &Secret::new("other")).unwrap_err();
        assert_eq!(error, KeychainError::NotKept { entry: "a".into() });
        keychain.available = false;
        assert_eq!(
            remember(&keychain, "a", &secret),
            Err(KeychainError::Unavailable)
        );
        assert_eq!(forget(&keychain, "a", &[]), Ok(()));
    }

    #[test]
    fn an_older_entry_is_moved_to_its_name() {
        let keychain = Memory::with(&[("old", "hunter2")]);
        let read = read_or_move(&keychain, "new", &older(&["old"])).unwrap();
        assert_eq!(read, Some(Secret::new("hunter2")));
        assert_eq!(keychain.names(), ["new"]);

        // One of today's name wins, and the older is left alone.
        let keychain = Memory::with(&[("new", "a"), ("old", "b")]);
        let read = read_or_move(&keychain, "new", &older(&["old"])).unwrap();
        assert_eq!(read, Some(Secret::new("a")));
        assert_eq!(keychain.names(), ["new", "old"]);

        // A move that is not kept loses nothing.
        let mut keychain = Memory::with(&[("old", "hunter2")]);
        keychain.keeps = false;
        assert!(
            read_or_move(&keychain, "new", &older(&["old"]))
                .unwrap()
                .is_some()
        );
        assert_eq!(keychain.names(), ["old"]);
        assert_eq!(read_or_move(&keychain, "new", &[]), Ok(None));
    }

    /// What was kept instead would be read before the good one the next time.
    #[test]
    fn a_wrong_value_a_move_left_is_not_read_the_next_time() {
        let mut keychain = Memory::with(&[("old", "hunter2")]);
        keychain.alters = Some("hunt");
        for _ in 0..2 {
            assert_eq!(
                read_or_move(&keychain, "new", &older(&["old"])),
                Ok(Some(Secret::new("hunter2")))
            );
            assert_eq!(keychain.names(), ["old"]);
        }
    }

    #[test]
    fn several_older_entries_are_looked_for_in_their_order() {
        let names = older(&["first", "second"]);
        let keychain = Memory::with(&[("first", "a"), ("second", "b")]);
        assert_eq!(look(&keychain, "new", &names), Ok(Some(Secret::new("a"))));
        assert_eq!(keychain.names(), ["first", "second"], "nothing is moved");
        assert_eq!(
            read_or_move(&keychain, "new", &names),
            Ok(Some(Secret::new("a")))
        );
        // The other one stays, unread, until the secret is forgotten.
        assert_eq!(keychain.names(), ["new", "second"]);
        assert_eq!(
            read_or_move(&keychain, "new", &names),
            Ok(Some(Secret::new("a")))
        );
        assert_eq!(forget(&keychain, "new", &names), Ok(()));
        assert!(keychain.names().is_empty());

        let keychain = Memory::with(&[("second", "b")]);
        assert_eq!(
            read_or_move(&keychain, "new", &names),
            Ok(Some(Secret::new("b")))
        );
        assert_eq!(keychain.names(), ["new"]);
        assert_eq!(look(&keychain, "none", &names), Ok(None));
    }

    /// Another window moves the entry between this one's two looks.
    #[test]
    fn an_entry_moved_meanwhile_is_found_under_its_name() {
        struct Moves(Memory);
        impl Keychain for Moves {
            fn available(&self) -> bool {
                true
            }
            fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
                if entry == "old" {
                    let mut entries = self.0.entries.lock().unwrap();
                    let moved = entries.remove("old").unwrap();
                    entries.insert("new".into(), moved);
                }
                self.0.get(entry)
            }
            fn set(&self, _: &str, _: &Secret) -> Result<(), KeychainError> {
                panic!("nothing to move")
            }
            fn delete(&self, _: &str) -> Result<(), KeychainError> {
                panic!("nothing to delete")
            }
        }
        let keychain = Moves(Memory::with(&[("old", "hunter2")]));
        assert_eq!(
            read_or_move(&keychain, "new", &older(&["old"])),
            Ok(Some(Secret::new("hunter2")))
        );
    }

    /// Forgotten is forgotten: no later read brings it back from its older name.
    #[test]
    fn a_forgotten_secret_does_not_come_back_from_its_older_name() {
        // Never moved, and saved anew while the older one was still there.
        for entries in [
            &[("old", "hunter2")][..],
            &[("new", "a"), ("old", "hunter2")],
        ] {
            let keychain = Memory::with(entries);
            assert_eq!(forget(&keychain, "new", &older(&["old"])), Ok(()));
            assert_eq!(read_or_move(&keychain, "new", &older(&["old"])), Ok(None));
            assert!(keychain.names().is_empty());
        }
        // One that cannot be deleted is told, and the other goes all the same.
        for (stuck, other) in [("old", "new"), ("new", "old")] {
            let mut keychain = Memory::with(&[("new", "a"), ("old", "b")]);
            keychain.stuck = Some(stuck);
            assert!(matches!(
                forget(&keychain, "new", &older(&["old"])),
                Err(KeychainError::Failed { entry, .. }) if entry == stuck
            ));
            assert_eq!(keychain.names(), [stuck], "{other} was forgotten");
        }
    }

    #[test]
    fn bytes_that_are_not_text_are_never_told() {
        let error = failed(
            "a",
            &keyring_core::Error::BadEncoding(b"hunter2\xff".into()),
        );
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("104"),
            "{shown}"
        );
    }

    /// The real one, on Windows, used from several threads: without its turn, some of these
    /// entries are there again a moment after they are deleted. Only on GitHub's machines: a
    /// failure would leave entries in a person's keychain.
    #[cfg(windows)]
    #[test]
    fn the_systems_keychain_deletes_from_several_threads() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            eprintln!("SKIPPED: many entries of the system's keychain, as this is not GitHub's CI");
            return;
        }
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                std::thread::spawn(move || {
                    let run = std::process::id();
                    let names: Vec<_> = (0..100)
                        .map(|at| format!("~/spelaion-files-test-{run}-{thread}-{at}/password"))
                        .collect();
                    for name in &names {
                        SystemKeychain.set(name, &Secret::new("fake")).unwrap();
                        assert!(SystemKeychain.get(name).unwrap().is_some(), "{name}");
                        SystemKeychain.delete(name).unwrap();
                    }
                    names
                })
            })
            .collect();
        let names: Vec<_> = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect();
        std::thread::sleep(Duration::from_secs(1));
        let back: Vec<_> = names
            .iter()
            .filter(|name| SystemKeychain.get(name) != Ok(None))
            .collect();
        assert!(back.is_empty(), "{back:?}");
    }

    /// The real one, on Windows, whose store needs no session: an entry of this test's own,
    /// deleted at the end.
    #[cfg(windows)]
    #[test]
    fn the_systems_keychain_keeps_and_forgets() {
        let entry = format!("~/spelaion-files-test-{}/password", std::process::id());
        let secret = Secret::new("fake-påss");
        assert!(SystemKeychain.available());
        assert_eq!(SystemKeychain.get(&entry), Ok(None));
        remember(&SystemKeychain, &entry, &secret).unwrap();
        let kept = SystemKeychain.get(&entry);
        let saved = SystemKeychain.saved_at(&entry);
        forget(&SystemKeychain, &entry, &[]).unwrap();
        assert_eq!(kept, Ok(Some(secret.clone())));
        assert!(saved.is_some());
        assert_eq!(SystemKeychain.get(&entry), Ok(None));
        let moved = format!("{entry}-moved");
        SystemKeychain.set_moved(&moved, &secret).unwrap();
        let kept = SystemKeychain.get(&moved);
        SystemKeychain.delete(&moved).unwrap();
        assert_eq!(kept, Ok(Some(secret)));
        assert_eq!(SystemKeychain.saved_at(&moved), None);
        assert_eq!(forget(&SystemKeychain, &entry, &[]), Ok(()));
    }
}

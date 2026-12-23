//! The system's keychain: the Credential Manager on Windows, the login keychain on macOS and
//! the Secret Service on Linux.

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
    /// Deletes an entry; one that does not exist is not an error.
    fn delete(&self, entry: &str) -> Result<(), KeychainError>;
}

/// Writes `secret` in `entry` and reads it back: a keychain that answers a write with success
/// and holds nothing, or something else, afterwards is [`KeychainError::NotKept`]. Every write
/// of a secret goes through here.
pub fn remember(
    keychain: &dyn Keychain,
    entry: &str,
    secret: &Secret,
) -> Result<(), KeychainError> {
    if !keychain.available() {
        return Err(KeychainError::Unavailable);
    }
    keychain.set(entry, secret)?;
    match keychain.get(entry) {
        Ok(Some(kept)) if kept == *secret => Ok(()),
        Ok(Some(_) | None) | Err(_) => Err(KeychainError::NotKept {
            entry: entry.to_owned(),
        }),
    }
}

/// Forgets `entry` and the entries `older` it was named before, the same ones [`read_or_move`]
/// reads: one left behind would come back on the next read. All are tried even if one fails,
/// which is an error. With no keychain there is nothing to forget, which is not one.
pub fn forget(keychain: &dyn Keychain, entry: &str, older: &[String]) -> Result<(), KeychainError> {
    if !keychain.available() {
        return Ok(());
    }
    older
        .iter()
        .map(|older| keychain.delete(older))
        .fold(keychain.delete(entry), Result::and)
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
        match remember(keychain, entry, &secret) {
            // One that is not deleted is not read again: today's name comes first.
            Ok(()) => {
                let _ = keychain.delete(under);
            }
            // What was kept in its place would be read before the good one the next time.
            Err(KeychainError::NotKept { .. }) => {
                let _ = keychain.delete(entry);
            }
            Err(KeychainError::Unavailable | KeychainError::Failed { .. }) => {}
        }
    }
    Ok(Some(secret))
}

/// The system's keychain, in [`KEYCHAIN_SERVICE`]. Its calls block: not on an async runtime's
/// thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemKeychain;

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

impl Keychain for SystemKeychain {
    fn available(&self) -> bool {
        ensure_store().is_ok()
    }

    fn get(&self, entry: &str) -> Result<Option<Secret>, KeychainError> {
        match system_entry(entry)?.get_password() {
            Ok(value) => Ok(Some(Secret::new(value))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(failed(entry, &error)),
        }
    }

    fn set(&self, entry: &str, secret: &Secret) -> Result<(), KeychainError> {
        system_entry(entry)?
            .set_password(secret.expose())
            .map_err(|error| failed(entry, &error))
    }

    fn delete(&self, entry: &str) -> Result<(), KeychainError> {
        match system_entry(entry)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(failed(entry, &error)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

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
            self.entries.lock().unwrap().remove(entry);
            Ok(())
        }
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
        forget(&SystemKeychain, &entry, &[]).unwrap();
        assert_eq!(kept, Ok(Some(secret)));
        assert_eq!(SystemKeychain.get(&entry), Ok(None));
        assert_eq!(forget(&SystemKeychain, &entry, &[]), Ok(()));
    }
}

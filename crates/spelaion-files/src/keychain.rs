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

/// Forgets `entry` and the entry `older` it was named before, the same two [`read_or_move`]
/// reads: one left behind would come back on the next read. Both are tried even if one fails,
/// which is an error. With no keychain there is nothing to forget, which is not one.
pub fn forget(
    keychain: &dyn Keychain,
    entry: &str,
    older: Option<&str>,
) -> Result<(), KeychainError> {
    if !keychain.available() {
        return Ok(());
    }
    let before = older.map_or(Ok(()), |older| keychain.delete(older));
    keychain.delete(entry).and(before)
}

/// Reads `entry` or, when there is none, the entry `older` it was named before
/// ([`crate::keychain_names::older_name`]), which is then moved to its name of today. A move
/// that fails leaves it where it was, read the same way the next time.
pub fn read_or_move(
    keychain: &dyn Keychain,
    entry: &str,
    older: Option<&str>,
) -> Result<Option<Secret>, KeychainError> {
    if let Some(secret) = keychain.get(entry)? {
        return Ok(Some(secret));
    }
    let Some(older) = older else {
        return Ok(None);
    };
    let Some(secret) = keychain.get(older)? else {
        return Ok(None);
    };
    if remember(keychain, entry, &secret).is_ok() {
        let _ = keychain.delete(older);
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
        /// An entry it refuses to delete.
        pub stuck: Option<&'static str>,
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
                self.entries
                    .lock()
                    .unwrap()
                    .insert(entry.to_owned(), secret.expose().to_owned());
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
        assert_eq!(forget(&keychain, "a", None), Ok(()));
    }

    #[test]
    fn an_older_entry_is_moved_to_its_name() {
        let keychain = Memory::with(&[("old", "hunter2")]);
        let read = read_or_move(&keychain, "new", Some("old")).unwrap();
        assert_eq!(read, Some(Secret::new("hunter2")));
        assert_eq!(keychain.names(), ["new"]);

        // One of today's name wins, and the older is left alone.
        let keychain = Memory::with(&[("new", "a"), ("old", "b")]);
        let read = read_or_move(&keychain, "new", Some("old")).unwrap();
        assert_eq!(read, Some(Secret::new("a")));
        assert_eq!(keychain.names(), ["new", "old"]);

        // A move that is not kept loses nothing.
        let mut keychain = Memory::with(&[("old", "hunter2")]);
        keychain.keeps = false;
        assert!(
            read_or_move(&keychain, "new", Some("old"))
                .unwrap()
                .is_some()
        );
        assert_eq!(keychain.names(), ["old"]);
        assert_eq!(read_or_move(&keychain, "new", None), Ok(None));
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
            assert_eq!(forget(&keychain, "new", Some("old")), Ok(()));
            assert_eq!(read_or_move(&keychain, "new", Some("old")), Ok(None));
            assert!(keychain.names().is_empty());
        }
        // One that cannot be deleted is told, and the other goes all the same.
        for (stuck, other) in [("old", "new"), ("new", "old")] {
            let mut keychain = Memory::with(&[("new", "a"), ("old", "b")]);
            keychain.stuck = Some(stuck);
            assert!(matches!(
                forget(&keychain, "new", Some("old")),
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
        forget(&SystemKeychain, &entry, None).unwrap();
        assert_eq!(kept, Ok(Some(secret)));
        assert_eq!(SystemKeychain.get(&entry), Ok(None));
        assert_eq!(forget(&SystemKeychain, &entry, None), Ok(()));
    }
}

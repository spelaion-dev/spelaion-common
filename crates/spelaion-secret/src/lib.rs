//! [`Secret`]: the one type of a password or a passphrase in every Spelaion crate, which
//! `spelaion-transport` and `spelaion-files` give as their own. A crate of its own, so that neither
//! of the two depends on the other and what one reads is given to the other as it is, with no
//! copy of the text in between.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A secret (password, passphrase…). Never printed: `Debug` and `Display` show `***`.
/// Using it requires asking explicitly with [`Secret::expose`].
///
/// It is not serializable, on purpose: a secret never crosses to a file, a log or the page.
/// Its memory is overwritten with zeros when it is dropped, each clone's too, so what a memory
/// dump or a swap file can hold is narrowed to the secrets in use.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Secret {}

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wiped when dropped: `Drop` overwrites the text (`String::zeroize` writes zeros over its
    /// whole capacity), and `ZeroizeOnDrop` says so to the type system.
    #[test]
    fn is_wiped_when_dropped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>() {}
        wiped_on_drop::<Secret>();
        let mut secret = Secret::new("hunter2");
        secret.0.zeroize();
        assert_eq!(secret.expose(), "");
    }

    #[test]
    fn never_prints_the_value() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s:?} {s}"), "*** ***");
        assert_eq!(s.expose(), "hunter2");
    }

    /// Picks the inherent method when `T` is serializable, and the trait's otherwise.
    struct Probe<T>(std::marker::PhantomData<T>);

    trait Otherwise {
        fn serializable(&self) -> bool {
            false
        }
    }

    impl<T> Otherwise for Probe<T> {}

    impl<T: serde::Serialize> Probe<T> {
        fn serializable(&self) -> bool {
            true
        }
    }

    /// Nothing can write a secret to a file, a log or the page through serde: this crate does
    /// not depend on serde, and only it could implement `Serialize` for `Secret`.
    #[test]
    fn cannot_be_serialized() {
        // The probe tells a serializable type apart.
        assert!(Probe::<String>(std::marker::PhantomData).serializable());
        assert!(!Probe::<Secret>(std::marker::PhantomData).serializable());
        assert!(!Probe::<Option<Secret>>(std::marker::PhantomData).serializable());
    }
}

//! The names of the entries in the system keychain, shared by every product under one service.
//!
//! - The person's own: `~/<own>`.
//! - A team folder's: `repo:<canonical root>//<own>`. The root is where the folder is, which no
//!   file in it chooses, so two folders never share a secret. A canonical path never holds
//!   `//`, so a repository nested in another's folder shares no name with it either.
//! - A key file's passphrase: `key:<canonical path>`.
//!
//! These are SpelaionDB's ADR-111 and ADR-113. `<own>` is the item's: a hop's and a proxy's are
//! here, since the profile is shared; each product names its own items.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// The service every entry is under: one secret typed once serves every product.
pub const KEYCHAIN_SERVICE: &str = "Spelaion";

/// How the names given by a product start. A name written in a file never starts so.
const RESERVED: [&str; 5] = ["~/", "repo:", "key:", "ssh~/", "ssh-repo:"];

/// The directories that make a folder a repository's: today's, and the one before the rename.
const WORKSPACE_DIRS: [&str; 2] = [".spelaion", ".spelunk"];

/// The reserved start `name` has, if it has one.
pub fn reserved_start(name: &str) -> Option<&'static str> {
    RESERVED
        .iter()
        .copied()
        .find(|start| name.starts_with(start))
}

/// The canonical path of a team folder's root (the directory that holds `.spelaion/`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FolderRoot(String);

impl FolderRoot {
    /// The root at `path`, resolved now. A path that is not text is refused: its name would be
    /// written with replacement characters, which another folder's could match.
    pub fn of(path: &Path) -> io::Result<Self> {
        canonical_text(path).map(Self)
    }

    /// The root at `path`, which [`FolderRoot::of`] gave once and a product kept: nothing is
    /// looked for on the disk, so the entries of a folder that is gone, or on a disk that is not
    /// there, can still be named. A path that is not written as `of` writes it is refused, since
    /// its names would be other names: a relative one, one with `.`, `..`, `//` or a separator at
    /// its end, and on Windows one without `\\?\`.
    pub fn known(path: &Path) -> io::Result<Self> {
        let refused = |why| io::Error::new(io::ErrorKind::InvalidInput, why);
        let text = path
            .to_str()
            .ok_or_else(|| refused("the path is not valid text"))?;
        // `components` leaves out what a canonical path does not have, but for `..` and, after
        // `\\?\`, `.` and `/`.
        let rebuilt: PathBuf = path.components().collect();
        let dots = path
            .components()
            .any(|part| part.as_os_str() == "." || part.as_os_str() == "..");
        if !path.is_absolute()
            || dots
            || rebuilt.as_os_str() != path.as_os_str()
            || (cfg!(windows) && (!text.starts_with(r"\\?\") || text.contains('/')))
        {
            return Err(refused(
                "the path is not a full one, as the system writes it",
            ));
        }
        Ok(Self(text.to_owned()))
    }

    /// A root as it is, for tests of folders that are not there.
    #[cfg(test)]
    pub(crate) fn from_canonical(root: &str) -> Self {
        Self(root.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl fmt::Display for FolderRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn canonical_text(path: &Path) -> io::Result<String> {
    std::fs::canonicalize(path)?
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the path is not valid text"))
}

/// Whose entries: how their names start.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeychainScope {
    Person,
    Folder(FolderRoot),
}

impl KeychainScope {
    /// The entry named `own` in this scope. `own` is what a product calls it
    /// (`prod/orders/password`), or the name a team's file gives.
    pub fn entry(&self, own: &str) -> String {
        match self {
            Self::Person => format!("~/{own}"),
            Self::Folder(root) => format!("repo:{root}//{own}"),
        }
    }

    /// The password of hop `hop` (0-based; the name counts from 1) of the network profile
    /// `profile`.
    pub fn hop_password(&self, profile: &str, hop: usize) -> String {
        self.entry(&format!("tunnel/{profile}/{}/password", hop + 1))
    }

    /// The password of the proxy of the network profile `profile`.
    pub fn proxy_password(&self, profile: &str) -> String {
        self.entry(&format!("tunnel/{profile}/proxy/password"))
    }
}

/// The passphrase of the SSH key file at `key`: one for every profile and product that uses the
/// file. The name comes from where the key is, never from text a file writes.
pub fn key_passphrase(key: &Path) -> io::Result<String> {
    canonical_text(key).map(|path| format!("key:{path}"))
}

/// The name `entry`, one of the folder `root`'s, had while a root was followed by one `/`
/// (`repo:<root>/…`), if only this folder can have written it; `None` otherwise.
///
/// That name was ambiguous: `/work/a`'s `sub/orders/password` was also `/work/a/sub`'s
/// `orders/password`. It is given only when no folder it could be split at is a repository now
/// or was ever one the person trusted (`was_trusted`: ask every product's file of trust that
/// can be read, and answer yes when one cannot), and when it holds no `//`, so it is never
/// another folder's name of today.
pub fn older_name(
    root: &FolderRoot,
    entry: &str,
    was_trusted: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    let own = entry.strip_prefix(&KeychainScope::Folder(root.clone()).entry(""))?;
    only_this_folder(root.as_str(), own, was_trusted).then(|| format!("repo:{root}/{own}"))
}

/// Whether `<folder>/<own>`, the part of an old name after its kind (`repo:` or a product's own),
/// can only have been written by `folder`: [`older_name`]'s rule, for the other names a product
/// gave its entries. `folder` is the text the name has, which may not be the root's
/// ([`FolderRoot::as_str`]): a product may have written a Windows path without its `\\?\`.
///
/// It is looked for on the disk each time: the answer is good only for the moment.
pub fn only_this_folder(folder: &str, own: &str, was_trusted: &dyn Fn(&Path) -> bool) -> bool {
    let body = format!("{folder}/{own}");
    !body.contains("//")
        && body
            .match_indices('/')
            .map(|(at, _)| &body[..at])
            .filter(|other| could_be_a_root(other) && *other != folder)
            .all(|other| {
                // It may stand for a path that is not text, and that cannot be looked for.
                !other.contains(char::REPLACEMENT_CHARACTER)
                    && !may_be_a_repository(Path::new(other))
                    && !was_trusted(Path::new(other))
            })
}

/// Whether a text could be a canonical root: a Windows path never holds `/`.
fn could_be_a_root(folder: &str) -> bool {
    !folder.is_empty() && !(cfg!(windows) && folder.contains('/'))
}

/// Whether `folder` is a repository, or might be: one that cannot be looked at counts.
fn may_be_a_repository(folder: &Path) -> bool {
    WORKSPACE_DIRS
        .iter()
        .any(|dir| match std::fs::symlink_metadata(folder.join(dir)) {
            Ok(_) => true,
            Err(error) => !matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(root: &str) -> KeychainScope {
        KeychainScope::Folder(FolderRoot::from_canonical(root))
    }

    #[test]
    fn the_shared_profiles_entries_have_one_name_in_every_product() {
        assert_eq!(
            KeychainScope::Person.hop_password("bastion-eu", 1),
            "~/tunnel/bastion-eu/2/password"
        );
        assert_eq!(
            KeychainScope::Person.proxy_password("eu/bastion"),
            "~/tunnel/eu/bastion/proxy/password"
        );
        assert_eq!(
            folder("/work/a").hop_password("bastion-eu", 0),
            "repo:/work/a//tunnel/bastion-eu/1/password"
        );
        assert_eq!(
            folder(r"\\?\D:\work\a").proxy_password("bastion-eu"),
            r"repo:\\?\D:\work\a//tunnel/bastion-eu/proxy/password"
        );
    }

    #[test]
    fn a_repository_nested_in_anothers_folder_has_names_of_its_own() {
        let outer = folder("/work/a").entry("sub/orders/password");
        let nested = folder("/work/a/sub").entry("orders/password");
        assert_eq!(outer, "repo:/work/a//sub/orders/password");
        assert_eq!(nested, "repo:/work/a/sub//orders/password");
        // Not even with a name written to look like the other's.
        assert_ne!(folder("/work/a").entry("/sub//orders/password"), nested);
        assert_ne!(folder("/work").entry("a/sub//orders/password"), nested);
    }

    #[test]
    fn a_root_is_canonical_whatever_way_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let direct = FolderRoot::of(&root).unwrap();
        let around = FolderRoot::of(&root.join("..").join("repo").join(".")).unwrap();
        assert_eq!(direct, around);
        assert!(!direct.as_str().contains("//"));
        assert!(FolderRoot::of(&dir.path().join("missing")).is_err());
        let key = root.join("id");
        std::fs::write(&key, "x").unwrap();
        assert_eq!(
            key_passphrase(&key).unwrap(),
            key_passphrase(&root.join("..").join("repo").join("id")).unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(std::ffi::OsStr::from_bytes(b"a\xff"));
        std::fs::create_dir(&root).unwrap();
        assert!(FolderRoot::of(&root).is_err());
    }

    #[test]
    fn an_older_name_is_given_only_when_no_other_folder_can_have_written_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = FolderRoot::of(dir.path()).unwrap();
        let scope = KeychainScope::Folder(root.clone());
        let entry = scope.hop_password("jump", 0);
        let nobody = |_: &Path| false;
        let older = format!("repo:{root}/tunnel/jump/1/password");
        assert_eq!(older_name(&root, &entry, &nobody), Some(older));

        // Not a name of this folder, nor one that could be another's name of today.
        assert_eq!(older_name(&root, "~/tunnel/jump/1/password", &nobody), None);
        assert_eq!(older_name(&root, "repo:/other//x", &nobody), None);
        assert_eq!(older_name(&root, &scope.entry("a//b"), &nobody), None);
    }

    /// The rule does not depend on how the name starts, nor on how the folder was written.
    #[test]
    fn any_kind_of_old_name_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let root = FolderRoot::of(dir.path()).unwrap();
        let nobody = |_: &Path| false;
        for folder in [root.as_str(), root.as_str().trim_start_matches(r"\\?\")] {
            assert!(only_this_folder(folder, "web/password", &nobody));
            assert!(!only_this_folder(folder, "a//b", &nobody));
            assert!(!only_this_folder(folder, "/b", &nobody));
        }
    }

    #[test]
    fn a_known_root_is_the_one_the_disk_gave() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("repo");
        std::fs::create_dir(&gone).unwrap();
        let root = FolderRoot::of(&gone).unwrap();
        std::fs::remove_dir(&gone).unwrap();
        assert!(FolderRoot::of(&gone).is_err());
        assert_eq!(FolderRoot::known(root.as_path()).unwrap(), root);

        let text = root.as_str();
        let separator = std::path::MAIN_SEPARATOR;
        for other in [
            String::new(),
            "repo".to_owned(),
            format!("{text}{separator}"),
            format!("{text}{separator}.{separator}a"),
            format!("{text}{separator}..{separator}a"),
            format!("{text}{separator}{separator}a"),
            format!("{text}//a"),
        ] {
            assert!(FolderRoot::known(Path::new(&other)).is_err(), "{other:?}");
        }
        #[cfg(windows)]
        for other in [
            r"D:\work\a",
            "D:/work/a",
            r"\\?\D:\work/a",
            r"\\server\share\a",
        ] {
            assert!(FolderRoot::known(Path::new(other)).is_err(), "{other:?}");
        }
        #[cfg(windows)]
        assert!(FolderRoot::known(Path::new(r"\\?\UNC\server\share\a")).is_ok());
    }

    /// On Windows a root never holds `/`, so an older name has one reading only.
    #[cfg(unix)]
    #[test]
    fn an_older_name_another_folder_can_have_written_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = FolderRoot::of(dir.path()).unwrap();
        let scope = KeychainScope::Folder(root.clone());
        let nested = root.as_path().join("sub");
        let entry = scope.entry("sub/orders/password");
        let nobody = |_: &Path| false;
        assert!(older_name(&root, &entry, &nobody).is_some());
        // The nested folder was trusted once, even if it is gone.
        assert_eq!(older_name(&root, &entry, &|f: &Path| f == nested), None);
        // Or it is a repository now, by either name.
        for dir in WORKSPACE_DIRS {
            std::fs::create_dir_all(nested.join(dir)).unwrap();
            assert_eq!(older_name(&root, &entry, &nobody), None, "{dir}");
            std::fs::remove_dir(nested.join(dir)).unwrap();
        }
        // Nor when the outer one may have: its entry `sub/…` is this one's too.
        std::fs::create_dir(root.as_path().join(".spelaion")).unwrap();
        let nested = FolderRoot::of(&nested).unwrap();
        let entry = KeychainScope::Folder(nested.clone()).entry("orders/password");
        assert_eq!(older_name(&nested, &entry, &nobody), None);
    }
}

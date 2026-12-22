//! Replacing a file whole and atomically: the new bytes go to a temporary file beside it, which
//! is flushed and renamed over the old one, so an interruption leaves the old file or the new
//! one, never part of one.
//!
//! A symbolic link is followed and its target replaced, so the link stays a link. On Unix the
//! file keeps its mode, and the temporary file is owner-only while it is written.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Links followed before giving up (Linux's own limit).
const MAX_LINKS: usize = 40;

/// The mode a file that did not exist is created with (Unix; nothing on Windows). One that
/// exists keeps its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewFileMode {
    /// What the umask gives (usually 0644): an ordinary document, such as a team's file.
    Default,
    /// 0600: a file of the person's alone.
    OwnerOnly,
}

/// Replaces `path` with `bytes`.
pub fn replace(path: &Path, bytes: &[u8], new_file: NewFileMode) -> io::Result<()> {
    replace_with(path, new_file, |file| file.write_all(bytes))
}

/// Replaces `path` with what `write` puts in the temporary file. If `write` fails, the
/// temporary file is deleted and `path` is left as it was.
pub fn replace_with(
    path: &Path,
    new_file: NewFileMode,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let target = follow_link(path)?;
    let (temporary, mut file) = create_temporary(&target, new_file)?;
    let finished = (|| -> io::Result<()> {
        write(&mut file)?;
        file.sync_all()?;
        drop(file);
        // Not on Windows, where the only permission is "read-only" and the rename must fail
        // on such a file.
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&target) {
            fs::set_permissions(&temporary, meta.permissions())?;
        }
        fs::rename(&temporary, &target)
    })();
    if let Err(error) = finished {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    sync_folder(&folder_of(&target));
    Ok(())
}

/// The file a symbolic link points to (following links to links), or `path` itself.
fn follow_link(path: &Path) -> io::Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_LINKS {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let to = fs::read_link(&current)?;
                current = match current.parent() {
                    Some(parent) if to.is_relative() => parent.join(to),
                    _ => to,
                };
            }
            _ => return Ok(current),
        }
    }
    Err(io::Error::other(format!(
        "{} goes through too many symbolic links",
        path.display()
    )))
}

/// A new, uniquely named temporary file beside `target`: `.<name>.<pid>-<n>.spelaion-tmp`.
fn create_temporary(target: &Path, new_file: NewFileMode) -> io::Result<(PathBuf, fs::File)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    const ATTEMPTS: usize = 100;
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::other("the path has no file name"))?;
    let dir = folder_of(target);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Owner-only while the bytes go in; the old file's mode is given once it is complete.
        options.mode(match new_file {
            NewFileMode::Default if fs::metadata(target).is_err() => 0o666,
            NewFileMode::Default | NewFileMode::OwnerOnly => 0o600,
        });
    }
    #[cfg(not(unix))]
    let _ = new_file;
    for _ in 0..ATTEMPTS {
        let mut temporary = std::ffi::OsString::from(".");
        temporary.push(name);
        temporary.push(format!(
            ".{}-{}.spelaion-tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let temporary = dir.join(temporary);
        match options.open(&temporary) {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free temporary file name beside {}", target.display()),
    ))
}

fn folder_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// A rename is durable once its folder is (Unix; Windows has no such call).
fn sync_folder(dir: &Path) {
    #[cfg(unix)]
    if let Ok(folder) = fs::File::open(dir) {
        let _ = folder.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn replacing_leaves_only_the_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        replace(&path, b"one", NewFileMode::Default).unwrap();
        replace(&path, b"two", NewFileMode::Default).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(names(dir.path()), ["a.toml"]);
    }

    #[test]
    fn a_write_that_fails_leaves_the_old_file_and_no_temporary_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        fs::write(&path, "old").unwrap();
        let error = replace_with(&path, NewFileMode::Default, |file| {
            file.write_all(b"half of the new")?;
            Err(io::Error::other("the disk is full"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "the disk is full");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["a.toml"]);
    }

    #[test]
    fn the_file_is_not_touched_until_the_new_one_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        fs::write(&path, "old").unwrap();
        replace_with(&path, NewFileMode::Default, |file| {
            file.write_all(b"new")?;
            // While it is written, readers still see the old file whole.
            assert_eq!(fs::read(&path).unwrap(), b"old");
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn a_missing_folder_is_an_error_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("a.toml");
        assert!(replace(&path, b"x", NewFileMode::Default).is_err());
        assert!(names(dir.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_stays_a_link_and_the_mode_is_kept() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        fs::write(&real, "old").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("link.toml");
        symlink("real.toml", &link).unwrap();
        replace(&link, b"new", NewFileMode::Default).unwrap();
        assert_eq!(fs::read(&real).unwrap(), b"new");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o7777,
            0o640
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_file_is_the_owners_alone_when_asked() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mode = |name: &str, new_file| {
            let path = dir.path().join(name);
            replace(&path, b"x", new_file).unwrap();
            fs::metadata(&path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode("own.toml", NewFileMode::OwnerOnly), 0o600);
        // Whatever the umask is, an ordinary document is as any other new file.
        fs::write(dir.path().join("usual"), "x").unwrap();
        let usual = fs::metadata(dir.path().join("usual")).unwrap();
        assert_eq!(
            mode("team.toml", NewFileMode::Default),
            usual.permissions().mode() & 0o777
        );
    }
}

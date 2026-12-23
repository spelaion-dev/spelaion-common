//! What the known hosts page shows and changes (SSH-132, AUTH-7, ADR-007): every line of every
//! `known_hosts` the app reads, and the two changes a person can make, both to the app's own
//! file and never to another. Removing a line is how a server whose key really changed is
//! reached again; adding a `@cert-authority` line trusts the host certificates one authority
//! signs for the hosts it names.
//!
//! The person's `~/.ssh/known_hosts` is read and never written; a team folder's is changed in
//! its repository, never here. Nothing here connects to anything.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use russh::keys::HashAlg;

use crate::KnownHosts;
use crate::hostkeys::{Marker, entries};

/// Every write of the app's own file holds this, so a key learned while a line is removed is
/// never lost.
static APP_FILE: Mutex<()> = Mutex::new(());

/// The app's own file is being written.
pub(crate) fn writing() -> MutexGuard<'static, ()> {
    APP_FILE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Every `known_hosts` the app reads, line by line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostsListing {
    /// The app's own: the keys accepted in the app and the authorities trusted here.
    pub app: HostsFile,
    /// The person's `~/.ssh/known_hosts`, read-only.
    pub user: Option<HostsFile>,
    /// Each trusted team folder's, read-only, as the caller trusted it.
    pub teams: Vec<HostsFile>,
}

/// One file's lines that name hosts. A file that does not exist has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsFile {
    pub file: PathBuf,
    pub lines: Vec<KnownHostLine>,
    /// It could not be read: why.
    pub problem: Option<String>,
}

/// What one line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostLine {
    /// Counted from 1, comments and blank lines included, as every message names it.
    pub line: usize,
    /// The line as written: what removing it must find there still.
    pub text: String,
    pub kind: LineKind,
    pub hosts: HostPatterns,
    /// The key's type, as written.
    pub algorithm: Option<String>,
    /// `SHA256:…` of its key, when the key reads.
    pub fingerprint: Option<String>,
    /// What is wrong with the line, when its key does not read or its marker is unknown.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    /// The host's key.
    Key,
    /// `@revoked`: never accepted for its hosts.
    Revoked,
    /// `@cert-authority`: the host certificates it signs are trusted for its hosts.
    CertAuthority,
    /// A marker this program does not know: the line is not used.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPatterns {
    /// As written: names, `[host]:port`, `*` and `?`, `!` to leave one out.
    Written(String),
    /// OpenSSH's hashed form (`|1|…`): which host it is cannot be read back.
    Hashed,
}

/// Why the hosts given for an authority are not host patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostsProblem {
    #[error("are empty")]
    Empty,
    #[error("have a space: separate them with commas")]
    Space,
    #[error("are not host patterns such as *.example.com or [host]:2222")]
    NotPatterns,
}

/// Why the key given for an authority is not its public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityKeyProblem {
    #[error("is not a public key as OpenSSH writes it: its type, then the key")]
    NotAKeyLine,
    #[error("is a certificate: give the authority's own public key")]
    Certificate,
    #[error("does not match the type written before it")]
    TypeMismatch,
    #[error("does not read as a public key")]
    Unreadable,
}

#[derive(Debug, thiserror::Error)]
pub enum KnownHostsError {
    /// The line is not there as it was shown: the file changed since. Nothing was removed.
    #[error("{}:{line} is not the line shown any more: read the file again", file.display())]
    NotThere { file: PathBuf, line: usize },
    #[error("the hosts {0}")]
    InvalidHosts(HostsProblem),
    #[error("the authority's key {0}")]
    InvalidKey(AuthorityKeyProblem),
    /// The app's own file is the person's own `known_hosts`, which is never written.
    #[error("{} is your own known_hosts, which the app never writes", file.display())]
    NotTheAppsFile { file: PathBuf },
    /// A host key the server proved (ADR-029) is not one to add, or not any more: the files
    /// changed since, or it is not the app's own file that decides for the host. Nothing was
    /// written.
    #[error(
        "the server's post-quantum host key was not added: it is not offered any more, since \
         what is known of the host has changed"
    )]
    NotOffered,
    #[error("{}: {source}", file.display())]
    Io {
        file: PathBuf,
        source: std::io::Error,
    },
}

/// The lines of `text` that name hosts.
pub fn read_lines(text: &str) -> Vec<KnownHostLine> {
    let written: Vec<&str> = text.lines().collect();
    entries(text)
        .map(|entry| {
            let kind = match entry.marker {
                Ok(Marker::Pin) => LineKind::Key,
                Ok(Marker::Revoked) => LineKind::Revoked,
                Ok(Marker::CertAuthority) => LineKind::CertAuthority,
                Err(_) => LineKind::Unknown,
            };
            let hosts = if entry.patterns.starts_with("|1|") {
                HostPatterns::Hashed
            } else {
                HostPatterns::Written(entry.patterns.to_owned())
            };
            let key = entry.key();
            let problem = match (&entry.marker, &key) {
                (Err(marker), _) => Some(format!("unknown marker {marker}")),
                (Ok(_), Err(problem)) => Some(problem.to_string()),
                (Ok(_), Ok(_)) => None,
            };
            KnownHostLine {
                line: entry.line,
                text: written
                    .get(entry.line - 1)
                    .map(|line| line.trim_end_matches('\r').to_owned())
                    .unwrap_or_default(),
                kind,
                hosts,
                algorithm: entry.kind.map(str::to_owned),
                fingerprint: key
                    .ok()
                    .map(|key| key.fingerprint(HashAlg::Sha256).to_string()),
                problem,
            }
        })
        .collect()
}

/// `file` read for the page; a file that does not exist has no lines.
fn read_file(file: &Path) -> HostsFile {
    let (lines, problem) = match std::fs::read(file) {
        Ok(bytes) => (read_lines(&String::from_utf8_lossy(&bytes)), None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (Vec::new(), None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    HostsFile {
        file: file.to_path_buf(),
        lines,
        problem,
    }
}

/// Whether `a` and `b` name the same file, as far as can be told without it existing.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

impl KnownHosts {
    /// Every file's lines: the app's own, the person's, each team folder's.
    pub fn listing(&self) -> KnownHostsListing {
        KnownHostsListing {
            app: read_file(&self.app_file),
            user: self.user_file.as_deref().map(read_file),
            teams: self
                .team_files
                .iter()
                .map(|team| HostsFile {
                    file: team.file.clone(),
                    lines: read_lines(&team.text),
                    problem: None,
                })
                .collect(),
        }
    }

    /// The app's own file, unless it is the person's own (never written).
    pub(crate) fn writable(&self) -> Result<&Path, KnownHostsError> {
        if let Some(user) = &self.user_file
            && same_file(user, &self.app_file)
        {
            return Err(KnownHostsError::NotTheAppsFile {
                file: self.app_file.clone(),
            });
        }
        Ok(&self.app_file)
    }

    /// Removes line `line` of the app's own file, only if it still is `text` (as the page
    /// showed it): every other line stays as it is, byte for byte. The next connection to that
    /// host asks for its key as a first-time one. Nothing is connected to.
    pub fn forget_line(&self, line: usize, text: &str) -> Result<(), KnownHostsError> {
        let file = self.writable()?;
        let io = |source| KnownHostsError::Io {
            file: file.to_path_buf(),
            source,
        };
        let _writing = writing();
        let bytes = match std::fs::read(file) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(io(error)),
        };
        let mut lines: Vec<&[u8]> = bytes.split_inclusive(|b| *b == b'\n').collect();
        let index = line.checked_sub(1);
        let found = index
            .and_then(|index| lines.get(index))
            .is_some_and(|written| {
                let written = written.strip_suffix(b"\n").unwrap_or(written);
                let written = written.strip_suffix(b"\r").unwrap_or(written);
                written == text.as_bytes() && !text.trim().is_empty()
            });
        let (true, Some(index)) = (found, index) else {
            return Err(KnownHostsError::NotThere {
                file: file.to_path_buf(),
                line,
            });
        };
        lines.remove(index);
        let rest: Vec<u8> = lines.concat();
        replace(file, &rest).map_err(io)
    }

    /// Trusts the host certificates `key` signs for `hosts`: one `@cert-authority` line
    /// appended to the app's own file. `hosts` is OpenSSH's patterns (`*.example.com`,
    /// `[host]:2222`, several with commas); `key` is the authority's public key as OpenSSH writes
    /// it (`ssh-ed25519 AAAA… comment`). The same line twice is written once.
    pub fn trust_authority(&self, hosts: &str, key: &str) -> Result<(), KnownHostsError> {
        let hosts = hosts.trim();
        if hosts.is_empty() {
            return Err(KnownHostsError::InvalidHosts(HostsProblem::Empty));
        }
        if hosts.chars().any(char::is_whitespace) {
            return Err(KnownHostsError::InvalidHosts(HostsProblem::Space));
        }
        if hosts.starts_with(['@', '#', '|']) || hosts.split(',').any(str::is_empty) {
            return Err(KnownHostsError::InvalidHosts(HostsProblem::NotPatterns));
        }
        let mut fields = key.split_whitespace();
        let (Some(kind), Some(encoded)) = (fields.next(), fields.next()) else {
            return Err(KnownHostsError::InvalidKey(
                AuthorityKeyProblem::NotAKeyLine,
            ));
        };
        if kind.contains("-cert-") {
            return Err(KnownHostsError::InvalidKey(
                AuthorityKeyProblem::Certificate,
            ));
        }
        match russh::keys::parse_public_key_base64(encoded) {
            Ok(parsed) if parsed.algorithm().to_string() == kind => {}
            Ok(_) => {
                return Err(KnownHostsError::InvalidKey(
                    AuthorityKeyProblem::TypeMismatch,
                ));
            }
            Err(_) => {
                return Err(KnownHostsError::InvalidKey(AuthorityKeyProblem::Unreadable));
            }
        }
        let file = self.writable()?;
        let io = |source| KnownHostsError::Io {
            file: file.to_path_buf(),
            source,
        };
        let line = format!("@cert-authority {hosts} {kind} {encoded}");
        let _writing = writing();
        let existing = match std::fs::read(file) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(io(error)),
        };
        if String::from_utf8_lossy(&existing)
            .lines()
            .any(|written| written.split_whitespace().eq(line.split_whitespace()))
        {
            return Ok(());
        }
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let ends_open = existing.last().is_some_and(|last| *last != b'\n');
        let text = format!("{}{line}\n", if ends_open { "\n" } else { "" });
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .and_then(|mut opened| opened.write_all(text.as_bytes()))
            .map_err(io)
    }
}

/// Writes `bytes` as `file`'s whole content: to a file beside it, then renamed over it, so a
/// failure leaves the old file whole.
fn replace(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temporary = file.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const OTHER: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X";

    fn hosts(dir: &Path, user: &str, app: &str) -> KnownHosts {
        std::fs::write(dir.join("user"), user).unwrap();
        std::fs::write(dir.join("app"), app).unwrap();
        KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.join("user")),
            app_file: dir.join("app"),
        }
    }

    #[test]
    fn every_line_is_listed_with_its_number_kind_hosts_and_fingerprint() {
        let text = format!(
            "# mine\n\nweb ssh-ed25519 {ED}\r\n@revoked old ssh-ed25519 {OTHER}\n@cert-authority *.lab ssh-ed25519 {ED}\n|1|abc=|def= ssh-ed25519 {ED}\n@bogus x ssh-ed25519 {ED}\nbad ssh-rsa {ED}\n"
        );
        let lines = read_lines(&text);
        let summary: Vec<(usize, LineKind, bool, bool)> = lines
            .iter()
            .map(|l| (l.line, l.kind, l.fingerprint.is_some(), l.problem.is_some()))
            .collect();
        assert_eq!(
            summary,
            [
                (3, LineKind::Key, true, false),
                (4, LineKind::Revoked, true, false),
                (5, LineKind::CertAuthority, true, false),
                (6, LineKind::Key, true, false),
                (7, LineKind::Unknown, true, true),
                (8, LineKind::Key, false, true),
            ]
        );
        assert_eq!(lines[0].hosts, HostPatterns::Written("web".into()));
        assert_eq!(lines[0].text, format!("web ssh-ed25519 {ED}"), "no \\r");
        assert_eq!(lines[3].hosts, HostPatterns::Hashed);
        assert!(
            lines[0]
                .fingerprint
                .as_deref()
                .unwrap()
                .starts_with("SHA256:")
        );
    }

    #[test]
    fn a_line_is_removed_only_from_the_apps_file_and_only_as_shown() {
        let dir = tempfile::tempdir().unwrap();
        let user = format!("web ssh-ed25519 {ED}\n");
        let app = format!("# kept\nweb ssh-ed25519 {ED}\r\ndb ssh-ed25519 {OTHER}");
        let known = hosts(dir.path(), &user, &app);
        // The user's line, by its number and text: not in the app's file at that place.
        assert!(matches!(
            known.forget_line(1, &format!("web ssh-ed25519 {ED}")),
            Err(KnownHostsError::NotThere { line: 1, .. })
        ));
        // A comment or a blank text is never a line to remove.
        assert!(matches!(
            known.forget_line(1, "  "),
            Err(KnownHostsError::NotThere { .. })
        ));
        assert!(matches!(
            known.forget_line(9, "x"),
            Err(KnownHostsError::NotThere { .. })
        ));
        known
            .forget_line(2, &format!("web ssh-ed25519 {ED}"))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("app")).unwrap(),
            format!("# kept\ndb ssh-ed25519 {OTHER}"),
            "every other byte kept"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("user")).unwrap(),
            user
        );
        // Shown before the removal, its number now names another line: refused.
        assert!(matches!(
            known.forget_line(2, &format!("web ssh-ed25519 {ED}")),
            Err(KnownHostsError::NotThere { .. })
        ));
    }

    #[test]
    fn the_persons_own_file_is_never_written_even_when_named_as_the_apps() {
        let dir = tempfile::tempdir().unwrap();
        let user = format!("web ssh-ed25519 {ED}\n");
        std::fs::write(dir.path().join("user"), &user).unwrap();
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.path().join("user")),
            app_file: dir.path().join(".").join("user"),
        };
        assert!(matches!(
            known.forget_line(1, &format!("web ssh-ed25519 {ED}")),
            Err(KnownHostsError::NotTheAppsFile { .. })
        ));
        assert!(matches!(
            known.trust_authority("*.lab", &format!("ssh-ed25519 {ED}")),
            Err(KnownHostsError::NotTheAppsFile { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("user")).unwrap(),
            user
        );
    }

    #[test]
    fn an_authority_is_appended_once_and_only_a_public_key_for_patterns_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let known = hosts(dir.path(), "", "web ssh-ed25519 AAAA-broken");
        known
            .trust_authority(" *.lab,[db]:2222 ", &format!("ssh-ed25519 {ED} ca@lab"))
            .unwrap();
        known
            .trust_authority("*.lab,[db]:2222", &format!("ssh-ed25519   {ED}"))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("app")).unwrap(),
            format!(
                "web ssh-ed25519 AAAA-broken\n@cert-authority *.lab,[db]:2222 ssh-ed25519 {ED}\n"
            )
        );
        for hosts in ["", "a b", "@revoked", "|1|x", "a,,b", "#x"] {
            assert!(
                matches!(
                    known.trust_authority(hosts, &format!("ssh-ed25519 {ED}")),
                    Err(KnownHostsError::InvalidHosts(_))
                ),
                "{hosts:?}"
            );
        }
        for key in [
            "".to_owned(),
            "ssh-ed25519".to_owned(),
            format!("ssh-rsa {ED}"),
            "ssh-ed25519 notbase64".to_owned(),
            format!("ssh-ed25519-cert-v01@openssh.com {ED}"),
        ] {
            assert!(
                matches!(
                    known.trust_authority("*.lab", &key),
                    Err(KnownHostsError::InvalidKey(_))
                ),
                "{key:?}"
            );
        }
        assert!(
            std::fs::read_to_string(dir.path().join("user"))
                .unwrap()
                .is_empty()
        );
    }
}

//! Verification of each server's key against `known_hosts`.
//!
//! Our own parser, not `russh`'s helpers (`docs/transport.md`, "What phase 0
//! found"): line numbers count every line, comments and blank ones included; fields are split
//! on any run of spaces and tabs; `@revoked` refuses its key in every file, and
//! `@cert-authority` trusts the host certificates its key signed.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use data_encoding::BASE64;
use ring::hmac;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey, PublicKeyOrCertificate};

use crate::gained_host_key::HostKeyPlace;
use crate::log::Log;
use crate::{
    CertificateProblem, HopProblem, HostInfo, HostKeyProof, HostKeyVerdict, HostLineProblem,
    Interaction, LogEvent, TransportError,
};

/// Where fingerprints are looked up and stored.
#[derive(Debug, Clone)]
pub struct KnownHosts {
    /// The team folders' `known_hosts`, reviewed in git: looked up first, so a newcomer's first
    /// connection is already verified. Never written, and never read from disk here: the caller
    /// passes each one's text, only from a trusted folder and only as the user trusted it
    /// (ADR-014): a folder's connection its own folder's, a personal one every open folder's
    /// (SpelaionDB's ADR-022 and ADR-075). Every one is checked, and a key any of them pins
    /// differently blocks.
    pub team_files: Vec<TeamFile>,
    /// The user's `~/.ssh/known_hosts`: read, never written.
    pub user_file: Option<PathBuf>,
    /// The app's own file, where accepted fingerprints are stored.
    pub app_file: PathBuf,
}

/// A team folder's `known_hosts` as its caller trusted it (ADR-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamFile {
    /// The file, for the messages that name it and a line of it.
    pub file: PathBuf,
    /// What of it is used: its text with every entry not trusted left out as an empty line,
    /// so every line keeps its number.
    pub text: String,
}

impl KnownHosts {
    /// `~/.ssh/known_hosts` + `<app_dir>/known_hosts`.
    pub fn for_user(app_dir: &Path) -> Self {
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let user_file =
            std::env::var_os(var).map(|home| PathBuf::from(home).join(".ssh").join("known_hosts"));
        Self {
            team_files: Vec::new(),
            user_file,
            app_file: app_dir.join("known_hosts"),
        }
    }

    /// The user's and the app's: after the teams', the first that names the host decides.
    fn own_files(&self) -> impl Iterator<Item = &PathBuf> {
        self.user_file.iter().chain(std::iter::once(&self.app_file))
    }

    /// Every file's entries for one check, as `host_fields` gives them, in order: the teams'
    /// (from the text the caller gave), then the user's and the app's (read now, each once).
    /// A file that does not exist is left out.
    fn read(&self, hop: usize, host: &str) -> Result<Vec<Read>, TransportError> {
        let invalid = |file: &Path, line: usize| TransportError::Hop {
            hop,
            host: host.to_string(),
            problem: HopProblem::KnownHostsLine {
                file: file.to_path_buf(),
                line,
                problem: HostLineProblem::InvalidEntry,
            },
        };
        let mut read = Vec::new();
        for team in &self.team_files {
            let content =
                host_fields(team.text.as_bytes()).map_err(|line| invalid(&team.file, line))?;
            read.push(Read {
                file: team.file.clone(),
                team: true,
                content,
            });
        }
        for file in self.own_files() {
            if let Some(content) = read_file(file, hop, host)? {
                read.push(Read {
                    file: file.clone(),
                    team: false,
                    content,
                });
            }
        }
        Ok(read)
    }
}

/// One file's entries, read once for a check.
struct Read {
    file: PathBuf,
    /// A team folder's: every team's file is checked before the person's own.
    team: bool,
    content: String,
}

/// What one file says about the key a server presented.
#[derive(Debug, PartialEq, Eq)]
enum HostFile {
    /// It does not pin a key for the host, and no authority of it signed the certificate.
    Unknown,
    /// It pins the key presented, or an authority of it signed the certificate presented.
    Trusted,
    /// It pins other keys for the host: the first is on this line.
    Changed(usize),
    /// It pins a post-quantum hybrid key for the host, on this line, and the server presented a
    /// key that is not one (ADR-029): its classical lines no longer authenticate the host.
    HybridMissing(usize),
    /// A line it cannot read, or a certificate its authority signed that is not valid.
    Refused(usize, HostLineProblem),
}

/// What a server presented in its key exchange.
#[derive(Debug)]
pub(crate) struct Presented {
    /// The key it proved it holds: a plain key, or the one its certificate certifies.
    key: PublicKey,
    /// Its host certificate, when it presented one.
    certificate: Option<Certificate>,
}

impl Presented {
    pub(crate) fn new(key: &PublicKeyOrCertificate) -> Self {
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => Self {
                key: key.clone(),
                certificate: None,
            },
            PublicKeyOrCertificate::Certificate(cert) => Self {
                key: PublicKey::new(cert.public_key().clone(), ""),
                certificate: Some(cert.clone()),
            },
        }
    }

    /// Its key alone, without the certificate.
    fn plain(&self) -> Self {
        Self {
            key: self.key.clone(),
            certificate: None,
        }
    }

    /// Every key whose revocation refuses this one: the key itself and, for a certificate, the
    /// authority that signed it.
    fn revocable(&self) -> Vec<&KeyData> {
        let mut keys = vec![self.key.key_data()];
        if let Some(cert) = &self.certificate {
            keys.push(cert.signature_key());
        }
        keys
    }
}

/// Comments may contain arbitrary bytes; host patterns and keys must be valid UTF-8. Every
/// line of the file gives one line here, so line numbers stay the file's.
fn host_fields(bytes: &[u8]) -> Result<String, usize> {
    let mut content = String::new();
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        let mut fields = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|v| !v.is_empty());
        if let Some(first) = fields.next().filter(|v| !v.starts_with(b"#")) {
            let first_text = std::str::from_utf8(first).map_err(|_| index + 1)?;
            content.push_str(first_text);
            let remaining = if first.starts_with(b"@") { 3 } else { 2 };
            for field in fields.take(remaining) {
                content.push(' ');
                content.push_str(std::str::from_utf8(field).map_err(|_| index + 1)?);
            }
        }
        content.push('\n');
    }
    Ok(content)
}

/// OpenSSH host patterns use `*` and `?`; brackets in a port-qualified host are literal.
fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t, mut star, mut matched) = (0, 0, None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p].eq_ignore_ascii_case(&text[t])) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            matched = t;
        } else if let Some(pos) = star {
            matched += 1;
            t = matched;
            p = pos + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn host_matches(patterns: &str, host: &str) -> Result<bool, HostLineProblem> {
    if let Some(encoded) = patterns.strip_prefix("|1|") {
        let invalid = HostLineProblem::InvalidHashedHost;
        let (salt, digest) = encoded.split_once('|').ok_or(invalid.clone())?;
        let salt = BASE64
            .decode(salt.as_bytes())
            .map_err(|_| invalid.clone())?;
        let digest = BASE64
            .decode(digest.as_bytes())
            .map_err(|_| invalid.clone())?;
        if salt.is_empty() || digest.len() != 20 {
            return Err(invalid);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        return Ok(hmac::verify(&key, host.as_bytes(), &digest).is_ok()
            || hmac::verify(&key, host.to_ascii_lowercase().as_bytes(), &digest).is_ok());
    }
    let mut matched = false;
    for pattern in patterns.split(',') {
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_matches(negated, host) {
                return Ok(false);
            }
        } else if wildcard_matches(pattern, host) {
            matched = true;
        }
    }
    Ok(matched)
}

/// The host as `known_hosts` names it: `host`, or `[host]:port` off port 22.
fn host_name(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Whether a post-quantum hybrid key may be written to the app's own `known_hosts` (ADR-029,
/// point 2). Not until a SpelaionDB release verifies such a line by ADR-029's rule: SpelaionDB
/// reads that file, and a hybrid line there cuts it off the host. Until then a new host is not
/// asked for a hybrid key (`route::host_key_order`), and one presented anyway is never stored.
pub(crate) const HYBRID_LINES_WRITTEN: bool = false;

/// Whether `algorithm` is a post-quantum hybrid host key type this build accepts (ADR-029):
/// `ssh-mldsa44-ed25519` alone. A host whose deciding file pins one is asked for it alone.
pub(crate) fn is_hybrid(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::MlDsa44Ed25519)
}

/// Whether this build reads keys of `algorithm`: every type russh knows except
/// `ssh-mldsa87-p384`, which no OpenSSH release has yet and whose name may still change
/// (ADR-029). A line of it is read as one of a type this build does not read: it pins its host
/// but never trusts a key, and as an authority or a revocation it checks nothing.
pub(crate) fn reads(algorithm: &Algorithm) -> bool {
    !matches!(algorithm, Algorithm::MlDsa87P384)
}

/// The markers a `known_hosts` line can begin with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Marker {
    /// No marker: the line pins a key for its hosts.
    Pin,
    /// `@revoked`: the key must never be accepted for its hosts.
    Revoked,
    /// `@cert-authority`: the key signs host certificates for its hosts.
    CertAuthority,
}

/// One line that names a host.
pub(crate) struct Entry<'a> {
    pub(crate) line: usize,
    pub(crate) marker: Result<Marker, &'a str>,
    pub(crate) patterns: &'a str,
    /// The key type and the key, if the line has them.
    pub(crate) kind: Option<&'a str>,
    pub(crate) encoded: Option<&'a str>,
}

impl Entry<'_> {
    /// The line's key, checked against the type it names.
    pub(crate) fn key(&self) -> Result<PublicKey, HostLineProblem> {
        let (Some(kind), Some(encoded)) = (self.kind, self.encoded) else {
            return Err(HostLineProblem::InvalidEntry);
        };
        match russh::keys::parse_public_key_base64(encoded) {
            Ok(key) if reads(&key.algorithm()) && key.algorithm().to_string() == kind => Ok(key),
            _ => Err(HostLineProblem::InvalidKey),
        }
    }

    /// A well-written line of a key type this program does not read: the type it names is
    /// none this program reads ([`reads`]), and its key decodes to that same type's name
    /// followed by the key's fields, SSH strings that end where the key ends. SSH-240 read an
    /// OpenSSH 10.6 client's `ssh-mldsa44-ed25519` lines so, before this build read that type
    /// (ADR-029); a future type's line, or an `ssh-mldsa87-p384` one, is read so today.
    ///
    /// Such a line names a key no server can present here, since every host key type a hop
    /// offers is one this program reads: it pins a key, never the one presented, and
    /// revokes or vouches for none it could check. A line that is not written well (its key
    /// does not decode, its encoding names another type, it is cut) is not one, and still
    /// refuses.
    pub(crate) fn of_unread_type(&self) -> bool {
        let (Some(kind), Some(encoded)) = (self.kind, self.encoded) else {
            return false;
        };
        if kind.parse::<Algorithm>().is_ok_and(|known| reads(&known)) || self.key().is_ok() {
            return false;
        }
        let Ok(blob) = BASE64.decode(encoded.as_bytes()) else {
            return false;
        };
        let Some((name, mut rest)) = ssh_string(&blob) else {
            return false;
        };
        if name != kind.as_bytes() || rest.is_empty() {
            return false;
        }
        while !rest.is_empty() {
            match ssh_string(rest) {
                Some((_, after)) => rest = after,
                None => return false,
            }
        }
        true
    }
}

/// The SSH string at the start of `bytes` (a 32-bit length, then that many bytes), and what
/// follows it; `None` when `bytes` is too short for it.
fn ssh_string(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    (length <= rest.len()).then(|| rest.split_at(length))
}

/// Every line of `content` with host patterns, numbered from 1; blank lines, comments and a
/// marker alone are skipped (but counted).
pub(crate) fn entries(content: &str) -> impl Iterator<Item = Entry<'_>> {
    content.lines().enumerate().filter_map(|(index, line)| {
        let mut fields = line.split_whitespace();
        let first = fields.next().filter(|first| !first.starts_with('#'))?;
        let marker = match first {
            "@revoked" => Ok(Marker::Revoked),
            "@cert-authority" => Ok(Marker::CertAuthority),
            other if other.starts_with('@') => Err(other),
            _ => Ok(Marker::Pin),
        };
        let patterns = if marker == Ok(Marker::Pin) {
            first
        } else {
            fields.next()?
        };
        Some(Entry {
            line: index + 1,
            marker,
            patterns,
            kind: fields.next(),
            encoded: fields.next(),
        })
    })
}

/// What `known_hosts` says a hop should ask its server for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct HostKeyTypes {
    /// The key types pinned for the host in the file `verify` decides with (the first that
    /// pins one), so the server can be asked to present a key that file can verify. Only
    /// types this build reads.
    pub(crate) pinned: Vec<Algorithm>,
    /// Some file trusts an authority for the host: ask for host certificates too.
    pub(crate) certificates: bool,
    /// The deciding file pins a post-quantum hybrid key for the host (ADR-029): the hop asks
    /// for that type alone, and a server that cannot present it is blocked, naming this line.
    pub(crate) hybrid: Option<HybridPin>,
}

/// Where a host's post-quantum hybrid key is pinned: the first such line of the file that
/// decides for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HybridPin {
    pub(crate) file: PathBuf,
    pub(crate) line: usize,
}

/// What the hop should ask for. Nothing pinned when no file pins a key for the host, or when
/// a file cannot be read: `verify` then reports it.
pub(crate) fn host_key_types(known: &KnownHosts, host: &str, port: u16) -> HostKeyTypes {
    let mut types = HostKeyTypes::default();
    let mut decided = false;
    let Ok(read) = known.read(0, host) else {
        return HostKeyTypes::default();
    };
    for file in &read {
        let file_types = types_in(&file.content, host, port);
        types.certificates |= file_types.certificates;
        if !decided && let Some(pinned) = file_types.pinned {
            types.pinned = pinned;
            types.hybrid = file_types.hybrid.map(|line| HybridPin {
                file: file.file.clone(),
                line,
            });
            decided = true;
        }
    }
    types
}

/// One file's view for `host_key_types`.
struct FileTypes {
    /// The key types of its plain entries for the host, in line order; `None` when it pins
    /// none. A line `check_contents` refuses makes the file decide too, with what it has.
    pinned: Option<Vec<Algorithm>>,
    certificates: bool,
    /// The first line that pins a hybrid key for the host, whose key reads as one.
    hybrid: Option<usize>,
}

fn types_in(content: &str, host: &str, port: u16) -> FileTypes {
    let host = host_name(host, port);
    let mut named = false;
    let mut certificates = false;
    let mut pinned = Vec::new();
    let mut hybrid = None;
    for entry in entries(content) {
        match host_matches(entry.patterns, &host) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => {
                named = true;
                continue;
            }
        }
        match entry.marker {
            Ok(Marker::Pin) => {
                named = true;
                if let Some(kind) = entry.kind.and_then(|k| k.parse::<Algorithm>().ok())
                    && reads(&kind)
                    && !pinned.contains(&kind)
                {
                    pinned.push(kind);
                }
                if hybrid.is_none() && entry.key().is_ok_and(|key| is_hybrid(&key.algorithm())) {
                    hybrid = Some(entry.line);
                }
            }
            Ok(Marker::CertAuthority) => certificates = true,
            Ok(Marker::Revoked) => {}
            Err(_) => named = true,
        }
    }
    FileTypes {
        pinned: named.then_some(pinned),
        certificates,
        hybrid,
    }
}

/// A key a file revokes for the host, or a revoked line that cannot be read.
#[derive(Debug, PartialEq, Eq)]
enum Revocation {
    /// The `@revoked` line that names the host with the key.
    Revoked(usize),
    /// A `@revoked` line for the host that cannot be read (a broken hash, a key that does not
    /// parse): it refuses too, since it might have been this key.
    Unreadable(usize, HostLineProblem),
}

/// The first `@revoked` line of a file that names the host with one of `keys`.
fn revoked_in(content: &str, host: &str, port: u16, keys: &[&KeyData]) -> Option<Revocation> {
    let host = host_name(host, port);
    for entry in entries(content).filter(|e| e.marker == Ok(Marker::Revoked)) {
        match host_matches(entry.patterns, &host) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(problem) => return Some(Revocation::Unreadable(entry.line, problem)),
        }
        match entry.key() {
            Ok(revoked) if keys.contains(&revoked.key_data()) => {
                return Some(Revocation::Revoked(entry.line));
            }
            Ok(_) => {}
            // A key of a type this program does not read is none of `keys`.
            Err(_) if entry.of_unread_type() => {}
            Err(problem) => return Some(Revocation::Unreadable(entry.line, problem)),
        }
    }
    None
}

/// Why a host certificate that `authority` signed is still not valid for `host` at `now`
/// (Unix seconds); `None` when it is. As OpenSSH checks it, but stricter on one point: a
/// certificate that names no host is refused (OpenSSH takes it as valid for every host).
fn certificate_problem(
    cert: &Certificate,
    authority: &PublicKey,
    host: &str,
    now: u64,
) -> Option<CertificateProblem> {
    if cert.cert_type() != CertType::Host {
        return Some(CertificateProblem::NotHostCertificate);
    }
    if now < cert.valid_after() {
        return Some(CertificateProblem::NotValidYet);
    }
    if now >= cert.valid_before() {
        return Some(CertificateProblem::Expired);
    }
    // The signature, by this authority's key (its time window was checked above).
    let fingerprint = authority.fingerprint(HashAlg::Sha256);
    if cert.signature_key() != authority.key_data()
        || cert.validate_at(now, [&fingerprint]).is_err()
    {
        return Some(CertificateProblem::BadSignature);
    }
    if !cert.critical_options().is_empty() {
        return Some(CertificateProblem::CriticalOptions);
    }
    let principals = cert.valid_principals();
    if principals.is_empty() {
        return Some(CertificateProblem::NoPrincipals);
    }
    if !principals.iter().any(|name| wildcard_matches(name, host)) {
        return Some(CertificateProblem::NotForHost {
            host: host.to_owned(),
            principals: principals.to_vec(),
        });
    }
    None
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Check all host entries in one file, regardless of key algorithm or entry order.
/// `@revoked` lines are `revoked_in`'s, read before any file is asked; here they only have to
/// be readable.
fn check_contents(content: &str, host: &str, port: u16, presented: &Presented) -> HostFile {
    let name = host_name(host, port);
    let mut first_pin = None;
    let mut first_hybrid = None;
    let mut matched = false;
    let mut authority = None;
    for entry in entries(content) {
        match host_matches(entry.patterns, &name) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(problem) => return HostFile::Refused(entry.line, problem),
        }
        let marker = match entry.marker {
            Ok(marker) => marker,
            Err(_) => {
                return HostFile::Refused(entry.line, HostLineProblem::UnknownMarker);
            }
        };
        let recorded = match entry.key() {
            Ok(key) => key,
            // It pins a key the server cannot have presented: the host is pinned, and this
            // line never trusts it. As an authority or a revocation it checks nothing.
            Err(_) if entry.of_unread_type() => {
                if marker == Marker::Pin {
                    first_pin.get_or_insert(entry.line);
                }
                continue;
            }
            Err(problem) => return HostFile::Refused(entry.line, problem),
        };
        match marker {
            Marker::Pin => {
                first_pin.get_or_insert(entry.line);
                if is_hybrid(&recorded.algorithm()) {
                    first_hybrid.get_or_insert(entry.line);
                }
                matched |= recorded.key_data() == presented.key.key_data();
            }
            Marker::CertAuthority => {
                if authority.is_none()
                    && presented
                        .certificate
                        .as_ref()
                        .is_some_and(|cert| cert.signature_key() == recorded.key_data())
                {
                    authority = Some((entry.line, recorded));
                }
            }
            Marker::Revoked => {}
        }
    }
    // A file that pins a hybrid key for the host takes nothing else from its server (ADR-029):
    // not its classical key, though a line here pins it, nor a classical key's certificate.
    // Otherwise whoever can forge the classical signature would leave the hybrid type out of
    // the server's offer, and the hybrid key would protect against nothing. The hop asks for
    // the hybrid type alone, so a server that presents another type breaks the negotiation.
    if let Some(line) = first_hybrid
        && !is_hybrid(&presented.key.algorithm())
    {
        return HostFile::HybridMissing(line);
    }
    // A certificate whose authority this file trusts decides, whatever the file pins (as
    // OpenSSH does); one this file's authorities did not sign is checked as its plain key.
    if let (Some((line, signer)), Some(cert)) = (authority, &presented.certificate) {
        return match certificate_problem(cert, &signer, host, now()) {
            None => HostFile::Trusted,
            Some(problem) => {
                HostFile::Refused(line, HostLineProblem::Certificate(Box::new(problem)))
            }
        };
    }
    if matched {
        HostFile::Trusted
    } else if let Some(line) = first_pin {
        HostFile::Changed(line)
    } else {
        HostFile::Unknown
    }
}

/// What one file says about a hop's key.
enum Decision {
    /// It trusts the key presented, and pins no other for the host.
    Trusted,
    /// It does not name the host (or does not exist).
    Unknown,
    /// It pins another key, refuses the key, or cannot be read: the reason is in `outcome`.
    Stopped,
}

/// The file read once for a verification, as `host_fields` gives it; `None` if it does not
/// exist.
fn read_file(file: &Path, hop: usize, host: &str) -> Result<Option<String>, TransportError> {
    let bytes = match std::fs::read(file) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(TransportError::Hop {
                hop,
                host: host.to_string(),
                problem: HopProblem::KnownHostsUnreadable {
                    file: file.to_path_buf(),
                    detail: e.to_string(),
                },
            });
        }
    };
    host_fields(&bytes)
        .map(Some)
        .map_err(|line| TransportError::Hop {
            hop,
            host: host.to_string(),
            problem: HopProblem::KnownHostsLine {
                file: file.to_path_buf(),
                line,
                problem: HostLineProblem::InvalidEntry,
            },
        })
}

/// Checks a hop's key. Returns what it proved, for the padlock (AUTH-10), if it is accepted;
/// otherwise `None`, and leaves the reason in `outcome` (russh only accepts a boolean).
/// Tells `log` what was decided ([`LogEvent::HostKey`]): the key, and the file and line that
/// trusted or blocked it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify(
    known: &KnownHosts,
    ui: &Arc<dyn Interaction>,
    hop: usize,
    host: &str,
    port: u16,
    key: &PublicKeyOrCertificate,
    outcome: &Mutex<Option<TransportError>>,
    log: &Log,
) -> Option<HostKeyProof> {
    let verdict = Mutex::new(None);
    let accepted = decide_key(known, ui, hop, host, port, key, outcome, &verdict).await;
    log.emit(|| {
        let presented = Presented::new(key);
        LogEvent::HostKey {
            hop,
            algorithm: presented.key.algorithm().to_string(),
            fingerprint: presented.key.fingerprint(HashAlg::Sha256).to_string(),
            verdict: verdict
                .into_inner()
                .expect("lock poisoned")
                .unwrap_or_else(|| HostKeyVerdict::Refused {
                    message: "no decision was recorded".into(),
                }),
        }
    });
    accepted
}

/// The line of `content` that trusts the key presented: the `@cert-authority` line of the
/// authority that signed its certificate, or else a line that pins it.
fn trusted_line(content: &str, host: &str, port: u16, presented: &Presented) -> Option<usize> {
    let name = &host_name(host, port);
    let matching =
        || entries(content).filter(move |entry| host_matches(entry.patterns, name) == Ok(true));
    let by_authority = presented.certificate.as_ref().and_then(|cert| {
        matching()
            .filter(|entry| entry.marker == Ok(Marker::CertAuthority))
            .find(|entry| {
                entry
                    .key()
                    .is_ok_and(|key| cert.signature_key() == key.key_data())
            })
    });
    by_authority
        .or_else(|| {
            matching()
                .filter(|entry| entry.marker == Ok(Marker::Pin))
                .find(|entry| {
                    entry
                        .key()
                        .is_ok_and(|key| key.key_data() == presented.key.key_data())
                })
        })
        .map(|entry| entry.line)
}

#[allow(clippy::too_many_arguments)]
async fn decide_key(
    known: &KnownHosts,
    ui: &Arc<dyn Interaction>,
    hop: usize,
    host: &str,
    port: u16,
    key: &PublicKeyOrCertificate,
    outcome: &Mutex<Option<TransportError>>,
    verdict: &Mutex<Option<HostKeyVerdict>>,
) -> Option<HostKeyProof> {
    let say = |said: HostKeyVerdict| {
        verdict.lock().expect("lock poisoned").get_or_insert(said);
    };
    let stop = |error: TransportError| {
        say(match &error {
            TransportError::HostKeyChanged { file, line, .. } => HostKeyVerdict::Changed {
                file: file.clone(),
                line: *line,
            },
            TransportError::HostKeyRevoked { file, line, .. } => HostKeyVerdict::Revoked {
                file: file.clone(),
                line: *line,
            },
            TransportError::HybridHostKeyMissing { file, line, .. } => {
                HostKeyVerdict::HybridMissing {
                    file: file.clone(),
                    line: *line,
                }
            }
            TransportError::HostKeyRejected { .. } => HostKeyVerdict::Rejected,
            other => HostKeyVerdict::Refused {
                message: other.to_string(),
            },
        });
        *outcome.lock().expect("lock poisoned") = Some(error);
        None
    };
    let presented = Presented::new(key);

    // Every file is read first, and a revoked key is refused whichever file revokes it and
    // whatever the others say: no pin or authority elsewhere can bring it back.
    let contents = match known.read(hop, host) {
        Ok(contents) => contents,
        Err(error) => return stop(error),
    };
    let keys = presented.revocable();
    for Read { file, content, .. } in &contents {
        match revoked_in(content, host, port, &keys) {
            None => {}
            Some(Revocation::Revoked(line)) => {
                return stop(TransportError::HostKeyRevoked {
                    hop,
                    host: host.to_string(),
                    file: file.clone(),
                    line,
                });
            }
            Some(Revocation::Unreadable(line, problem)) => {
                return stop(TransportError::Hop {
                    hop,
                    host: host.to_string(),
                    problem: HopProblem::KnownHostsLine {
                        file: file.clone(),
                        line,
                        problem,
                    },
                });
            }
        }
    }

    let proved = || Some(proof(&contents, host, port, &presented));
    let decide = |read: &Read| -> Decision {
        let Read { file, content, .. } = read;
        match check_contents(content, host, port, &presented) {
            HostFile::Trusted => {
                if let Some(line) = trusted_line(content, host, port, &presented) {
                    say(HostKeyVerdict::Trusted {
                        file: file.clone(),
                        line,
                    });
                }
                Decision::Trusted
            }
            HostFile::Unknown => Decision::Unknown,
            HostFile::Changed(line) => {
                stop(TransportError::HostKeyChanged {
                    hop,
                    host: host.to_string(),
                    file: file.clone(),
                    line,
                });
                Decision::Stopped
            }
            HostFile::HybridMissing(line) => {
                stop(TransportError::HybridHostKeyMissing {
                    hop,
                    host: host.to_string(),
                    file: file.clone(),
                    line,
                });
                Decision::Stopped
            }
            HostFile::Refused(line, problem) => {
                stop(TransportError::Hop {
                    hop,
                    host: host.to_string(),
                    problem: HopProblem::KnownHostsLine {
                        file: file.clone(),
                        line,
                        problem,
                    },
                });
                Decision::Stopped
            }
        }
    };
    // Every team's file first, all of them (SpelaionDB's ADR-075): a key one pins differently
    // blocks even when another pins the one presented, so no open folder's pins can be
    // outvoted. With one folder open this is the first file, as before.
    let mut pinned_by_a_team = false;
    for file in contents.iter().filter(|read| read.team) {
        match decide(file) {
            Decision::Trusted => pinned_by_a_team = true,
            Decision::Unknown => {}
            Decision::Stopped => return None,
        }
    }
    if pinned_by_a_team {
        return proved();
    }
    // Then the user's and the app's: the first that names the host decides.
    for file in contents.iter().filter(|read| !read.team) {
        match decide(file) {
            Decision::Trusted => return proved(),
            Decision::Unknown => {}
            Decision::Stopped => return None,
        }
    }

    // Unknown. A certificate no trusted authority signed is asked as its plain key, and that
    // key is what is stored (as OpenSSH does). A hybrid key is not, while SpelaionDB cannot
    // read it in the file it shares (ADR-029, point 2): no hop asks a new host for one, so a
    // server that presents one anyway is refused before the person is asked.
    if is_hybrid(&presented.key.algorithm()) && !HYBRID_LINES_WRITTEN {
        return stop(TransportError::Hop {
            hop,
            host: host.to_string(),
            problem: HopProblem::FingerprintNotStored {
                file: known.app_file.clone(),
                detail: "a post-quantum hybrid host key is not stored until SpelaionDB reads \
                         such a line (ADR-029)"
                    .into(),
            },
        });
    }
    let info = HostInfo {
        hop,
        host: host.to_string(),
        port,
        algorithm: presented.key.algorithm().to_string(),
        fingerprint: presented.key.fingerprint(HashAlg::Sha256).to_string(),
        post_quantum: is_hybrid(&presented.key.algorithm()),
    };
    if !ui.confirm_unknown_host(&info).await {
        return stop(TransportError::HostKeyRejected {
            hop,
            host: host.to_string(),
        });
    }
    if let Err(e) = learn(&known.app_file, host, port, &presented.key) {
        return stop(TransportError::Hop {
            hop,
            host: host.to_string(),
            problem: HopProblem::FingerprintNotStored {
                file: known.app_file.clone(),
                detail: e.to_string(),
            },
        });
    }
    say(HostKeyVerdict::Accepted {
        stored_in: known.app_file.clone(),
    });
    proved()
}

/// What an accepted key proves (AUTH-10, ADR-029), from every file read for the host. A
/// certificate counts as one only when an authority trusted for the host signed it; otherwise
/// it was trusted as its plain key. An authority with a classical key trusted for the host in
/// any file read takes the post-quantum from a hybrid key: its classical signature could vouch
/// for any key. That is said even of an authority in a file that did not decide this time,
/// which errs on the side of not calling a key post-quantum.
fn proof(contents: &[Read], host: &str, port: u16, presented: &Presented) -> HostKeyProof {
    let name = host_name(host, port);
    let authorities: Vec<PublicKey> = contents
        .iter()
        .flat_map(|read| {
            entries(&read.content)
                .filter(|entry| {
                    entry.marker == Ok(Marker::CertAuthority)
                        && host_matches(entry.patterns, &name) == Ok(true)
                })
                .filter_map(|entry| entry.key().ok())
                .collect::<Vec<_>>()
        })
        .collect();
    let classical_authority = authorities
        .iter()
        .any(|authority| !is_hybrid(&authority.algorithm()));
    let algorithm = presented.key.algorithm();
    let signed = presented.certificate.as_ref().filter(|cert| {
        authorities
            .iter()
            .any(|authority| authority.key_data() == cert.signature_key())
    });
    let (hybrid, certificate) = match signed {
        Some(cert) => {
            let authority = cert.signature_key().algorithm();
            (
                is_hybrid(&algorithm) && is_hybrid(&authority),
                Some(authority.to_string()),
            )
        }
        None => (is_hybrid(&algorithm), None),
    };
    let algorithm = algorithm.to_string();
    match (certificate, hybrid && classical_authority) {
        (_, true) => HostKeyProof::ClassicalAuthorityTrusted { algorithm },
        (None, false) => HostKeyProof::Key {
            algorithm,
            post_quantum: hybrid,
        },
        (Some(authority), false) => HostKeyProof::Certificate {
            algorithm,
            authority,
            post_quantum: hybrid,
        },
    }
}

/// Appends `host key-type key` to the app's own file (never another), creating it and its
/// folder if needed. A new file begins with the line itself, and a file whose last line has no
/// end gets one first, so no line is joined to another.
fn learn(file: &Path, host: &str, port: u16, key: &PublicKey) -> std::io::Result<()> {
    let _writing = crate::known_hosts_page::writing();
    append_pin(file, host, port, key)
}

/// The line that pins `key` for the host: `host key-type key`, with no comment and no line end.
pub(crate) fn pin_line(host: &str, port: u16, key: &PublicKey) -> std::io::Result<String> {
    // `type base64`, without the comment `to_openssh` would add.
    let openssh = key.to_openssh().map_err(std::io::Error::other)?;
    let typed_key = openssh
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!("{} {typed_key}", host_name(host, port)))
}

/// [`learn`], for a caller that holds [`crate::known_hosts_page::writing`].
pub(crate) fn append_pin(
    file: &Path,
    host: &str,
    port: u16,
    key: &PublicKey,
) -> std::io::Result<()> {
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let ends_open = match std::fs::read(file) {
        Ok(bytes) => bytes.last().is_some_and(|last| *last != b'\n'),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let line = format!(
        "{}{}\n",
        if ends_open { "\n" } else { "" },
        pin_line(host, port, key)?,
    );
    // One write of the whole line, in append mode: two connections learning at once do not
    // interleave their lines.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)?
        .write_all(line.as_bytes())
}

/// Where a known host may gain the hybrid key `gained`, over a connection authenticated with
/// `accepted` (ADR-029); `None` when it may not. The files are read now, in the order `verify`
/// reads them, and the first that names the host decides:
/// - it must pin the very key `accepted` is: not only trust an authority that signed its
///   certificate, and never another key;
/// - a file that already pins a hybrid key for the host leaves nothing to gain, even another
///   hybrid key: that would replace the one pinned;
/// - a team's file gains it by the team's hand, the app's own by the person's; when the
///   person's `known_hosts` decides, nothing is offered (it is never written, and a line in the
///   app's own file would not decide);
/// - neither key may be revoked in any file, and every file must read.
pub(crate) fn place_to_gain(
    known: &KnownHosts,
    host: &str,
    port: u16,
    accepted: &Presented,
    gained: &PublicKey,
) -> Option<HostKeyPlace> {
    if !is_hybrid(&gained.algorithm()) || is_hybrid(&accepted.key.algorithm()) {
        return None;
    }
    let contents = known.read(0, host).ok()?;
    let mut keys = accepted.revocable();
    keys.push(gained.key_data());
    if contents
        .iter()
        .any(|read| revoked_in(&read.content, host, port, &keys).is_some())
    {
        return None;
    }
    let plain = accepted.plain();
    let pins_it =
        |read: &Read| check_contents(&read.content, host, port, &plain) == HostFile::Trusted;
    // Every team's file is checked, as `verify` does; the first that trusts the key decides.
    let mut team = None;
    for read in contents.iter().filter(|read| read.team) {
        match check_contents(&read.content, host, port, accepted) {
            HostFile::Trusted => team = team.or(Some(read)),
            HostFile::Unknown => {}
            HostFile::Changed(_) | HostFile::HybridMissing(_) | HostFile::Refused(..) => {
                return None;
            }
        }
    }
    if let Some(read) = team {
        return pins_it(read).then(|| HostKeyPlace::TeamFile {
            file: read.file.clone(),
        });
    }
    for read in contents.iter().filter(|read| !read.team) {
        match check_contents(&read.content, host, port, accepted) {
            HostFile::Trusted => {
                let the_apps = read.file == known.app_file && known.writable().is_ok();
                return (the_apps && pins_it(read)).then_some(HostKeyPlace::AppFile);
            }
            HostFile::Unknown => {}
            HostFile::Changed(_) | HostFile::HybridMissing(_) | HostFile::Refused(..) => {
                return None;
            }
        }
    }
    None
}

/// Whether the app's own file pins `key` for the host.
pub(crate) fn app_file_pins(known: &KnownHosts, host: &str, port: u16, key: &PublicKey) -> bool {
    let presented = Presented {
        key: key.clone(),
        certificate: None,
    };
    read_file(&known.app_file, 0, host).is_ok_and(|content| {
        content.is_some_and(|content| {
            check_contents(&content, host, port, &presented) == HostFile::Trusted
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{
        HostFile, HostKeyTypes, KnownHosts, Presented, Revocation, TeamFile, check_contents,
        host_fields, host_key_types, revoked_in, types_in,
    };
    use crate::HostLineProblem;
    use crate::TransportError;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::{Algorithm, Certificate, EcdsaCurve, PrivateKey, PublicKey};
    use russh::keys::{PublicKeyOrCertificate, parse_public_key_base64};
    use std::path::{Path, PathBuf};

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const OTHER: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X";
    const ECDSA: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHwf2HMM5TRXvo2SQJjsNkiDD5KqiiNjrGVv3UUh+mMT5RHxiRtOnlqvjhQtBq0VpmpCV/PwUdhOig4vkbqAcEc=";
    /// `example.com` hashed, on port 22 and on 2222, with the same salt.
    const HASHED_22: &str = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak=";
    const HASHED_2222: &str = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|cWdlgozUJaXmY2T4RZ/Zx2hQhyE=";
    /// The key the hashed lines above were made for.
    const HASHED_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";

    fn key(encoded: &str) -> PublicKey {
        parse_public_key_base64(encoded).unwrap()
    }

    fn plain(encoded: &str) -> Presented {
        Presented::new(&PublicKeyOrCertificate::PublicKey {
            key: key(encoded),
            hash_alg: None,
        })
    }

    fn check(content: &str, host: &str, port: u16, encoded: &str) -> HostFile {
        check_contents(content, host, port, &plain(encoded))
    }

    // --- Lines, fields and names -----------------------------------------------------------

    #[test]
    fn matches_all_pins_and_reports_the_real_line() {
        let content = format!(
            "# comment\n[server]:2222 ssh-ed25519 {OTHER}\n[server]:2222\tssh-ed25519   {ED} a comment\n"
        );
        assert_eq!(check(&content, "server", 2222, ED), HostFile::Trusted);
        let different = format!("# comment\n[server]:2222 ecdsa-sha2-nistp256 {ECDSA}\n");
        assert_eq!(check(&different, "server", 2222, ED), HostFile::Changed(2));
        assert_eq!(check(&different, "server", 22, ED), HostFile::Unknown);
    }

    /// The line of a changed key counts every line before it: comments, blank lines, lines of
    /// spaces, other hosts, Windows line endings (what `russh`'s helper got wrong).
    #[test]
    fn a_changed_key_names_its_own_line_whatever_comes_before() {
        let content = format!(
            "# a comment\r\n\r\n   \r\n\t# an indented comment\r\nelsewhere ssh-ed25519 {ED}\r\n\
             server ssh-ed25519 {OTHER}\r\n"
        );
        let content = host_fields(content.as_bytes()).unwrap();
        assert_eq!(check(&content, "server", 22, ED), HostFile::Changed(6));
    }

    /// Fields split on any run of spaces and tabs, before and after each field.
    #[test]
    fn tabs_and_repeated_spaces_separate_fields() {
        for line in [
            format!("server\tssh-ed25519\t{ED}\n"),
            format!("server    ssh-ed25519  \t  {ED}   trailing comment\n"),
            format!("  \tserver ssh-ed25519 {ED}\n"),
            format!("@revoked\t\tserver  ssh-ed25519\t{OTHER}\nserver ssh-ed25519 {ED}\n"),
        ] {
            let content = host_fields(line.as_bytes()).unwrap();
            assert_eq!(
                check(&content, "server", 22, ED),
                HostFile::Trusted,
                "{line:?}"
            );
        }
        let changed =
            host_fields(format!("\n\tserver \t ssh-ed25519\t\t{OTHER}\n").as_bytes()).unwrap();
        assert_eq!(check(&changed, "server", 22, ED), HostFile::Changed(2));
        let revoked =
            host_fields(format!("\n@revoked   server\tssh-ed25519  {ED}\n").as_bytes()).unwrap();
        assert_eq!(
            revoked_in(&revoked, "server", 22, &[key(ED).key_data()]),
            Some(Revocation::Revoked(2))
        );
    }

    #[test]
    fn hashes_patterns_and_negations_follow_host_identity() {
        let hashed = format!("{HASHED_22} ssh-ed25519 {HASHED_KEY}\n");
        assert_eq!(
            check(&hashed, "example.com", 22, HASHED_KEY),
            HostFile::Trusted
        );
        assert_eq!(
            check(&hashed, "EXAMPLE.COM", 22, HASHED_KEY),
            HostFile::Trusted
        );
        let port_hash = format!("{HASHED_2222} ssh-ed25519 {HASHED_KEY}\n");
        assert_eq!(
            check(&port_hash, "EXAMPLE.COM", 2222, HASHED_KEY),
            HostFile::Trusted
        );
        assert_eq!(
            check(&port_hash, "example.com", 22, HASHED_KEY),
            HostFile::Unknown
        );
        assert_eq!(
            check(&hashed, "elsewhere.com", 22, HASHED_KEY),
            HostFile::Unknown
        );
        // A hashed name that pins another key is a changed key, on its line.
        let hashed_other = format!("# old\n{HASHED_22} ssh-ed25519 {OTHER}\n");
        assert_eq!(
            check(&hashed_other, "example.com", 22, HASHED_KEY),
            HostFile::Changed(2)
        );
        let patterns = format!("*.example.com,!bad.example.com ssh-ed25519 {OTHER}\n");
        assert_eq!(
            check(&patterns, "GOOD.example.com", 22, HASHED_KEY),
            HostFile::Changed(1)
        );
        assert_eq!(
            check(&patterns, "bad.example.com", 22, HASHED_KEY),
            HostFile::Unknown
        );
        let invalid_hash = "|1|YQ==|YQ== ssh-ed25519 AAAA\n";
        assert!(matches!(
            check(invalid_hash, "example.com", 22, HASHED_KEY),
            HostFile::Refused(1, _)
        ));
    }

    #[test]
    fn invalid_and_unknown_entries_never_authorize_a_host() {
        let invalid = format!("server ssh-ed25519 {ED}\nserver ssh-ed25519 invalid\n");
        assert!(matches!(
            check(&invalid, "server", 22, ED),
            HostFile::Refused(2, _)
        ));
        // A key that does not match the type its line names.
        let mislabelled = format!("server ssh-rsa {ED}\n");
        assert!(matches!(
            check(&mislabelled, "server", 22, ED),
            HostFile::Refused(1, _)
        ));
        let marker = format!("@future server ssh-ed25519 {ED}\n");
        assert!(matches!(
            check(&marker, "server", 22, ED),
            HostFile::Refused(1, HostLineProblem::UnknownMarker)
        ));
        // A broken revoked line refuses even when a plain line trusts the key.
        let broken_revoked = format!("server ssh-ed25519 {ED}\n@revoked server ssh-ed25519 x\n");
        assert!(matches!(
            check(&broken_revoked, "server", 22, ED),
            HostFile::Refused(2, _)
        ));
    }

    /// A post-quantum hybrid host key, as an OpenSSH 10.6 client writes it beside a server's
    /// classical one: ssh-key 0.7.0-rc.13's fixture `mldsa44_ed25519_1.pub` (Apache-2.0 or
    /// MIT). This build reads it (ADR-029).
    const HYBRID: &str = include_str!("../tests/fixtures/openssh/mldsa44_ed25519_1.pub");

    /// The hybrid key's line for `hosts`, as the file has it: type, key and comment.
    fn hybrid(hosts: &str) -> String {
        format!("{hosts} {}\n", HYBRID.trim_end())
    }

    /// The hybrid key's encoded key alone.
    fn hybrid_key() -> &'static str {
        HYBRID.split_whitespace().nth(1).unwrap()
    }

    /// The hybrid key as a server presents it.
    fn hybrid_presented() -> Presented {
        plain(hybrid_key())
    }

    /// A new key pair of `algorithm`, from the system's generator.
    fn random(algorithm: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap()
    }

    #[test]
    fn the_fixture_is_a_hybrid_key_this_build_reads() {
        let key = key(hybrid_key());
        assert_eq!(key.algorithm(), Algorithm::MlDsa44Ed25519);
        assert!(super::is_hybrid(&key.algorithm()) && super::reads(&key.algorithm()));
        assert!(HYBRID.starts_with("ssh-mldsa44-ed25519 "));
        // russh knows ssh-mldsa87-p384, and this build does not read it (ADR-029).
        let p384 = "ssh-mldsa87-p384".parse::<Algorithm>().unwrap();
        assert!(!super::reads(&p384) && !super::is_hybrid(&p384));
        for classical in [Algorithm::Ed25519, P256, Algorithm::Rsa { hash: None }] {
            assert!(super::reads(&classical) && !super::is_hybrid(&classical));
        }
    }

    /// The pinned hybrid key is the only key that authenticates its host (ADR-029): the
    /// classical key beside it, though a line pins it, is a downgrade and blocks, naming the
    /// hybrid line, whichever comes first and however the host is named.
    #[test]
    fn a_pinned_hybrid_key_refuses_the_classical_key_beside_it() {
        let pin = format!("server ssh-ed25519 {ED}\n");
        for (content, hybrid_line) in [
            (format!("{}{pin}", hybrid("server")), 1),
            (format!("{pin}{}", hybrid("server")), 2),
            (format!("{pin}{}", hybrid("other,server")), 2),
            (format!("# old\n{pin}{}", hybrid("*")), 3),
        ] {
            assert_eq!(
                check(&content, "server", 22, ED),
                HostFile::HybridMissing(hybrid_line),
                "{content:?}"
            );
            assert_eq!(
                check_contents(&content, "server", 22, &hybrid_presented()),
                HostFile::Trusted,
                "{content:?}"
            );
        }
        // Alone, the classical key presented is refused the same way.
        assert_eq!(
            check(&hybrid("server"), "server", 22, ED),
            HostFile::HybridMissing(1)
        );
        // A hybrid line for another host, or another port, does not name this one.
        assert_eq!(check(&hybrid("other"), "server", 22, ED), HostFile::Unknown);
        let ported = format!("{pin}{}", hybrid("[server]:2222"));
        assert_eq!(check(&ported, "server", 22, ED), HostFile::Trusted);
    }

    /// Another hybrid key than the one pinned is a changed key, and so is a hybrid key the file
    /// does not pin presented to a host pinned only by its classical key.
    #[test]
    fn another_hybrid_key_is_a_changed_key() {
        let other = random(Algorithm::MlDsa44Ed25519);
        let other = Presented::new(&PublicKeyOrCertificate::PublicKey {
            key: other.public_key().clone(),
            hash_alg: None,
        });
        assert_eq!(
            check_contents(&hybrid("server"), "server", 22, &other),
            HostFile::Changed(1)
        );
        let classical = format!("server ssh-ed25519 {ED}\n");
        assert_eq!(
            check_contents(&classical, "server", 22, &hybrid_presented()),
            HostFile::Changed(1)
        );
    }

    /// What the hop asks a host whose file pins a hybrid key: the deciding file's first hybrid
    /// line is where its absence is named. A file that only names the host's classical key, or
    /// pins an unread type, has none.
    #[test]
    fn a_hybrid_pin_is_found_on_its_line() {
        let both = format!("server ssh-ed25519 {ED}\n{}", hybrid("server"));
        let types = types_in(&both, "server", 22);
        assert_eq!(
            types.pinned,
            Some(vec![Algorithm::Ed25519, Algorithm::MlDsa44Ed25519])
        );
        assert_eq!(types.hybrid, Some(2));
        assert_eq!(types_in(&hybrid("other"), "server", 22).hybrid, None);
        // A hybrid authority or revocation pins nothing.
        for marker in ["@cert-authority", "@revoked"] {
            let line = format!("{marker} {}", hybrid("server"));
            assert_eq!(types_in(&line, "server", 22).hybrid, None, "{marker}");
        }
        let classical = format!("server ssh-ed25519 {ED}\n");
        assert_eq!(types_in(&classical, "server", 22).hybrid, None);
    }

    /// `ssh-mldsa87-p384` is read as a type this build does not read (ADR-029): a line of it
    /// pins its host and never trusts a key, as an authority or a revocation it checks nothing,
    /// and it is never a type to ask for.
    #[test]
    fn an_mldsa87_line_is_read_as_an_unread_type() {
        let p384 = random("ssh-mldsa87-p384".parse().unwrap());
        let line = format!("server {}\n", openssh(&p384));
        assert!(line.starts_with("server ssh-mldsa87-p384 "));
        let itself = Presented::new(&PublicKeyOrCertificate::PublicKey {
            key: p384.public_key().clone(),
            hash_alg: None,
        });
        // Even the very key the line holds is not trusted by it.
        assert_eq!(
            check_contents(&line, "server", 22, &itself),
            HostFile::Changed(1)
        );
        assert_eq!(check(&line, "server", 22, ED), HostFile::Changed(1));
        let pin = format!("server ssh-ed25519 {ED}\n");
        assert_eq!(
            check(&format!("{line}{pin}"), "server", 22, ED),
            HostFile::Trusted
        );
        let types = types_in(&format!("{line}{pin}"), "server", 22);
        assert_eq!(types.pinned, Some(vec![Algorithm::Ed25519]));
        assert_eq!(types.hybrid, None);
        assert_eq!(types_in(&line, "server", 22).pinned, Some(vec![]));
        // As an authority it vouches for no certificate it signed; as a revocation it revokes
        // nothing.
        let host_key = keypair(1);
        let cert = certificate(&host_key, &p384, VALID);
        let authority = format!("@cert-authority {line}");
        assert_eq!(
            check_contents(&authority, "server", 22, &presented(&cert)),
            HostFile::Unknown
        );
        let revoked = format!("@revoked {line}");
        assert_eq!(
            revoked_in(&revoked, "server", 22, &[p384.public_key().key_data()]),
            None
        );
    }

    /// A hybrid key's certificate is trusted wherever a certificate is, even signed by a
    /// classical authority (the padlock, SSH-221, says that is not post-quantum). A host that
    /// pins a hybrid key takes no classical key's certificate, from any authority.
    #[test]
    fn a_hybrid_pin_takes_only_a_hybrid_keys_certificate() {
        let ca = keypair(2);
        let hybrid_host = random(Algorithm::MlDsa44Ed25519);
        let hybrid_cert = certificate(&hybrid_host, &ca, VALID);
        let classical_cert = certificate(&keypair(1), &ca, VALID);
        let authority = format!("@cert-authority server {}\n", openssh(&ca));
        let pinned = format!("{authority}{}", hybrid("server"));
        assert_eq!(
            check_contents(&pinned, "server", 22, &presented(&hybrid_cert)),
            HostFile::Trusted
        );
        assert_eq!(
            check_contents(&pinned, "server", 22, &presented(&classical_cert)),
            HostFile::HybridMissing(2)
        );
        // With no hybrid pin, the authority trusts both, as before.
        for cert in [&hybrid_cert, &classical_cert] {
            assert_eq!(
                check_contents(&authority, "server", 22, &presented(cert)),
                HostFile::Trusted
            );
        }
    }

    /// A hybrid key marked `@revoked` is refused; a hybrid revocation of another key revokes
    /// nothing else.
    #[test]
    fn a_revoked_hybrid_key_is_found() {
        let revoked = format!("@revoked {}", hybrid("server"));
        assert_eq!(
            revoked_in(&revoked, "server", 22, &[key(hybrid_key()).key_data()]),
            Some(Revocation::Revoked(1))
        );
        assert_eq!(
            revoked_in(&revoked, "server", 22, &[key(ED).key_data()]),
            None
        );
    }

    /// Lines that only look like a hybrid one still refuse: the classical key presented, or a
    /// broken key, written under the hybrid type's name; a hybrid key under a classical type's
    /// name or under ssh-mldsa87-p384's; a hybrid type with no key; one cut short.
    #[test]
    fn a_line_that_only_looks_like_a_hybrid_one_still_refuses() {
        let pin = format!("server ssh-ed25519 {ED}\n");
        let hybrid_key = hybrid_key();
        for line in [
            format!("server ssh-mldsa44-ed25519 {ED}\n"),
            "server ssh-mldsa44-ed25519 AAAA\n".to_owned(),
            "server ssh-mldsa44-ed25519 not-base64!\n".to_owned(),
            "server ssh-mldsa44-ed25519\n".to_owned(),
            format!("server ssh-ed25519 {hybrid_key}\n"),
            format!("server ssh-mldsa87-p384 {hybrid_key}\n"),
            format!(
                "server ssh-mldsa44-ed25519 {}\n",
                &hybrid_key[..hybrid_key.len() - 8]
            ),
            format!("server ssh-mldsa44-ed25519 {}\n", &hybrid_key[..36]),
        ] {
            for content in [format!("{pin}{line}"), format!("{line}{pin}")] {
                assert!(
                    matches!(check(&content, "server", 22, ED), HostFile::Refused(..)),
                    "{content:?}"
                );
            }
        }
    }

    /// A type no build reads yet (a future one), written well, still pins its host and never
    /// trusts a key, as SSH-240 read hybrid lines before this build read them.
    #[test]
    fn a_future_types_line_pins_the_host_and_never_trusts_what_it_presents() {
        let name = b"ssh-future-key";
        let mut blob = Vec::new();
        for field in [&name[..], &[1u8; 40][..]] {
            blob.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(field);
        }
        let line = format!(
            "server ssh-future-key {}\n",
            data_encoding::BASE64.encode(&blob)
        );
        assert_eq!(check(&line, "server", 22, ED), HostFile::Changed(1));
        let pin = format!("server ssh-ed25519 {ED}\n");
        assert_eq!(
            check(&format!("{line}{pin}"), "server", 22, ED),
            HostFile::Trusted
        );
        assert_eq!(types_in(&line, "server", 22).pinned, Some(vec![]));
    }

    #[test]
    fn non_utf8_comments_are_ignored_but_invalid_fields_are_rejected() {
        let mut bytes = b"# comment with non-utf8 \xff\nserver ssh-ed25519 ".to_vec();
        bytes.extend_from_slice(ED.as_bytes());
        bytes.extend_from_slice(b" comment with non-utf8 \xff\n");
        let content = host_fields(&bytes).unwrap();
        assert_eq!(check(&content, "server", 22, ED), HostFile::Trusted);
        assert_eq!(host_fields(b"server ssh-ed25519 \xff\n"), Err(1));
    }

    // --- @revoked --------------------------------------------------------------------------

    #[test]
    fn a_revoked_key_is_found_on_its_line_by_name_hash_and_wildcard() {
        let ed = key(ED);
        let revoked = |content: &str, host: &str, port: u16| {
            revoked_in(content, host, port, &[ed.key_data()])
        };
        let content =
            format!("# comment\n\nserver ssh-ed25519 {ED}\n@revoked server ssh-ed25519 {ED}\n");
        assert_eq!(
            revoked(&content, "server", 22),
            Some(Revocation::Revoked(4))
        );
        // Revoked for another host, or another port: not this one's.
        assert_eq!(revoked(&content, "elsewhere", 22), None);
        assert_eq!(revoked(&content, "server", 2222), None);
        let ported = format!("@revoked [server]:2222 ssh-ed25519 {ED}\n");
        assert_eq!(
            revoked(&ported, "server", 2222),
            Some(Revocation::Revoked(1))
        );
        // Every host: a wildcard.
        let everywhere = format!("@revoked * ssh-ed25519 {ED}\n");
        assert_eq!(
            revoked(&everywhere, "anything", 22),
            Some(Revocation::Revoked(1))
        );
        // A hashed name.
        let hashed = format!("@revoked {HASHED_22} ssh-ed25519 {ED}\n");
        assert_eq!(
            revoked(&hashed, "example.com", 22),
            Some(Revocation::Revoked(1))
        );
        assert_eq!(revoked(&hashed, "example.com", 2222), None);
        // Another key revoked for the host: this one is not.
        let another = format!("@revoked server ssh-ed25519 {OTHER}\n");
        assert_eq!(revoked(&another, "server", 22), None);
        // A revoked line that cannot be read refuses: it might have been this key.
        for broken in [
            "@revoked server ssh-ed25519 AAAA\n",
            "@revoked server\n",
            "@revoked |1|YQ==|YQ== ssh-ed25519 AAAA\n",
        ] {
            assert!(
                matches!(
                    revoked(broken, "server", 22),
                    Some(Revocation::Unreadable(1, _))
                ),
                "{broken:?}"
            );
        }
    }

    /// A key revoked for the host refuses only itself: another key revoked does not make the
    /// host known, and does not stop a pin of the key presented.
    #[test]
    fn revoking_another_key_neither_names_the_host_nor_blocks() {
        let revoked_other = format!("@revoked server ssh-ed25519 {OTHER}\n");
        assert_eq!(check(&revoked_other, "server", 22, ED), HostFile::Unknown);
        let and_pinned = format!("{revoked_other}server ssh-ed25519 {ED}\n");
        assert_eq!(check(&and_pinned, "server", 22, ED), HostFile::Trusted);
        assert_eq!(
            types_in(&revoked_other, "server", 22).pinned,
            None,
            "a revoked key pins nothing"
        );
    }

    // --- @cert-authority -------------------------------------------------------------------

    fn keypair(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    /// `ssh-ed25519 <base64>` of a key pair's public half.
    fn openssh(key: &PrivateKey) -> String {
        let text = key.public_key().to_openssh().unwrap();
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    struct CertSpec {
        cert_type: CertType,
        principals: &'static [&'static str],
        valid_after: u64,
        valid_before: u64,
        critical: bool,
    }

    const VALID: CertSpec = CertSpec {
        cert_type: CertType::Host,
        principals: &["server"],
        valid_after: 0,
        valid_before: u64::MAX,
        critical: false,
    };

    fn certificate(host_key: &PrivateKey, authority: &PrivateKey, spec: CertSpec) -> Certificate {
        let mut builder = Builder::new(
            [7u8; 16],
            host_key.public_key().key_data().clone(),
            spec.valid_after,
            spec.valid_before,
        )
        .unwrap();
        builder.cert_type(spec.cert_type).unwrap();
        builder.key_id("test").unwrap();
        if spec.principals.is_empty() {
            builder.all_principals_valid().unwrap();
        }
        for principal in spec.principals {
            builder.valid_principal(*principal).unwrap();
        }
        if spec.critical {
            builder.critical_option("force-command", "true").unwrap();
        }
        builder.sign(authority).unwrap()
    }

    fn presented(cert: &Certificate) -> Presented {
        Presented::new(&PublicKeyOrCertificate::Certificate(cert.clone()))
    }

    /// A certificate signed by an authority the file trusts for the host is trusted, whatever
    /// the file pins (a key since replaced by the certificate's is not a changed key).
    #[test]
    fn a_certificate_from_a_trusted_authority_is_trusted() {
        let (host_key, ca) = (keypair(1), keypair(2));
        let cert = certificate(&host_key, &ca, VALID);
        let check_cert = |content: &str, host: &str, port: u16, cert: &Certificate| {
            check_contents(content, host, port, &presented(cert))
        };
        let trusted = format!("# our CA\n@cert-authority server {}\n", openssh(&ca));
        assert_eq!(check_cert(&trusted, "server", 22, &cert), HostFile::Trusted);
        let and_an_old_pin = format!("server ssh-ed25519 {OTHER}\n{trusted}");
        assert_eq!(
            check_cert(&and_an_old_pin, "server", 22, &cert),
            HostFile::Trusted
        );
        // A wildcard or a hashed name for the authority, and a port.
        let wildcard = format!("@cert-authority *.example.com,server {}\n", openssh(&ca));
        assert_eq!(
            check_cert(&wildcard, "server", 22, &cert),
            HostFile::Trusted
        );
        let ported = format!("@cert-authority [server]:2222 {}\n", openssh(&ca));
        assert_eq!(
            check_cert(&ported, "server", 2222, &cert),
            HostFile::Trusted
        );
        // The authority trusted for another port only: checked as the plain key, unknown.
        assert_eq!(check_cert(&ported, "server", 22, &cert), HostFile::Unknown);
        let for_example = certificate(
            &host_key,
            &ca,
            CertSpec {
                principals: &["example.com"],
                ..VALID
            },
        );
        let hashed = format!("@cert-authority {HASHED_22} {}\n", openssh(&ca));
        assert_eq!(
            check_cert(&hashed, "example.com", 22, &for_example),
            HostFile::Trusted
        );
        // A principal with a wildcard, as OpenSSH allows in host certificates.
        let any_server = certificate(
            &host_key,
            &ca,
            CertSpec {
                principals: &["srv-*", "other"],
                ..VALID
            },
        );
        let any = format!("@cert-authority * {}\n", openssh(&ca));
        assert_eq!(
            check_cert(&any, "srv-12", 22, &any_server),
            HostFile::Trusted
        );
    }

    /// A certificate signed by an authority the file does not trust is checked as the key it
    /// certifies: trusted if pinned, changed if another is, unknown (asked) otherwise.
    #[test]
    fn a_certificate_from_another_authority_is_its_plain_key() {
        let (host_key, ca, stranger) = (keypair(1), keypair(2), keypair(3));
        let cert = certificate(&host_key, &stranger, VALID);
        let authority = format!("@cert-authority server {}\n", openssh(&ca));
        let host_encoded = openssh(&host_key);
        assert_eq!(
            check_contents(&authority, "server", 22, &presented(&cert)),
            HostFile::Unknown
        );
        let pinned = format!("{authority}server {host_encoded}\n");
        assert_eq!(
            check_contents(&pinned, "server", 22, &presented(&cert)),
            HostFile::Trusted
        );
        let other = format!("{authority}server ssh-ed25519 {OTHER}\n");
        assert_eq!(
            check_contents(&other, "server", 22, &presented(&cert)),
            HostFile::Changed(2)
        );
        // An authority line never trusts a plain key, not even the authority's own.
        let ca_as_key = Presented::new(&PublicKeyOrCertificate::PublicKey {
            key: ca.public_key().clone(),
            hash_alg: None,
        });
        assert_eq!(
            check_contents(&authority, "server", 22, &ca_as_key),
            HostFile::Unknown
        );
    }

    /// Each way a certificate from a trusted authority can still be wrong blocks, naming the
    /// authority's line and why; none falls back to "unknown, ask".
    #[test]
    fn a_trusted_authoritys_certificate_that_is_not_valid_blocks() {
        let (host_key, ca) = (keypair(1), keypair(2));
        let content = format!("\n@cert-authority * {}\n", openssh(&ca));
        let refused = |cert: Certificate, host: &str, why: &str| match check_contents(
            &content,
            host,
            22,
            &presented(&cert),
        ) {
            HostFile::Refused(2, HostLineProblem::Certificate(problem)) => {
                let message = problem.to_string();
                assert!(message.contains(why), "{why}: {message}")
            }
            other => panic!("{why}: expected a refusal on line 2, got {other:?}"),
        };
        let now = super::now();
        let with = |spec: CertSpec| certificate(&host_key, &ca, spec);
        refused(
            with(CertSpec {
                valid_after: 1,
                valid_before: now - 60,
                ..VALID
            }),
            "server",
            "has expired",
        );
        refused(
            with(CertSpec {
                valid_after: now + 3600,
                ..VALID
            }),
            "server",
            "not valid yet",
        );
        refused(
            with(VALID),
            "elsewhere",
            "is not for elsewhere (it names server)",
        );
        refused(
            with(CertSpec {
                cert_type: CertType::User,
                ..VALID
            }),
            "server",
            "not a host certificate",
        );
        refused(
            with(CertSpec {
                principals: &[],
                ..VALID
            }),
            "server",
            "names no host",
        );
        refused(
            with(CertSpec {
                critical: true,
                ..VALID
            }),
            "server",
            "critical options",
        );
        // A signature that does not verify: one byte of it changed.
        let mut bytes = with(VALID).to_bytes().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        refused(
            Certificate::from_bytes(&bytes).unwrap(),
            "server",
            "signature that does not verify",
        );
    }

    // --- What a hop asks for ---------------------------------------------------------------

    const P256: Algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    const RSA: Algorithm = Algorithm::Rsa { hash: None };

    #[test]
    fn pinned_types_follow_the_hosts_lines_by_port_hash_wildcard_and_negation() {
        let content = format!(
            "# server ssh-ed25519 {ED}\n\
             server ecdsa-sha2-nistp256 {ECDSA}\n\
             [server]:2222 ssh-rsa AAAA\n\
             server,other ssh-rsa AAAA\n\
             server ecdsa-sha2-nistp256 {ECDSA}\n\
             *.example.com,!bad.example.com ssh-ed25519 {ED}\n\
             {HASHED_22} ecdsa-sha2-nistp256 {ECDSA}\n\
             {HASHED_2222} ssh-rsa AAAA\n"
        );
        let pinned = |host: &str, port: u16| types_in(&content, host, port).pinned;
        // In line order, each type once; another port is another host.
        assert_eq!(pinned("server", 22), Some(vec![P256, RSA]));
        assert_eq!(pinned("server", 2222), Some(vec![RSA]));
        assert_eq!(pinned("other", 22), Some(vec![RSA]));
        assert_eq!(
            pinned("GOOD.example.com", 22),
            Some(vec![Algorithm::Ed25519])
        );
        assert_eq!(pinned("bad.example.com", 22), None);
        // Hashed names, with and without a port.
        assert_eq!(pinned("example.com", 22), Some(vec![P256]));
        assert_eq!(pinned("example.com", 2222), Some(vec![RSA]));
        assert_eq!(pinned("nowhere", 22), None);
    }

    #[test]
    fn markers_pin_no_type_and_an_authority_asks_for_certificates() {
        let content = format!(
            "@revoked server ssh-rsa AAAA\n@cert-authority server ssh-ed25519 {ED}\n@revoked\n"
        );
        let types = types_in(&content, "server", 22);
        assert_eq!(types.pinned, None);
        assert!(types.certificates);
        assert!(!types_in(&content, "elsewhere", 22).certificates);
        let with_pin = format!("{content}server ecdsa-sha2-nistp256 {ECDSA}\n");
        assert_eq!(types_in(&with_pin, "server", 22).pinned, Some(vec![P256]));
        // A line verify refuses (an invalid hash, an unknown marker) makes the file decide,
        // with nothing pinned.
        assert_eq!(
            types_in("|1|YQ==|YQ== ssh-rsa AAAA\n", "server", 22).pinned,
            Some(vec![])
        );
        assert_eq!(
            types_in("@future server ssh-rsa AAAA\n", "server", 22).pinned,
            Some(vec![])
        );
    }

    /// A folder of files for one test, removed afterwards.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("spelaion-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_first_file_that_pins_the_host_decides_its_types() {
        let dir = Dir::new("pinned");
        let team = dir.write("team", format!("server ecdsa-sha2-nistp256 {ECDSA}\n"));
        let user = dir.write(
            "user",
            format!(
                "server ssh-ed25519 {ED}\nelsewhere ssh-rsa AAAA\n\
                 @cert-authority elsewhere ssh-ed25519 {ED}\n"
            ),
        );
        let known = KnownHosts {
            team_files: vec![team_file(team)],
            user_file: Some(user),
            app_file: dir.0.join("missing"),
        };
        assert_eq!(
            host_key_types(&known, "server", 22),
            HostKeyTypes {
                pinned: vec![P256],
                certificates: false,
                hybrid: None,
            }
        );
        assert_eq!(
            host_key_types(&known, "elsewhere", 22),
            HostKeyTypes {
                pinned: vec![RSA],
                certificates: true,
                hybrid: None,
            }
        );
        assert_eq!(
            host_key_types(&known, "unknown", 22),
            HostKeyTypes::default()
        );
    }

    // --- verify ----------------------------------------------------------------------------

    /// Answers unknown hosts as told, and counts how many times it was asked.
    struct Person {
        accepts: bool,
        asked: std::sync::Mutex<usize>,
    }

    #[async_trait::async_trait]
    impl crate::Interaction for Person {
        async fn confirm_unknown_host(&self, _host: &crate::HostInfo) -> bool {
            *self.asked.lock().unwrap() += 1;
            self.accepts
        }

        async fn ask_secret(&self, _request: &crate::SecretRequest) -> Option<crate::Secret> {
            None
        }
    }

    /// What `verify` says of `presented` for `server` on port 22 (the error's message), and
    /// how many times the person (who answers `accepts`) was asked.
    async fn verify_with(
        known: &KnownHosts,
        presented: &PublicKeyOrCertificate,
        accepts: bool,
    ) -> (Result<(), TransportError>, usize) {
        let (result, asked) = proof_with(known, presented, accepts).await;
        (result.map(drop), asked)
    }

    /// What `verify` says of `presented` for `server` on port 22: what the key proves (AUTH-10),
    /// or the error; and how many times the person (who answers `accepts`) was asked.
    async fn proof_with(
        known: &KnownHosts,
        presented: &PublicKeyOrCertificate,
        accepts: bool,
    ) -> (Result<crate::HostKeyProof, TransportError>, usize) {
        let person = std::sync::Arc::new(Person {
            accepts,
            asked: std::sync::Mutex::new(0),
        });
        let ui: std::sync::Arc<dyn crate::Interaction> = person.clone();
        let outcome = std::sync::Mutex::new(None);
        let log = crate::log::Log::default();
        let result = super::verify(known, &ui, 0, "server", 22, presented, &outcome, &log)
            .await
            .ok_or_else(|| outcome.into_inner().unwrap().expect("a refusal says why"));
        let asked = *person.asked.lock().unwrap();
        (result, asked)
    }

    fn accepted(outcome: (Result<(), TransportError>, usize), asked: usize) {
        match outcome {
            (Ok(()), n) if n == asked => {}
            other => panic!("expected accepted after {asked} questions, got {other:?}"),
        }
    }

    fn ed() -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::PublicKey {
            key: key(ED),
            hash_alg: None,
        }
    }

    /// A team's file as a caller that trusts all of it passes it: its text as it is on disk.
    fn team_file(file: PathBuf) -> TeamFile {
        TeamFile {
            text: std::fs::read_to_string(&file).unwrap(),
            file,
        }
    }

    /// A team's file is checked as its caller gave it, never read from disk: what the caller
    /// left out (an entry not trusted, as an empty line) pins nothing, and lines keep their
    /// numbers. An entry added to the file on disk after it was given is not used either.
    #[tokio::test]
    async fn a_teams_file_is_checked_as_given_never_read_from_disk() {
        let dir = Dir::new("team-as-given");
        let user = dir.write("user", format!("server ssh-ed25519 {ED}\n"));
        // On disk the team pins another key; the caller trusted none of it.
        let file = dir.write("team", format!("server ssh-ed25519 {OTHER}\n"));
        let known = |text: String| KnownHosts {
            team_files: vec![TeamFile {
                file: file.clone(),
                text,
            }],
            user_file: Some(user.clone()),
            app_file: dir.0.join("missing"),
        };
        // The entry not trusted is an empty line: the user's file decides.
        verify_with(&known("\n".into()), &ed(), false)
            .await
            .0
            .unwrap();
        // What was given decides, with its own line numbers, whatever the disk says.
        let given = format!("# reviewed\n\nserver ssh-ed25519 {OTHER}\n");
        match verify_with(&known(given), &ed(), false).await.0 {
            Err(TransportError::HostKeyChanged {
                file: named, line, ..
            }) => assert_eq!((named, line), (file.clone(), 3)),
            other => panic!("expected the team's pin at line 3, got {other:?}"),
        }
        // A pin given verifies the host even though the file on disk is gone.
        std::fs::remove_file(&file).unwrap();
        let given = format!("server ssh-ed25519 {ED}\n");
        let known = KnownHosts {
            user_file: None,
            ..known(given)
        };
        let (result, asked) = verify_with(&known, &ed(), true).await;
        result.unwrap();
        assert_eq!(asked, 0, "the team's pin verified it");
    }

    /// What `verify` says of the key `ED` for `server`, with these teams' files (in order) and
    /// a user's file that pins `ED`; an unknown host is refused (no dialog).
    async fn verdict(team_files: Vec<PathBuf>, dir: &Path) -> Result<(), TransportError> {
        let user = dir.join("user");
        std::fs::write(&user, format!("server ssh-ed25519 {ED}\n")).unwrap();
        let known = KnownHosts {
            team_files: team_files.into_iter().map(team_file).collect(),
            user_file: Some(user),
            app_file: dir.join("missing"),
        };
        verify_with(&known, &ed(), false).await.0
    }

    /// With several folders open (SpelaionDB's ADR-075), every folder's file is read: a key
    /// any of them pins differently blocks, whichever comes first and whatever the others or
    /// the user's own file say. One folder's file decides as before.
    #[tokio::test]
    async fn a_key_any_open_folder_pins_differently_blocks() {
        let dir = Dir::new("folders-hosts");
        let a = dir.write("a", format!("server ssh-ed25519 {ED}\n"));
        let b = dir.write("b", format!("server ssh-ed25519 {OTHER}\n"));
        let silent = dir.write("silent", format!("elsewhere ssh-ed25519 {OTHER}\n"));
        let blocked_by = |result: Result<(), TransportError>, file: &Path| match result {
            Err(TransportError::HostKeyChanged { file: named, .. }) => assert_eq!(named, file),
            other => panic!(
                "expected a changed key in {}, got {other:?}",
                file.display()
            ),
        };

        // One folder: its pin decides, as before several could be open.
        verdict(vec![a.clone()], &dir.0).await.unwrap();
        blocked_by(verdict(vec![b.clone()], &dir.0).await, &b);
        // Two: the folder that pins another key blocks, in either order, even though the
        // other folder and the user's file pin the key presented.
        blocked_by(verdict(vec![a.clone(), b.clone()], &dir.0).await, &b);
        blocked_by(verdict(vec![b.clone(), a.clone()], &dir.0).await, &b);
        // A folder that does not name the host leaves it to the others.
        verdict(vec![silent.clone(), a.clone()], &dir.0)
            .await
            .unwrap();
        // No folder names it: the user's file decides, as before.
        verdict(vec![silent.clone()], &dir.0).await.unwrap();
        verdict(Vec::new(), &dir.0).await.unwrap();
    }

    fn revoked_at(result: Result<(), TransportError>, file: &Path, at: usize) {
        match result {
            Err(TransportError::HostKeyRevoked {
                file: named, line, ..
            }) => {
                assert_eq!((named.as_path(), line), (file, at));
            }
            other => panic!(
                "expected a revoked key in {}:{at}, got {other:?}",
                file.display()
            ),
        }
    }

    /// A key revoked in any file is refused, whatever the files before or after it trust: the
    /// first file that names the host does not stop the others from being read for it. It is
    /// never asked, and nothing is learned.
    #[tokio::test]
    async fn a_revoked_key_is_refused_whichever_file_revokes_it() {
        let dir = Dir::new("revoked-anywhere");
        let pin = format!("server ssh-ed25519 {ED}\n");
        let revoke = format!("# old key\n@revoked server ssh-ed25519 {ED}\n");

        // A team pins it, the user's file revokes it (the teams' pin used to decide alone).
        let team = dir.write("team", &pin);
        let user = dir.write("user", &revoke);
        let known = KnownHosts {
            team_files: vec![team_file(team)],
            user_file: Some(user.clone()),
            app_file: dir.0.join("app"),
        };
        let (result, asked) = verify_with(&known, &ed(), true).await;
        revoked_at(result, &user, 2);
        assert_eq!(asked, 0);

        // The user's file pins it, our own file revokes it (the user's used to decide alone).
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.write("user", &pin)),
            app_file: dir.write("app", &revoke),
        };
        revoked_at(verify_with(&known, &ed(), true).await.0, &known.app_file, 2);

        // A team revokes it and nothing else names the host: refused, not asked.
        let team = dir.write("team", &revoke);
        let nothing = dir.0.join("nothing");
        let known = KnownHosts {
            team_files: vec![team_file(team.clone())],
            user_file: None,
            app_file: nothing.clone(),
        };
        let (result, asked) = verify_with(&known, &ed(), true).await;
        revoked_at(result, &team, 2);
        assert_eq!(asked, 0, "a revoked key is never 'unknown'");
        assert!(!nothing.exists(), "nothing learned");

        // Revoked for every host by a wildcard, after a pin in the same file: the same.
        let user = dir.write("user", format!("{pin}@revoked * ssh-ed25519 {ED}\n"));
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(user.clone()),
            app_file: nothing,
        };
        revoked_at(verify_with(&known, &ed(), true).await.0, &user, 2);

        // The message says so, with the file and the line.
        let message = verify_with(&known, &ed(), true)
            .await
            .0
            .unwrap_err()
            .to_string();
        assert!(message.contains("REVOKED"), "{message}");
        assert!(
            message.contains(&format!("{}:2", user.display())),
            "{message}"
        );
    }

    /// A certificate is refused when its authority is revoked, or the key it certifies is,
    /// though another file trusts the authority.
    #[tokio::test]
    async fn a_certificate_is_refused_when_its_key_or_authority_is_revoked() {
        let dir = Dir::new("revoked-certificate");
        let (host_key, ca) = (keypair(1), keypair(2));
        let cert = PublicKeyOrCertificate::Certificate(certificate(&host_key, &ca, VALID));
        let team = dir.write("team", format!("@cert-authority server {}\n", openssh(&ca)));
        let known = |user: PathBuf| KnownHosts {
            team_files: vec![team_file(team.clone())],
            user_file: Some(user),
            app_file: dir.0.join("app"),
        };

        // Trusted while nothing revokes it.
        accepted(
            verify_with(&known(dir.write("user", "")), &cert, false).await,
            0,
        );

        let user = dir.write("user", format!("@revoked * {}\n", openssh(&ca)));
        revoked_at(
            verify_with(&known(user.clone()), &cert, true).await.0,
            &user,
            1,
        );
        let user = dir.write(
            "user",
            format!("\n@revoked server {}\n", openssh(&host_key)),
        );
        revoked_at(
            verify_with(&known(user.clone()), &cert, true).await.0,
            &user,
            2,
        );
    }

    /// An authority the files do not trust: the certificate is its plain key, unknown, asked
    /// with that key's fingerprint, and that plain key is what our file learns.
    #[tokio::test]
    async fn an_unknown_authoritys_certificate_is_asked_and_its_key_learned() {
        let dir = Dir::new("unknown-authority");
        let (host_key, ca, stranger) = (keypair(1), keypair(2), keypair(3));
        let cert = PublicKeyOrCertificate::Certificate(certificate(&host_key, &stranger, VALID));
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.write("user", format!("@cert-authority * {}\n", openssh(&ca)))),
            app_file: dir.0.join("app").join("known_hosts"),
        };
        // Refused by a person who does not accept it.
        let (result, asked) = verify_with(&known, &cert, false).await;
        assert!(
            matches!(result, Err(TransportError::HostKeyRejected { .. })),
            "{result:?}"
        );
        assert_eq!(asked, 1);
        assert!(!known.app_file.exists());
        // Accepted: the plain key is learned, and the next time it is trusted without asking.
        accepted(verify_with(&known, &cert, true).await, 1);
        let learned = std::fs::read_to_string(&known.app_file).unwrap();
        assert_eq!(learned, format!("server {}\n", openssh(&host_key)));
        accepted(verify_with(&known, &cert, false).await, 0);
    }

    /// Our own file: a new one begins with its line (no empty line first, as `russh`'s helper
    /// wrote), a file whose last line has no end gets one, and nothing else is written.
    #[tokio::test]
    async fn learning_writes_one_whole_line_to_our_file_only() {
        let dir = Dir::new("learn");
        let user_content = format!("elsewhere ssh-ed25519 {OTHER}");
        let user = dir.write("user", &user_content);
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(user.clone()),
            app_file: dir.0.join("app").join("known_hosts"),
        };
        accepted(verify_with(&known, &ed(), true).await, 1);
        let line = format!("server ssh-ed25519 {ED}\n");
        assert_eq!(std::fs::read_to_string(&known.app_file).unwrap(), line);
        assert_eq!(
            std::fs::read_to_string(&user).unwrap(),
            user_content,
            "the user's file is never written"
        );

        std::fs::write(&known.app_file, &user_content).unwrap();
        accepted(verify_with(&known, &ed(), true).await, 1);
        assert_eq!(
            std::fs::read_to_string(&known.app_file).unwrap(),
            format!("{user_content}\n{line}")
        );
    }

    // --- Post-quantum hybrid keys (ADR-029) ------------------------------------------------

    fn hybrid_key_presented() -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::PublicKey {
            key: key(hybrid_key()),
            hash_alg: None,
        }
    }

    /// The person's `known_hosts` as OpenSSH 10.6 leaves it, the classical key and the hybrid
    /// key it learned beside it: the hybrid key authenticates the host, with no question, and
    /// the classical key is refused, naming the hybrid line. Nothing is written anywhere.
    #[tokio::test]
    async fn a_hybrid_key_openssh_pinned_is_the_only_one_accepted() {
        let dir = Dir::new("hybrid-pinned");
        let content = format!("server ssh-ed25519 {ED}\n{}", hybrid("server"));
        let user = dir.write("user", &content);
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(user.clone()),
            app_file: dir.0.join("app"),
        };
        assert_eq!(
            host_key_types(&known, "server", 22).hybrid,
            Some(super::HybridPin {
                file: user.clone(),
                line: 2
            })
        );
        accepted(verify_with(&known, &hybrid_key_presented(), true).await, 0);
        let (result, asked) = verify_with(&known, &ed(), true).await;
        match result {
            Err(TransportError::HybridHostKeyMissing { file, line, .. }) => {
                assert_eq!((file, line), (user.clone(), 2));
            }
            other => panic!("the classical key must be refused, got {other:?}"),
        }
        assert_eq!(asked, 0, "a missing hybrid key is never asked about");
        assert_eq!(std::fs::read_to_string(&user).unwrap(), content);
        assert!(!known.app_file.exists());
    }

    /// A team's file that pins a hybrid key refuses the classical key, even when the person's
    /// own file trusts it: every team's file is checked first.
    #[tokio::test]
    async fn a_teams_hybrid_pin_cannot_be_outvoted_by_a_classical_one() {
        let dir = Dir::new("hybrid-team");
        let team = dir.write("team", hybrid("server"));
        let user = dir.write("user", format!("server ssh-ed25519 {ED}\n"));
        let known = KnownHosts {
            team_files: vec![team_file(team.clone())],
            user_file: Some(user),
            app_file: dir.0.join("app"),
        };
        assert!(matches!(
            verify_with(&known, &ed(), true).await,
            (Err(TransportError::HybridHostKeyMissing { file, line: 1, .. }), 0) if file == team
        ));
        accepted(verify_with(&known, &hybrid_key_presented(), true).await, 0);
    }

    /// Nothing hybrid is written to the app's own file while SpelaionDB cannot read it
    /// (ADR-029, point 2): an unknown host that presents a hybrid key anyway is refused before
    /// the person is asked, and no file is created.
    #[tokio::test]
    async fn an_unknown_hosts_hybrid_key_is_never_stored() {
        const {
            assert!(
                !super::HYBRID_LINES_WRITTEN,
                "ADR-029's point 2 still waits"
            )
        };
        let dir = Dir::new("hybrid-unknown");
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: None,
            app_file: dir.0.join("app").join("known_hosts"),
        };
        let (result, asked) = verify_with(&known, &hybrid_key_presented(), true).await;
        assert!(
            matches!(
                &result,
                Err(TransportError::Hop {
                    problem: crate::HopProblem::FingerprintNotStored { .. },
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(asked, 0);
        assert!(!known.app_file.exists());
        // A classical key is asked and learned, as before.
        accepted(verify_with(&known, &ed(), true).await, 1);
        assert_eq!(
            std::fs::read_to_string(&known.app_file).unwrap(),
            format!("server ssh-ed25519 {ED}\n")
        );
    }

    // --- what an accepted key proves (AUTH-10, SSH-221) --------------------------------------

    /// What `verify` says a key proves, with the user's file holding `content`; it must be
    /// accepted without a question.
    async fn proves(content: &str, presented: &PublicKeyOrCertificate) -> crate::HostKeyProof {
        // A folder of its own for each call: the tests run at the same time.
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = Dir::new(&format!("proof-{call}"));
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.write("user", content)),
            app_file: dir.0.join("missing"),
        };
        let (result, asked) = proof_with(&known, presented, false).await;
        assert_eq!(asked, 0, "{content}");
        result.unwrap_or_else(|e| panic!("refused with {content}: {e}"))
    }

    fn as_certificate(cert: &Certificate) -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::Certificate(cert.clone())
    }

    fn hybrid_type() -> String {
        Algorithm::MlDsa44Ed25519.to_string()
    }

    /// A pinned key is post-quantum when it is a hybrid key, and only then.
    #[tokio::test]
    async fn a_pinned_key_is_post_quantum_only_when_hybrid() {
        assert_eq!(
            proves(&format!("server ssh-ed25519 {ED}\n"), &ed()).await,
            crate::HostKeyProof::Key {
                algorithm: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
        assert_eq!(
            proves(&hybrid("server"), &hybrid_key_presented()).await,
            crate::HostKeyProof::Key {
                algorithm: hybrid_type(),
                post_quantum: true,
            }
        );
        // OpenSSH 10.6's file, the classical key beside the hybrid one: the hybrid one it is.
        let both = format!("server ssh-ed25519 {ED}\n{}", hybrid("server"));
        assert!(proves(&both, &hybrid_key_presented()).await.post_quantum());
        // A classical authority for another host takes nothing away.
        let elsewhere = format!(
            "@cert-authority other {}\n{}",
            openssh(&keypair(2)),
            hybrid("server")
        );
        assert!(
            proves(&elsewhere, &hybrid_key_presented())
                .await
                .post_quantum()
        );
    }

    /// A certificate is post-quantum only when both its key and its authority's are hybrid.
    #[tokio::test]
    async fn a_certificate_is_post_quantum_only_with_a_hybrid_authority() {
        let classical_ca = keypair(2);
        let hybrid_ca = random(Algorithm::MlDsa44Ed25519);
        let hybrid_host = random(Algorithm::MlDsa44Ed25519);
        let trusting = |ca: &PrivateKey| format!("@cert-authority server {}\n", openssh(ca));

        // A hybrid key's certificate from a classical authority (the hybrid test server's).
        let cert = certificate(&hybrid_host, &classical_ca, VALID);
        assert_eq!(
            proves(&trusting(&classical_ca), &as_certificate(&cert)).await,
            crate::HostKeyProof::Certificate {
                algorithm: hybrid_type(),
                authority: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
        // The same key's from a hybrid authority.
        let cert = certificate(&hybrid_host, &hybrid_ca, VALID);
        assert_eq!(
            proves(&trusting(&hybrid_ca), &as_certificate(&cert)).await,
            crate::HostKeyProof::Certificate {
                algorithm: hybrid_type(),
                authority: hybrid_type(),
                post_quantum: true,
            }
        );
        // A classical key's from a hybrid authority.
        let cert = certificate(&keypair(1), &hybrid_ca, VALID);
        assert_eq!(
            proves(&trusting(&hybrid_ca), &as_certificate(&cert)).await,
            crate::HostKeyProof::Certificate {
                algorithm: "ssh-ed25519".into(),
                authority: hybrid_type(),
                post_quantum: false,
            }
        );
    }

    /// A classical authority trusted for the host could vouch for any key: a pinned hybrid key,
    /// or a hybrid certificate from a hybrid authority, is then not post-quantum, wherever the
    /// authority's line is.
    #[tokio::test]
    async fn a_classical_authority_trusted_for_the_host_takes_the_post_quantum_away() {
        let classical_ca = keypair(2);
        let hybrid_ca = random(Algorithm::MlDsa44Ed25519);
        let classical = format!("@cert-authority server {}\n", openssh(&classical_ca));
        let under = crate::HostKeyProof::ClassicalAuthorityTrusted {
            algorithm: hybrid_type(),
        };
        // The pinned hybrid key, presented, beside the classical authority.
        let pinned = format!("{classical}{}", hybrid("server"));
        assert_eq!(proves(&pinned, &hybrid_key_presented()).await, under);
        // An authority for every host counts too.
        let any = format!(
            "@cert-authority * {}\n{}",
            openssh(&classical_ca),
            hybrid("server")
        );
        assert_eq!(proves(&any, &hybrid_key_presented()).await, under);
        // A hybrid certificate from a hybrid authority, with a classical one trusted beside it.
        let hybrid_host = random(Algorithm::MlDsa44Ed25519);
        let cert = certificate(&hybrid_host, &hybrid_ca, VALID);
        let both = format!(
            "@cert-authority server {}\n{classical}",
            openssh(&hybrid_ca)
        );
        assert_eq!(
            proves(&both, &as_certificate(&cert)).await,
            crate::HostKeyProof::ClassicalAuthorityTrusted {
                algorithm: hybrid_type(),
            }
        );
        // In another file than the one that pins the key: a team's that vouches for the host.
        let dir = Dir::new("proof-team");
        let known = KnownHosts {
            team_files: vec![TeamFile {
                file: dir.0.join("team"),
                text: classical.clone(),
            }],
            user_file: Some(dir.write("user", hybrid("server"))),
            app_file: dir.0.join("missing"),
        };
        let (result, _) = proof_with(&known, &hybrid_key_presented(), false).await;
        assert_eq!(result.unwrap(), under);
        // A classical key under the classical authority is said for its own key.
        let classical_pin = format!("{classical}server ssh-ed25519 {ED}\n");
        assert_eq!(
            proves(&classical_pin, &ed()).await,
            crate::HostKeyProof::Key {
                algorithm: "ssh-ed25519".into(),
                post_quantum: false,
            }
        );
    }

    /// A certificate no trusted authority signed is trusted as its plain key: said as the key,
    /// not as a certificate.
    #[tokio::test]
    async fn a_certificate_trusted_by_its_pinned_key_is_said_as_the_key() {
        let hybrid_ca = random(Algorithm::MlDsa44Ed25519);
        let hybrid_host = random(Algorithm::MlDsa44Ed25519);
        let cert = certificate(&hybrid_host, &hybrid_ca, VALID);
        let pin = format!("server {}\n", openssh(&hybrid_host));
        assert_eq!(
            proves(&pin, &as_certificate(&cert)).await,
            crate::HostKeyProof::Key {
                algorithm: hybrid_type(),
                post_quantum: true,
            }
        );
    }

    /// Nothing is proved by a key that was not accepted.
    #[tokio::test]
    async fn a_refused_key_proves_nothing() {
        let dir = Dir::new("proof-refused");
        let known = KnownHosts {
            team_files: Vec::new(),
            user_file: Some(dir.write("user", format!("server ssh-ed25519 {OTHER}\n"))),
            app_file: dir.0.join("missing"),
        };
        assert!(proof_with(&known, &ed(), true).await.0.is_err());
        assert!(
            proof_with(&known, &hybrid_key_presented(), true)
                .await
                .0
                .is_err()
        );
    }
}

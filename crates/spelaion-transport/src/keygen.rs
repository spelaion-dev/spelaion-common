//! Making, inspecting and changing key files (AUTH-9, SSH-136, SSH-265): a new key pair of a
//! type and size the person chooses (Ed25519, ECDSA P-256, P-384 or P-521, RSA 2048, 3072 or
//! 4096, or the post-quantum hybrid `ssh-mldsa44-ed25519` of ADR-029, SSH-220), saved as
//! OpenSSH and PuTTY private keys and OpenSSH and RFC 4716 public keys (PuTTY's format holds no
//! hybrid key); a key
//! described by its type, size, fingerprints and randomart; its comment or passphrase changed;
//! a key saved in another format; its public half.
//!
//! A private key never leaves this machine, and no description of one holds any of it. Every
//! file written is new, or written beside the one it replaces, read back, and only then put in
//! its place; nothing is written over. On Unix a private key's file is readable by its owner
//! alone; on Windows it gets the folder's permissions (a user's profile is theirs). Keys and
//! salts come from the system's generator (`russh::keys::key::safe_rng`).

use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::rand_core::Rng as _;
use russh::keys::ssh_key::{Cipher, EcdsaCurve, Kdf, LineEnding};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};

use crate::Secret;
use crate::auth::{decode_key, public_key_of};
use crate::ppk::{self, Argon2Settings};
use crate::rfc4716;

/// A setting of a key's derivation from its passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfSetting {
    /// OpenSSH's bcrypt rounds.
    BcryptRounds,
    /// A PuTTY key's Argon2id memory, in KiB.
    Argon2Memory,
    /// A PuTTY key's Argon2id passes.
    Argon2Passes,
    /// A PuTTY key's Argon2id parallelism (lanes).
    Argon2Parallelism,
}

impl fmt::Display for KdfSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BcryptRounds => "the key-derivation rounds",
            Self::Argon2Memory => "Argon2's memory (KiB)",
            Self::Argon2Passes => "Argon2's passes",
            Self::Argon2Parallelism => "Argon2's parallelism",
        })
    }
}

/// Why a key file was not made, read or changed. Never holds a passphrase or a private key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileError {
    #[error("{path} exists already: nothing was written over it")]
    Exists { path: String },
    #[error("{path}: {message}")]
    Io { path: String, message: String },
    #[error("{path}: the passphrase does not open it")]
    WrongPassphrase { path: String },
    /// The key has a passphrase, and none was given.
    #[error("{path} has a passphrase: it is needed to open the key")]
    PassphraseNeeded { path: String },
    /// It is not a key the key library reads, or the library could not write it: its words.
    #[error("{path}: {detail}")]
    NotAKey { path: String, detail: String },
    /// Its public half is in no `.pub`, and the key has a passphrase.
    #[error("{path}: its public half cannot be read without its passphrase")]
    NeedsPassphrase { path: String },
    /// The text given is not a public key: the key library's words.
    #[error("the public key: {detail}")]
    NotAPublicKey { detail: String },
    #[error("{path}: what was written does not read back, so nothing was replaced")]
    NotReadBack { path: String },
    /// RSA keys are made of 2048, 3072 or 4096 bits, never fewer.
    #[error("an RSA key is made of 2048, 3072 or 4096 bits, not {bits}")]
    RsaSize { bits: u32 },
    /// Neither private format was chosen: the key would be lost.
    #[error("choose a format for the private key: without one the key would be lost")]
    NoPrivateFormat,
    #[error("{setting} must be from {min} to {max}, not {value}")]
    OutOfRange {
        setting: KdfSetting,
        value: u32,
        min: u32,
        max: u32,
    },
    /// A PEM or PKCS#8 key holds no comment.
    #[error("{path}: a key in this format holds no comment; save it as OpenSSH first")]
    NoComment { path: String },
    /// PuTTY's format has no such key, and PuTTY reads none (ADR-029): a post-quantum hybrid key.
    #[error("PuTTY's format holds no {algorithm} key: keep it as OpenSSH")]
    NotForPutty { algorithm: String },
}

fn io(path: &Path, error: &std::io::Error) -> KeyFileError {
    KeyFileError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

// ----------------------------------------------------------------------------- what to make

/// An ECDSA key's curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCurve {
    P256,
    P384,
    P521,
}

impl KeyCurve {
    fn ecdsa(self) -> EcdsaCurve {
        match self {
            Self::P256 => EcdsaCurve::NistP256,
            Self::P384 => EcdsaCurve::NistP384,
            Self::P521 => EcdsaCurve::NistP521,
        }
    }

    fn bits(self) -> u32 {
        match self {
            Self::P256 => 256,
            Self::P384 => 384,
            Self::P521 => 521,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }
}

/// The sizes an RSA key is made in. Nothing under 2048 bits.
pub const RSA_SIZES: [u32; 3] = [2048, 3072, 4096];

/// The kind of key to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519,
    Ecdsa(KeyCurve),
    /// One of [`RSA_SIZES`].
    Rsa {
        bits: u32,
    },
    /// `ssh-mldsa44-ed25519`, a post-quantum hybrid key (ADR-029): ML-DSA-44 and Ed25519, both
    /// signing. Offered, never the default: OpenSSH 10.6 or later, Bitvise 9.67 or later and
    /// Go's SSH accept it; older OpenSSH, Dropbear, libssh and PuTTY do not.
    MlDsa44Ed25519,
}

impl KeyKind {
    /// Whether it is a post-quantum hybrid key, which PuTTY's format does not hold.
    fn is_hybrid(self) -> bool {
        match self {
            Self::MlDsa44Ed25519 => true,
            Self::Ed25519 | Self::Ecdsa(_) | Self::Rsa { .. } => false,
        }
    }
}

/// Whether `key` is a post-quantum hybrid key (ADR-029): `ssh-mldsa44-ed25519`. Pageant and
/// KeePassXC cannot hold one, and PuTTY's format has none.
pub fn is_hybrid_key(key: &PublicKey) -> bool {
    crate::hostkeys::is_hybrid(&key.algorithm())
}

/// OpenSSH's derivation of a private key's encryption from its passphrase: bcrypt's rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpensshKdf {
    pub rounds: u32,
}

impl OpensshKdf {
    pub const DEFAULT_ROUNDS: u32 = 16;
    pub const MAX_ROUNDS: u32 = 1024;
}

impl Default for OpensshKdf {
    fn default() -> Self {
        Self {
            rounds: Self::DEFAULT_ROUNDS,
        }
    }
}

/// A PuTTY key's Argon2id settings, PuTTY's defaults by default: 8192 KiB, the passes that take
/// about 100 ms on this machine (`passes: None`), one lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpkKdf {
    pub memory_kib: u32,
    pub passes: Option<u32>,
    pub parallelism: u32,
}

impl PpkKdf {
    pub const DEFAULT_MEMORY_KIB: u32 = 8192;
    pub const DEFAULT_PARALLELISM: u32 = 1;
    /// The most the key library reads back (PuTTY's own limits are the same).
    pub const MAX_MEMORY_KIB: u32 = 1 << 20;
    pub const MAX_PASSES: u32 = ppk::MAX_PASSES;
    pub const MAX_PARALLELISM: u32 = 64;

    fn check(self) -> Result<(), KeyFileError> {
        in_range(
            KdfSetting::Argon2Parallelism,
            self.parallelism,
            1,
            Self::MAX_PARALLELISM,
        )?;
        in_range(
            KdfSetting::Argon2Memory,
            self.memory_kib,
            8 * self.parallelism,
            Self::MAX_MEMORY_KIB,
        )?;
        if let Some(passes) = self.passes {
            in_range(KdfSetting::Argon2Passes, passes, 1, Self::MAX_PASSES)?;
        }
        Ok(())
    }

    /// The settings written, the passes chosen on this machine when none were given.
    fn settings(self, path: &Path) -> Result<Argon2Settings, KeyFileError> {
        let passes = match self.passes {
            Some(passes) => passes,
            None => ppk::auto_passes(self.memory_kib, self.parallelism).map_err(|detail| {
                KeyFileError::NotAKey {
                    path: shown(path),
                    detail,
                }
            })?,
        };
        Ok(Argon2Settings {
            memory_kib: self.memory_kib,
            passes,
            parallelism: self.parallelism,
        })
    }
}

impl Default for PpkKdf {
    fn default() -> Self {
        Self {
            memory_kib: Self::DEFAULT_MEMORY_KIB,
            passes: None,
            parallelism: Self::DEFAULT_PARALLELISM,
        }
    }
}

fn in_range(setting: KdfSetting, value: u32, min: u32, max: u32) -> Result<(), KeyFileError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(KeyFileError::OutOfRange {
            setting,
            value,
            min,
            max,
        })
    }
}

/// The files a new key is saved as. At least one private format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFormats {
    /// The private key in OpenSSH's format, at the path given.
    pub openssh: bool,
    /// The private key as a PuTTY key, version 3, at the path given with `.ppk`.
    pub ppk: bool,
    /// The public key as an OpenSSH line, at the path given with `.pub`.
    pub public_openssh: bool,
    /// The public key in RFC 4716's format, at the path given with `.rfc4716.pub`.
    pub public_rfc4716: bool,
}

impl Default for KeyFormats {
    fn default() -> Self {
        Self {
            openssh: true,
            ppk: false,
            public_openssh: true,
            public_rfc4716: false,
        }
    }
}

/// What to make: the kind of key, its comment, its files and how a passphrase protects them.
/// The passphrase is not in it: it is a [`Secret`] of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    pub kind: KeyKind,
    pub comment: String,
    pub formats: KeyFormats,
    pub openssh_kdf: OpensshKdf,
    pub ppk_kdf: PpkKdf,
}

/// The comment proposed for a new key: `user@host` of this machine, or what of it is known.
pub fn default_comment() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    match (user.trim(), host.trim()) {
        ("", "") => String::new(),
        (user, "") => user.to_owned(),
        ("", host) => host.to_owned(),
        (user, host) => format!("{user}@{host}"),
    }
}

/// A public key's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicFormat {
    /// One line of `authorized_keys`.
    OpenSsh,
    /// RFC 4716's (SSH-2) format.
    Rfc4716,
}

// ----------------------------------------------------------------------------- what a key is

/// A key's type and size, as the person reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    Ecdsa(KeyCurve),
    Rsa {
        bits: u32,
    },
    /// `ssh-mldsa44-ed25519`, the post-quantum hybrid key of ADR-029.
    MlDsa44Ed25519,
    /// Another algorithm (DSA, `ssh-mldsa87-p384`): its name.
    Other {
        algorithm: String,
    },
}

impl KeyType {
    /// The type of `key`.
    pub fn of(key: &PublicKey) -> Self {
        match key.key_data() {
            KeyData::Ed25519(_) => Self::Ed25519,
            KeyData::Ecdsa(ecdsa) => match ecdsa.curve() {
                EcdsaCurve::NistP256 => Self::Ecdsa(KeyCurve::P256),
                EcdsaCurve::NistP384 => Self::Ecdsa(KeyCurve::P384),
                EcdsaCurve::NistP521 => Self::Ecdsa(KeyCurve::P521),
            },
            KeyData::Rsa(rsa) => Self::Rsa {
                bits: rsa.key_size(),
            },
            KeyData::MlDsa44Ed25519(_) => Self::MlDsa44Ed25519,
            _ => Self::Other {
                algorithm: key.algorithm().to_string(),
            },
        }
    }

    /// Whether it is a post-quantum hybrid key (ADR-029): Pageant and KeePassXC cannot hold
    /// one, and PuTTY's format has none.
    pub fn is_hybrid(&self) -> bool {
        match self {
            Self::MlDsa44Ed25519 => true,
            Self::Ed25519 | Self::Ecdsa(_) | Self::Rsa { .. } | Self::Other { .. } => false,
        }
    }

    /// The randomart's title, as `ssh-keygen` writes it: `[ED25519 256]`, `[ECDSA 384]`,
    /// `[RSA 3072]`; cut, as `ssh-keygen` cuts it, to the 16 characters its buffer holds, so a
    /// hybrid key's is `[MLDSA44-ED25519` (OpenSSH 10.6).
    fn randomart_title(&self) -> String {
        let title = match self {
            Self::Ed25519 => "[ED25519 256]".to_owned(),
            Self::Ecdsa(curve) => format!("[ECDSA {}]", curve.bits()),
            Self::Rsa { bits } => format!("[RSA {bits}]"),
            Self::MlDsa44Ed25519 => "[MLDSA44-ED25519 512]".to_owned(),
            Self::Other { algorithm } => format!("[{}]", algorithm.to_uppercase()),
        };
        title.chars().take(RANDOMART_TITLE_MAX).collect()
    }
}

/// The most of a randomart's title `ssh-keygen` writes: its buffer is the field's width, 17,
/// with the string's end.
const RANDOMART_TITLE_MAX: usize = 16;

/// "Ed25519", "ECDSA P-384", "RSA 3072", "ML-DSA-44 + Ed25519".
impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519 => f.write_str("Ed25519"),
            Self::Ecdsa(curve) => write!(f, "ECDSA {}", curve.name()),
            Self::Rsa { bits } => write!(f, "RSA {bits}"),
            Self::MlDsa44Ed25519 => f.write_str("ML-DSA-44 + Ed25519"),
            Self::Other { algorithm } => f.write_str(algorithm),
        }
    }
}

/// What can be shown of a key: its public parts only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescription {
    pub key_type: KeyType,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub sha256: String,
    /// `MD5:aa:bb:…`, as `ssh-keygen -l -E md5` prints it, for servers that still show one.
    pub md5: String,
    /// The fingerprint's randomart, as `ssh-keygen` draws it: 11 lines of 19 characters.
    pub randomart: String,
    /// One line of `authorized_keys`.
    pub public_line: String,
    pub comment: String,
}

impl KeyDescription {
    /// The description of `key`.
    pub fn of(key: &PublicKey) -> Result<Self, String> {
        let key_type = KeyType::of(key);
        let sha256 = key.fingerprint(HashAlg::Sha256);
        let blob = key.to_bytes().map_err(|error| error.to_string())?;
        let digest = md5::compute(&blob);
        let md5 = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        Ok(Self {
            randomart: sha256.to_randomart(&key_type.randomart_title()),
            sha256: sha256.to_string(),
            md5: format!("MD5:{md5}"),
            public_line: key.to_openssh().map_err(|error| error.to_string())?,
            comment: key.comment().as_str_lossy().to_owned(),
            key_type,
        })
    }
}

/// A key file's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileFormat {
    OpenSsh,
    Ppk,
    /// PEM or PKCS#8.
    Other,
}

/// A key file read with its passphrase: what it is, in which format, and whether it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedKey {
    pub description: KeyDescription,
    pub format: KeyFileFormat,
    pub encrypted: bool,
}

/// The files a new key made, in the order written, and its description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeKey {
    pub description: KeyDescription,
    pub files: Vec<PathBuf>,
}

// ----------------------------------------------------------------------------- files

/// Writes `text` to `path`, which must not exist: readable by its owner alone on Unix. One
/// that could not be written whole is removed.
fn write_new(path: &Path, text: &[u8], private: bool) -> Result<(), KeyFileError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            KeyFileError::Exists { path: shown(path) }
        } else {
            io(path, &error)
        }
    })?;
    let written = file.write_all(text).and_then(|()| file.sync_all());
    drop(file);
    kept_if_ok(path, written.map_err(|error| io(path, &error)))
}

/// `result`, once `file`, which this call wrote, is removed when it is an error: a private key
/// left behind may have no passphrase, and would be in the way of the next try.
fn kept_if_ok(file: &Path, result: Result<(), KeyFileError>) -> Result<(), KeyFileError> {
    if result.is_err() {
        let _ = std::fs::remove_file(file);
    }
    result
}

/// `path` with `suffix` added to its name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn public_path(path: &Path) -> PathBuf {
    with_suffix(path, ".pub")
}

/// Replaces `path` with `text`: written beside it, checked by `check`, and only then renamed
/// over it. What was beside is removed when it does not pass or cannot be renamed.
fn replace(
    path: &Path,
    text: &[u8],
    private: bool,
    check: impl Fn(&Path) -> Result<(), KeyFileError>,
) -> Result<(), KeyFileError> {
    let beside = with_suffix(path, ".spelaion-new");
    write_new(&beside, text, private)?;
    let replaced = check(&beside)
        .and_then(|()| std::fs::rename(&beside, path).map_err(|error| io(path, &error)));
    kept_if_ok(&beside, replaced)
}

/// `key` in OpenSSH's format, encrypted with `passphrase` (bcrypt with `rounds`, AES-256-CTR, as
/// `ssh-keygen` does) when there is one.
fn openssh_text(
    key: &PrivateKey,
    passphrase: Option<&Secret>,
    rounds: u32,
) -> Result<String, String> {
    let key = match passphrase {
        Some(passphrase) => {
            let mut rng = russh::keys::key::safe_rng();
            let mut salt = vec![0u8; 16];
            rng.fill_bytes(&mut salt);
            let checkint = rng.next_u32();
            key.encrypt_with(
                Cipher::Aes256Ctr,
                Kdf::Bcrypt { salt, rounds },
                checkint,
                passphrase.expose(),
            )
            .map_err(|error| error.to_string())?
        }
        None => key.clone(),
    };
    key.to_openssh(LineEnding::LF)
        .map(|text| text.to_string())
        .map_err(|error| error.to_string())
}

/// Whether the key in `text` has a passphrase, from what it says of itself.
fn is_encrypted(text: &str) -> bool {
    if ppk::is_ppk(text) {
        return text
            .lines()
            .find_map(|line| line.strip_prefix("Encryption:"))
            .is_some_and(|value| value.trim() != "none");
    }
    if let Ok(key) = PrivateKey::from_openssh(text) {
        return key.is_encrypted();
    }
    text.lines().any(|line| {
        let line = line.trim();
        line == "-----BEGIN ENCRYPTED PRIVATE KEY-----" || line == "Proc-Type: 4,ENCRYPTED"
    })
}

fn format_of(text: &str) -> KeyFileFormat {
    if ppk::is_ppk(text) {
        KeyFileFormat::Ppk
    } else if PrivateKey::from_openssh(text).is_ok() {
        KeyFileFormat::OpenSsh
    } else {
        KeyFileFormat::Other
    }
}

/// The bcrypt rounds of an OpenSSH key's text, when it has a passphrase.
fn rounds_of(text: &str) -> Option<u32> {
    match PrivateKey::from_openssh(text).ok()?.kdf() {
        Kdf::Bcrypt { rounds, .. } => Some(*rounds),
        _ => None,
    }
}

fn read_text(path: &Path) -> Result<String, KeyFileError> {
    std::fs::read_to_string(path).map_err(|error| io(path, &error))
}

/// Reads the private key in `text` (from `path`) with `passphrase`.
fn decode(
    path: &Path,
    text: &str,
    passphrase: Option<&Secret>,
) -> Result<PrivateKey, KeyFileError> {
    let encrypted = is_encrypted(text);
    if encrypted && passphrase.is_none() {
        return Err(KeyFileError::PassphraseNeeded { path: shown(path) });
    }
    decode_key(text, passphrase.map(Secret::expose)).map_err(|error| match error {
        russh::keys::Error::KeyIsEncrypted if passphrase.is_none() => {
            KeyFileError::PassphraseNeeded { path: shown(path) }
        }
        russh::keys::Error::KeyIsEncrypted => KeyFileError::WrongPassphrase { path: shown(path) },
        _ if encrypted => KeyFileError::WrongPassphrase { path: shown(path) },
        other => KeyFileError::NotAKey {
            path: shown(path),
            detail: other.to_string(),
        },
    })
}

/// Reads the private key at `path` with `passphrase`.
fn read_private(path: &Path, passphrase: Option<&Secret>) -> Result<PrivateKey, KeyFileError> {
    decode(path, &read_text(path)?, passphrase)
}

/// Checks that `path` reads back as `key` with `passphrase`, its comment too.
fn reads_back(
    path: &Path,
    passphrase: Option<&Secret>,
    key: &PrivateKey,
) -> Result<(), KeyFileError> {
    match read_private(path, passphrase) {
        Ok(read)
            if read.public_key().key_data() == key.public_key().key_data()
                && read.comment() == key.comment() =>
        {
            Ok(())
        }
        Ok(_) | Err(_) => Err(KeyFileError::NotReadBack { path: shown(path) }),
    }
}

/// Checks that the public key file at `path`, in `format`, reads back as `key`.
fn public_reads_back(
    path: &Path,
    format: PublicFormat,
    key: &PublicKey,
) -> Result<(), KeyFileError> {
    let text = read_text(path)?;
    let read = match format {
        PublicFormat::OpenSsh => PublicKey::from_openssh(text.trim()).ok(),
        PublicFormat::Rfc4716 => rfc4716::parse_rfc4716(&text).ok(),
    };
    match read {
        Some(read) if read.key_data() == key.key_data() && read.comment() == key.comment() => {
            Ok(())
        }
        Some(_) | None => Err(KeyFileError::NotReadBack { path: shown(path) }),
    }
}

/// `key`'s public half as a file's text in `format`.
fn public_text(key: &PublicKey, format: PublicFormat) -> Result<String, String> {
    match format {
        PublicFormat::OpenSsh => key
            .to_openssh()
            .map(|line| format!("{line}\n"))
            .map_err(|error| error.to_string()),
        PublicFormat::Rfc4716 => rfc4716::rfc4716_text(key),
    }
}

/// A comment as one line: no control character, no space around it.
fn clean_comment(comment: &str) -> String {
    let kept: String = comment.chars().filter(|c| !c.is_control()).collect();
    kept.trim().to_owned()
}

fn random_key(kind: KeyKind) -> Result<PrivateKey, String> {
    let mut rng = russh::keys::key::safe_rng();
    let data = match kind {
        KeyKind::Ed25519 => {
            return PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| e.to_string());
        }
        KeyKind::Ecdsa(curve) => KeypairData::from(
            EcdsaKeypair::random(&mut rng, curve.ecdsa()).map_err(|e| e.to_string())?,
        ),
        KeyKind::Rsa { bits } => KeypairData::from(
            RsaKeypair::random(&mut rng, bits as usize).map_err(|e| e.to_string())?,
        ),
        KeyKind::MlDsa44Ed25519 => {
            return PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519)
                .map_err(|e| e.to_string());
        }
    };
    PrivateKey::new(data, "").map_err(|e| e.to_string())
}

/// One file of a new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewFile {
    OpenSsh,
    Ppk,
    Public(PublicFormat),
}

/// Makes a new key pair at `path`, of `request`'s kind, with `passphrase` or none, saved in
/// each format it asks for: the OpenSSH private key at `path`, the PuTTY one at `path.ppk`,
/// the OpenSSH public line at `path.pub` and the RFC 4716 one at `path.rfc4716.pub`. No file
/// may exist: none is written then. Each file is read back before the next is written; when
/// one fails, it and those this call wrote before are removed.
pub fn generate(
    path: &Path,
    passphrase: Option<&Secret>,
    request: &NewKey,
) -> Result<MadeKey, KeyFileError> {
    if let KeyKind::Rsa { bits } = request.kind
        && !RSA_SIZES.contains(&bits)
    {
        return Err(KeyFileError::RsaSize { bits });
    }
    let formats = request.formats;
    if !formats.openssh && !formats.ppk {
        return Err(KeyFileError::NoPrivateFormat);
    }
    if formats.ppk && request.kind.is_hybrid() {
        return Err(KeyFileError::NotForPutty {
            algorithm: Algorithm::MlDsa44Ed25519.to_string(),
        });
    }
    if formats.openssh {
        in_range(
            KdfSetting::BcryptRounds,
            request.openssh_kdf.rounds,
            1,
            OpensshKdf::MAX_ROUNDS,
        )?;
    }
    if formats.ppk {
        request.ppk_kdf.check()?;
    }
    let mut files = Vec::new();
    if formats.openssh {
        files.push((path.to_path_buf(), NewFile::OpenSsh));
    }
    if formats.ppk {
        files.push((with_suffix(path, ".ppk"), NewFile::Ppk));
    }
    if formats.public_openssh {
        files.push((public_path(path), NewFile::Public(PublicFormat::OpenSsh)));
    }
    if formats.public_rfc4716 {
        files.push((
            with_suffix(path, ".rfc4716.pub"),
            NewFile::Public(PublicFormat::Rfc4716),
        ));
    }
    if let Some((taken, _)) = files.iter().find(|(file, _)| file.exists()) {
        return Err(KeyFileError::Exists { path: shown(taken) });
    }
    let not_a_key = |file: &Path, detail: String| KeyFileError::NotAKey {
        path: shown(file),
        detail,
    };
    let mut key = random_key(request.kind).map_err(|detail| not_a_key(path, detail))?;
    key.set_comment(clean_comment(&request.comment));
    let mut written = Vec::new();
    for (file, kind) in &files {
        let result = write_one(file, *kind, &key, passphrase, request);
        if let Err(error) = result {
            for made in &written {
                let _ = std::fs::remove_file(made);
            }
            return Err(error);
        }
        written.push(file.clone());
    }
    let description =
        KeyDescription::of(key.public_key()).map_err(|detail| not_a_key(path, detail))?;
    Ok(MadeKey {
        description,
        files: written,
    })
}

/// Writes one file of a new key and reads it back: it is removed when that fails.
fn write_one(
    file: &Path,
    kind: NewFile,
    key: &PrivateKey,
    passphrase: Option<&Secret>,
    request: &NewKey,
) -> Result<(), KeyFileError> {
    let not_a_key = |detail: String| KeyFileError::NotAKey {
        path: shown(file),
        detail,
    };
    match kind {
        NewFile::OpenSsh => {
            let text =
                openssh_text(key, passphrase, request.openssh_kdf.rounds).map_err(not_a_key)?;
            write_new(file, text.as_bytes(), true)?;
            kept_if_ok(file, reads_back(file, passphrase, key))
        }
        NewFile::Ppk => {
            let settings = request.ppk_kdf.settings(file)?;
            let text = ppk::ppk_text(key, passphrase, settings).map_err(not_a_key)?;
            write_new(file, text.as_bytes(), true)?;
            kept_if_ok(file, reads_back(file, passphrase, key))
        }
        NewFile::Public(format) => {
            let text = public_text(key.public_key(), format).map_err(not_a_key)?;
            write_new(file, text.as_bytes(), false)?;
            kept_if_ok(file, public_reads_back(file, format, key.public_key()))
        }
    }
}

/// Reads the key at `path` (OpenSSH, PuTTY, PEM or PKCS#8) with `passphrase`, and describes it.
/// A key with a passphrase, given none, is [`KeyFileError::PassphraseNeeded`].
pub fn load_key(path: &Path, passphrase: Option<&Secret>) -> Result<LoadedKey, KeyFileError> {
    let text = read_text(path)?;
    let key = decode(path, &text, passphrase)?;
    let description =
        KeyDescription::of(key.public_key()).map_err(|detail| KeyFileError::NotAKey {
            path: shown(path),
            detail,
        })?;
    Ok(LoadedKey {
        description,
        format: format_of(&text),
        encrypted: is_encrypted(&text),
    })
}

/// The public half of the key at `path`, as a line of `authorized_keys`: from its `.pub`, or
/// the key's own public part. Nothing is asked.
pub fn public_line(path: &Path) -> Result<String, KeyFileError> {
    let key =
        public_key_of(path).ok_or_else(|| KeyFileError::NeedsPassphrase { path: shown(path) })?;
    key.to_openssh().map_err(|error| KeyFileError::NotAKey {
        path: shown(path),
        detail: error.to_string(),
    })
}

/// `line` as one line of `authorized_keys`, rewritten from the key it holds: its type, its key
/// and its comment with no control character (nothing that would make it two lines). Refused
/// when it is not a public key.
pub fn canonical_public_line(line: &str) -> Result<String, KeyFileError> {
    let key = parse_public(line)?;
    key.to_openssh().map_err(|e| KeyFileError::NotAPublicKey {
        detail: e.to_string(),
    })
}

fn parse_public(line: &str) -> Result<PublicKey, KeyFileError> {
    let not_a_key = |detail: String| KeyFileError::NotAPublicKey { detail };
    let mut key = PublicKey::from_openssh(line.trim()).map_err(|e| not_a_key(e.to_string()))?;
    let comment = clean_comment(key.comment().as_str_lossy());
    key.set_comment(comment);
    Ok(key)
}

/// Saves the public key `line` (one line of `authorized_keys`) at `to`, which must not exist,
/// in `format`. The file is read back.
pub fn save_public_key(line: &str, to: &Path, format: PublicFormat) -> Result<(), KeyFileError> {
    let key = parse_public(line)?;
    let text = public_text(&key, format).map_err(|detail| KeyFileError::NotAKey {
        path: shown(to),
        detail,
    })?;
    write_new(to, text.as_bytes(), false)?;
    if let Err(error) = public_reads_back(to, format, &key) {
        let _ = std::fs::remove_file(to);
        return Err(error);
    }
    Ok(())
}

/// Changes the passphrase of the key at `path` from `old` to `new` (`None`: no passphrase). The
/// new file is written beside it, read back with `new`, and only then put in its place. A PuTTY
/// key stays a PuTTY key, with its Argon2id settings (PuTTY's when it had no passphrase); any
/// other key is written as OpenSSH, keeping its rounds, or taking 16.
pub fn change_passphrase(
    path: &Path,
    old: Option<&Secret>,
    new: Option<&Secret>,
) -> Result<(), KeyFileError> {
    let text = read_text(path)?;
    let key = decode(path, &text, old)?;
    let not_a_key = |detail: String| KeyFileError::NotAKey {
        path: shown(path),
        detail,
    };
    let written = match format_of(&text) {
        KeyFileFormat::Ppk => {
            let settings = match ppk::argon2_settings_of(&text) {
                Some(settings) => settings,
                None => PpkKdf::default().settings(path)?,
            };
            ppk::ppk_text(&key, new, settings).map_err(not_a_key)?
        }
        KeyFileFormat::OpenSsh | KeyFileFormat::Other => {
            let rounds = rounds_of(&text).unwrap_or(OpensshKdf::DEFAULT_ROUNDS);
            openssh_text(&key, new, rounds).map_err(not_a_key)?
        }
    };
    replace(path, written.as_bytes(), true, |beside| {
        reads_back(beside, new, &key)
    })
}

/// Changes the comment of the key at `path` (OpenSSH or PuTTY), opened with `passphrase`, to
/// `comment`: the file is rewritten in its own format with the same passphrase and settings,
/// written beside it, read back, and only then put in its place. A `.pub` beside it that holds
/// the same key is rewritten the same way. A PEM or PKCS#8 key holds no comment.
pub fn change_comment(
    path: &Path,
    passphrase: Option<&Secret>,
    comment: &str,
) -> Result<KeyDescription, KeyFileError> {
    let text = read_text(path)?;
    let mut key = decode(path, &text, passphrase)?;
    let kept = if is_encrypted(&text) {
        passphrase
    } else {
        None
    };
    key.set_comment(clean_comment(comment));
    let not_a_key = |detail: String| KeyFileError::NotAKey {
        path: shown(path),
        detail,
    };
    let written = match format_of(&text) {
        KeyFileFormat::OpenSsh => {
            let rounds = rounds_of(&text).unwrap_or(OpensshKdf::DEFAULT_ROUNDS);
            openssh_text(&key, kept, rounds).map_err(not_a_key)?
        }
        KeyFileFormat::Ppk => {
            let settings = match ppk::argon2_settings_of(&text) {
                Some(settings) => settings,
                None => PpkKdf::default().settings(path)?,
            };
            ppk::ppk_text(&key, kept, settings).map_err(not_a_key)?
        }
        KeyFileFormat::Other => return Err(KeyFileError::NoComment { path: shown(path) }),
    };
    replace(path, written.as_bytes(), true, |beside| {
        reads_back(beside, kept, &key)
    })?;
    let public = public_path(path);
    let same_key = std::fs::read_to_string(&public)
        .ok()
        .and_then(|line| PublicKey::from_openssh(line.trim()).ok())
        .is_some_and(|old| old.key_data() == key.public_key().key_data());
    if same_key {
        let line = public_text(key.public_key(), PublicFormat::OpenSsh).map_err(not_a_key)?;
        replace(&public, line.as_bytes(), false, |beside| {
            public_reads_back(beside, PublicFormat::OpenSsh, key.public_key())
        })?;
    }
    KeyDescription::of(key.public_key()).map_err(not_a_key)
}

/// Saves the key at `from` (any readable key) as an OpenSSH key at `to`, which must not exist,
/// with the same passphrase; `from` is kept. Returns the public half.
pub fn save_as_openssh(
    from: &Path,
    passphrase: Option<&Secret>,
    to: &Path,
) -> Result<String, KeyFileError> {
    let text = read_text(from)?;
    let key = decode(from, &text, passphrase)?;
    let kept = if is_encrypted(&text) {
        passphrase
    } else {
        None
    };
    let written = openssh_text(&key, kept, OpensshKdf::DEFAULT_ROUNDS).map_err(|detail| {
        KeyFileError::NotAKey {
            path: shown(to),
            detail,
        }
    })?;
    write_new(to, written.as_bytes(), true)?;
    if let Err(error) = reads_back(to, kept, &key) {
        let _ = std::fs::remove_file(to);
        return Err(error);
    }
    key.public_key()
        .to_openssh()
        .map_err(|error| KeyFileError::NotAKey {
            path: shown(to),
            detail: error.to_string(),
        })
}

/// Saves the key at `from` (any readable key) as a PuTTY key, version 3, at `to`, which must
/// not exist, with the same passphrase and `kdf`; `from` is kept. Returns its description.
pub fn save_as_ppk(
    from: &Path,
    passphrase: Option<&Secret>,
    to: &Path,
    kdf: PpkKdf,
) -> Result<KeyDescription, KeyFileError> {
    kdf.check()?;
    let text = read_text(from)?;
    let key = decode(from, &text, passphrase)?;
    if is_hybrid_key(key.public_key()) {
        return Err(KeyFileError::NotForPutty {
            algorithm: key.algorithm().to_string(),
        });
    }
    let kept = if is_encrypted(&text) {
        passphrase
    } else {
        None
    };
    let not_a_key = |detail: String| KeyFileError::NotAKey {
        path: shown(to),
        detail,
    };
    let settings = kdf.settings(to)?;
    let written = ppk::ppk_text(&key, kept, settings).map_err(not_a_key)?;
    write_new(to, written.as_bytes(), true)?;
    if let Err(error) = reads_back(to, kept, &key) {
        let _ = std::fs::remove_file(to);
        return Err(error);
    }
    KeyDescription::of(key.public_key()).map_err(not_a_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("spelaion-keygen-{name}-"))
            .tempdir()
            .unwrap()
    }

    /// Quick settings, so that the tests do not spend seconds on each derivation.
    fn request(kind: KeyKind, formats: KeyFormats) -> NewKey {
        NewKey {
            kind,
            comment: "me@here".to_owned(),
            formats,
            openssh_kdf: OpensshKdf { rounds: 2 },
            ppk_kdf: PpkKdf {
                memory_kib: 64,
                passes: Some(1),
                parallelism: 1,
            },
        }
    }

    const ALL: KeyFormats = KeyFormats {
        openssh: true,
        ppk: true,
        public_openssh: true,
        public_rfc4716: true,
    };

    fn kinds() -> Vec<KeyKind> {
        let mut kinds = vec![
            KeyKind::Ed25519,
            KeyKind::Ecdsa(KeyCurve::P256),
            KeyKind::Ecdsa(KeyCurve::P384),
            KeyKind::Ecdsa(KeyCurve::P521),
        ];
        kinds.extend(RSA_SIZES.map(|bits| KeyKind::Rsa { bits }));
        kinds
    }

    fn label(kind: KeyKind) -> &'static str {
        match kind {
            KeyKind::Ed25519 => "Ed25519",
            KeyKind::Ecdsa(KeyCurve::P256) => "ECDSA P-256",
            KeyKind::Ecdsa(KeyCurve::P384) => "ECDSA P-384",
            KeyKind::Ecdsa(KeyCurve::P521) => "ECDSA P-521",
            KeyKind::Rsa { bits: 2048 } => "RSA 2048",
            KeyKind::Rsa { bits: 3072 } => "RSA 3072",
            KeyKind::Rsa { .. } => "RSA 4096",
            KeyKind::MlDsa44Ed25519 => "ML-DSA-44 + Ed25519",
        }
    }

    /// Whether a tool the tests check against must be there: on CI's Linux runners, which
    /// install it, so that its absence fails instead of passing untested.
    fn tool_required() -> bool {
        cfg!(target_os = "linux") && std::env::var_os("CI").is_some()
    }

    /// `ssh-keygen`, when this machine has it.
    fn ssh_keygen() -> Option<std::process::Command> {
        let probe = std::process::Command::new("ssh-keygen")
            .arg("-?")
            .output()
            .ok()?;
        let _ = probe;
        Some(std::process::Command::new("ssh-keygen"))
    }

    /// Every type and size: generated, written in every format, read back with and without the
    /// passphrase, the same fingerprint everywhere, and `ssh-keygen -y` accepts the OpenSSH file
    /// where it exists.
    #[test]
    fn every_type_and_size_is_made_in_every_format_and_reads_back() {
        let dir = dir("every");
        let secret = Secret::new("open-sesame");
        let mut checked_by_ssh_keygen = 0;
        for (index, kind) in kinds().into_iter().enumerate() {
            for with_passphrase in [false, true] {
                let path = dir.path().join(format!("id_{index}_{with_passphrase}"));
                let passphrase = with_passphrase.then_some(&secret);
                let made = generate(&path, passphrase, &request(kind, ALL)).unwrap();
                let description = &made.description;
                assert_eq!(description.key_type.to_string(), label(kind));
                assert!(description.sha256.starts_with("SHA256:"), "{description:?}");
                assert!(description.md5.starts_with("MD5:"), "{description:?}");
                assert_eq!(description.md5.len(), 4 + 16 * 3 - 1);
                assert_eq!(description.randomart.lines().count(), 11);
                assert!(description.public_line.ends_with(" me@here"));
                assert_eq!(made.files.len(), 4);

                for private in [path.clone(), with_suffix(&path, ".ppk")] {
                    let loaded = load_key(&private, passphrase).unwrap();
                    assert_eq!(&loaded.description, description, "{}", private.display());
                    assert_eq!(loaded.encrypted, with_passphrase);
                    if with_passphrase {
                        assert!(matches!(
                            load_key(&private, None),
                            Err(KeyFileError::PassphraseNeeded { .. })
                        ));
                        assert!(matches!(
                            load_key(&private, Some(&Secret::new("wrong"))),
                            Err(KeyFileError::WrongPassphrase { .. })
                        ));
                    }
                }
                assert_eq!(
                    load_key(&path, passphrase).unwrap().format,
                    KeyFileFormat::OpenSsh
                );
                assert_eq!(
                    load_key(&with_suffix(&path, ".ppk"), passphrase)
                        .unwrap()
                        .format,
                    KeyFileFormat::Ppk
                );
                let public = std::fs::read_to_string(public_path(&path)).unwrap();
                assert_eq!(public.trim(), description.public_line);
                let rfc = std::fs::read_to_string(with_suffix(&path, ".rfc4716.pub")).unwrap();
                let parsed = rfc4716::parse_rfc4716(&rfc).unwrap();
                assert_eq!(KeyDescription::of(&parsed).unwrap(), *description);

                if let Some(mut command) = ssh_keygen() {
                    let mut command = command.arg("-y").arg("-f").arg(&path);
                    command =
                        command
                            .arg("-P")
                            .arg(if with_passphrase { "open-sesame" } else { "" });
                    let output = command.output().unwrap();
                    assert!(output.status.success(), "{kind:?}: {output:?}");
                    let line = String::from_utf8_lossy(&output.stdout);
                    let read = PublicKey::from_openssh(line.trim()).unwrap();
                    assert_eq!(
                        read.fingerprint(HashAlg::Sha256).to_string(),
                        description.sha256
                    );
                    checked_by_ssh_keygen += 1;
                }
            }
        }
        if checked_by_ssh_keygen == 0 {
            assert!(!tool_required(), "CI's Linux runner has no ssh-keygen");
            eprintln!("SKIPPED: ssh-keygen -y, as this machine has no ssh-keygen");
        }
    }

    /// Every `.ppk` is read by PuTTY's own `puttygen`, where it exists (CI's Linux runner
    /// installs `putty-tools`). On Windows `puttygen` is PuTTYgen's window, not a command.
    #[test]
    fn puttygen_reads_every_ppk() {
        if cfg!(windows) {
            eprintln!("SKIPPED: puttygen reading our .ppk files, as Windows' PuTTYgen is a window");
            return;
        }
        let found = std::process::Command::new("puttygen")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success());
        if !found {
            assert!(
                !tool_required(),
                "CI's Linux runner has no puttygen (putty-tools)"
            );
            eprintln!("SKIPPED: puttygen reading our .ppk files, as this machine has no puttygen");
            return;
        }
        let dir = dir("puttygen");
        let secret = Secret::new("open-sesame");
        let formats = KeyFormats {
            openssh: false,
            ppk: true,
            public_openssh: false,
            public_rfc4716: false,
        };
        for (index, kind) in kinds().into_iter().enumerate() {
            for with_passphrase in [false, true] {
                let path = dir.path().join(format!("id_{index}_{with_passphrase}"));
                let passphrase = with_passphrase.then_some(&secret);
                let made = generate(&path, passphrase, &request(kind, formats)).unwrap();
                let ppk = with_suffix(&path, ".ppk");
                let pass_file = dir.path().join("pass");
                let _ = std::fs::remove_file(&pass_file);
                std::fs::write(&pass_file, if with_passphrase { "open-sesame" } else { "" })
                    .unwrap();
                let mut command = std::process::Command::new("puttygen");
                command.arg(&ppk).arg("-O").arg("public-openssh");
                if with_passphrase {
                    command.arg("--old-passphrase").arg(&pass_file);
                }
                let output = command.output().unwrap();
                assert!(
                    output.status.success(),
                    "{kind:?} {with_passphrase}: {output:?}"
                );
                let line = String::from_utf8_lossy(&output.stdout);
                let read = PublicKey::from_openssh(line.trim()).unwrap();
                assert_eq!(
                    read.fingerprint(HashAlg::Sha256).to_string(),
                    made.description.sha256,
                    "{kind:?}"
                );
            }
        }
    }

    /// The randomart is `ssh-keygen`'s: titled with the type and size, footed with the hash.
    #[test]
    fn the_randomart_is_titled_as_ssh_keygen_titles_it() {
        let dir = dir("art");
        let path = dir.path().join("id");
        let made = generate(
            &path,
            None,
            &request(KeyKind::Ecdsa(KeyCurve::P384), KeyFormats::default()),
        )
        .unwrap();
        let lines: Vec<&str> = made.description.randomart.lines().collect();
        assert_eq!(lines[0], "+---[ECDSA 384]---+");
        assert_eq!(lines[10], "+----[SHA256]-----+");
        assert!(
            lines.iter().all(|line| line.chars().count() == 19),
            "{lines:?}"
        );
    }

    #[test]
    fn nothing_existing_is_written_over_and_nothing_is_left_half_made() {
        let dir = dir("exists");
        let path = dir.path().join("id");
        // Only the RFC 4716 file is taken: no file of the key is written.
        let taken = with_suffix(&path, ".rfc4716.pub");
        std::fs::write(&taken, "mine").unwrap();
        assert_eq!(
            generate(&path, None, &request(KeyKind::Ed25519, ALL)),
            Err(KeyFileError::Exists {
                path: shown(&taken)
            })
        );
        assert!(!path.exists() && !with_suffix(&path, ".ppk").exists());
        assert!(!public_path(&path).exists());
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "mine");

        let other = dir.path().join("other");
        let made = generate(
            &other,
            None,
            &request(KeyKind::Ed25519, KeyFormats::default()),
        )
        .unwrap();
        let before = std::fs::read(&other).unwrap();
        assert!(matches!(
            generate(
                &other,
                None,
                &request(KeyKind::Ed25519, KeyFormats::default())
            ),
            Err(KeyFileError::Exists { .. })
        ));
        assert_eq!(std::fs::read(&other).unwrap(), before);
        let to = public_path(&other);
        assert!(matches!(
            save_public_key(&made.description.public_line, &to, PublicFormat::Rfc4716),
            Err(KeyFileError::Exists { .. })
        ));
        assert!(matches!(
            save_as_ppk(&other, None, &other, PpkKdf::default()),
            Err(KeyFileError::Exists { .. })
        ));
        assert!(matches!(
            save_as_openssh(&other, None, &to),
            Err(KeyFileError::Exists { .. })
        ));
        assert_eq!(std::fs::read(&other).unwrap(), before);
    }

    #[test]
    fn rsa_under_2048_bits_or_of_another_size_is_refused() {
        let dir = dir("rsa");
        for bits in [0, 512, 1024, 2047, 2049, 8192] {
            let path = dir.path().join(format!("id_{bits}"));
            assert_eq!(
                generate(&path, None, &request(KeyKind::Rsa { bits }, ALL)),
                Err(KeyFileError::RsaSize { bits })
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn settings_out_of_range_and_no_private_format_are_refused() {
        let dir = dir("range");
        let path = dir.path().join("id");
        let mut asked = request(KeyKind::Ed25519, ALL);
        asked.openssh_kdf.rounds = 0;
        assert!(matches!(
            generate(&path, None, &asked),
            Err(KeyFileError::OutOfRange {
                setting: KdfSetting::BcryptRounds,
                ..
            })
        ));
        let mut asked = request(KeyKind::Ed25519, ALL);
        asked.ppk_kdf.parallelism = 4;
        asked.ppk_kdf.memory_kib = 16;
        assert!(matches!(
            generate(&path, None, &asked),
            Err(KeyFileError::OutOfRange {
                setting: KdfSetting::Argon2Memory,
                min: 32,
                ..
            })
        ));
        let mut asked = request(KeyKind::Ed25519, ALL);
        asked.ppk_kdf.passes = Some(PpkKdf::MAX_PASSES + 1);
        assert!(matches!(
            generate(&path, None, &asked),
            Err(KeyFileError::OutOfRange {
                setting: KdfSetting::Argon2Passes,
                ..
            })
        ));
        let none = KeyFormats {
            openssh: false,
            ppk: false,
            public_openssh: true,
            public_rfc4716: true,
        };
        assert_eq!(
            generate(&path, None, &request(KeyKind::Ed25519, none)),
            Err(KeyFileError::NoPrivateFormat)
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// The bcrypt rounds asked for are the ones written.
    #[test]
    fn the_rounds_asked_for_are_written() {
        let dir = dir("rounds");
        let path = dir.path().join("id");
        let mut asked = request(KeyKind::Ed25519, KeyFormats::default());
        asked.openssh_kdf.rounds = 3;
        generate(&path, Some(&Secret::new("p")), &asked).unwrap();
        assert_eq!(rounds_of(&std::fs::read_to_string(&path).unwrap()), Some(3));
    }

    /// No passphrase appears in an error, nor in the `Debug` of what is asked.
    #[test]
    fn no_passphrase_appears_in_any_error() {
        let dir = dir("leak");
        let path = dir.path().join("id");
        let secret = Secret::new("hunter2-very-secret");
        generate(&path, Some(&secret), &request(KeyKind::Ed25519, ALL)).unwrap();
        let wrong = Secret::new("hunter3-also-secret");
        let errors = [
            generate(&path, Some(&secret), &request(KeyKind::Ed25519, ALL)).unwrap_err(),
            load_key(&path, Some(&wrong)).unwrap_err(),
            load_key(&with_suffix(&path, ".ppk"), Some(&wrong)).unwrap_err(),
            load_key(&path, None).unwrap_err(),
            change_passphrase(&path, Some(&wrong), Some(&secret)).unwrap_err(),
            change_comment(&path, Some(&wrong), "x").unwrap_err(),
            save_as_ppk(
                &path,
                Some(&wrong),
                &dir.path().join("p.ppk"),
                PpkKdf::default(),
            )
            .unwrap_err(),
            save_as_openssh(
                &with_suffix(&path, ".ppk"),
                Some(&wrong),
                &dir.path().join("o"),
            )
            .unwrap_err(),
            generate(
                &dir.path().join("rsa"),
                Some(&secret),
                &request(KeyKind::Rsa { bits: 1024 }, ALL),
            )
            .unwrap_err(),
        ];
        for error in &errors {
            let said = format!("{error} {error:?}");
            assert!(!said.contains("hunter"), "{said}");
        }
        let asked = format!("{:?} {secret:?}", request(KeyKind::Ed25519, ALL));
        assert!(!asked.contains("hunter"), "{asked}");
        let made = generate(
            &dir.path().join("2"),
            Some(&secret),
            &request(KeyKind::Ed25519, ALL),
        )
        .unwrap();
        let shown = format!("{made:?}");
        assert!(
            !shown.contains("hunter") && !shown.contains("PRIVATE"),
            "{shown}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_their_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir("mode");
        let path = dir.path().join("id");
        generate(
            &path,
            Some(&Secret::new("p")),
            &request(KeyKind::Ed25519, ALL),
        )
        .unwrap();
        let mode = |file: &Path| std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&with_suffix(&path, ".ppk")), 0o600);
        assert_eq!(mode(&public_path(&path)), 0o644);
        change_comment(&path, Some(&Secret::new("p")), "new").unwrap();
        assert_eq!(mode(&path), 0o600, "a replaced file too");
        save_as_ppk(
            &path,
            Some(&Secret::new("p")),
            &dir.path().join("c.ppk"),
            PpkKdf {
                memory_kib: 64,
                passes: Some(1),
                parallelism: 1,
            },
        )
        .unwrap();
        assert_eq!(mode(&dir.path().join("c.ppk")), 0o600);
    }

    #[test]
    fn a_passphrase_is_changed_only_with_the_old_one() {
        let dir = dir("change");
        let path = dir.path().join("id_change");
        let (old, new) = (Secret::new("old-one"), Secret::new("new-one"));
        let made = generate(
            &path,
            Some(&old),
            &request(KeyKind::Ed25519, KeyFormats::default()),
        )
        .unwrap();
        assert!(matches!(
            change_passphrase(&path, Some(&Secret::new("wrong")), Some(&new)),
            Err(KeyFileError::WrongPassphrase { .. })
        ));
        assert!(read_private(&path, Some(&old)).is_ok(), "unchanged");
        change_passphrase(&path, Some(&old), Some(&new)).unwrap();
        assert!(read_private(&path, Some(&new)).is_ok());
        assert!(read_private(&path, Some(&old)).is_err());
        assert_eq!(
            rounds_of(&std::fs::read_to_string(&path).unwrap()),
            Some(2),
            "kept"
        );
        change_passphrase(&path, Some(&new), None).unwrap();
        assert!(read_private(&path, None).is_ok(), "no passphrase now");
        assert_eq!(
            public_line(&path).unwrap(),
            made.description.public_line,
            "the same key"
        );
    }

    /// A key that cannot be replaced (read-only on Windows, or open in another program) stays
    /// as it was, and no second private key, perhaps with no passphrase, is left beside it.
    #[test]
    fn a_key_that_cannot_be_replaced_leaves_no_copy_beside_it() {
        let dir = dir("not-replaced");
        // A folder in its place: no system renames a file over one.
        let path = dir.path().join("id");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), "mine").unwrap();
        for _ in 0..2 {
            // The second time too: nothing of the first is in the way.
            assert!(matches!(
                replace(&path, b"a private key", true, |_| Ok(())),
                Err(KeyFileError::Io { .. })
            ));
            assert!(!with_suffix(&path, ".spelaion-new").exists());
        }
        assert!(path.join("inside").exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_read_only_key_keeps_its_passphrase_and_leaves_no_copy() {
        let dir = dir("read-only");
        let path = dir.path().join("id");
        let old = Secret::new("old-one");
        let request = request(KeyKind::Ed25519, KeyFormats::default());
        generate(&path, Some(&old), &request).unwrap();
        let writable = std::fs::metadata(&path).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&path, read_only).unwrap();
        let refused = change_passphrase(&path, Some(&old), None);
        std::fs::set_permissions(&path, writable).unwrap();
        assert!(matches!(refused, Err(KeyFileError::Io { .. })));
        assert!(!with_suffix(&path, ".spelaion-new").exists());
        assert!(read_private(&path, Some(&old)).is_ok(), "unchanged");
        change_passphrase(&path, Some(&old), None).unwrap();
    }

    /// The file of a new key that does not read back is removed too, not only those before it.
    #[test]
    fn a_new_file_that_does_not_read_back_is_removed() {
        let dir = dir("not-read-back");
        let path = dir.path().join("id");
        // Already encrypted, it is written so, and does not open with the passphrase given: none.
        let key = random_key(KeyKind::Ed25519).unwrap();
        let text = openssh_text(&key, Some(&Secret::new("another")), 2).unwrap();
        let key = PrivateKey::from_openssh(&text).unwrap();
        let request = request(KeyKind::Ed25519, KeyFormats::default());
        assert!(write_one(&path, NewFile::OpenSsh, &key, None, &request).is_err());
        assert!(!path.exists());
        // One that was there is not ours to remove.
        std::fs::write(&path, "mine").unwrap();
        assert!(matches!(
            write_one(&path, NewFile::OpenSsh, &key, None, &request),
            Err(KeyFileError::Exists { .. })
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
    }
    #[test]
    fn a_putty_key_keeps_its_format_when_its_passphrase_changes() {
        let dir = dir("change-ppk");
        let path = dir.path().join("id");
        let (old, new) = (Secret::new("old-one"), Secret::new("new-one"));
        let formats = KeyFormats {
            openssh: false,
            ppk: true,
            public_openssh: false,
            public_rfc4716: false,
        };
        let made = generate(&path, Some(&old), &request(KeyKind::Ed25519, formats)).unwrap();
        let ppk = with_suffix(&path, ".ppk");
        assert!(matches!(
            change_passphrase(&ppk, Some(&Secret::new("wrong")), Some(&new)),
            Err(KeyFileError::WrongPassphrase { .. })
        ));
        change_passphrase(&ppk, Some(&old), Some(&new)).unwrap();
        let loaded = load_key(&ppk, Some(&new)).unwrap();
        assert_eq!(loaded.format, KeyFileFormat::Ppk, "still a PuTTY key");
        assert!(loaded.encrypted);
        assert_eq!(loaded.description.sha256, made.description.sha256);
        assert!(load_key(&ppk, Some(&old)).is_err());
        assert_eq!(
            argon2_of(&ppk),
            Some(Argon2Settings {
                memory_kib: 64,
                passes: 1,
                parallelism: 1
            }),
            "its settings are kept"
        );
        change_passphrase(&ppk, Some(&new), None).unwrap();
        let loaded = load_key(&ppk, None).unwrap();
        assert_eq!(loaded.format, KeyFileFormat::Ppk);
        assert!(!loaded.encrypted, "no passphrase now");
    }

    #[test]
    fn a_comment_is_changed_in_the_key_and_its_pub_in_either_format() {
        let dir = dir("comment");
        let secret = Secret::new("p");
        let path = dir.path().join("id");
        let made = generate(&path, Some(&secret), &request(KeyKind::Ed25519, ALL)).unwrap();
        for private in [path.clone(), with_suffix(&path, ".ppk")] {
            assert!(matches!(
                change_comment(&private, Some(&Secret::new("wrong")), "x"),
                Err(KeyFileError::WrongPassphrase { .. })
            ));
            let changed = change_comment(&private, Some(&secret), "new\none").unwrap();
            assert_eq!(changed.comment, "newone");
            assert_eq!(changed.sha256, made.description.sha256);
            let loaded = load_key(&private, Some(&secret)).unwrap();
            assert_eq!(loaded.description.comment, "newone");
            assert!(loaded.encrypted, "the passphrase is kept");
        }
        assert!(
            std::fs::read_to_string(public_path(&path))
                .unwrap()
                .trim()
                .ends_with(" newone")
        );
        assert_eq!(
            argon2_of(&with_suffix(&path, ".ppk")),
            Some(Argon2Settings {
                memory_kib: 64,
                passes: 1,
                parallelism: 1
            }),
            "the PuTTY key keeps its settings"
        );
    }

    fn argon2_of(path: &Path) -> Option<Argon2Settings> {
        ppk::argon2_settings_of(&std::fs::read_to_string(path).unwrap())
    }

    #[test]
    fn a_key_is_converted_both_ways_with_its_passphrase() {
        let dir = dir("convert");
        let secret = Secret::new("p");
        let path = dir.path().join("id");
        let made = generate(
            &path,
            Some(&secret),
            &request(KeyKind::Ecdsa(KeyCurve::P256), KeyFormats::default()),
        )
        .unwrap();
        let ppk = dir.path().join("id.converted.ppk");
        let kdf = PpkKdf {
            memory_kib: 64,
            passes: Some(1),
            parallelism: 1,
        };
        assert!(matches!(
            save_as_ppk(&path, None, &ppk, kdf),
            Err(KeyFileError::PassphraseNeeded { .. })
        ));
        let described = save_as_ppk(&path, Some(&secret), &ppk, kdf).unwrap();
        assert_eq!(described, made.description);
        assert!(load_key(&ppk, Some(&secret)).unwrap().encrypted);
        let back = dir.path().join("id_back");
        let line = save_as_openssh(&ppk, Some(&secret), &back).unwrap();
        assert_eq!(line, made.description.public_line);
        assert!(load_key(&back, Some(&secret)).unwrap().encrypted);

        // A key with no passphrase does not gain the one given.
        let plain = dir.path().join("plain");
        generate(
            &plain,
            None,
            &request(KeyKind::Ed25519, KeyFormats::default()),
        )
        .unwrap();
        let plain_ppk = dir.path().join("plain.converted.ppk");
        save_as_ppk(&plain, Some(&secret), &plain_ppk, kdf).unwrap();
        assert!(!load_key(&plain_ppk, None).unwrap().encrypted);
    }

    #[test]
    fn a_public_key_is_saved_in_either_format() {
        let dir = dir("public");
        let path = dir.path().join("id");
        let made = generate(
            &path,
            None,
            &request(KeyKind::Ed25519, KeyFormats::default()),
        )
        .unwrap();
        let line = &made.description.public_line;
        let rfc = dir.path().join("key.rfc");
        save_public_key(line, &rfc, PublicFormat::Rfc4716).unwrap();
        let parsed = rfc4716::parse_rfc4716(&std::fs::read_to_string(&rfc).unwrap()).unwrap();
        assert_eq!(&parsed.to_openssh().unwrap(), line);
        let openssh = dir.path().join("key.pub");
        save_public_key(line, &openssh, PublicFormat::OpenSsh).unwrap();
        assert_eq!(
            std::fs::read_to_string(&openssh).unwrap(),
            format!("{line}\n")
        );
        assert!(matches!(
            save_public_key("not a key", &dir.path().join("x"), PublicFormat::OpenSsh),
            Err(KeyFileError::NotAPublicKey { .. })
        ));
        assert!(!dir.path().join("x").exists());
    }

    /// The PuTTY keys puttygen made (`tests/fixtures/ppk`) load and describe as puttygen says.
    #[test]
    fn puttygens_own_keys_load() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ppk");
        let secret = Secret::new("spelaion-test-passphrase");
        let plain = load_key(&fixtures.join("ppk_ed25519_v3.ppk"), None).unwrap();
        assert_eq!(plain.description.key_type, KeyType::Ed25519);
        assert_eq!(plain.format, KeyFileFormat::Ppk);
        let exported = std::fs::read_to_string(fixtures.join("ppk_ed25519.pub")).unwrap();
        let exported = PublicKey::from_openssh(exported.trim()).unwrap();
        assert_eq!(
            plain.description.sha256,
            exported.fingerprint(HashAlg::Sha256).to_string()
        );
        let rsa = load_key(&fixtures.join("ppk_rsa_v3.ppk"), None).unwrap();
        assert!(matches!(rsa.description.key_type, KeyType::Rsa { .. }));
        assert!(matches!(
            load_key(&fixtures.join("ppk_rsa_v3_pass.ppk"), None),
            Err(KeyFileError::PassphraseNeeded { .. })
        ));
        let _ = secret;
    }

    // ------------------------------------------------------- post-quantum hybrid keys (SSH-220)

    /// The OpenSSH files of a hybrid key: PuTTY's format holds none.
    const OPENSSH_ONLY: KeyFormats = KeyFormats {
        openssh: true,
        ppk: false,
        public_openssh: true,
        public_rfc4716: true,
    };

    /// A hybrid key that this machine's `ssh-keygen` made at `dir/id_ssh_keygen`, when it makes
    /// `ssh-mldsa44-ed25519` keys (OpenSSH 10.6 or later). What it makes is what counts, not
    /// its usage text: OpenSSH 10.4 and 10.5 (10.5p1 is macOS 26's) also list
    /// `-t mldsa44-ed25519`, but make the experimental `ssh-mldsa44-ed25519@openssh.com`, which
    /// 10.6 renamed. They read no key of the new name, not even one OpenSSH 10.6 made.
    fn hybrid_key_made_by_ssh_keygen(dir: &Path) -> Option<PathBuf> {
        let path = dir.join("id_ssh_keygen");
        let made = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "t", "-f"])
            .arg(&path)
            .output()
            .ok()?;
        let line = std::fs::read_to_string(public_path(&path)).unwrap_or_default();
        (made.status.success() && line.starts_with("ssh-mldsa44-ed25519 ")).then_some(path)
    }

    /// The key `ssh-keygen` made reads back here, as the same key it describes.
    fn ssh_keygens_hybrid_key_reads_back(path: &Path) {
        let loaded = load_key(path, None).unwrap();
        assert_eq!(loaded.description.key_type, KeyType::MlDsa44Ed25519);
        assert!(!loaded.encrypted);
        let line = std::fs::read_to_string(public_path(path)).unwrap();
        assert_eq!(
            loaded.description.public_line,
            canonical_public_line(line.trim()).unwrap()
        );
    }

    /// A hybrid key, with and without a passphrase: made as OpenSSH and both public formats,
    /// read back, described as a hybrid key, and read by `ssh-keygen -y` where it makes such
    /// keys; there, the key `ssh-keygen` made reads back here too.
    #[test]
    fn a_hybrid_key_is_made_read_back_and_described() {
        let dir = dir("hybrid");
        let secret = Secret::new("open-sesame");
        let ssh_keygens_key = hybrid_key_made_by_ssh_keygen(dir.path());
        if let Some(path) = &ssh_keygens_key {
            ssh_keygens_hybrid_key_reads_back(path);
        }
        let mut checked_by_ssh_keygen = 0;
        for with_passphrase in [false, true] {
            let path = dir
                .path()
                .join(format!("id_mldsa44_ed25519_{with_passphrase}"));
            let passphrase = with_passphrase.then_some(&secret);
            let made = generate(
                &path,
                passphrase,
                &request(KeyKind::MlDsa44Ed25519, OPENSSH_ONLY),
            )
            .unwrap();
            let description = &made.description;
            assert_eq!(description.key_type, KeyType::MlDsa44Ed25519);
            assert_eq!(description.key_type.to_string(), "ML-DSA-44 + Ed25519");
            assert!(
                description.public_line.starts_with("ssh-mldsa44-ed25519 ")
                    && description.public_line.ends_with(" me@here"),
                "{}",
                description.public_line
            );
            assert_eq!(
                description.randomart.lines().next(),
                Some("+[MLDSA44-ED25519-+")
            );
            assert_eq!(made.files.len(), 3);

            let loaded = load_key(&path, passphrase).unwrap();
            assert_eq!(&loaded.description, description);
            assert_eq!(loaded.format, KeyFileFormat::OpenSsh);
            assert_eq!(loaded.encrypted, with_passphrase);
            let public = PublicKey::from_openssh(&description.public_line).unwrap();
            assert!(is_hybrid_key(&public));
            if with_passphrase {
                assert!(matches!(
                    load_key(&path, None),
                    Err(KeyFileError::PassphraseNeeded { .. })
                ));
                assert!(matches!(
                    load_key(&path, Some(&Secret::new("wrong"))),
                    Err(KeyFileError::WrongPassphrase { .. })
                ));
            }
            let line = std::fs::read_to_string(public_path(&path)).unwrap();
            assert_eq!(line.trim(), description.public_line);
            let rfc = std::fs::read_to_string(with_suffix(&path, ".rfc4716.pub")).unwrap();
            let parsed = rfc4716::parse_rfc4716(&rfc).unwrap();
            assert_eq!(KeyDescription::of(&parsed).unwrap(), *description);
            assert_eq!(public_line(&path).unwrap(), description.public_line);

            if ssh_keygens_key.is_some() {
                let output = std::process::Command::new("ssh-keygen")
                    .arg("-y")
                    .arg("-f")
                    .arg(&path)
                    .arg("-P")
                    .arg(if with_passphrase { "open-sesame" } else { "" })
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                let read = PublicKey::from_openssh(String::from_utf8_lossy(&output.stdout).trim())
                    .unwrap();
                assert_eq!(
                    read.fingerprint(HashAlg::Sha256).to_string(),
                    description.sha256
                );
                checked_by_ssh_keygen += 1;
            }
        }
        if checked_by_ssh_keygen == 0 {
            eprintln!(
                "SKIPPED: ssh-keygen -y on a hybrid key, as this machine's ssh-keygen makes no \
                 ssh-mldsa44-ed25519 key (OpenSSH 10.6 or later; 10.4 and 10.5 make only the \
                 experimental ssh-mldsa44-ed25519@openssh.com). testing/docker's hybrid server \
                 logs in with one instead"
            );
        }
    }

    /// A hybrid key's passphrase and comment change in its OpenSSH file, as any key's.
    #[test]
    fn a_hybrid_keys_passphrase_and_comment_change() {
        let dir = dir("hybrid-change");
        let path = dir.path().join("id_mldsa44_ed25519");
        let made = generate(
            &path,
            None,
            &request(KeyKind::MlDsa44Ed25519, KeyFormats::default()),
        )
        .unwrap();
        let secret = Secret::new("now-with-one");
        change_passphrase(&path, None, Some(&secret)).unwrap();
        let loaded = load_key(&path, Some(&secret)).unwrap();
        assert!(loaded.encrypted);
        assert_eq!(loaded.description.sha256, made.description.sha256);
        let changed = change_comment(&path, Some(&secret), "renamed@here").unwrap();
        assert_eq!(changed.comment, "renamed@here");
        assert_eq!(changed.sha256, made.description.sha256);
        let public = std::fs::read_to_string(public_path(&path)).unwrap();
        assert!(public.trim().ends_with(" renamed@here"), "{public}");
    }

    /// PuTTY's format holds no hybrid key: asked for one, nothing is written; a hybrid key is
    /// not converted to one.
    #[test]
    fn a_hybrid_key_is_never_written_as_putty() {
        let dir = dir("hybrid-ppk");
        let path = dir.path().join("id_mldsa44_ed25519");
        let refused = generate(&path, None, &request(KeyKind::MlDsa44Ed25519, ALL));
        assert_eq!(
            refused,
            Err(KeyFileError::NotForPutty {
                algorithm: "ssh-mldsa44-ed25519".into()
            })
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        generate(
            &path,
            None,
            &request(KeyKind::MlDsa44Ed25519, KeyFormats::default()),
        )
        .unwrap();
        let ppk = with_suffix(&path, ".ppk");
        assert!(matches!(
            save_as_ppk(&path, None, &ppk, request(KeyKind::Ed25519, ALL).ppk_kdf),
            Err(KeyFileError::NotForPutty { .. })
        ));
        assert!(!ppk.exists());
    }

    /// A key OpenSSH 10.6 made is described as its `ssh-keygen -lv` describes it: type,
    /// fingerprints and randomart (`tests/fixtures/mldsa44_ed25519`).
    #[test]
    fn a_hybrid_key_is_described_as_openssh_describes_it() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mldsa44_ed25519");
        let read = |name: &str| std::fs::read_to_string(fixtures.join(name)).unwrap();
        let key = PublicKey::from_openssh(read("id_mldsa44_ed25519.pub").trim()).unwrap();
        let description = KeyDescription::of(&key).unwrap();
        assert_eq!(description.key_type, KeyType::MlDsa44Ed25519);
        let sha256 = read("sha256.txt");
        let mut lines = sha256.lines();
        let first = lines.next().unwrap();
        assert_eq!(
            first,
            format!("512 {} t (MLDSA44-ED25519)", description.sha256)
        );
        let art: Vec<&str> = lines.collect();
        assert_eq!(description.randomart.lines().collect::<Vec<_>>(), art);
        let md5 = read("md5.txt");
        assert_eq!(
            md5.lines().next().unwrap(),
            format!("512 {} t (MLDSA44-ED25519)", description.md5)
        );
    }
}

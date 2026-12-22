//! Writing PuTTY's key files, version 3 (SSH-265), as PuTTY's own specification gives them
//! (the PuTTY manual, appendix C, "PPK file format"). Reading them is the key library's
//! (`auth::decode_key`).
//!
//! A file holds the key's algorithm, its encryption (`aes256-cbc` or `none`), its comment, its
//! public blob and its private blob, each private blob as PuTTY lays it out for the algorithm.
//! With a passphrase, Argon2id derives 80 bytes from it and a random 16-byte salt: the AES-256
//! key, the CBC IV and the MAC key; the private blob is padded with random bytes to a multiple
//! of 16 and encrypted. The MAC is HMAC-SHA-256 over the five fields as SSH strings, the private
//! blob in the clear and padded, keyed with the derived MAC key, or an empty key without a
//! passphrase.

use std::time::{Duration, Instant};

use data_encoding::{BASE64, HEXLOWER};
use russh::keys::PrivateKey;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::Cipher;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::ssh_key::rand_core::Rng as _;

use crate::Secret;

/// Argon2id's settings for a PuTTY key with a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Argon2Settings {
    pub memory_kib: u32,
    pub passes: u32,
    pub parallelism: u32,
}

/// How long PuTTY lets Argon2 take when it chooses the passes itself: 100 ms on this machine.
const AUTO_PASSES_TIME: Duration = Duration::from_millis(100);

/// The most passes chosen, as the key library reads at most (and PuTTY's `MAX_ARGON2_PASSES`).
pub(crate) const MAX_PASSES: u32 = 1 << 10;

/// The passes that take about 100 ms with `memory_kib` and `parallelism` on this machine, as
/// PuTTY chooses them when none are given: one pass is timed, and as many as fit are taken.
pub(crate) fn auto_passes(memory_kib: u32, parallelism: u32) -> Result<u32, String> {
    let started = Instant::now();
    let mut output = [0u8; 80];
    derive(
        b"timing",
        &[0u8; 16],
        memory_kib,
        1,
        parallelism,
        &mut output,
    )?;
    let one = started.elapsed().max(Duration::from_millis(1));
    let fit = AUTO_PASSES_TIME.as_nanos().div_ceil(one.as_nanos());
    Ok(u32::try_from(fit)
        .unwrap_or(MAX_PASSES)
        .clamp(1, MAX_PASSES))
}

fn derive(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    parallelism: u32,
    output: &mut [u8],
) -> Result<(), String> {
    let params = argon2::Params::new(memory_kib, passes, parallelism, Some(output.len()))
        .map_err(|error| error.to_string())?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase, salt, output)
        .map_err(|error| error.to_string())
}

/// `bytes` as an SSH string: its length, 4 bytes big-endian, then the bytes.
fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A positive integer given as big-endian bytes, as an SSH `mpint`: no leading zero byte, and
/// one added when the top bit is set.
fn put_positive_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let digits = &bytes[first..];
    let mut value = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_some_and(|byte| byte & 0x80 != 0) {
        value.push(0);
    }
    value.extend_from_slice(digits);
    put_string(out, &value);
}

/// The private blob PuTTY keeps for `key`: RSA's `d`, `p`, `q` and `iqmp` as `mpint`s; an
/// ECDSA key's private scalar as an `mpint`; an Ed25519 key's 32-byte seed as a string.
fn private_blob(key: &PrivateKey) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match key.key_data() {
        KeypairData::Rsa(rsa) => {
            let private = rsa.private();
            for value in [private.d(), private.p(), private.q(), private.iqmp()] {
                value.encode(&mut out).map_err(|error| error.to_string())?;
            }
        }
        KeypairData::Ecdsa(ecdsa) => put_positive_mpint(&mut out, ecdsa.private_key_bytes()),
        KeypairData::Ed25519(ed25519) => {
            let seed: &[u8; 32] = ed25519.private.as_ref();
            put_string(&mut out, seed);
        }
        _ => {
            return Err(format!(
                "PuTTY files are not written for {} keys",
                key.algorithm()
            ));
        }
    }
    Ok(out)
}

/// Base64 lines of 64 characters, as PuTTY writes them.
fn base64_lines(bytes: &[u8]) -> Vec<String> {
    let text = BASE64.encode(bytes);
    text.as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect()
}

/// `key` as a PuTTY key file, version 3: encrypted with `passphrase` and `argon2` when there is
/// a passphrase. The comment is `key`'s, with no line break (the caller removes them).
pub(crate) fn ppk_text(
    key: &PrivateKey,
    passphrase: Option<&Secret>,
    argon2: Argon2Settings,
) -> Result<String, String> {
    let algorithm = key.algorithm().as_str().to_owned();
    let comment: String = key
        .comment()
        .as_str_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let public = key
        .public_key()
        .to_bytes()
        .map_err(|error| error.to_string())?;
    let mut private = private_blob(key)?;
    let encryption = if passphrase.is_some() {
        "aes256-cbc"
    } else {
        "none"
    };
    let mut rng = russh::keys::key::safe_rng();
    let mut derivation = None;
    let mut mac_key = Vec::new();
    let mut encrypted = private.clone();
    if let Some(passphrase) = passphrase {
        let padding = (16 - private.len() % 16) % 16;
        let mut pad = vec![0u8; padding];
        rng.fill_bytes(&mut pad);
        private.extend_from_slice(&pad);
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut derived = [0u8; 80];
        derive(
            passphrase.expose().as_bytes(),
            &salt,
            argon2.memory_kib,
            argon2.passes,
            argon2.parallelism,
            &mut derived,
        )?;
        encrypted.clone_from(&private);
        Cipher::Aes256Cbc
            .encrypt(&derived[..32], &derived[32..48], &mut encrypted)
            .map_err(|error| error.to_string())?;
        mac_key = derived[48..80].to_vec();
        derived.fill(0);
        derivation = Some(salt);
    }
    let mut mac_input = Vec::new();
    put_string(&mut mac_input, algorithm.as_bytes());
    put_string(&mut mac_input, encryption.as_bytes());
    put_string(&mut mac_input, comment.as_bytes());
    put_string(&mut mac_input, &public);
    put_string(&mut mac_input, &private);
    let mac = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &mac_key),
        &mac_input,
    );
    mac_input.fill(0);
    private.fill(0);
    mac_key.fill(0);

    let mut lines = vec![
        format!("PuTTY-User-Key-File-3: {algorithm}"),
        format!("Encryption: {encryption}"),
        format!("Comment: {comment}"),
    ];
    let public_lines = base64_lines(&public);
    lines.push(format!("Public-Lines: {}", public_lines.len()));
    lines.extend(public_lines);
    if let Some(salt) = derivation {
        lines.push("Key-Derivation: Argon2id".to_owned());
        lines.push(format!("Argon2-Memory: {}", argon2.memory_kib));
        lines.push(format!("Argon2-Passes: {}", argon2.passes));
        lines.push(format!("Argon2-Parallelism: {}", argon2.parallelism));
        lines.push(format!("Argon2-Salt: {}", HEXLOWER.encode(&salt)));
    }
    let private_lines = base64_lines(&encrypted);
    encrypted.fill(0);
    lines.push(format!("Private-Lines: {}", private_lines.len()));
    lines.extend(private_lines);
    lines.push(format!("Private-MAC: {}", HEXLOWER.encode(mac.as_ref())));
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(text)
}

/// Whether `text` is a PuTTY key file (any version).
pub(crate) fn is_ppk(text: &str) -> bool {
    text.trim_start().starts_with("PuTTY-User-Key-File-")
}

/// The Argon2 settings a PuTTY key file names, when it has all three.
pub(crate) fn argon2_settings_of(text: &str) -> Option<Argon2Settings> {
    let value = |name: &str| -> Option<u32> {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|value| value.trim().parse().ok())
    };
    Some(Argon2Settings {
        memory_kib: value("Argon2-Memory")?,
        passes: value("Argon2-Passes")?,
        parallelism: value("Argon2-Parallelism")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::Algorithm;

    const QUICK: Argon2Settings = Argon2Settings {
        memory_kib: 64,
        passes: 1,
        parallelism: 1,
    };

    #[test]
    fn mpints_are_minimal_and_positive() {
        let mut out = Vec::new();
        put_positive_mpint(&mut out, &[0, 0, 0x7f, 1]);
        assert_eq!(out, [0, 0, 0, 2, 0x7f, 1]);
        out.clear();
        put_positive_mpint(&mut out, &[0, 0x80]);
        assert_eq!(out, [0, 0, 0, 2, 0, 0x80]);
    }

    #[test]
    fn a_written_file_reads_back_with_and_without_a_passphrase() {
        let mut key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        key.set_comment("me@here");
        let plain = ppk_text(&key, None, QUICK).unwrap();
        assert!(plain.contains("Encryption: none\n"), "{plain}");
        assert!(!plain.contains("Argon2"), "{plain}");
        let read = crate::auth::decode_key(&plain, None).unwrap();
        assert_eq!(read.public_key().key_data(), key.public_key().key_data());
        assert_eq!(read.comment().as_str_lossy(), "me@here");

        let secret = Secret::new("open-sesame");
        let locked = ppk_text(&key, Some(&secret), QUICK).unwrap();
        assert!(locked.contains("Key-Derivation: Argon2id\n"), "{locked}");
        assert_eq!(argon2_settings_of(&locked), Some(QUICK));
        let read = crate::auth::decode_key(&locked, Some("open-sesame")).unwrap();
        assert_eq!(read.public_key().key_data(), key.public_key().key_data());
        assert!(crate::auth::decode_key(&locked, Some("wrong")).is_err());
        assert!(crate::auth::decode_key(&locked, None).is_err());
    }

    #[test]
    fn auto_passes_stay_in_range() {
        let passes = auto_passes(64, 1).unwrap();
        assert!((1..=MAX_PASSES).contains(&passes), "{passes}");
    }
}

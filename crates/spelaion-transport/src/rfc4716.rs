//! A public key in RFC 4716's format, "The Secure Shell (SSH) Public Key File Format" (SSH-265):
//! what `ssh-keygen -e` writes and PuTTYgen calls an SSH-2 public key.
//!
//! ```text
//! ---- BEGIN SSH2 PUBLIC KEY ----
//! Comment: "me@here"
//! AAAAC3NzaC1lZDI1NTE5AAAAI…
//! ---- END SSH2 PUBLIC KEY ----
//! ```
//!
//! No line is longer than 72 bytes (RFC 4716, 3.3): a longer header goes on in the next line
//! after a `\`, and the key's base64 is cut at 70 characters, as `ssh-keygen` cuts it.

use data_encoding::BASE64;
use russh::keys::PublicKey;

const BEGIN: &str = "---- BEGIN SSH2 PUBLIC KEY ----";
const END: &str = "---- END SSH2 PUBLIC KEY ----";

/// The longest line, in bytes (RFC 4716, 3.3).
const MAX_LINE: usize = 72;

/// `key` in RFC 4716's format, its comment as the `Comment` header when it has one.
pub(crate) fn rfc4716_text(key: &PublicKey) -> Result<String, String> {
    let blob = key.to_bytes().map_err(|error| error.to_string())?;
    let mut lines = vec![BEGIN.to_owned()];
    let comment: String = key
        .comment()
        .as_str_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if !comment.is_empty() {
        lines.extend(header_lines(&format!("Comment: \"{comment}\"")));
    }
    let body = BASE64.encode(&blob);
    lines.extend(
        body.as_bytes()
            .chunks(70)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned()),
    );
    lines.push(END.to_owned());
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(text)
}

/// A header cut into lines of at most 72 bytes, each but the last ending with `\`, cut between
/// characters.
fn header_lines(header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut rest = header;
    while rest.len() > MAX_LINE {
        let mut cut = MAX_LINE - 1;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        lines.push(format!("{}\\", &rest[..cut]));
        rest = &rest[cut..];
    }
    lines.push(rest.to_owned());
    lines
}

/// The public key in RFC 4716 text, with its `Comment` header as its comment.
pub(crate) fn parse_rfc4716(text: &str) -> Result<PublicKey, String> {
    let mut lines = text.lines().map(str::trim_end);
    if !lines.by_ref().any(|line| line.trim() == BEGIN) {
        return Err(format!("no line \"{BEGIN}\""));
    }
    let mut comment = None;
    let mut body = String::new();
    let mut header: Option<String> = None;
    let mut ended = false;
    for line in lines {
        if let Some(open) = header.as_mut() {
            match line.strip_suffix('\\') {
                Some(more) => open.push_str(more),
                None => {
                    open.push_str(line);
                    let done = header.take().unwrap_or_default();
                    take_header(&done, &mut comment);
                }
            }
            continue;
        }
        if line.trim() == END {
            ended = true;
            break;
        }
        if line.contains(':') {
            match line.strip_suffix('\\') {
                Some(more) => header = Some(more.to_owned()),
                None => take_header(line, &mut comment),
            }
            continue;
        }
        body.push_str(line.trim());
    }
    if !ended {
        return Err(format!("no line \"{END}\""));
    }
    let mut key = russh::keys::parse_public_key_base64(&body).map_err(|error| error.to_string())?;
    key.set_comment(comment.unwrap_or_default());
    Ok(key)
}

fn take_header(header: &str, comment: &mut Option<String>) {
    let Some((tag, value)) = header.split_once(':') else {
        return;
    };
    if tag.trim().eq_ignore_ascii_case("Comment") {
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(value);
        *comment = Some(value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};

    fn key(comment: &str) -> PublicKey {
        let mut key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        key.set_comment(comment);
        key.public_key().clone()
    }

    #[test]
    fn a_key_parses_back_with_its_comment() {
        let public = key("me@here");
        let text = rfc4716_text(&public).unwrap();
        assert!(
            text.starts_with(&format!("{BEGIN}\nComment: \"me@here\"\n")),
            "{text}"
        );
        assert!(text.ends_with(&format!("{END}\n")), "{text}");
        assert!(text.lines().all(|line| line.len() <= MAX_LINE), "{text}");
        let read = parse_rfc4716(&text).unwrap();
        assert_eq!(read, public);
    }

    #[test]
    fn a_long_comment_is_continued_and_read_back() {
        let long = "é".repeat(60);
        let public = key(&long);
        let text = rfc4716_text(&public).unwrap();
        assert!(text.lines().all(|line| line.len() <= MAX_LINE), "{text}");
        assert!(text.lines().nth(1).unwrap().ends_with('\\'), "{text}");
        assert_eq!(parse_rfc4716(&text).unwrap().comment().as_str_lossy(), long);
    }

    #[test]
    fn no_comment_no_header_and_crlf_reads() {
        let public = key("");
        let text = rfc4716_text(&public).unwrap();
        assert!(!text.contains("Comment"), "{text}");
        let read = parse_rfc4716(&text.replace('\n', "\r\n")).unwrap();
        assert_eq!(read.key_data(), public.key_data());
    }

    #[test]
    fn a_text_without_its_end_is_refused() {
        let text = rfc4716_text(&key("x")).unwrap();
        assert!(parse_rfc4716(text.trim_end().trim_end_matches(END)).is_err());
        assert!(parse_rfc4716("ssh-ed25519 AAAA").is_err());
    }
}

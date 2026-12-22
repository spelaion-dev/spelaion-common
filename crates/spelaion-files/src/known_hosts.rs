//! The trust of a team's `known_hosts`, `.spelaion/known_hosts`, entry by entry: a snapshot is
//! its lines, and only the lines the person trusted are used. Reading an entry and checking a
//! server's key against it is the transport's.

use crate::trust::FieldChange;

/// The entries of a `known_hosts` text, each line as written, comments and blank lines aside.
pub fn known_hosts_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// `text` with every entry that is not in `trusted` left out as an empty line, comments and
/// blank lines as they are: what of a team's `known_hosts` is used. Lines keep their numbers.
pub fn trusted_text(text: &str, trusted: &[String]) -> String {
    let mut kept = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let entry = line.trim();
        if entry.is_empty() || entry.starts_with('#') || trusted.iter().any(|t| t == entry) {
            kept.push_str(line);
        } else if line.ends_with('\n') {
            kept.push('\n');
        }
    }
    kept
}

/// What differs between the trusted entries of a team's `known_hosts` and its entries now
/// (`None`: no file), entry by entry: each one gone, each one new. A changed key is both.
pub fn known_hosts_changes(before: Option<&[String]>, now: Option<&[String]>) -> Vec<FieldChange> {
    let (before, now) = (before.unwrap_or_default(), now.unwrap_or_default());
    // Named by its hosts (and its marker), so a changed key shows as one field.
    let field = |entry: &str| {
        let mut words = entry.split_whitespace();
        let first = words.next().unwrap_or_default();
        let hosts = if first.starts_with('@') {
            format!("{first} {}", words.next().unwrap_or_default())
        } else {
            first.to_owned()
        };
        format!("known_hosts: {hosts}")
    };
    let gone = before
        .iter()
        .filter(|entry| !now.contains(entry))
        .map(|entry| FieldChange {
            field: field(entry),
            before: Some(entry.clone()),
            after: None,
        });
    let new = now
        .iter()
        .filter(|entry| !before.contains(entry))
        .map(|entry| FieldChange {
            field: field(entry),
            before: None,
            after: Some(entry.clone()),
        });
    let mut changes: Vec<FieldChange> = gone.chain(new).collect();
    changes.sort_by(|a, b| a.field.cmp(&b.field));
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trusted_entries_are_kept_and_lines_keep_their_numbers() {
        let text = "# team\r\nweb ssh-ed25519 AAAA\r\n\nnew ssh-ed25519 BBBB\nweb ssh-rsa CCCC";
        let trusted = vec![
            "web ssh-ed25519 AAAA".to_owned(),
            "web ssh-rsa CCCC".to_owned(),
        ];
        assert_eq!(
            trusted_text(text, &trusted),
            "# team\r\nweb ssh-ed25519 AAAA\r\n\n\nweb ssh-rsa CCCC"
        );
        assert_eq!(trusted_text(text, &[]), "# team\r\n\n\n\n");
    }

    #[test]
    fn known_hosts_changes_are_named_entry_by_entry() {
        let before = vec![
            "web ssh-ed25519 AAAA".to_owned(),
            "@cert-authority *.lan ssh-ed25519 CA".to_owned(),
        ];
        let now = vec![
            "web ssh-ed25519 ZZZZ".to_owned(),
            "@cert-authority *.lan ssh-ed25519 CA".to_owned(),
            "db ssh-ed25519 DDDD".to_owned(),
        ];
        let found = known_hosts_changes(Some(&before), Some(&now));
        let shown: Vec<(&str, Option<&str>, Option<&str>)> = found
            .iter()
            .map(|c| (c.field.as_str(), c.before.as_deref(), c.after.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                ("known_hosts: db", None, Some("db ssh-ed25519 DDDD")),
                ("known_hosts: web", Some("web ssh-ed25519 AAAA"), None),
                ("known_hosts: web", None, Some("web ssh-ed25519 ZZZZ")),
            ]
        );
        assert!(known_hosts_changes(Some(&before), Some(&before)).is_empty());
        assert!(known_hosts_changes(None, None).is_empty());
        assert_eq!(known_hosts_changes(None, Some(&now)).len(), 3);
    }
}

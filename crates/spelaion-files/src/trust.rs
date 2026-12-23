//! What trust in a team folder is decided on: a snapshot of each item as it was when the person
//! trusted it, compared with the item now, field by field.
//!
//! What is an item, which fields do not matter and the file the snapshots are kept in are each
//! product's. A snapshot holds no secret: a shared file holds references, and what is written in
//! place of a password's is not copied ([`snapshot_of`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::reference::shown_reference;

/// One item's fields, as its file says them: `field` → its value.
pub type Snapshot = BTreeMap<String, String>;

/// How a snapshot is written. The products' files of trust were written in two ways before this
/// crate, and a folder trusted in either stays trusted: a product never changes its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnapshotStyle {
    /// Values as TOML writes them (`"22"` and `22` differ); each table of an array by its place
    /// from 1 (`hops.1.host`); any other array as one value. **For a new file of trust.**
    Toml,
    /// Text without its quotes; every element of every array by its place from 0
    /// (`hops.0.host`, `hops.0.auth.0`). `"22"` and `22` read the same here: only for items
    /// whose type fixes what each field is.
    Plain,
}

/// An item that cannot be written as TOML has no snapshot, so it cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no snapshot can be taken of it: {detail}")]
pub struct SnapshotError {
    pub detail: String,
}

/// One field that is not as it was trusted. `None`: the field is not set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// The snapshot of `value`, leaving out the top-level fields in `skip` (a display name).
///
/// - **A table with nothing in it leaves nothing**, as in the files of trust there are, so its
///   appearing or disappearing is not seen. Where that decides something, take a snapshot of
///   each: an environment type with no setting on still limits the person's own waivers, so a
///   snapshot of a whole `TypesFile` is not enough. One for each type is, or the product's own
///   with every safeguard written even when off.
/// - **A `password = { secret = "…" }` that is not a reference is written as
///   [`crate::reference::NOT_A_REFERENCE`]**: it may be a password written by mistake, and the
///   file of trust would keep it. No such text can be used, so nothing is lost by not telling
///   one from another.
/// - **Under any other name the text is kept**: there `secret` may be a key that a person chose,
///   of a variable or a label, and hiding what it says would hide a change. A caller whose files
///   have references under other names refuses the text that is not one before it takes a
///   snapshot.
pub fn snapshot_of(
    value: &impl Serialize,
    skip: &[&str],
    style: SnapshotStyle,
) -> Result<Snapshot, SnapshotError> {
    let table = toml::Table::try_from(value).map_err(|error| SnapshotError {
        detail: error.to_string(),
    })?;
    let mut snapshot = Snapshot::new();
    for (key, value) in table {
        if !skip.contains(&key.as_str()) {
            flatten(&key, &key, value, style, &mut snapshot);
        }
    }
    Ok(snapshot)
}

/// `prefix` is the field's whole name, and `name` its last key.
fn flatten(
    prefix: &str,
    name: &str,
    value: toml::Value,
    style: SnapshotStyle,
    into: &mut Snapshot,
) {
    let first = match (style, &value) {
        (_, toml::Value::Table(_)) => None,
        (SnapshotStyle::Toml, toml::Value::Array(items)) => {
            (!items.is_empty() && items.iter().all(toml::Value::is_table)).then_some(1)
        }
        (SnapshotStyle::Plain, toml::Value::Array(_)) => Some(0),
        (SnapshotStyle::Toml | SnapshotStyle::Plain, _) => None,
    };
    match (value, first) {
        (toml::Value::Table(mut table), _) => {
            // Only the exact form of a password's reference, whose field is called `password` in
            // every shared file: in any other table, `secret` is a field like the rest, and hiding
            // what it says would hide a change.
            if name == "password"
                && table.len() == 1
                && let Some(toml::Value::String(text)) = table.get_mut("secret")
            {
                *text = shown_reference(text).to_owned();
            }
            for (key, value) in table {
                flatten(&format!("{prefix}.{key}"), &key, value, style, into);
            }
        }
        (toml::Value::Array(items), Some(first)) => {
            for (index, item) in items.into_iter().enumerate() {
                flatten(
                    &format!("{prefix}.{}", index + first),
                    name,
                    item,
                    style,
                    into,
                );
            }
        }
        (value, _) => {
            let text = match (style, value) {
                (SnapshotStyle::Plain, toml::Value::String(text)) => text,
                (SnapshotStyle::Toml | SnapshotStyle::Plain, value) => value.to_string(),
            };
            into.insert(prefix.to_owned(), text);
        }
    }
}

/// What differs between `before` (the snapshot; `None` for an item that is new) and `after`
/// (the item now; `None` for one that is gone), each field named `<item>: <field>`.
pub fn changes(
    item: &str,
    before: Option<&Snapshot>,
    after: Option<&Snapshot>,
) -> Vec<FieldChange> {
    let empty = Snapshot::new();
    let (old, new) = (before.unwrap_or(&empty), after.unwrap_or(&empty));
    let mut fields: Vec<&String> = old.keys().chain(new.keys()).collect();
    fields.sort();
    fields.dedup();
    let mut changes: Vec<FieldChange> = fields
        .into_iter()
        .filter(|field| old.get(*field) != new.get(*field))
        .map(|field| FieldChange {
            field: format!("{item}: {field}"),
            before: old.get(field).cloned(),
            after: new.get(field).cloned(),
        })
        .collect();
    // A new item with no field to show (an empty file), or a gone one, still is a change.
    if changes.is_empty() && before.is_some() != after.is_some() {
        changes.push(FieldChange {
            field: item.to_owned(),
            before: before.map(|_| "trusted".to_owned()),
            after: after.map(|_| "present".to_owned()),
        });
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_flattens_tables_and_leaves_out_what_it_is_told() {
        let value: toml::Value = toml::from_str(
            "name = \"Web\"\nhost = \"h\"\nport = 22\n[session]\nenv = { A = \"1\" }\n",
        )
        .unwrap();
        let snapshot = snapshot_of(&value, &["name"], SnapshotStyle::Toml).unwrap();
        assert_eq!(
            snapshot.into_iter().collect::<Vec<_>>(),
            [
                ("host".to_owned(), "\"h\"".to_owned()),
                ("port".to_owned(), "22".to_owned()),
                ("session.env.A".to_owned(), "\"1\"".to_owned()),
            ]
        );
    }

    #[test]
    fn changes_are_named_field_by_field() {
        let before: Snapshot = [
            ("host".into(), "\"a\"".into()),
            ("port".into(), "22".into()),
        ]
        .into_iter()
        .collect();
        let after: Snapshot = [
            ("host".into(), "\"b\"".into()),
            ("user".into(), "\"u\"".into()),
        ]
        .into_iter()
        .collect();
        let found = changes("servers/web.toml", Some(&before), Some(&after));
        let fields: Vec<&str> = found.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "servers/web.toml: host",
                "servers/web.toml: port",
                "servers/web.toml: user"
            ]
        );
        assert!(changes("x", Some(&before), Some(&before)).is_empty());
        assert_eq!(changes("x", None, Some(&Snapshot::new())).len(), 1);
    }

    /// Both ways of writing one, on the same profile. A change here would make every trusted
    /// folder of a product ask again.
    #[test]
    fn each_style_is_the_one_its_files_of_trust_have() {
        let profile = crate::profiles::parse_profile(
            std::path::Path::new("jump.toml"),
            "schema_version = 1\n[[hops]]\nhost = \"a\"\nuser = \"u\"\nport = 2222\nauth = [\"agent\", \"key\"]\n[[hops]]\nhost = \"b\"\nuser = \"u\"\npassword = { secret = \"keychain\" }\n",
        )
        .unwrap();
        let lines = |style| {
            snapshot_of(&profile, &[], style)
                .unwrap()
                .into_iter()
                .map(|(field, value)| format!("{field} = {value}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lines(SnapshotStyle::Toml),
            [
                "hops.1.auth = [\"agent\", \"key\"]",
                "hops.1.host = \"a\"",
                "hops.1.port = 2222",
                "hops.1.user = \"u\"",
                "hops.2.auth = [\"agent\"]",
                "hops.2.host = \"b\"",
                "hops.2.password.secret = \"keychain\"",
                "hops.2.user = \"u\"",
                "schema_version = 1",
            ]
        );
        assert_eq!(
            lines(SnapshotStyle::Plain),
            [
                "hops.0.auth.0 = agent",
                "hops.0.auth.1 = key",
                "hops.0.host = a",
                "hops.0.port = 2222",
                "hops.0.user = u",
                "hops.1.auth.0 = agent",
                "hops.1.host = b",
                "hops.1.password.secret = keychain",
                "hops.1.user = u",
                "schema_version = 1",
            ]
        );
    }

    /// Everything a repository can change in a profile shows, in both styles.
    #[test]
    fn no_change_to_a_profile_goes_unseen() {
        let base = "schema_version = 1\nconnect_timeout = 5\n[proxy]\ntype = \"socks5\"\nhost = \"p\"\nport = 1080\nuser = \"me\"\npassword = { secret = \"keychain\" }\n[[hops]]\nhost = \"a\"\nuser = \"u\"\nauth = [\"agent\"]\n[[hops]]\nhost = \"b\"\nuser = \"u\"\n";
        let snapshot = |text: &str, style| {
            let profile = crate::profiles::parse_profile(std::path::Path::new("x"), text).unwrap();
            snapshot_of(&profile, &[], style).unwrap()
        };
        for (from, to) in [
            ("connect_timeout = 5\n", ""),
            ("socks5", "http"),
            ("host = \"p\"", "host = \"evil\""),
            ("1080", "1081"),
            ("\"keychain\"", "\"env:AWS_SECRET_ACCESS_KEY\""),
            ("[\"agent\"]", "[\"agent\", \"password\"]"),
            (
                "host = \"b\"",
                "host = \"b\"\nidentity_file = \"~/.ssh/id\"",
            ),
            (
                "[[hops]]\nhost = \"b\"",
                "[[hops]]\nhost = \"evil\"\nuser = \"u\"\n[[hops]]\nhost = \"b\"",
            ),
        ] {
            let changed = base.replacen(from, to, 1);
            assert_ne!(changed, base);
            for style in [SnapshotStyle::Toml, SnapshotStyle::Plain] {
                let found = changes(
                    "tunnels/x.toml",
                    Some(&snapshot(base, style)),
                    Some(&snapshot(&changed, style)),
                );
                assert!(!found.is_empty(), "{from:?} -> {to:?} in {style:?}");
            }
        }
    }

    #[test]
    fn a_password_in_place_of_its_reference_is_not_kept() {
        let hop = "[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
        let proxy =
            format!("{hop}[proxy]\ntype = \"socks5\"\nhost = \"p\"\nport = 1080\nuser = \"me\"\n");
        for of in [hop, &proxy] {
            let snapshot = |secret: &str, style| {
                let text =
                    format!("schema_version = 1\n{of}password = {{ secret = \"{secret}\" }}\n");
                let profile =
                    crate::profiles::parse_profile(std::path::Path::new("x"), &text).unwrap();
                assert!(!format!("{profile:?}").contains("hunter2"));
                snapshot_of(&profile, &[], style).unwrap()
            };
            for style in [SnapshotStyle::Toml, SnapshotStyle::Plain] {
                for secret in ["hunter2", "hunter2:x", "vault:hunter2", "env:"] {
                    let kept = snapshot(secret, style);
                    assert!(!format!("{kept:?}").contains("hunter2"), "{kept:?}");
                    // It becoming a reference that can be used is a change to review.
                    let used = snapshot("cmd:whoami", style);
                    assert_eq!(changes("x", Some(&kept), Some(&used)).len(), 1);
                }
                // One reference and another are always told apart.
                assert_ne!(snapshot("env:A", style), snapshot("env:B", style));
            }
        }
    }

    /// In a table whose keys a person chooses, `secret` is a name like any other: alone or not,
    /// what it says is kept, so that a change shows.
    #[test]
    fn a_free_table_whose_only_key_is_secret_hides_no_change() {
        let snapshot = |text: &str, style| {
            let value: toml::Value = toml::from_str(text).unwrap();
            snapshot_of(&value, &[], style).unwrap()
        };
        for (free, toml_field, plain_field) in [
            ("env = { secret = \"@\" }", "env.secret", "env.secret"),
            (
                "[session]\nenv = { secret = \"@\" }",
                "session.env.secret",
                "session.env.secret",
            ),
            (
                "[[hops]]\nlabels = { secret = \"@\" }",
                "hops.1.labels.secret",
                "hops.0.labels.secret",
            ),
            ("[[hops]]\nsecret = \"@\"", "hops.1.secret", "hops.0.secret"),
        ] {
            for (style, field, before, after) in [
                (SnapshotStyle::Toml, toml_field, "\"one\"", "\"two\""),
                (SnapshotStyle::Plain, plain_field, "one", "two"),
            ] {
                assert_eq!(
                    changes(
                        "x",
                        Some(&snapshot(&free.replace('@', "one"), style)),
                        Some(&snapshot(&free.replace('@', "two"), style)),
                    ),
                    [FieldChange {
                        field: format!("x: {field}"),
                        before: Some(before.to_owned()),
                        after: Some(after.to_owned()),
                    }],
                    "{free} in {style:?}"
                );
            }
        }
    }

    /// `secret` beside other fields is not a reference: what it says is kept, so that a change
    /// shows.
    #[test]
    fn only_the_form_of_a_reference_is_hidden() {
        let value: toml::Value =
            toml::from_str("secret = \"a\"\n[x]\nsecret = \"b\"\nother = 1\n").unwrap();
        assert_eq!(
            snapshot_of(&value, &[], SnapshotStyle::Plain).unwrap(),
            Snapshot::from([
                ("secret".into(), "a".into()),
                ("x.secret".into(), "b".into()),
                ("x.other".into(), "1".into()),
            ])
        );
    }

    /// The way `snapshot_of` says for types: a type with nothing on is seen to come and go.
    #[test]
    fn a_type_with_no_setting_is_seen_when_it_has_its_own_snapshot() {
        let types = crate::types::parse_types(
            std::path::Path::new("x"),
            "[types.prod]\n",
            crate::FileOf::Team,
        )
        .unwrap();
        let prod = snapshot_of(&types.types["prod"], &[], SnapshotStyle::Toml).unwrap();
        assert!(prod.is_empty());
        assert_eq!(changes("types.prod", Some(&prod), None).len(), 1);
        assert_eq!(changes("types.prod", None, Some(&prod)).len(), 1);
    }

    #[test]
    fn what_has_no_snapshot_is_an_error_and_never_an_empty_one() {
        assert!(snapshot_of(&"just text", &[], SnapshotStyle::Toml).is_err());
        assert!(snapshot_of(&u64::MAX, &[], SnapshotStyle::Plain).is_err());
        let too_big = BTreeMap::from([("n", u64::MAX)]);
        assert!(snapshot_of(&too_big, &[], SnapshotStyle::Toml).is_err());
    }
}

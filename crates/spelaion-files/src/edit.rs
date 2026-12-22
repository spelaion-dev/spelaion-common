//! Editing a TOML file keeping its comments, its order and every line that does not change.
//!
//! A file as a program would write it is merged into the file as it is ([`merge_tables`]), so
//! only what differs is touched. [`crate::profiles::save_profile`] and
//! [`crate::types::save_types`] use it, and a product can for its own files.

use std::io;
use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::FileProblem;
use crate::atomic::{self, NewFileMode};

/// Why a file was not saved. The file, if there was one, is as it was.
#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    /// What was to be saved is not a valid file of its kind.
    #[error("{0}")]
    Invalid(FileProblem),

    /// The file as it is does not load: it is never rewritten, so nothing in it is lost.
    #[error("not saved, the file as it is does not load: {0}")]
    Refused(FileProblem),

    #[error("{}: {source}", file.display())]
    Io { file: PathBuf, source: io::Error },

    /// What would be written does not read back as what was given: a fault of this program,
    /// refused rather than written.
    #[error("{}: not saved, the new file would not read back as saved: {detail}", file.display())]
    WouldNotReadBack { file: PathBuf, detail: String },
}

/// Saves `value` in `file`, as `fresh` writes it: merged into the text that is there, checked
/// by reading it back with `parse`, and replaced atomically. An unchanged file is not touched.
pub(crate) fn save<T: PartialEq>(
    file: &Path,
    value: &T,
    fresh: &DocumentMut,
    new_file: NewFileMode,
    parse: impl Fn(&str) -> Result<T, FileProblem>,
) -> Result<(), SaveError> {
    let io_error = |source| SaveError::Io {
        file: file.to_path_buf(),
        source,
    };
    let not_the_same = |detail: String| SaveError::WouldNotReadBack {
        file: file.to_path_buf(),
        detail,
    };
    let existing = match std::fs::read_to_string(file) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(io_error(error)),
    };
    let text = match &existing {
        Some(old) => {
            parse(old).map_err(SaveError::Refused)?;
            let mut document = old
                .parse::<DocumentMut>()
                .map_err(|error| not_the_same(error.message().to_owned()))?;
            merge_tables(document.as_table_mut(), fresh.as_table(), false);
            document.to_string()
        }
        None => fresh.to_string(),
    };
    match parse(&text) {
        Ok(read_back) if read_back == *value => {}
        Ok(_) => return Err(not_the_same("a value differs".into())),
        Err(problem) => return Err(not_the_same(problem.message)),
    }
    if existing.as_deref() == Some(text.as_str()) {
        return Ok(());
    }
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(io_error)?;
    }
    atomic::replace(file, text.as_bytes(), new_file).map_err(io_error)
}

/// Makes every table of `table` inline, except those named in `keep`, whose own tables are
/// made inline; and every array of tables an inline array (`knock = [{ port = 7000 }]`).
pub fn inline_below(table: &mut toml_edit::Table, keep: &[&str]) {
    let keys: Vec<String> = table.iter().map(|(key, _)| key.to_owned()).collect();
    for key in keys {
        let Some(item) = table.get_mut(&key) else {
            continue;
        };
        if !item.is_table() && !item.is_array_of_tables() {
            continue;
        }
        if keep.contains(&key.as_str()) {
            if let Some(inner) = item.as_table_mut() {
                inline_below(inner, &[]);
            }
            continue;
        }
        let taken = std::mem::take(item);
        *item = match taken.into_value() {
            Ok(mut value) => {
                value.decor_mut().clear();
                Item::Value(value)
            }
            Err(taken) => taken,
        };
        // A table's key is written `[key]`; as `key = …` it takes the usual spacing.
        if let Some(mut key) = table.key_mut(&key) {
            key.fmt();
        }
    }
}

/// Makes `old` say what `new` says, touching only what differs: a key `new` lacks is
/// removed, a new one is added at the end, a changed value is replaced keeping its comments,
/// and a table is merged key by key. `inline` says whether `old` is an inline table.
pub fn merge_tables(old: &mut dyn TableLike, new: &dyn TableLike, inline: bool) {
    let stale: Vec<String> = old
        .iter()
        .map(|(key, _)| key.to_owned())
        .filter(|key| !new.contains_key(key))
        .collect();
    for key in stale {
        old.remove(&key);
    }
    for (key, new_item) in new.iter() {
        match old.get_mut(key) {
            Some(old_item) => {
                // `[[forwards]]` tables written as `forwards = [{ … }]`: the key loses the
                // header's spacing and takes the usual one.
                let was_header = old_item.is_table() || old_item.is_array_of_tables();
                merge_item(old_item, new_item);
                let now_value = old.get(key).is_some_and(Item::is_value);
                if was_header
                    && now_value
                    && let Some(mut key) = old.key_mut(key)
                {
                    key.fmt();
                }
            }
            None => {
                let item = if inline {
                    match new_item.clone().into_value() {
                        Ok(value) => Item::Value(value),
                        Err(item) => item,
                    }
                } else {
                    new_item.clone()
                };
                old.insert(key, item);
            }
        }
    }
}

fn merge_item(old: &mut Item, new: &Item) {
    // `[[hops]]` with as many tables as before: each merged with its own, keeping its comments.
    if let (Some(old_tables), Some(new_tables)) =
        (old.as_array_of_tables_mut(), new.as_array_of_tables())
        && old_tables.len() == new_tables.len()
    {
        for (old_table, new_table) in old_tables.iter_mut().zip(new_tables.iter()) {
            merge_tables(old_table, new_table, false);
        }
        return;
    }
    if let (true, Some(new_table)) = (old.is_table_like(), new.as_table_like()) {
        let inline = old.is_inline_table();
        if let Some(old_table) = old.as_table_like_mut() {
            merge_tables(old_table, new_table, inline);
            return;
        }
    }
    match (old.as_value_mut(), new.as_value()) {
        (Some(old_value), Some(new_value)) => {
            if !same_value(old_value, new_value) {
                // The comment after the old value stays after the new one.
                let decor = old_value.decor().clone();
                *old_value = new_value.clone();
                *old_value.decor_mut() = decor;
            }
        }
        _ => *old = new.clone(),
    }
}

/// Whether two values say the same, however each is written (quotes, spacing, comments).
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.value() == b.value(),
        (Value::Integer(a), Value::Integer(b)) => a.value() == b.value(),
        (Value::Float(a), Value::Float(b)) => a.value().to_bits() == b.value().to_bits(),
        (Value::Boolean(a), Value::Boolean(b)) => a.value() == b.value(),
        (Value::Datetime(a), Value::Datetime(b)) => a.value() == b.value(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same_value(a, b))
        }
        (Value::InlineTable(a), Value::InlineTable(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same_value(a, b)))
        }
        _ => false,
    }
}

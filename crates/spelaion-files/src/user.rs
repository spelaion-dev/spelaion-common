//! The personal `user.toml`: the person's values for `${user.<name>}`, and settings of single
//! products. It never goes to git.
//!
//! A product that only needs the values reads them with [`load_user_variables`], which does not
//! judge the rest of the file: a setting it has no use for never stops it.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::SCHEMA_VERSION;
use crate::atomic::{self, NewFileMode};
use crate::problem::{FileProblem, ProblemKind, version_in};
use crate::types::{check_patterns, current_version};
use crate::vars::valid_variable_name;

/// The personal file that holds each person's values.
pub const USER_FILE: &str = "user.toml";

/// `user.toml`, whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserFile {
    #[serde(default = "current_version")]
    pub schema_version: u32,
    /// Values for `${user.<name>}`.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "TunnelPreferences::is_default")]
    pub tunnels: TunnelPreferences,
    #[serde(default, skip_serializing_if = "UserMasking::is_default")]
    pub masking: UserMasking,
}

impl Default for UserFile {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            vars: BTreeMap::new(),
            tunnels: TunnelPreferences::default(),
            masking: UserMasking::default(),
        }
    }
}

/// The person's settings of every tunnel on this computer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelPreferences {
    /// Local ports are taken from `port_min` to `port_max`, both included; any free one when
    /// absent. Both or neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_min: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_max: Option<u16>,
}

/// Why `[tunnels]` gives no range of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PortRangeError {
    #[error("[tunnels] port_min must be at least 1 and not above port_max")]
    NotARange,
    #[error("[tunnels] needs both port_min and port_max, or neither")]
    Half,
}

impl TunnelPreferences {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The range, if there is one. A wrong one does not stop the file from loading: the product
    /// that uses it says so.
    pub fn range(&self) -> Result<Option<(u16, u16)>, PortRangeError> {
        match (self.port_min, self.port_max) {
            (None, None) => Ok(None),
            (Some(min), Some(max)) if min >= 1 && min <= max => Ok(Some((min, max))),
            (Some(_), Some(_)) => Err(PortRangeError::NotARange),
            (Some(_), None) | (None, Some(_)) => Err(PortRangeError::Half),
        }
    }
}

/// Columns the person masks on every connection of this computer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserMasking {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always: Vec<String>,
}

impl UserMasking {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Reads the whole of a `user.toml`'s text and checks it.
pub fn parse_user(file: &Path, text: &str) -> Result<UserFile, FileProblem> {
    version_in(file, text)?;
    let user: UserFile =
        toml::from_str(text).map_err(|error| FileProblem::from_toml(file, text, &error))?;
    check_patterns("masking.always", &user.masking.always)
        .map_err(|message| FileProblem::new(file, ProblemKind::Invalid, message))?;
    Ok(user)
}

/// Reads the `[vars]` of `personal/user.toml`, and only them. No file is no values. A value
/// left empty is given as it is: whether to ask for it is the product's.
pub fn load_user_variables(personal: &Path) -> Result<BTreeMap<String, String>, FileProblem> {
    let file = personal.join(USER_FILE);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(FileProblem::unreadable(&file, &error)),
    };
    parse_user_variables(&file, &text)
}

/// The `[vars]` of a `user.toml`'s text. A newer `schema_version` is refused: its `[vars]` may
/// mean something else.
fn parse_user_variables(file: &Path, text: &str) -> Result<BTreeMap<String, String>, FileProblem> {
    #[derive(Deserialize)]
    struct UserText {
        vars: Option<toml::Spanned<toml::Value>>,
    }
    version_in(file, text)?;
    let read: UserText =
        toml::from_str(text).map_err(|error| FileProblem::from_toml(file, text, &error))?;
    let Some(vars) = read.vars else {
        return Ok(BTreeMap::new());
    };
    let span = Some(vars.span());
    let toml::Value::Table(table) = vars.into_inner() else {
        return Err(FileProblem::at(
            file,
            text,
            span,
            ProblemKind::Invalid,
            "`vars` is a table: `[vars]`, then `name = \"value\"` lines",
        ));
    };
    let mut values = BTreeMap::new();
    for (name, value) in table {
        let toml::Value::String(value) = value else {
            // Never the value: it may be anything.
            return Err(FileProblem::at(
                file,
                text,
                span.clone(),
                ProblemKind::Invalid,
                format!("the value of `{name}` in `[vars]` is text: write it in quotes"),
            ));
        };
        values.insert(name, value);
    }
    Ok(values)
}

/// Why `user.toml` was not changed. Its file, if it had one, is as it was.
#[derive(Debug, thiserror::Error)]
pub enum UserFileError {
    #[error("`{name}` cannot name a variable: letters, digits, `_`, `-` and `.`")]
    InvalidName { name: String },

    #[error("the value of `${{user.{name}}}` cannot be empty")]
    EmptyValue { name: String },

    /// The file as it is does not load: it is never rewritten, so nothing in it is lost.
    #[error("not saved, the file as it is does not load: {0}")]
    Refused(FileProblem),

    #[error("{}: {source}", file.display())]
    Io { file: PathBuf, source: io::Error },

    /// What would be written does not read back as the values given: a fault of this
    /// program, refused rather than written.
    #[error("{}: not saved, the new file would not read back as saved: {detail}", file.display())]
    WouldNotReadBack { file: PathBuf, detail: String },
}

/// Sets `values` in the `[vars]` of `personal/user.toml`, creating the file if there is none:
/// what the person types when something needs a value they have not given yet. Only those
/// entries change; every other line, comment and table of the file stays as it was (other
/// products use them). A value is written without its surrounding spaces. Returns the file.
///
/// Variables are not for secrets: a password is a reference (`password = { secret = … }`).
pub fn set_user_variables(
    personal: &Path,
    values: &BTreeMap<String, String>,
) -> Result<PathBuf, UserFileError> {
    for (name, value) in values {
        if !valid_variable_name(name) {
            return Err(UserFileError::InvalidName { name: name.clone() });
        }
        if value.trim().is_empty() {
            return Err(UserFileError::EmptyValue { name: name.clone() });
        }
    }
    let file = personal.join(USER_FILE);
    let io_error = |source| UserFileError::Io {
        file: file.clone(),
        source,
    };
    let existing = match std::fs::read_to_string(&file) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(io_error(error)),
    };
    let mut document = match &existing {
        Some(text) => {
            parse_user_variables(&file, text).map_err(UserFileError::Refused)?;
            text.parse::<DocumentMut>()
                .map_err(|error| UserFileError::WouldNotReadBack {
                    file: file.clone(),
                    detail: error.message().to_owned(),
                })?
        }
        None => {
            let mut document = DocumentMut::new();
            document["schema_version"] = toml_edit::value(i64::from(SCHEMA_VERSION));
            document
        }
    };
    if !document.contains_key("vars") {
        document["vars"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let vars = document["vars"].as_table_like_mut().ok_or_else(|| {
        // `parse_user_variables` refused any other shape already.
        UserFileError::WouldNotReadBack {
            file: file.clone(),
            detail: "`vars` is not a table".into(),
        }
    })?;
    let mut added = false;
    for (name, value) in values {
        let value = value.trim();
        let unchanged = vars
            .get(name)
            .and_then(|item| item.as_str())
            .is_some_and(|old| old == value);
        if !unchanged {
            match vars.get_mut(name).and_then(|item| item.as_value_mut()) {
                // Keeps the comment after the old value, and the key as it was written.
                Some(old) => {
                    let decor = old.decor().clone();
                    *old = toml_edit::Value::from(value);
                    *old.decor_mut() = decor;
                }
                None => {
                    vars.insert(name, toml_edit::value(value));
                    added = true;
                }
            }
        }
    }
    // An inline `vars = { … }` is one line: re-spaced whole, so a key added at its end does
    // not keep the old last value's trailing space before the comma.
    if added && let Some(inline) = document["vars"].as_inline_table_mut() {
        inline.fmt();
    }
    let text = document.to_string();
    let read_back =
        parse_user_variables(&file, &text).map_err(|problem| UserFileError::WouldNotReadBack {
            file: file.clone(),
            detail: problem.message,
        })?;
    for (name, value) in values {
        if read_back.get(name).map(String::as_str) != Some(value.trim()) {
            return Err(UserFileError::WouldNotReadBack {
                file,
                detail: format!("`{name}` differs"),
            });
        }
    }
    if existing.as_deref() == Some(text.as_str()) {
        return Ok(file);
    }
    std::fs::create_dir_all(personal).map_err(io_error)?;
    // A new file is the owner's only (on Unix); an existing one keeps its mode.
    atomic::replace(&file, text.as_bytes(), NewFileMode::OwnerOnly).map_err(io_error)?;
    Ok(file)
}

/// Removes `${user.<name>}`'s value from `personal/user.toml`, keeping everything else the
/// file says, its comments and its order (other products use it). A file that does not
/// load is never rewritten; a variable that is not there changes nothing.
pub fn remove_user_variable(personal: &Path, name: &str) -> Result<PathBuf, UserFileError> {
    let file = personal.join(USER_FILE);
    let io_error = |source| UserFileError::Io {
        file: file.clone(),
        source,
    };
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(file),
        Err(error) => return Err(io_error(error)),
    };
    parse_user_variables(&file, &text).map_err(UserFileError::Refused)?;
    let mut document =
        text.parse::<DocumentMut>()
            .map_err(|error| UserFileError::WouldNotReadBack {
                file: file.clone(),
                detail: error.message().to_owned(),
            })?;
    let removed = document
        .get_mut("vars")
        .and_then(toml_edit::Item::as_table_like_mut)
        .and_then(|vars| vars.remove(name))
        .is_some();
    if !removed {
        return Ok(file);
    }
    let after = document.to_string();
    let read_back =
        parse_user_variables(&file, &after).map_err(|problem| UserFileError::WouldNotReadBack {
            file: file.clone(),
            detail: problem.message,
        })?;
    if read_back.contains_key(name) {
        return Err(UserFileError::WouldNotReadBack {
            file,
            detail: format!("`{name}` is still there"),
        });
    }
    atomic::replace(&file, after.as_bytes(), NewFileMode::OwnerOnly).map_err(io_error)?;
    Ok(file)
}

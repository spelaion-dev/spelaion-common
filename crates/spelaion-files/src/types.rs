//! Environment types, `connection-types.toml`: the team's in `.spelaion/`, shared in git, and
//! the person's own in their folder, with the same format.
//!
//! Here a type is read, checked and written. How the layers add up, the built-in types and what
//! a safeguard covers are each product's.

use std::collections::BTreeMap;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::atomic::NewFileMode;
use crate::edit::{self, SaveError};
use crate::problem::{FileProblem, ProblemKind, check_version_number, version_in};
use crate::{FileOf, SCHEMA_VERSION};

/// The file of environment types, in the personal folder and a team folder's `.spelaion/`.
pub const CONNECTION_TYPES_FILE: &str = "connection-types.toml";

/// Production's id.
pub const PRODUCTION: &str = "prod";
/// Another name of [`PRODUCTION`] where a type is named; it cannot be defined.
pub const PRODUCTION_ALIAS: &str = "production";

/// Longest id, in characters.
pub const MAX_ID: usize = 40;
/// Longest name, in characters.
pub const MAX_NAME: usize = 40;
/// Longest description, in characters.
pub const MAX_DESCRIPTION: usize = 200;
/// Longest idle time (a day), in seconds.
pub const MAX_CLOSE_IDLE_AFTER: u32 = 86_400;
/// Shortest time before an idle transaction is rolled back, in seconds: a warning comes first.
pub const MIN_CLOSE_IDLE_TRANSACTION_AFTER: u32 = 60;
/// Most masking patterns in a list.
pub const MAX_MASK_PATTERNS: usize = 100;
/// Longest masking pattern, in characters.
pub const MAX_MASK_PATTERN: usize = 128;

/// `connection-types.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypesFile {
    #[serde(default = "current_version")]
    pub schema_version: u32,
    /// One table per type, by id: lowercase letters, digits, `-` and `_`. `dev`, `test` and
    /// `prod` are built-in: defining one changes its looks or adds safeguards.
    #[serde(default)]
    pub types: BTreeMap<String, TypeConfig>,
}

impl Default for TypesFile {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            types: BTreeMap::new(),
        }
    }
}

pub(crate) fn current_version() -> u32 {
    SCHEMA_VERSION
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One environment type. Safeguards only add up: a layer turns one on, never off, so `false`
/// is the same as leaving it out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The tone of its badge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<Tone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Asks before running anything.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_execution: bool,
    /// Asks before anything that is not a read.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_data_changes: bool,
    /// Closes a session after this many seconds without use. Off when absent or 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_idle_after: Option<u32>,
    /// Rolls back a transaction left open this many seconds without use, after a warning. Off
    /// when absent or 0; otherwise 60 to 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_idle_transaction_after: Option<u32>,
    /// Changes wait for a commit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub manual_commit: bool,
    /// The first statement that is not a read switches to manual commit until it is committed or
    /// rolled back.
    #[serde(default, skip_serializing_if = "is_false")]
    pub smart_commit: bool,
    /// A person approves each agent's write before it runs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_agent_writes: bool,
    /// Columns masked on everything of this type: patterns that add up across layers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mask_columns: Vec<String>,
    /// The person's own file only: they are not asked before data changes, unless a team
    /// defines the type.
    #[serde(default, skip_serializing_if = "is_false")]
    pub waive_confirm_data_changes: bool,
    /// The person's own file only: they are not asked before every run, unless a team defines
    /// the type.
    #[serde(default, skip_serializing_if = "is_false")]
    pub waive_confirm_execution: bool,
    /// The person's own file only: their writes commit as they run, unless a team defines the
    /// type.
    #[serde(default, skip_serializing_if = "is_false")]
    pub waive_smart_commit: bool,
}

/// A badge's tone: a fixed palette each interface draws in its themes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    #[default]
    Neutral,
    Green,
    Blue,
    Amber,
    Red,
}

/// The id a label names: trimmed and lowercase, and `production` is `prod`.
pub fn type_id(label: &str) -> String {
    let id = label.trim().to_ascii_lowercase();
    if id == PRODUCTION_ALIAS {
        PRODUCTION.to_owned()
    } else {
        id
    }
}

/// Reads a `connection-types.toml`'s text and checks it. A team's may not waive a safeguard: a
/// repository never loosens anyone.
pub fn parse_types(file: &Path, text: &str, of: FileOf) -> Result<TypesFile, FileProblem> {
    version_in(file, text)?;
    let types: TypesFile =
        toml::from_str(text).map_err(|error| FileProblem::from_toml(file, text, &error))?;
    check(file, &types, of)?;
    Ok(types)
}

/// Saves `types` in `file`. A file that is there keeps its comments, its order and every value
/// that did not change; one that does not load is never rewritten.
pub fn save_types(file: &Path, types: &TypesFile, of: FileOf) -> Result<(), SaveError> {
    check_version_number(file, types.schema_version)
        .and_then(|()| check(file, types, of))
        .map_err(SaveError::Invalid)?;
    let not_written = |detail: String| SaveError::WouldNotReadBack {
        file: file.to_path_buf(),
        detail,
    };
    let mut fresh: DocumentMut = toml::to_string(types)
        .map_err(|error| not_written(error.to_string()))?
        .parse()
        .map_err(|error: toml_edit::TomlError| not_written(error.message().to_owned()))?;
    // `[types.<id>]` with no empty `[types]` above them.
    if let Some(table) = fresh["types"].as_table_mut() {
        table.set_implicit(true);
    }
    let new_file = match of {
        FileOf::Person => NewFileMode::OwnerOnly,
        FileOf::Team => NewFileMode::Default,
    };
    edit::save(file, types, &fresh, new_file, |text| {
        parse_types(file, text, of)
    })
}

fn check(file: &Path, types: &TypesFile, of: FileOf) -> Result<(), FileProblem> {
    for (id, config) in &types.types {
        let invalid = |message: String| FileProblem::new(file, ProblemKind::Invalid, message);
        validate_type(id, config).map_err(invalid)?;
        let waives = config.waive_confirm_data_changes
            || config.waive_confirm_execution
            || config.waive_smart_commit;
        match of {
            FileOf::Team if waives => {
                return Err(invalid(format!(
                    "type `{id}`: `waive_confirm_data_changes`, `waive_confirm_execution` and \
                     `waive_smart_commit` belong in a person's own connection-types.toml, never \
                     in a team's"
                )));
            }
            FileOf::Team | FileOf::Person => {}
        }
    }
    Ok(())
}

/// Whether `id` can be a type's.
pub fn valid_type_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn validate_type(id: &str, config: &TypeConfig) -> Result<(), String> {
    if !valid_type_id(id) {
        return Err(format!(
            "type `{}`: an id is lowercase letters, digits, `-` and `_` (at most {MAX_ID})",
            id.escape_debug()
        ));
    }
    if id == PRODUCTION_ALIAS {
        return Err(format!(
            "type `{id}` is another name of Production: define `[types.{PRODUCTION}]` instead"
        ));
    }
    if let Some(name) = &config.name {
        let length = name.trim().chars().count();
        if length == 0 || length > MAX_NAME {
            return Err(format!(
                "type `{id}`: the name needs 1 to {MAX_NAME} characters"
            ));
        }
    }
    if config
        .description
        .as_ref()
        .is_some_and(|d| d.chars().count() > MAX_DESCRIPTION)
    {
        return Err(format!(
            "type `{id}`: the description is at most {MAX_DESCRIPTION} characters"
        ));
    }
    if config
        .close_idle_after
        .is_some_and(|s| s > MAX_CLOSE_IDLE_AFTER)
    {
        return Err(format!(
            "type `{id}`: `close_idle_after` is in seconds, at most {MAX_CLOSE_IDLE_AFTER} (0 \
             turns it off)"
        ));
    }
    if config.close_idle_transaction_after.is_some_and(|s| {
        s != 0 && !(MIN_CLOSE_IDLE_TRANSACTION_AFTER..=MAX_CLOSE_IDLE_AFTER).contains(&s)
    }) {
        return Err(format!(
            "type `{id}`: `close_idle_transaction_after` is in seconds, from \
             {MIN_CLOSE_IDLE_TRANSACTION_AFTER} to {MAX_CLOSE_IDLE_AFTER} (0 turns it off)"
        ));
    }
    check_patterns("mask_columns", &config.mask_columns)
        .map_err(|message| format!("type `{id}`: {message}"))
}

/// A list of masking patterns; `field` names it in the message.
pub(crate) fn check_patterns(field: &str, patterns: &[String]) -> Result<(), String> {
    if patterns.len() > MAX_MASK_PATTERNS {
        return Err(format!(
            "`{field}` holds at most {MAX_MASK_PATTERNS} patterns"
        ));
    }
    for pattern in patterns {
        let length = pattern.trim().chars().count();
        let shown = pattern.escape_debug();
        if length == 0 {
            return Err(format!("`{field}`: a masking pattern cannot be empty"));
        }
        if length > MAX_MASK_PATTERN {
            return Err(format!(
                "`{field}`: a masking pattern is at most {MAX_MASK_PATTERN} characters"
            ));
        }
        if pattern.chars().any(crate::is_hidden_char) {
            return Err(format!(
                "`{field}`: a masking pattern cannot hold hidden characters (`{shown}`)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_checked_when_it_is_read() {
        for (text, expected) in [
            ("[types.\"Bad Id\"]\n", "an id is lowercase"),
            ("[types.x]\ntone = \"purple\"\n", "unknown variant"),
            ("[types.x]\ncolor = \"#aa0000\"\n", "unknown field"),
            ("[types.x]\nname = \"  \"\n", "the name needs"),
            ("[types.x]\nclose_idle_after = 100000\n", "close_idle_after"),
            (
                "[types.x]\nclose_idle_transaction_after = 5\n",
                "close_idle_transaction_after",
            ),
            ("[types.production]\nname = \"No\"\n", "another name"),
            ("[types.x]\nmask_columns = [\" \"]\n", "cannot be empty"),
            (
                "[types.x]\nmask_columns = [\"a\\u202Eb\"]\n",
                "hidden characters",
            ),
            ("schema_version = 99\n", "newer version"),
            ("schema_version = 0\n", "schema_version"),
            // A newer file's unknown fields are not what is told.
            (
                "schema_version = 2\n[types.x]\nfuture = 1\n",
                "newer version",
            ),
        ] {
            let problem = parse_types(Path::new("x"), text, FileOf::Person).unwrap_err();
            assert!(problem.message.contains(expected), "{text}: {problem}");
        }
    }

    #[test]
    fn a_team_may_not_waive_any_safeguard() {
        for waiver in [
            "waive_confirm_data_changes",
            "waive_confirm_execution",
            "waive_smart_commit",
        ] {
            let text = format!("[types.prod]\n{waiver} = true\n");
            let problem = parse_types(Path::new("x"), &text, FileOf::Team).unwrap_err();
            assert!(problem.message.contains("never in a team's"), "{problem}");
            assert!(parse_types(Path::new("x"), &text, FileOf::Person).is_ok());
            // Nor be made to by a program.
            let types = parse_types(Path::new("x"), &text, FileOf::Person).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(CONNECTION_TYPES_FILE);
            assert!(matches!(
                save_types(&file, &types, FileOf::Team),
                Err(SaveError::Invalid(_))
            ));
            assert!(!file.exists());
        }
    }

    #[test]
    fn production_has_one_id() {
        for (label, id) in [
            ("dev", "dev"),
            (" PRODUCTION ", "prod"),
            ("Prod", "prod"),
            ("qa-2", "qa-2"),
        ] {
            assert_eq!(type_id(label), id);
        }
    }
}

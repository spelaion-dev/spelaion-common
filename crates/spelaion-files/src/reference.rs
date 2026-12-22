//! Secret references: what `password = { secret = "…" }` names. A file says where a secret is,
//! never what it is.
//!
//! | Written | Read from |
//! |---|---|
//! | `keychain` | the owner's own entry of the system keychain |
//! | `keychain:<name>` | in the person's file, the entry `<name>`, shared by every product; in a team folder's, that folder's entry `<name>` |
//! | `prompt` | the person, each time |
//! | `env:<VAR>` | the app's environment |
//! | `op://…` | 1Password's command, `op read` |
//! | `cmd:<command>` | what a shell command prints |
//!
//! No message here repeats what is written: a password typed in a reference by mistake would be
//! shown.

use std::fmt;
use std::str::FromStr;

use crate::keychain_names::{FolderRoot, KeychainScope, reserved_start};

/// A reference, as its text says it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretReference {
    Keychain,
    KeychainNamed(String),
    Prompt,
    Env(String),
    /// The whole `op://…`.
    OnePassword(String),
    Command(String),
}

/// Why a reference cannot be used. Fixed text: what was written is never repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ReferenceProblem {
    #[error(
        "it is not a secret reference: write `keychain`, `keychain:<name>`, `prompt`, \
         `env:<VAR>`, `op://…` or `cmd:<command>`, never the secret itself"
    )]
    NotAReference,
    #[error("Vault is not supported: use `env:`, `op://` or `cmd:`")]
    Vault,
    #[error(
        "a keychain name cannot start with `~/`, `repo:`, `key:`, `ssh~/` or `ssh-repo:`: those \
         are other entries' names. Write `keychain` for its own entry, or another name"
    )]
    ReservedName,
    #[error(
        "`op://` and `cmd:` run a program, and a team folder's file does not choose one here: \
         write `keychain`, `prompt` or `env:<VAR>`"
    )]
    RunsAProgram,
}

impl FromStr for SecretReference {
    type Err = ReferenceProblem;

    fn from_str(text: &str) -> Result<Self, ReferenceProblem> {
        let text = text.trim();
        match text {
            "keychain" => return Ok(Self::Keychain),
            "prompt" => return Ok(Self::Prompt),
            _ if text.starts_with("op://") => return Ok(Self::OnePassword(text.to_owned())),
            _ => {}
        }
        let Some((kind, rest)) = text.split_once(':') else {
            return Err(ReferenceProblem::NotAReference);
        };
        let rest = rest.trim();
        match kind {
            "vault" => Err(ReferenceProblem::Vault),
            "keychain" if reserved_start(rest).is_some() => Err(ReferenceProblem::ReservedName),
            "keychain" if !rest.is_empty() => Ok(Self::KeychainNamed(rest.to_owned())),
            "env" if !rest.is_empty() => Ok(Self::Env(rest.to_owned())),
            "cmd" if !rest.is_empty() => Ok(Self::Command(rest.to_owned())),
            _ => Err(ReferenceProblem::NotAReference),
        }
    }
}

/// What is shown and kept in place of a reference that is not one.
pub const NOT_A_REFERENCE: &str = "(not a secret reference)";

/// The text of a reference as it can be shown and kept: as written when it is one, and
/// [`NOT_A_REFERENCE`] when it is not, since it may be the secret itself.
pub fn shown_reference(text: &str) -> &str {
    match text.parse::<SecretReference>() {
        Ok(_) => text,
        Err(_) => NOT_A_REFERENCE,
    }
}

impl fmt::Display for SecretReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keychain => f.write_str("keychain"),
            Self::KeychainNamed(name) => write!(f, "keychain:{name}"),
            Self::Prompt => f.write_str("prompt"),
            Self::Env(variable) => write!(f, "env:{variable}"),
            Self::OnePassword(reference) => f.write_str(reference),
            Self::Command(command) => write!(f, "cmd:{command}"),
        }
    }
}

impl SecretReference {
    /// Whether reading it runs a program its text chooses.
    pub fn runs_a_program(&self) -> bool {
        match self {
            Self::OnePassword(_) | Self::Command(_) => true,
            Self::Keychain | Self::KeychainNamed(_) | Self::Prompt | Self::Env(_) => false,
        }
    }
}

/// Whether a team folder's file may name a program that gives a secret (`op://`, `cmd:`). There
/// is no default: each product says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamPrograms {
    /// Never, trusted or not.
    Refuse,
    /// Yes. **Only for a folder the person trusts and that has not changed since.**
    AllowOnceTrusted,
}

/// The file a reference is written in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReferenceIn {
    /// The person's own: they chose every entry and program it names.
    Person,
    /// A team folder's.
    Team {
        root: FolderRoot,
        programs: TeamPrograms,
    },
}

impl ReferenceIn {
    /// How the names of this file's keychain entries start.
    pub fn scope(&self) -> KeychainScope {
        match self {
            Self::Person => KeychainScope::Person,
            Self::Team { root, .. } => KeychainScope::Folder(root.clone()),
        }
    }
}

/// Where a secret is read, decided: nothing of the file is left to choose.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretSource {
    /// This entry of the system keychain.
    Keychain { entry: String },
    /// The person, each time.
    Prompt,
    /// This variable of the app's environment.
    Env { variable: String },
    /// `op read <reference>`.
    OnePassword { reference: String },
    /// This command, in the system's shell.
    Command { command: String },
}

/// Where the reference `text`, written in `file`, is read. `own_entry` is the keychain entry of
/// what the reference belongs to, which `keychain` alone reads: [`KeychainScope`] names those of
/// the shared files, and each product those of its own items.
pub fn secret_source(
    text: &str,
    file: &ReferenceIn,
    own_entry: &str,
) -> Result<SecretSource, ReferenceProblem> {
    let reference: SecretReference = text.parse()?;
    match file {
        ReferenceIn::Team {
            programs: TeamPrograms::Refuse,
            ..
        } if reference.runs_a_program() => return Err(ReferenceProblem::RunsAProgram),
        ReferenceIn::Team { .. } | ReferenceIn::Person => {}
    }
    Ok(match reference {
        SecretReference::Keychain => SecretSource::Keychain {
            entry: own_entry.to_owned(),
        },
        SecretReference::KeychainNamed(name) => SecretSource::Keychain {
            entry: match file {
                // Shared on purpose: one name, one secret, in every product.
                ReferenceIn::Person => name,
                ReferenceIn::Team { .. } => file.scope().entry(&name),
            },
        },
        SecretReference::Prompt => SecretSource::Prompt,
        SecretReference::Env(variable) => SecretSource::Env { variable },
        SecretReference::OnePassword(reference) => SecretSource::OnePassword { reference },
        SecretReference::Command(command) => SecretSource::Command { command },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn team(root: &str, programs: TeamPrograms) -> ReferenceIn {
        ReferenceIn::Team {
            root: FolderRoot::from_canonical(root),
            programs,
        }
    }

    #[test]
    fn every_kind_of_reference_reads_and_is_written_back() {
        for (text, expected, written) in [
            ("keychain", SecretReference::Keychain, "keychain"),
            (
                " keychain: directory ",
                SecretReference::KeychainNamed("directory".into()),
                "keychain:directory",
            ),
            ("prompt", SecretReference::Prompt, "prompt"),
            (
                "env:DB_PASS",
                SecretReference::Env("DB_PASS".into()),
                "env:DB_PASS",
            ),
            (
                "op://Infra/web/password",
                SecretReference::OnePassword("op://Infra/web/password".into()),
                "op://Infra/web/password",
            ),
            (
                "cmd: pass show web:1",
                SecretReference::Command("pass show web:1".into()),
                "cmd:pass show web:1",
            ),
        ] {
            let reference: SecretReference = text.parse().unwrap();
            assert_eq!(reference, expected, "{text}");
            assert_eq!(reference.to_string(), written);
            assert_eq!(written.parse(), Ok(reference));
        }
    }

    #[test]
    fn a_named_entry_of_a_team_folder_is_that_folders() {
        let source = |file: &ReferenceIn| secret_source("keychain:directory", file, "own");
        let entry = |entry: &str| {
            Ok(SecretSource::Keychain {
                entry: entry.to_owned(),
            })
        };
        assert_eq!(source(&ReferenceIn::Person), entry("directory"));
        assert_eq!(
            source(&team("/work/a", TeamPrograms::Refuse)),
            entry("repo:/work/a//directory")
        );
        assert_eq!(
            source(&team("/work/b", TeamPrograms::Refuse)),
            entry("repo:/work/b//directory")
        );
        // A name that climbs is only text: it stays under its folder.
        assert_eq!(
            secret_source(
                "keychain:../b//directory",
                &team("/work/a", TeamPrograms::Refuse),
                "own"
            ),
            entry("repo:/work/a//../b//directory")
        );
    }

    #[test]
    fn no_file_names_an_entry_that_is_not_its_own() {
        for file in [
            ReferenceIn::Person,
            team("/work/a", TeamPrograms::Refuse),
            team("/work/a", TeamPrograms::AllowOnceTrusted),
        ] {
            for text in [
                "keychain:~/prod/web/password",
                "keychain:repo:/work/b//directory",
                "keychain: repo:/work/b//directory",
                "keychain:key:/home/ana/.ssh/id_ed25519",
                "keychain:ssh~/other/password",
                "keychain:ssh-repo:/work/b/web/password",
            ] {
                assert_eq!(
                    secret_source(text, &file, "own"),
                    Err(ReferenceProblem::ReservedName),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn a_team_folder_names_a_program_only_when_the_caller_allows_it() {
        for text in [
            "cmd: pass show web",
            " cmd:pass show web",
            "op://Infra/web/password",
            "  op://Infra/web/password",
        ] {
            assert_eq!(
                secret_source(text, &team("/work/a", TeamPrograms::Refuse), "own"),
                Err(ReferenceProblem::RunsAProgram),
                "{text}"
            );
            for file in [
                ReferenceIn::Person,
                team("/work/a", TeamPrograms::AllowOnceTrusted),
            ] {
                assert!(secret_source(text, &file, "own").is_ok(), "{text}");
            }
        }
        // Another spelling is no way around it: it is no reference at all.
        for text in ["CMD:whoami", "Op://x/y", "cmd :whoami"] {
            assert_eq!(
                secret_source(text, &team("/work/a", TeamPrograms::Refuse), "own"),
                Err(ReferenceProblem::NotAReference),
                "{text}"
            );
        }
    }

    #[test]
    fn what_is_not_a_reference_is_refused_without_repeating_it() {
        for text in [
            "hunter2",
            "hunter2:x",
            "vault://kv/hunter2",
            "op:/hunter2",
            "keychain:~/hunter2",
            "keychain:",
            "env:",
            "cmd:  ",
            "",
        ] {
            let error = secret_source(text, &ReferenceIn::Person, "own").unwrap_err();
            assert!(
                !format!("{error} {error:?}").contains("hunter2"),
                "{text}: {error}"
            );
        }
    }
}

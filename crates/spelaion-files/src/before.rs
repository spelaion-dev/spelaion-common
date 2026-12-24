//! The `[before]` table of a network profile: one program run before the profile's route opens,
//! and waited for. Here is what a file may say; nothing here runs it.
//!
//! It is a program and its arguments, never a line of shell. **A profile that has one is not
//! opened as if it had none:** [`ProfileFile::way_to_open`] refuses it with [`BeforeNotRun`].
//!
//! [`ProfileFile::way_to_open`]: crate::profiles::ProfileFile::way_to_open

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The program a network profile runs before its route opens: an argument list, never a line of
/// shell. The route opens once it exits with 0. It must be safe to run twice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileBefore {
    /// A program's name (found on the PATH), an absolute path or one under the home folder
    /// (`~/…`). A team folder's cannot be a file inside the repository.
    pub program: String,
    /// Its arguments, each its own text. Only `${user.…}` variables are replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Seconds it may take before it is stopped and the opening fails, at most 600; 30 when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

impl ProfileBefore {
    /// The time limit of one that says none, in seconds.
    pub const DEFAULT_TIMEOUT: u32 = 30;
    /// The longest time limit (ten minutes), in seconds.
    pub const MAX_TIMEOUT: u32 = 600;
    /// The most arguments.
    pub const MAX_ARGS: usize = 100;
    /// The longest program or argument, in characters.
    pub const MAX_TEXT: usize = 4_000;

    /// What no product accepts in one. Reading and saving a profile check it.
    pub fn check(&self) -> Result<(), BeforeProblem> {
        let program = &self.program;
        if program.trim().is_empty() {
            return Err(BeforeProblem::NoProgram);
        }
        if program.trim() != program {
            return Err(BeforeProblem::SpacesAround);
        }
        if self.args.len() > Self::MAX_ARGS {
            return Err(BeforeProblem::TooManyArguments {
                max: Self::MAX_ARGS,
            });
        }
        let args = self.args.iter().map(|arg| (BeforeText::Args, arg));
        for (text, written) in std::iter::once((BeforeText::Program, program)).chain(args) {
            if written.chars().count() > Self::MAX_TEXT {
                return Err(BeforeProblem::TooLong {
                    text,
                    max: Self::MAX_TEXT,
                });
            }
            // The review of a team folder shows them: nothing in them may hide the rest.
            if written.chars().any(crate::is_hidden_char) {
                return Err(BeforeProblem::HiddenCharacters { text });
            }
            if names_another_variable(written) {
                return Err(BeforeProblem::OtherVariable { text });
            }
        }
        // One that starts with a variable is judged once it is replaced, by whoever runs it.
        if !program.starts_with("${") && is_relative(program) {
            return Err(BeforeProblem::Relative);
        }
        if self
            .timeout
            .is_some_and(|seconds| seconds == 0 || seconds > Self::MAX_TIMEOUT)
        {
            return Err(BeforeProblem::Timeout {
                max: Self::MAX_TIMEOUT,
            });
        }
        Ok(())
    }
}

/// Whether a program is a path relative to a folder. The same on every system: a team's file is
/// read on all of them.
fn is_relative(program: &str) -> bool {
    let bytes = program.as_bytes();
    let separator = |byte: Option<&u8>| matches!(byte, Some(b'/' | b'\\'));
    let home = bytes.first() == Some(&b'~') && separator(bytes.get(1));
    let drive = bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && separator(bytes.get(2));
    if home || drive || separator(bytes.first()) {
        return false;
    }
    program.contains(['/', '\\', ':']) || matches!(program, "." | "..")
}

/// Whether a text has a `${…}` that is not a `${user.…}`. One that is not closed is the problem of
/// whoever replaces it, as in any other text.
fn names_another_variable(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("$$") {
            rest = after;
        } else if let Some(after) = rest.strip_prefix("${") {
            let Some(end) = after.find('}') else {
                return false;
            };
            if !after[..end].starts_with("user.") {
                return true;
            }
            rest = &after[end + 1..];
        } else {
            rest = &rest[1..];
        }
    }
    false
}

/// A text of a `[before]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BeforeText {
    Program,
    /// Any of its arguments.
    Args,
}

impl fmt::Display for BeforeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BeforeText::Program => "before.program",
            BeforeText::Args => "before.args",
        })
    }
}

/// Why a `[before]` is not valid in any product. None repeats what was written: an argument may be
/// a password written by mistake.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum BeforeProblem {
    #[error("before.program cannot be empty")]
    NoProgram,
    #[error("before.program cannot start or end with spaces")]
    SpacesAround,
    #[error(
        "before.program must be a program's name (found on the PATH), an absolute path or one \
         under your home folder (~/…), not a path relative to a folder"
    )]
    Relative,
    #[error("before.args has at most {max} arguments")]
    TooManyArguments { max: usize },
    #[error("each text of {text} is at most {max} characters")]
    TooLong { text: BeforeText, max: usize },
    #[error("{text} cannot hold line breaks or hidden characters")]
    HiddenCharacters { text: BeforeText },
    #[error("{text} only takes ${{user.…}} variables")]
    OtherVariable { text: BeforeText },
    #[error("before.timeout is in seconds, from 1 to {max}")]
    Timeout { max: u32 },
}

/// A network profile was not opened: a program has to run before its route does, and this version
/// runs none.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error(
    "this network profile needs the program `{program}` to run before its route opens \
     ([before]), and this version does not run it: nothing was opened"
)]
pub struct BeforeNotRun {
    /// The program as its file writes it. Not its arguments: they may hold what is not to be
    /// shown.
    pub program: String,
}

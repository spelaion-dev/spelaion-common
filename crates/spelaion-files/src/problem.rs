//! A file that does not load: what is shown beside the rest, which still loads.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::SCHEMA_VERSION;

/// Why a file did not load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemKind {
    /// It could not be read: a permission, a name that is not text, a folder that vanished.
    Unreadable,
    /// It is not a valid file of its kind: TOML syntax, an unknown field, a wrong value.
    Invalid,
    /// A newer version wrote it (`schema_version` above what this one reads).
    /// It is refused, and never rewritten.
    NewerVersion { found: i64 },
}

/// Why a file did not load, with its values, for the window to word in its own language
/// What the system or the TOML reader said stays in their words (`detail`); what this crate
/// says is a variant. `Other` holds what is not typed yet, as written here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProblemReason {
    /// The file could not be read: the system's words for why.
    CouldNotRead { detail: String },
    /// Its folder could not be read: the system's words for why.
    FolderCouldNotRead { detail: String },
    /// Its name is not valid text, so it is not read.
    NameNotText,
    /// A field the file's kind does not have (`deny_unknown_fields`).
    UnknownField { field: String },
    /// A field the file's kind needs.
    MissingField { field: String },
    /// What the TOML reader said: a syntax error, a wrong type or value.
    Toml { detail: String },
    /// No `schema_version`: it must be `expected`.
    MissingSchemaVersion { expected: u32 },
    /// A newer version wrote it (`found`); this one reads up to `reads`, and leaves it as it is.
    NewerVersion { found: i64, reads: u32 },
    /// `schema_version` must be `expected`; `found` when it is a number.
    WrongSchemaVersion { expected: u32, found: Option<i64> },
    /// Not typed yet: a sentence of ours, as written.
    Other { detail: String },
}

/// A problem in one file, with its line and column when they are known, so the editor can
/// point at it. Its message never holds a value of the file that may be a secret: a password
/// written as text is named, never repeated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProblem {
    pub file: PathBuf,
    /// 1-based.
    pub line: Option<usize>,
    /// 1-based, in characters.
    pub column: Option<usize>,
    /// In English, for the command line and the logs; the window words `reason` instead.
    pub message: String,
    pub kind: ProblemKind,
    /// Boxed: a `FileProblem` is the error of many functions, and stays small.
    pub reason: Box<ProblemReason>,
}

impl FileProblem {
    pub fn new(file: &Path, kind: ProblemKind, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            file: file.to_path_buf(),
            line: None,
            column: None,
            reason: Box::new(ProblemReason::Other {
                detail: message.clone(),
            }),
            message,
            kind,
        }
    }

    /// The same problem, with why as a typed reason.
    pub fn because(mut self, reason: ProblemReason) -> Self {
        self.reason = Box::new(reason);
        self
    }

    /// The file could not be read.
    pub fn unreadable(file: &Path, error: &std::io::Error) -> Self {
        Self::new(
            file,
            ProblemKind::Unreadable,
            format!("it could not be read: {error}"),
        )
        .because(ProblemReason::CouldNotRead {
            detail: error.to_string(),
        })
    }

    /// Its folder could not be read.
    pub fn folder_unreadable(file: &Path, error: &std::io::Error) -> Self {
        Self::new(
            file,
            ProblemKind::Unreadable,
            format!("the folder could not be read: {error}"),
        )
        .because(ProblemReason::FolderCouldNotRead {
            detail: error.to_string(),
        })
    }

    /// Its name is not valid text.
    pub fn name_not_text(file: &Path) -> Self {
        Self::new(file, ProblemKind::Unreadable, "its name is not valid text")
            .because(ProblemReason::NameNotText)
    }

    /// A problem at a byte range of the file's text.
    pub fn at(
        file: &Path,
        text: &str,
        span: Option<Range<usize>>,
        kind: ProblemKind,
        message: impl Into<String>,
    ) -> Self {
        let mut problem = Self::new(file, kind, message);
        if let Some(span) = span {
            let before = text.get(..span.start.min(text.len())).unwrap_or(text);
            problem.line = Some(before.matches('\n').count() + 1);
            problem.column = Some(before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1);
        }
        problem
    }

    /// A TOML error, from its message and its position only: never the error's own display,
    /// which quotes the file's line, and never a value its message repeats: either may hold a
    /// secret written by mistake.
    pub fn from_toml(file: &Path, text: &str, error: &toml::de::Error) -> Self {
        let message = without_value(error.message().trim_end());
        Self::at(file, text, error.span(), ProblemKind::Invalid, &*message)
            .because(toml_reason(&message))
    }
}

/// serde's message without the value it repeats: `invalid type: string "hunter2", expected
/// u16` is `invalid type: string, expected u16`, and `unknown variant` says only the ones there
/// are. What was expected is this crate's own words, after the last `, expected `: a value that
/// holds those words itself is cut with the rest.
fn without_value(message: &str) -> Cow<'_, str> {
    /// The kinds of value whose content serde writes after their name.
    const WITH_CONTENT: [&str; 5] = [
        "string",
        "integer",
        "floating point",
        "boolean",
        "character",
    ];
    /// The ones it only names.
    const NAMED: [&str; 4] = ["map", "sequence", "byte array", "unit value"];
    let expected = message
        .rfind(", expected ")
        .map_or("", |start| &message[start..]);
    if message.starts_with("unknown variant") {
        return Cow::Owned(format!("unknown variant{expected}"));
    }
    for start in ["invalid type", "invalid value"] {
        let Some(found) = message
            .strip_prefix(start)
            .and_then(|rest| rest.strip_prefix(": "))
        else {
            continue;
        };
        let kind = WITH_CONTENT
            .into_iter()
            .find(|kind| {
                found
                    .strip_prefix(kind)
                    .is_some_and(|rest| rest.starts_with(' '))
            })
            .or_else(|| {
                NAMED.into_iter().find(|kind| {
                    found
                        .strip_prefix(kind)
                        .is_some_and(|rest| rest.starts_with(", expected "))
                })
            });
        // A kind that is not one of these may be the value itself.
        return Cow::Owned(match kind {
            Some(kind) => format!("{start}: {kind}{expected}"),
            None => format!("{start}{expected}"),
        });
    }
    Cow::Borrowed(message)
}

/// What a TOML error says, typed where serde words it the same every time: "unknown field
/// `x`, expected …" and "missing field `x`". Anything else is the reader's own words.
fn toml_reason(message: &str) -> ProblemReason {
    let field = |prefix: &str| {
        let rest = message.strip_prefix(prefix)?.strip_prefix('`')?;
        let (name, _) = rest.split_once('`')?;
        Some(name.to_owned())
    };
    if let Some(field) = field("unknown field ") {
        ProblemReason::UnknownField { field }
    } else if let Some(field) = field("missing field ") {
        ProblemReason::MissingField { field }
    } else {
        ProblemReason::Toml {
            detail: message.to_owned(),
        }
    }
}

/// The `schema_version` of a file that must have one, read first: a newer one is
/// [`ProblemKind::NewerVersion`] whatever else the file holds, since a newer format may have
/// fields this version does not know.
pub fn check_version(file: &Path, text: &str) -> Result<(), FileProblem> {
    if version_in(file, text)? {
        return Ok(());
    }
    Err(FileProblem::new(
        file,
        ProblemKind::Invalid,
        format!("missing field `schema_version`: write `schema_version = {SCHEMA_VERSION}`"),
    )
    .because(ProblemReason::MissingSchemaVersion {
        expected: SCHEMA_VERSION,
    }))
}

/// [`check_version`] for a file that may leave it out: whether it has one.
pub(crate) fn version_in(file: &Path, text: &str) -> Result<bool, FileProblem> {
    #[derive(serde::Deserialize)]
    struct Version {
        schema_version: Option<toml::Spanned<toml::Value>>,
    }
    let version: Version =
        toml::from_str(text).map_err(|error| FileProblem::from_toml(file, text, &error))?;
    let Some(version) = version.schema_version else {
        return Ok(false);
    };
    let span = Some(version.span());
    let found = match version.into_inner() {
        toml::Value::Integer(found) => Some(found),
        _ => None,
    };
    judge_version(found, |kind, message| {
        FileProblem::at(file, text, span.clone(), kind, message)
    })?;
    Ok(true)
}

/// The `schema_version` of a value about to be written.
pub(crate) fn check_version_number(file: &Path, version: u32) -> Result<(), FileProblem> {
    judge_version(Some(i64::from(version)), |kind, message| {
        FileProblem::new(file, kind, message)
    })
}

fn judge_version(
    found: Option<i64>,
    problem: impl Fn(ProblemKind, String) -> FileProblem,
) -> Result<(), FileProblem> {
    match found {
        Some(found) if found > i64::from(SCHEMA_VERSION) => Err(problem(
            ProblemKind::NewerVersion { found },
            format!(
                "a newer version wrote this file (schema_version {found}); this one reads up to \
                 {SCHEMA_VERSION}, and leaves the file as it is"
            ),
        )
        .because(ProblemReason::NewerVersion {
            found,
            reads: SCHEMA_VERSION,
        })),
        Some(found) if found >= 1 => Ok(()),
        Some(_) | None => Err(problem(
            ProblemKind::Invalid,
            format!("`schema_version` is {SCHEMA_VERSION}"),
        )
        .because(ProblemReason::WrongSchemaVersion {
            expected: SCHEMA_VERSION,
            found,
        })),
    }
}

impl fmt::Display for FileProblem {
    /// `<file>:<line>:<column>: <message>`, as compilers write it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.file.display())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
            if let Some(column) = self.column {
                write!(f, ":{column}")?;
            }
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for FileProblem {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serdes_unknown_and_missing_fields_are_typed_and_the_rest_is_the_readers_words() {
        assert_eq!(
            toml_reason("unknown field `hots`, expected one of `host`, `port`"),
            ProblemReason::UnknownField {
                field: "hots".into()
            }
        );
        assert_eq!(
            toml_reason("missing field `host`"),
            ProblemReason::MissingField {
                field: "host".into()
            }
        );
        assert_eq!(
            toml_reason("invalid type: string, expected u16"),
            ProblemReason::Toml {
                detail: "invalid type: string, expected u16".into()
            }
        );
        // A field named in another way is not mistaken for one.
        assert!(matches!(
            toml_reason("unknown field hots"),
            ProblemReason::Toml { .. }
        ));
    }

    #[test]
    fn serdes_messages_lose_the_value_and_keep_the_rest() {
        for (message, expected) in [
            (
                r#"invalid type: string "hunter2", expected u16"#,
                "invalid type: string, expected u16",
            ),
            (
                r#"invalid type: string "a\", expected hunter2", expected u16"#,
                "invalid type: string, expected u16",
            ),
            (
                "invalid type: floating point `4815.0`, expected a string",
                "invalid type: floating point, expected a string",
            ),
            (
                "invalid value: integer `4815`, expected u8",
                "invalid value: integer, expected u8",
            ),
            (
                "invalid type: map, expected a string",
                "invalid type: map, expected a string",
            ),
            // One serde does not name: whatever it is, it goes.
            (
                "invalid type: hunter2, expected a string",
                "invalid type, expected a string",
            ),
            (
                "invalid type: stringhunter2, expected a string",
                "invalid type, expected a string",
            ),
            (
                "unknown variant `x`, expected hunter2`, expected `http` or `socks5`",
                "unknown variant, expected `http` or `socks5`",
            ),
            (
                "unknown variant `hunter2`, there are no variants",
                "unknown variant",
            ),
            ("missing field `host`", "missing field `host`"),
        ] {
            assert_eq!(without_value(message), expected, "{message}");
        }
    }

    #[test]
    fn a_position_is_counted_from_one() {
        let text = "a = 1\nbé = 2\n";
        let offset = text.find('=').unwrap();
        let problem = FileProblem::at(
            Path::new("x.toml"),
            text,
            Some(offset..offset + 1),
            ProblemKind::Invalid,
            "first",
        );
        assert_eq!((problem.line, problem.column), (Some(1), Some(3)));
        let offset = text.rfind('=').unwrap();
        let problem = FileProblem::at(
            Path::new("x.toml"),
            text,
            Some(offset..offset + 1),
            ProblemKind::Invalid,
            "second",
        );
        assert_eq!((problem.line, problem.column), (Some(2), Some(4)));
        assert_eq!(
            problem.to_string(),
            format!("{}:2:4: second", Path::new("x.toml").display())
        );
    }
}

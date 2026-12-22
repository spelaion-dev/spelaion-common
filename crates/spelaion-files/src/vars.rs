//! Variables in the shared files' values: `${user.<name>}` from the `[vars]` of the personal
//! `user.toml` ([`crate::user`]), `${env:<NAME>}` from the app's environment, and `$$` for a
//! `$`.
//!
//! A variable is replaced once: a value that holds `${…}` is used as it is, never read again as
//! a variable. A secret reference and a program are never chosen by one: the caller expands
//! neither.

use std::collections::BTreeMap;
use std::fmt;

/// Whether `name` can name a `${user.<name>}`: letters, digits, `_`, `-` and `.`.
pub fn valid_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Whether the system may have a variable of this name (`ProgramFiles(x86)` is one).
fn valid_environment_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c == '=' || c.is_control())
}

/// A variable a text names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Variable {
    /// `${user.<name>}`.
    User(String),
    /// `${env:<NAME>}`.
    Env(String),
}

impl fmt::Display for Variable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Variable::User(name) => write!(f, "${{user.{name}}}"),
            Variable::Env(name) => write!(f, "${{env:{name}}}"),
        }
    }
}

/// Why a text's variables were not replaced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VariableError {
    #[error("a `${{` is not closed with `}}` (write `$$` for a `$`)")]
    Unclosed,
    #[error("`${{{inside}}}` is not a variable: write `${{user.<name>}}` or `${{env:<NAME>}}`")]
    NotAVariable { inside: String },
    #[error("`${{{inside}}}` has no valid name: letters, digits, `_`, `-` and `.`")]
    InvalidName { inside: String },
    /// Variables with no value, each once, in order.
    #[error(
        "no value for {}: `${{user.<name>}}` is a line of `[vars]` in your user.toml, and \
         `${{env:<NAME>}}` a variable of the environment",
        variables.iter().map(|v| format!("`{v}`")).collect::<Vec<_>>().join(", ")
    )]
    Missing { variables: Vec<Variable> },
}

/// The variables `text` names, each once, in order.
pub fn variables(text: &str) -> Result<Vec<Variable>, VariableError> {
    let mut found = Vec::new();
    for piece in parse(text)? {
        let variable = match piece {
            Piece::Text(_) => continue,
            Piece::User(name) => Variable::User(name.to_owned()),
            Piece::Env(name) => Variable::Env(name.to_owned()),
        };
        if !found.contains(&variable) {
            found.push(variable);
        }
    }
    Ok(found)
}

/// `text` with its variables replaced: `user` holds the values of `${user.<name>}`, and
/// `environment` gives those of `${env:<NAME>}`.
pub fn expand(
    text: &str,
    user: &BTreeMap<String, String>,
    environment: &dyn Fn(&str) -> Option<String>,
) -> Result<String, VariableError> {
    let mut expanded = String::with_capacity(text.len());
    let mut missing = Vec::new();
    for piece in parse(text)? {
        let (value, variable) = match piece {
            Piece::Text(text) => {
                expanded.push_str(text);
                continue;
            }
            Piece::User(name) => (user.get(name).cloned(), Variable::User(name.to_owned())),
            Piece::Env(name) => (environment(name), Variable::Env(name.to_owned())),
        };
        match value {
            Some(value) => expanded.push_str(&value),
            None if missing.contains(&variable) => {}
            None => missing.push(variable),
        }
    }
    if missing.is_empty() {
        Ok(expanded)
    } else {
        Err(VariableError::Missing { variables: missing })
    }
}

/// One piece of a text value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece<'a> {
    Text(&'a str),
    /// `${user.<name>}`.
    User(&'a str),
    /// `${env:<NAME>}`.
    Env(&'a str),
}

/// A text value cut into its pieces, or why it is malformed. `$$` is a `$`; a `$` followed by
/// anything but `{` or `$` is itself.
fn parse(text: &str) -> Result<Vec<Piece<'_>>, VariableError> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        if at > 0 {
            pieces.push(Piece::Text(&rest[..at]));
        }
        rest = &rest[at..];
        if rest.starts_with("$$") {
            pieces.push(Piece::Text("$"));
            rest = &rest[2..];
        } else if let Some(after) = rest.strip_prefix("${") {
            let end = after.find('}').ok_or(VariableError::Unclosed)?;
            let inside = &after[..end];
            let (piece, valid) = if let Some(name) = inside.strip_prefix("user.") {
                (Piece::User(name), valid_variable_name(name))
            } else if let Some(name) = inside.strip_prefix("env:") {
                (Piece::Env(name), valid_environment_name(name))
            } else {
                return Err(VariableError::NotAVariable {
                    inside: inside.to_owned(),
                });
            };
            if !valid {
                return Err(VariableError::InvalidName {
                    inside: inside.to_owned(),
                });
            }
            pieces.push(piece);
            rest = &after[end + 1..];
        } else {
            pieces.push(Piece::Text("$"));
            rest = &rest[1..];
        }
    }
    if !rest.is_empty() {
        pieces.push(Piece::Text(rest));
    }
    Ok(pieces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_cut_into_its_variables() {
        assert_eq!(
            parse("${user.name}@db-${env:REGION}").unwrap(),
            [
                Piece::User("name"),
                Piece::Text("@db-"),
                Piece::Env("REGION")
            ]
        );
        assert_eq!(parse("plain").unwrap(), [Piece::Text("plain")]);
        assert_eq!(
            parse("cost $$5 and $x").unwrap(),
            [
                Piece::Text("cost "),
                Piece::Text("$"),
                Piece::Text("5 and "),
                Piece::Text("$"),
                Piece::Text("x")
            ]
        );
        assert_eq!(parse("").unwrap(), []);
    }

    #[test]
    fn a_malformed_variable_says_what_to_write() {
        for (text, expected) in [
            ("${user.name", "not closed"),
            ("${other}", "not a variable"),
            ("${}", "not a variable"),
            ("${user.}", "no valid name"),
            ("${env:}", "no valid name"),
            ("${user.a b}", "no valid name"),
            ("${user.ä}", "no valid name"),
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    #[test]
    fn names_are_letters_digits_and_three_signs() {
        for good in ["name", "deploy_key", "kube-context", "a.b", "X1"] {
            assert!(valid_variable_name(good), "{good}");
        }
        for bad in ["", "a b", "a/b", "a:b", "ñ", "a$"] {
            assert!(!valid_variable_name(bad), "{bad}");
        }
    }

    #[test]
    fn an_environment_variable_has_the_name_the_system_gives_it() {
        for good in ["PATH", "ProgramFiles(x86)", "a b", "ñ"] {
            assert_eq!(
                parse(&format!("${{env:{good}}}")).unwrap(),
                [Piece::Env(good)]
            );
        }
        for bad in ["", "A=B", "A\0", "A\nB"] {
            assert!(parse(&format!("${{env:{bad}}}")).is_err(), "{bad:?}");
        }
    }

    fn values() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("name".to_owned(), "ana".to_owned()),
            ("sly".to_owned(), "${env:TOKEN} $$".to_owned()),
        ])
    }

    fn environment(name: &str) -> Option<String> {
        match name {
            "REGION" => Some("eu".to_owned()),
            "TOKEN" => Some("s3cret".to_owned()),
            _ => None,
        }
    }

    #[test]
    fn a_value_is_replaced_once() {
        assert_eq!(
            expand("${user.name}@db-${env:REGION} $$5", &values(), &environment).unwrap(),
            "ana@db-eu $5"
        );
        // What a value holds is never read as a variable again.
        assert_eq!(
            expand("${user.sly}", &values(), &environment).unwrap(),
            "${env:TOKEN} $$"
        );
    }

    #[test]
    fn every_missing_value_is_told_together() {
        let error = expand(
            "${user.a}${user.name}${env:B}${user.a}",
            &values(),
            &environment,
        )
        .unwrap_err();
        assert_eq!(
            error,
            VariableError::Missing {
                variables: vec![Variable::User("a".into()), Variable::Env("B".into())]
            }
        );
        assert_eq!(
            error.to_string(),
            "no value for `${user.a}`, `${env:B}`: `${user.<name>}` is a line of `[vars]` in \
             your user.toml, and `${env:<NAME>}` a variable of the environment"
        );
    }

    #[test]
    fn a_texts_variables_are_listed_once_each() {
        assert_eq!(
            variables("${user.a}-${env:B}-${user.a}").unwrap(),
            [Variable::User("a".into()), Variable::Env("B".into())]
        );
        assert_eq!(variables("$$ and $x").unwrap(), []);
    }
}

//! Reading a secret from where its reference says ([`crate::reference::secret_source`]).
//!
//! It blocks (a keychain may ask to be unlocked, a program may take its whole time): not on an
//! async runtime's thread. Whose secret it is, in the person's terms, is the caller's to add.

use std::sync::Arc;

use crate::Secret;
use crate::keychain::{Keychain, KeychainError, SystemKeychain, read_or_move};
use crate::reference::SecretSource;
use crate::secret_programs::{ProgramFailure, ProgramHow, Programs, SystemPrograms};

/// What reading gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadSecret {
    Found(Secret),
    /// The person has to be asked: `prompt`, or a keychain entry that is empty, named so that
    /// what they type can be kept there if they want ([`crate::keychain::remember`]).
    Ask {
        remember_in: Option<String>,
    },
}

/// Why a secret was not read. No message holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("{0}")]
    Keychain(#[from] KeychainError),
    #[error("the environment variable {variable} is not set")]
    Env { variable: String },
    /// `op` or a `cmd:` failed. The message says how, never what it printed; its error output is
    /// apart, in [`ProgramFailure::error_output`], for the person's own window only.
    #[error("the program that gives the secret failed: {}", .0.how)]
    Program(ProgramFailure),
}

/// The environment's variables, by name.
pub type Environment = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Where secrets are read: the system's ([`SecretSources::system`]), or a test's.
#[derive(Clone)]
pub struct SecretSources {
    pub keychain: Arc<dyn Keychain>,
    pub programs: Arc<dyn Programs>,
    pub environment: Environment,
}

impl SecretSources {
    pub fn system() -> Self {
        Self {
            keychain: Arc::new(SystemKeychain),
            programs: Arc::new(SystemPrograms::default()),
            environment: Arc::new(|name| std::env::var(name).ok()),
        }
    }
}

/// Reads the secret at `source`. `older_entries` are the names its keychain entry had before, in
/// the order to look ([`read_or_move`]).
pub fn read_secret(
    source: &SecretSource,
    older_entries: &[String],
    sources: &SecretSources,
) -> Result<ReadSecret, SecretError> {
    let printed = |result: Result<Secret, ProgramFailure>| match result {
        Ok(secret) if secret.expose().is_empty() => Err(SecretError::Program(ProgramFailure::new(
            ProgramHow::NoSecret,
        ))),
        Ok(secret) => Ok(ReadSecret::Found(secret)),
        Err(failure) => Err(SecretError::Program(failure)),
    };
    match source {
        SecretSource::Keychain { entry } => {
            if !sources.keychain.available() {
                return Err(KeychainError::Unavailable.into());
            }
            Ok(
                match read_or_move(sources.keychain.as_ref(), entry, older_entries)? {
                    Some(secret) => ReadSecret::Found(secret),
                    None => ReadSecret::Ask {
                        remember_in: Some(entry.clone()),
                    },
                },
            )
        }
        SecretSource::Prompt => Ok(ReadSecret::Ask { remember_in: None }),
        SecretSource::Env { variable } => match (sources.environment)(variable) {
            Some(value) => Ok(ReadSecret::Found(Secret::new(value))),
            None => Err(SecretError::Env {
                variable: variable.clone(),
            }),
        },
        SecretSource::OnePassword { reference } => {
            printed(sources.programs.run("op", &["read", reference]))
        }
        SecretSource::Command { command } => printed(sources.programs.run_shell(command)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::keychain::tests::Memory;

    /// Programs that say what they were asked to run, and print `prints`.
    struct Fake {
        ran: Mutex<Vec<String>>,
        prints: Result<&'static str, ProgramFailure>,
    }

    impl Fake {
        fn answer(&self, line: String) -> Result<Secret, ProgramFailure> {
            self.ran.lock().unwrap().push(line);
            self.prints.clone().map(Secret::new)
        }
    }

    impl Programs for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Result<Secret, ProgramFailure> {
            self.answer(format!("{program} {}", args.join("|")))
        }
        fn run_shell(&self, command: &str) -> Result<Secret, ProgramFailure> {
            self.answer(format!("shell {command}"))
        }
    }

    fn read(
        source: SecretSource,
        older: Option<&str>,
        keychain: &Arc<Memory>,
        programs: &Arc<Fake>,
    ) -> Result<ReadSecret, SecretError> {
        read_secret(
            &source,
            &older.map(str::to_owned).into_iter().collect::<Vec<_>>(),
            &SecretSources {
                keychain: keychain.clone(),
                programs: programs.clone(),
                environment: Arc::new(|name| (name == "SET").then(|| "from-env".to_owned())),
            },
        )
    }

    fn found(value: &str) -> Result<ReadSecret, SecretError> {
        Ok(ReadSecret::Found(Secret::new(value)))
    }

    #[test]
    fn each_source_is_read_where_it_says() {
        let keychain = Arc::new(Memory::with(&[
            ("kept", "from-keychain"),
            ("before", "moved"),
        ]));
        let programs = Arc::new(Fake {
            ran: Mutex::default(),
            prints: Ok("printed"),
        });
        let entry = |entry: &str| SecretSource::Keychain {
            entry: entry.into(),
        };
        assert_eq!(
            read(entry("kept"), None, &keychain, &programs),
            found("from-keychain")
        );
        assert_eq!(
            read(entry("today"), Some("before"), &keychain, &programs),
            found("moved")
        );
        assert_eq!(
            read(entry("empty"), None, &keychain, &programs),
            Ok(ReadSecret::Ask {
                remember_in: Some("empty".into())
            })
        );
        assert_eq!(
            read(SecretSource::Prompt, None, &keychain, &programs),
            Ok(ReadSecret::Ask { remember_in: None })
        );
        let env = |variable: &str| SecretSource::Env {
            variable: variable.into(),
        };
        assert_eq!(
            read(env("SET"), None, &keychain, &programs),
            found("from-env")
        );
        assert_eq!(
            read(env("UNSET"), None, &keychain, &programs),
            Err(SecretError::Env {
                variable: "UNSET".into()
            })
        );
        assert!(programs.ran.lock().unwrap().is_empty());
        let op = SecretSource::OnePassword {
            reference: "op://a/b/c; whoami".into(),
        };
        assert_eq!(read(op, None, &keychain, &programs), found("printed"));
        let command = SecretSource::Command {
            command: "pass show x".into(),
        };
        assert_eq!(read(command, None, &keychain, &programs), found("printed"));
        // 1Password's reference is one argument, never a shell's line.
        assert_eq!(
            *programs.ran.lock().unwrap(),
            ["op read|op://a/b/c; whoami", "shell pass show x"]
        );
    }

    #[test]
    fn a_failure_tells_no_output() {
        let keychain = Arc::new(Memory::with(&[]));
        let failing = Arc::new(Fake {
            ran: Mutex::default(),
            prints: Err(ProgramFailure {
                how: ProgramHow::Exited {
                    program: "sh".into(),
                    status: "exit status: 3".into(),
                },
                error_output: Some("+ echo hunter2".into()),
            }),
        });
        let command = || SecretSource::Command {
            command: "echo hunter2".into(),
        };
        let error = read(command(), None, &keychain, &failing).unwrap_err();
        assert!(error.to_string().contains("exit status: 3"), "{error}");
        assert!(
            !format!("{error} {error:?}").contains("hunter2"),
            "{error:?}"
        );
        let silent = Arc::new(Fake {
            ran: Mutex::default(),
            prints: Ok(""),
        });
        assert_eq!(
            read(command(), None, &keychain, &silent),
            Err(SecretError::Program(ProgramFailure::new(
                ProgramHow::NoSecret
            )))
        );
        // With no keychain, a secret kept there is an error, not a question nobody can answer
        // for good.
        let keychain = Arc::new(Memory {
            available: false,
            ..Memory::with(&[])
        });
        let entry = SecretSource::Keychain { entry: "a".into() };
        assert_eq!(
            read(entry, None, &keychain, &silent),
            Err(SecretError::Keychain(KeychainError::Unavailable))
        );
    }
}

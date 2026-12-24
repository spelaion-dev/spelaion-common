//! The files a team shares in `.spelaion/`, for every Spelaion product.
//!
//! - **Formats**, whole: network profiles ([`profiles`]), environment types ([`types`]) and the
//!   personal `user.toml` ([`user`]), with every field of every product, their checks and their
//!   JSON Schemas ([`schemas`]). What a setting means is the product's.
//! - **The program a network profile needs first** ([`before`]): what a file may say of it, and that
//!   no route opens as if it said nothing. Nothing here runs it.
//! - **Variables** in their values: [`vars`].
//! - **Secret references** ([`reference`]), the names of the keychain entries they read
//!   ([`keychain_names`]) and, with the feature `secrets`, reading them (`secret_reading`). Asking
//!   the person stays in the product.
//! - **Trust**: snapshots, compared field by field ([`trust`], [`known_hosts`]). Each product
//!   keeps its own file of what it trusts.
//! - **Writes**: atomic ([`atomic`]), keeping a file's comments and order ([`edit`]).
//!
//! Without `secrets`, which is off unless it is asked for, nothing here reaches a keychain or runs
//! a program. Cargo turns a feature on for every crate of one build: to rely on it being off, a
//! product also builds the crate that must not have it alone.
//!
//! `docs/files.md` says where the two products this came from differed, and what was decided.

pub mod atomic;
pub mod before;
pub mod edit;
#[cfg(feature = "secrets")]
pub mod keychain;
pub mod keychain_names;
pub mod known_hosts;
pub mod problem;
pub mod profiles;
pub mod reference;
pub mod schemas;
#[cfg(feature = "secrets")]
mod secret_process;
#[cfg(feature = "secrets")]
pub mod secret_programs;
#[cfg(feature = "secrets")]
pub mod secret_reading;
pub mod trust;
pub mod types;
pub mod user;
pub mod vars;

pub use problem::{FileProblem, ProblemKind, ProblemReason};
pub use spelaion_secret::Secret;

/// The `schema_version` of every shared file: what this version writes, and the newest it reads.
pub const SCHEMA_VERSION: u32 = 1;

/// Whose a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileOf {
    /// In the person's own folder: they wrote it.
    Person,
    /// In a team folder's `.spelaion/`: whoever can push to the repository wrote it.
    Team,
}

/// Characters that change how the text around them is shown without being seen themselves:
/// controls (terminal escapes, NUL…), and Unicode's bidirectional overrides and zero-width
/// marks.
pub fn is_hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

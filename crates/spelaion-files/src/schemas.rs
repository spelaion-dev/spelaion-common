//! The JSON Schema of each shared file, generated from its Rust type, for editors and for each
//! product's documentation.

use schemars::{Schema, schema_for};

/// Of `tunnels/<name>.toml`.
pub fn profile() -> Schema {
    schema_for!(crate::profiles::ProfileFile)
}

/// Of `connection-types.toml`.
pub fn types() -> Schema {
    schema_for!(crate::types::TypesFile)
}

/// Of `user.toml`.
pub fn user() -> Schema {
    schema_for!(crate::user::UserFile)
}

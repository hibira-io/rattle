//! The crate's error.

use std::fmt;

/// What went wrong.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// An argument that the protocol refuses, such as a malformed socket ID.
    Invalid(String),
    /// A setting that is missing from the environment.
    Missing(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(what) => write!(f, "invalid: {what}"),
            Error::Missing(name) => write!(f, "{name} is not set"),
        }
    }
}

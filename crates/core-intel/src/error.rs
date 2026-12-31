//! Typed error hierarchy for `core-intel`.

use std::fmt;

use core_policy::PolicyError;

/// Errors returned by `core-intel` operations.
///
/// Every error fails closed and never produces a favorable security verdict (§1.1, §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntelError {
    /// Error bubbled up from `core-policy` validation or canonical encoding.
    Policy(PolicyError),
    /// Invalid repository root, revision, or snapshot configuration.
    InvalidInput(String),
    /// Git plumbing command failed or returned malformed output.
    GitFailed(String),
    /// Snapshot rejected due to symlink escape, unsafe path, or archive divergence (X-01).
    SnapshotRejected(String),
    /// Attempted use of an opaque handle bound to a different session or revision (§3.2).
    InvalidCapabilityHandle(String),
    /// Requested file or byte slice exceeds configured bounds or was not found.
    SliceOutOfBounds(String),
    /// Underlying filesystem I/O failure.
    Io(String),
    /// Per-repository SQLite index error or corruption (X-10).
    IndexError(String),
    /// Tree-sitter parser initialization or language binding error.
    ParserError(String),
    /// MCP declaration could not be parsed or failed strict canonical checks (§4.2, X-05).
    McpSchemaInvalid(String),
}

impl fmt::Display for IntelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "policy error: {err}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::GitFailed(msg) => write!(f, "git command failed: {msg}"),
            Self::SnapshotRejected(msg) => write!(f, "snapshot rejected: {msg}"),
            Self::InvalidCapabilityHandle(msg) => write!(f, "invalid capability handle: {msg}"),
            Self::SliceOutOfBounds(msg) => write!(f, "slice out of bounds: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::IndexError(msg) => write!(f, "index error: {msg}"),
            Self::ParserError(msg) => write!(f, "parser error: {msg}"),
            Self::McpSchemaInvalid(msg) => write!(f, "MCP schema invalid: {msg}"),
        }
    }
}

impl std::error::Error for IntelError {}

impl From<PolicyError> for IntelError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

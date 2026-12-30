//! Typed domain errors for `core-policy`.

use std::fmt;

use crate::fsm::PipelineState;
use crate::types::{AttemptId, EventId};

/// Errors returned by pure domain validation, FSM transitions, policy checks, and ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// A required string field was empty or contained only whitespace.
    EmptyField(&'static str),
    /// A SHA-256 digest was not exactly 64 lowercase hexadecimal characters.
    InvalidSha256Digest(String),
    /// A Git commit SHA was not 40 or 64 lowercase hexadecimal characters.
    InvalidGitCommitSha(String),
    /// A JSON integer exceeded the RFC 8785 safe IEEE-754 range (`±9007199254740991`).
    IntegerOutOfSafeRange(i64),
    /// A remediation display field violated the strict token grammar (§11.2, W-C).
    InvalidRemediationField {
        /// Field name.
        field: &'static str,
        /// Rejected value.
        value: String,
    },
    /// Tier 3 unverified remediation guidance was supplied in `watch` mode (§11.2).
    Tier3ForbiddenInWatch,
    /// Two remediation entries shared the same tier (§9.1).
    DuplicateRemediationTier,
    /// A fact carried an identity that did not match the evaluated attempt (§8.1).
    FactIdentityMismatch(&'static str),
    /// Duplicate event ID was reused with a divergent payload digest (§6.2, M-F).
    DivergentEventReuse {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Reused event identifier.
        event_id: EventId,
    },
    /// Optimistic concurrency check failed on attempt ID, state, or sequence (§6.2).
    ConcurrencyConflict {
        /// Expected state from the caller envelope.
        expected_state: PipelineState,
        /// Actual state in the ledger/context.
        actual_state: PipelineState,
        /// Expected sequence number.
        expected_seq: u64,
        /// Actual sequence number.
        actual_seq: u64,
    },
    /// Envelope attempt ID did not match the loaded attempt context.
    AttemptMismatch {
        /// Expected attempt ID.
        expected: AttemptId,
        /// Received attempt ID.
        actual: AttemptId,
    },
    /// Requested transition is forbidden in the current state or failed a guard (§6.1).
    InvalidTransition {
        /// Current state.
        from: PipelineState,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A capability check failed (§3.2, F-C).
    CapabilityDenied(&'static str),
    /// A single-use outbound authorization check failed (§3.3, F-C, F-D).
    AuthorizationDenied(&'static str),
    /// Attempt budget or closing envelope was exhausted (§5.3, X-04).
    BudgetExhausted(&'static str),
    /// Immutable artifact already existed with conflicting digest or length (§10.3).
    ArtifactIntegrityConflict(&'static str),
    /// Requested artifact or attempt was not found.
    NotFound(&'static str),
    /// A verdict was already published for this attempt (§1.2, §10.2).
    VerdictAlreadySealed(AttemptId),
    /// Storage or cryptographic adapter failed.
    AdapterFailure(String),
    /// Signature verification failed (§9.2, §9.3).
    InvalidSignature(&'static str),
    /// Strict JSON or RFC 8785 JCS canonicalization failed (§9.2).
    InvalidCanonicalJson(String),
    /// Schema validation rejected unknown field, missing field, or wrong type (§9.2).
    InvalidSchema(String),
    /// Timestamp did not conform to strict RFC 3339 UTC format (§9.2).
    InvalidTimestamp(String),
    /// Key file permissions, symlink check, or format failed (§10.1).
    InvalidKeyFile(String),
    /// Key file already exists; refusing to overwrite operator signing key (§11.1).
    KeyAlreadyExists(String),
    /// Ledger durability pragma read-back failed to match required mode (§10.1).
    DurabilityCheckFailed(&'static str),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(f, "field '{field}' must not be empty"),
            Self::InvalidSha256Digest(val) => {
                write!(
                    f,
                    "invalid SHA-256 digest (expected 64 lowercase hex): {val}"
                )
            }
            Self::InvalidGitCommitSha(val) => {
                write!(
                    f,
                    "invalid Git commit SHA (expected 40 or 64 lowercase hex): {val}"
                )
            }
            Self::IntegerOutOfSafeRange(val) => {
                write!(f, "JSON integer out of RFC 8785 safe range: {val}")
            }
            Self::InvalidRemediationField { field, value } => {
                write!(f, "invalid remediation field '{field}': {value:?}")
            }
            Self::Tier3ForbiddenInWatch => {
                write!(
                    f,
                    "tier 3 unverified remediation guidance is forbidden in watch mode"
                )
            }
            Self::DuplicateRemediationTier => {
                write!(f, "remediation list may contain at most one entry per tier")
            }
            Self::FactIdentityMismatch(field) => {
                write!(f, "fact identity mismatch on '{field}'")
            }
            Self::DivergentEventReuse {
                attempt_id,
                event_id,
            } => {
                write!(
                    f,
                    "event '{event_id}' reused with divergent payload on attempt '{attempt_id}'"
                )
            }
            Self::ConcurrencyConflict {
                expected_state,
                actual_state,
                expected_seq,
                actual_seq,
            } => write!(
                f,
                "concurrency conflict: expected ({expected_state:?}, seq {expected_seq}), actual ({actual_state:?}, seq {actual_seq})"
            ),
            Self::AttemptMismatch { expected, actual } => {
                write!(f, "attempt mismatch: expected '{expected}', got '{actual}'")
            }
            Self::InvalidTransition { from, reason } => {
                write!(f, "invalid transition from {from:?}: {reason}")
            }
            Self::CapabilityDenied(reason) => write!(f, "capability denied: {reason}"),
            Self::AuthorizationDenied(reason) => write!(f, "authorization denied: {reason}"),
            Self::BudgetExhausted(reason) => write!(f, "budget exhausted: {reason}"),
            Self::ArtifactIntegrityConflict(reason) => {
                write!(f, "artifact integrity conflict: {reason}")
            }
            Self::NotFound(what) => write!(f, "not found: {what}"),
            Self::VerdictAlreadySealed(id) => {
                write!(f, "verdict already sealed for attempt '{id}'")
            }
            Self::AdapterFailure(msg) => write!(f, "adapter failure: {msg}"),
            Self::InvalidSignature(reason) => write!(f, "invalid signature: {reason}"),
            Self::InvalidCanonicalJson(reason) => write!(f, "invalid canonical JSON: {reason}"),
            Self::InvalidSchema(reason) => write!(f, "invalid schema: {reason}"),
            Self::InvalidTimestamp(reason) => write!(f, "invalid RFC 3339 UTC timestamp: {reason}"),
            Self::InvalidKeyFile(reason) => write!(f, "invalid key file: {reason}"),
            Self::KeyAlreadyExists(path) => {
                write!(f, "refusing to overwrite existing signing key: {path}")
            }
            Self::DurabilityCheckFailed(msg) => write!(f, "ledger durability check failed: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

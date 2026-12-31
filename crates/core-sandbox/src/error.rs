//! Typed error hierarchy for `core-sandbox` (`docs/Architecture.md` v3.1 §7).

use std::fmt;

use core_policy::{IncidentCode, PolicyError};

/// Typed errors returned by `core-sandbox` operations.
///
/// Every error fails closed and maps cleanly onto `core_policy::IncidentCode` where applicable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Bubbled validation error from `core-policy`.
    Policy(PolicyError),
    /// Container specification violated hardened §7.1 isolation invariants.
    InvalidContainerSpec(String),
    /// Startup isolation self-test / canary failed or could not be confirmed (§7.1, X-09).
    ///
    /// Permanently disables sandbox execution for the active session.
    IsolationCheckFailed(String),
    /// In-memory circuit breaker is open after consecutive daemon failures (§7.1, W-F).
    CircuitBreakerOpen {
        /// Remaining cooldown in milliseconds before a single `Half-Open` probe is allowed.
        remaining_cooldown_ms: u64,
    },
    /// Docker daemon / infrastructure failure (counts toward Circuit Breaker threshold).
    DaemonError(String),
    /// Execution exceeded wall-clock timeout.
    Timeout(String),
    /// Resource cleanup could not be confirmed after teardown or startup reconciliation (X-09).
    CleanupUnconfirmed {
        /// Container IDs whose removal could not be verified.
        container_ids: Vec<String>,
        /// Diagnostic detail.
        detail: String,
    },
    /// Authorized diff could not be applied cleanly or exceeded declared scope (§7.3).
    PatchRejected(String),
    /// Repair loop exceeded the 2-repair cap or attempted to mutate/weaken the oracle (X-06).
    RepairRejected(String),
    /// Comparison violated single-series or environment-identity invariants (E-E, X-06).
    ComparisonInvalid(String),
    /// Host filesystem / snapshot I/O error.
    Io(String),
}

impl SandboxError {
    /// Maps infrastructure errors to their normative `core_policy::IncidentCode`.
    pub const fn incident_code(&self) -> Option<IncidentCode> {
        match self {
            Self::IsolationCheckFailed(_) => Some(IncidentCode::IsolationCheckFailed),
            Self::CircuitBreakerOpen { .. } => Some(IncidentCode::CircuitBreakerOpen),
            Self::DaemonError(_) | Self::CleanupUnconfirmed { .. } => {
                Some(IncidentCode::InfraError)
            }
            Self::Timeout(_) => Some(IncidentCode::Timeout),
            _ => None,
        }
    }

    /// Returns `true` strictly for Docker daemon / infrastructure failures that trip the
    /// Circuit Breaker (§7.1, W-F). Functional test/assertion failures MUST return `false`.
    pub const fn counts_toward_circuit_breaker(&self) -> bool {
        matches!(self, Self::DaemonError(_))
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "policy error: {err}"),
            Self::InvalidContainerSpec(msg) => write!(f, "invalid container spec: {msg}"),
            Self::IsolationCheckFailed(msg) => {
                write!(f, "InfraError(IsolationCheckFailed): {msg}")
            }
            Self::CircuitBreakerOpen {
                remaining_cooldown_ms,
            } => write!(
                f,
                "InfraError(CircuitBreakerOpen): retry after {remaining_cooldown_ms}ms"
            ),
            Self::DaemonError(msg) => write!(f, "docker daemon error: {msg}"),
            Self::Timeout(msg) => write!(f, "sandbox timeout: {msg}"),
            Self::CleanupUnconfirmed {
                container_ids,
                detail,
            } => write!(
                f,
                "cleanup unconfirmed for containers {container_ids:?}: {detail}"
            ),
            Self::PatchRejected(msg) => write!(f, "patch rejected: {msg}"),
            Self::RepairRejected(msg) => write!(f, "repair rejected: {msg}"),
            Self::ComparisonInvalid(msg) => write!(f, "comparison invalid: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}

impl From<PolicyError> for SandboxError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

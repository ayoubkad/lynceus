//! Three-state in-memory Circuit Breaker scoped to a single CLI invocation
//! (`docs/Architecture.md` v3.1 §7.1, A9, W-F).
//!
//! - Never persisted as permanent open state in SQLite.
//! - Trips ONLY on Docker daemon/infrastructure errors, NEVER on tested-code failures.
//! - Cannot override or re-enable a session disabled by `IsolationCheckFailed` (X-09).

use crate::error::SandboxError;

/// Default number of consecutive daemon failures required to open the circuit (§7.1).
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Current state of the in-memory Circuit Breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Normal operation: daemon requests pass through.
    Closed,
    /// Circuit open after threshold daemon failures; fast-fails until `cooldown_ms` elapses.
    Open {
        /// Monotonic caller-supplied timestamp when circuit transitioned to `Open`.
        opened_at_ms: u64,
    },
    /// Cooldown elapsed: permits exactly one controlled probe.
    HalfOpen {
        /// Whether the single probe is currently executing.
        probe_in_flight: bool,
    },
}

/// Deterministic three-state Circuit Breaker with explicit monotonic clock inputs.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    state: BreakerState,
    consecutive_failures: u32,
    failure_threshold: u32,
    cooldown_ms: u64,
    session_disabled_reason: Option<String>,
}

impl CircuitBreaker {
    /// Constructs a new `Closed` Circuit Breaker with `failure_threshold` (>= 1) and
    /// positive `cooldown_ms` (>= 1).
    pub fn new(failure_threshold: u32, cooldown_ms: u64) -> Result<Self, SandboxError> {
        if failure_threshold == 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "circuit breaker failure_threshold must be >= 1".into(),
            ));
        }
        if cooldown_ms == 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "circuit breaker cooldown_ms must be strictly positive (§7.1)".into(),
            ));
        }
        Ok(Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            failure_threshold,
            cooldown_ms,
            session_disabled_reason: None,
        })
    }

    /// Current breaker state.
    pub const fn state(&self) -> BreakerState {
        self.state
    }

    /// Current consecutive daemon failure count.
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Returns `true` if a failed isolation canary permanently disabled the session (X-09).
    pub const fn is_session_disabled(&self) -> bool {
        self.session_disabled_reason.is_some()
    }

    /// Permanently disables sandbox execution for the active session after
    /// `IsolationCheckFailed`. The Circuit Breaker can NEVER override this state (X-09).
    pub fn disable_session_permanently(&mut self, reason: impl Into<String>) {
        self.session_disabled_reason = Some(reason.into());
    }

    /// Authorizes a daemon call at monotonic timestamp `now_ms`.
    ///
    /// Returns `Ok(true)` if the caller is the single `Half-Open` probe, `Ok(false)` for
    /// normal `Closed` calls, `Err(IsolationCheckFailed)` if session canary failed, or
    /// `Err(CircuitBreakerOpen)` while open or while another `Half-Open` probe is active.
    pub fn before_call(&mut self, now_ms: u64) -> Result<bool, SandboxError> {
        if let Some(reason) = &self.session_disabled_reason {
            return Err(SandboxError::IsolationCheckFailed(reason.clone()));
        }
        match self.state {
            BreakerState::Closed => Ok(false),
            BreakerState::Open { opened_at_ms } => {
                let elapsed = now_ms.saturating_sub(opened_at_ms);
                if elapsed >= self.cooldown_ms {
                    self.state = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(true)
                } else {
                    Err(SandboxError::CircuitBreakerOpen {
                        remaining_cooldown_ms: self.cooldown_ms.saturating_sub(elapsed),
                    })
                }
            }
            BreakerState::HalfOpen { probe_in_flight } => {
                if probe_in_flight {
                    Err(SandboxError::CircuitBreakerOpen {
                        remaining_cooldown_ms: self.cooldown_ms,
                    })
                } else {
                    self.state = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(true)
                }
            }
        }
    }

    /// Records a successful daemon operation (resets `Closed` and failure count to `0`).
    ///
    /// Does NOT clear `session_disabled_reason` (X-09).
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = BreakerState::Closed;
    }

    /// Records an error at monotonic timestamp `now_ms`.
    ///
    /// Only daemon/infrastructure failures (`err.counts_toward_circuit_breaker()`) increment
    /// the counter or trip the breaker; functional test failures are ignored (§7.1, W-F).
    pub fn record_error(&mut self, err: &SandboxError, now_ms: u64) {
        if matches!(err, SandboxError::IsolationCheckFailed(_)) {
            self.disable_session_permanently(err.to_string());
            return;
        }
        if !err.counts_toward_circuit_breaker() {
            // A9 / W-F: release the single HalfOpen probe on non-daemon failures
            // (Timeout, CleanupUnconfirmed, hook Io, etc.) so the breaker never deadlocks.
            if matches!(
                self.state,
                BreakerState::HalfOpen {
                    probe_in_flight: true
                }
            ) {
                self.state = BreakerState::HalfOpen {
                    probe_in_flight: false,
                };
            }
            return;
        }
        match self.state {
            BreakerState::HalfOpen { .. } => {
                // Failed probe immediately re-opens the circuit.
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.state = BreakerState::Open {
                    opened_at_ms: now_ms,
                };
            }
            BreakerState::Closed => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.failure_threshold {
                    self.state = BreakerState::Open {
                        opened_at_ms: now_ms,
                    };
                }
            }
            BreakerState::Open { .. } => {}
        }
    }
}

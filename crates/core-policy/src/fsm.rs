//! Deterministic `PipelineState` FSM and optimistic concurrency rules (`docs/Architecture.md` §6).

use std::collections::BTreeMap;

use crate::error::PolicyError;
use crate::types::{
    AttemptId, DecisionRuleId, EventId, FinalVerdict, MitigationStatus, ProofOrigin, Sha256Digest,
};

/// Purpose of a pending sandbox execution (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SandboxPurpose {
    /// Check reachability/impact on unmodified base.
    Reachability,
    /// Verify an invoked mitigation on unmodified base.
    Mitigation,
    /// Execute 2x2 differential check for a candidate patch copy.
    Fix,
}

/// Deterministic pipeline state (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PipelineState {
    /// Attempt admitted and waiting to start.
    Queued,
    /// Static index, target resolution, and coverage evaluation in progress.
    Analyzing,
    /// Static analysis completed with incomplete or indeterminate coverage.
    UnknownCoverageGap,
    /// Static analysis proved a feasible path within complete scope.
    StaticReachable,
    /// Bounded Dual-LLM investigation in progress.
    Investigating,
    /// Anchored mitigation invoked; verification obligation opened (M-A).
    MitigationPendingVerification,
    /// Hypothesis warrants dynamic reachability verification (not proof).
    LikelyReachable,
    /// Waiting on a hardened sandbox run.
    SandboxPending(SandboxPurpose),
    /// Deterministic decision arbitration state.
    Deciding,
    /// Decision frozen; writing and signing manifest/seal.
    Sealing,
    /// Preparation, signing, persistence, or read-back verification failed (M-G).
    PublicationBlocked,
    /// Terminal: verdict durably committed and sealed.
    Finalized,
    /// Terminal: publication abandoned or unrecoverable; alert stays open.
    Aborted,
}

impl PipelineState {
    /// Returns `true` for terminal states that ignore all subsequent events.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Finalized | Self::Aborted)
    }

    /// Returns `true` for working states subject to stop-priority interruption (§6.2).
    pub const fn is_working(self) -> bool {
        matches!(
            self,
            Self::Queued
                | Self::Analyzing
                | Self::UnknownCoverageGap
                | Self::StaticReachable
                | Self::Investigating
                | Self::MitigationPendingVerification
                | Self::LikelyReachable
                | Self::SandboxPending(_)
        )
    }
}

/// Snapshot frozen atomically when entering `SandboxPending(Fix)` (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseAssessmentSnapshot {
    /// Frozen base rule ID.
    pub rule_id: DecisionRuleId,
    /// Frozen base verdict.
    pub verdict: FinalVerdict,
    /// Frozen base proof origin.
    pub proof_origin: ProofOrigin,
}

/// Guards supplied by Rust when evaluating a transition (§6.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitionGuards {
    /// Whether investigation is allowed (resolved target, compatible policy, budget, not `--static-only`).
    pub investigation_allowed: bool,
    /// Whether the target symbol resolved uniquely.
    pub target_resolved: bool,
    /// Whether coverage is `CompleteWithinScope`.
    pub coverage_complete: bool,
    /// Whether an exhaustive static absence proof exists.
    pub absence_proven: bool,
    /// Whether a feasible static witness exists.
    pub feasible_path_proven: bool,
    /// Whether a mitigation check is admissible and authorized (dominance + universality + control).
    pub mitigation_check_authorized: bool,
    /// Whether a separate reachability/impact sandbox run is authorized and available (X-14).
    pub reachability_sandbox_authorized: bool,
    /// Whether a fix comparison can start (`R-Impact` base, requested, authorized, available, budget).
    pub fix_check_eligible: bool,
    /// Base assessment snapshot required when transitioning into `SandboxPending(Fix)`.
    pub base_assessment: Option<BaseAssessmentSnapshot>,
    /// Whether sealing durability, signature, read-back, and commit all succeeded.
    pub seal_commit_succeeded: bool,
    /// Whether the frozen seal intent is intact and reproducible identically for retry (M-G).
    pub frozen_content_reproducible: bool,
}

/// Typed events accepted by the deterministic FSM (§6.1, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptEvent {
    /// Begin static analysis from `Queued`.
    StartAnalysis,
    /// Static analysis finished.
    AnalysisCompleted,
    /// Investigation proposed a relevant anchored mitigation (M-A).
    MitigationInvoked,
    /// Investigation proposed a verifiable reachability hypothesis without mitigation.
    HypothesisLikelyReachable,
    /// Investigation completed without opening mitigation/reachability verification.
    InvestigationFinished,
    /// Advance from `MitigationPendingVerification` using guards.
    EvaluateMitigationPlan,
    /// Advance from `LikelyReachable` using guards.
    EvaluateReachabilityPlan,
    /// Sandbox mitigation verification ended.
    MitigationCheckFinished(MitigationStatus),
    /// Sandbox reachability/impact verification ended.
    ReachabilityCheckFinished,
    /// Evaluate whether `R-Fix` starts or proceed to `Sealing`.
    DecideNext,
    /// Sandbox 2x2 fix comparison ended or became unavailable.
    FixCheckFinished,
    /// Attempt sealing and committing the finalized verdict.
    CompleteSealing,
    /// Retry sealing from `PublicationBlocked`.
    RetrySealing,
    /// Abandon publication from `PublicationBlocked`.
    AbandonPublication,
    /// Priority stop: cancellation, blocking infra failure, timeout, or budget exhaustion (§6.2).
    PriorityStop,
}

/// Effect recorded alongside each accepted transition (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionEffect {
    /// Ordinary state transition.
    Moved {
        /// Destination state.
        to: PipelineState,
    },
    /// Scheduling was closed due to cancellation, timeout, infra error, or budget exhaustion.
    SchedulingClosed {
        /// Destination state (`Deciding`).
        to: PipelineState,
    },
    /// Entered `SandboxPending(Fix)` with `base_assessment` frozen and `fix_started = true`.
    FixStarted {
        /// Frozen base assessment snapshot.
        frozen_base: BaseAssessmentSnapshot,
    },
    /// Retried sealing with incremented durable retry counter.
    SealRetry {
        /// New retry count.
        retry_count: u32,
    },
    /// Terminal publication committed.
    VerdictFinalized,
    /// Terminal abort; alert remains open.
    PublicationAborted,
}

/// Persistent transition envelope enforcing optimistic concurrency and idempotency (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionEnvelope {
    /// Attempt identifier.
    pub attempt_id: AttemptId,
    /// Unique event identifier.
    pub event_id: EventId,
    /// Caller's expected state.
    pub expected_state: PipelineState,
    /// Caller's expected sequence number.
    pub expected_seq: u64,
    /// Canonical SHA-256 digest of the event payload.
    pub payload_digest: Sha256Digest,
    /// Event to apply.
    pub event: AttemptEvent,
}

/// Immutable FSM state snapshot for one attempt (§6.1, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptContext {
    /// Attempt identifier.
    pub attempt_id: AttemptId,
    /// Current pipeline state.
    pub state: PipelineState,
    /// Monotonic sequence number of the last committed transition.
    pub seq: u64,
    /// Whether active scheduling (models, sandbox, fixes) is closed.
    pub scheduling_closed: bool,
    /// Whether a fix comparison has already started on this attempt.
    pub fix_started: bool,
    /// Frozen base assessment captured atomically with `fix_started = true`.
    pub frozen_base_assessment: Option<BaseAssessmentSnapshot>,
    /// Number of retries performed from `PublicationBlocked`.
    pub seal_retry_count: u32,
    /// Maximum allowed retries before `PublicationBlocked` transitions to `Aborted`.
    pub max_seal_retries: u32,
    /// Sequence frozen when entering `Sealing` (§10.3).
    pub frozen_seq: Option<u64>,
    /// Memoized events for strict idempotency and divergent-reuse detection.
    pub processed_events: BTreeMap<EventId, (Sha256Digest, TransitionEffect)>,
}

impl AttemptContext {
    /// Creates an admitted attempt in `Queued` at sequence 0.
    pub fn new_queued(attempt_id: AttemptId, max_seal_retries: u32) -> Self {
        Self {
            attempt_id,
            state: PipelineState::Queued,
            seq: 0,
            scheduling_closed: false,
            fix_started: false,
            frozen_base_assessment: None,
            seal_retry_count: 0,
            max_seal_retries,
            frozen_seq: None,
            processed_events: BTreeMap::new(),
        }
    }
}

/// Outcome returned by [`apply_transition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionOutcome {
    /// Updated immutable context.
    pub context: AttemptContext,
    /// Transition effect (either newly applied or replayed for strict duplicate).
    pub effect: TransitionEffect,
    /// `true` when this envelope was a strict duplicate replay (no seq advance).
    pub replayed_duplicate: bool,
}

/// Applies one transition envelope purely, enforcing idempotency, concurrency checks,
/// stop-priority interruption, and §6.1 guard ordering.
pub fn apply_transition(
    current: &AttemptContext,
    envelope: &TransitionEnvelope,
    guards: &TransitionGuards,
) -> Result<TransitionOutcome, PolicyError> {
    if envelope.attempt_id != current.attempt_id {
        return Err(PolicyError::AttemptMismatch {
            expected: current.attempt_id.clone(),
            actual: envelope.attempt_id.clone(),
        });
    }

    // Strict duplicate check runs before state/sequence check (§6.2).
    if let Some((seen_digest, seen_effect)) = current.processed_events.get(&envelope.event_id) {
        if seen_digest == &envelope.payload_digest {
            return Ok(TransitionOutcome {
                context: current.clone(),
                effect: seen_effect.clone(),
                replayed_duplicate: true,
            });
        }
        return Err(PolicyError::DivergentEventReuse {
            attempt_id: current.attempt_id.clone(),
            event_id: envelope.event_id.clone(),
        });
    }

    if current.state.is_terminal() {
        return Err(PolicyError::InvalidTransition {
            from: current.state,
            reason: "terminal state ignores further events",
        });
    }

    if envelope.expected_state != current.state || envelope.expected_seq != current.seq {
        return Err(PolicyError::ConcurrencyConflict {
            expected_state: envelope.expected_state,
            actual_state: current.state,
            expected_seq: envelope.expected_seq,
            actual_seq: current.seq,
        });
    }

    let mut next = current.clone();
    let next_seq = current.seq.saturating_add(1);

    // Stop-priority rule (§6.2 item 2).
    if matches!(envelope.event, AttemptEvent::PriorityStop) {
        if current.state.is_working() || current.state == PipelineState::Deciding {
            next.state = PipelineState::Deciding;
            next.scheduling_closed = true;
            next.seq = next_seq;
            let effect = TransitionEffect::SchedulingClosed {
                to: PipelineState::Deciding,
            };
            next.processed_events.insert(
                envelope.event_id.clone(),
                (envelope.payload_digest.clone(), effect.clone()),
            );
            return Ok(TransitionOutcome {
                context: next,
                effect,
                replayed_duplicate: false,
            });
        }
        return Err(PolicyError::InvalidTransition {
            from: current.state,
            reason: "priority stop does not rewrite sealing decision; use AbandonPublication",
        });
    }

    let effect = match (current.state, &envelope.event) {
        (PipelineState::Queued, AttemptEvent::StartAnalysis) => {
            next.state = PipelineState::Analyzing;
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::Analyzing, AttemptEvent::AnalysisCompleted) => {
            if !guards.coverage_complete {
                next.state = PipelineState::UnknownCoverageGap;
            } else if guards.target_resolved && guards.absence_proven {
                next.state = PipelineState::Deciding;
            } else if guards.feasible_path_proven {
                next.state = PipelineState::StaticReachable;
            } else if guards.investigation_allowed
                && guards.target_resolved
                && !next.scheduling_closed
            {
                next.state = PipelineState::Investigating;
            } else {
                next.state = PipelineState::Deciding;
            }
            TransitionEffect::Moved { to: next.state }
        }
        (
            PipelineState::StaticReachable | PipelineState::UnknownCoverageGap,
            AttemptEvent::InvestigationFinished | AttemptEvent::DecideNext,
        ) => {
            if guards.investigation_allowed && guards.target_resolved && !next.scheduling_closed {
                next.state = PipelineState::Investigating;
            } else {
                next.state = PipelineState::Deciding;
            }
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::Investigating, AttemptEvent::MitigationInvoked) => {
            next.state = PipelineState::MitigationPendingVerification;
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::Investigating, AttemptEvent::HypothesisLikelyReachable) => {
            next.state = PipelineState::LikelyReachable;
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::Investigating, AttemptEvent::InvestigationFinished) => {
            next.state = PipelineState::Deciding;
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::MitigationPendingVerification, AttemptEvent::EvaluateMitigationPlan) => {
            if next.scheduling_closed {
                next.state = PipelineState::Deciding;
            } else if guards.mitigation_check_authorized {
                next.state = PipelineState::SandboxPending(SandboxPurpose::Mitigation);
            } else if guards.reachability_sandbox_authorized {
                // X-14: keep impact verification open when mitigation check is unavailable.
                next.state = PipelineState::SandboxPending(SandboxPurpose::Reachability);
            } else {
                next.state = PipelineState::Deciding;
            }
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::LikelyReachable, AttemptEvent::EvaluateReachabilityPlan) => {
            if !next.scheduling_closed && guards.reachability_sandbox_authorized {
                next.state = PipelineState::SandboxPending(SandboxPurpose::Reachability);
            } else {
                next.state = PipelineState::Deciding;
            }
            TransitionEffect::Moved { to: next.state }
        }
        (
            PipelineState::SandboxPending(SandboxPurpose::Mitigation),
            AttemptEvent::MitigationCheckFinished(_),
        )
        | (
            PipelineState::SandboxPending(SandboxPurpose::Reachability),
            AttemptEvent::ReachabilityCheckFinished,
        )
        | (PipelineState::SandboxPending(SandboxPurpose::Fix), AttemptEvent::FixCheckFinished) => {
            next.state = PipelineState::Deciding;
            TransitionEffect::Moved { to: next.state }
        }
        (PipelineState::Deciding, AttemptEvent::DecideNext) => {
            if guards.fix_check_eligible && !next.scheduling_closed && !next.fix_started {
                let Some(snapshot) = guards.base_assessment.clone() else {
                    return Err(PolicyError::InvalidTransition {
                        from: current.state,
                        reason: "base_assessment snapshot required before starting fix comparison",
                    });
                };
                if snapshot.rule_id != DecisionRuleId::RImpact
                    || snapshot.verdict != FinalVerdict::DemonstratedImpact
                    || !matches!(
                        snapshot.proof_origin,
                        ProofOrigin::RuntimeObserved | ProofOrigin::Both
                    )
                {
                    return Err(PolicyError::InvalidTransition {
                        from: current.state,
                        reason: "fix comparison requires R-Impact DemonstratedImpact base assessment",
                    });
                }
                next.state = PipelineState::SandboxPending(SandboxPurpose::Fix);
                next.fix_started = true;
                next.frozen_base_assessment = Some(snapshot.clone());
                TransitionEffect::FixStarted {
                    frozen_base: snapshot,
                }
            } else {
                next.state = PipelineState::Sealing;
                next.frozen_seq = Some(next_seq);
                TransitionEffect::Moved { to: next.state }
            }
        }
        (PipelineState::Sealing, AttemptEvent::CompleteSealing) => {
            if guards.seal_commit_succeeded {
                next.state = PipelineState::Finalized;
                TransitionEffect::VerdictFinalized
            } else {
                next.state = PipelineState::PublicationBlocked;
                TransitionEffect::Moved { to: next.state }
            }
        }
        (PipelineState::PublicationBlocked, AttemptEvent::RetrySealing) => {
            if guards.frozen_content_reproducible && next.seal_retry_count < next.max_seal_retries {
                next.seal_retry_count += 1;
                next.state = PipelineState::Sealing;
                TransitionEffect::SealRetry {
                    retry_count: next.seal_retry_count,
                }
            } else {
                next.state = PipelineState::Aborted;
                TransitionEffect::PublicationAborted
            }
        }
        (PipelineState::PublicationBlocked, AttemptEvent::AbandonPublication) => {
            next.state = PipelineState::Aborted;
            TransitionEffect::PublicationAborted
        }
        (from, _) => {
            return Err(PolicyError::InvalidTransition {
                from,
                reason: "event not allowed in current state",
            });
        }
    };

    next.seq = next_seq;
    next.processed_events.insert(
        envelope.event_id.clone(),
        (envelope.payload_digest.clone(), effect.clone()),
    );

    Ok(TransitionOutcome {
        context: next,
        effect,
        replayed_duplicate: false,
    })
}

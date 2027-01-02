//! Pure deterministic decision matrix (`docs/Architecture.md` §7.2, §7.3, §8.1, §8.2).
//!
//! Performs zero disk, network, environment, or wall-clock access.

use std::collections::BTreeSet;

use crate::coverage::{CoverageReport, recompute_coverage_status};
use crate::error::PolicyError;
use crate::types::{
    ArtifactId, AssertionResult, AttemptId, BaseAssessment, CandidateId, Caveat, ComparisonId,
    CompletionStatus, CoverageStatus, DecisionRuleId, Fact, FactClaim, FactStatus, FinalVerdict,
    GitCommitSha, IncidentCode, MitigationStatus, NonEmptyString, OpaqueSymbolId, PatchStatus,
    PolicyVersion, ProofOrigin, RemediationAdvice, Reproducibility, RunRecord, Sha256Digest,
    TestRecord, TestStatus, UncertaintyCode, UncertaintyReason, VerdictSubject,
};

/// Pinned policy parameters supplied to the decision engine (§8.1, §10.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySpec {
    /// Policy version label.
    pub version: PolicyVersion,
    /// Canonical policy digest.
    pub digest: Sha256Digest,
    /// Maximum retries from `PublicationBlocked` before `Aborted`.
    pub max_seal_retries: u32,
    /// Whether Tier 3 unverified guidance is allowed on `verify`/`scan-ai`.
    pub allow_unverified_guidance_tier3: bool,
    /// Whether this invocation is a `watch` cycle (v0.2 guard: Tier 3 always forbidden).
    pub is_watch_mode: bool,
}

/// Tracking state of an obligation attached to the attempt (§8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationState {
    /// Obligation name.
    pub name: NonEmptyString,
    /// Whether the obligation is still open (unsatisfied).
    pub open: bool,
    /// Whether the obligation is required for dismissal rules.
    pub required_for_dismissal: bool,
    /// Whether an incident, model failure, or budget exhaustion impacted this obligation.
    pub affected_by_failure: bool,
}

/// Evidence supporting §7.2 mitigation verification on the unmodified base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitigationEvidence {
    /// Whether an anchored relevant mitigation was invoked on the path.
    pub invoked_and_anchored: bool,
    /// Path identifier(s) evaluated (must be non-empty for `DismissedMitigated`).
    pub validated_path_count: usize,
    /// Dominance proof artifact reference.
    pub dominance_ref: Option<ArtifactId>,
    /// All-paths universality proof artifact reference.
    pub all_paths_ref: Option<ArtifactId>,
    /// Independent control run on unmodified base (`mitigation.control_run_ref`, NEVER `before.security`).
    pub control_run: Option<RunRecord>,
    /// Final status of the mitigation obligation.
    pub status: MitigationStatus,
}

/// Inputs for the 2x2 `R-Fix` comparison matrix (§7.3, E-E, E-F, X-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixComparisonInput {
    /// Single comparison series ID shared by all four runs.
    pub comparison_id: ComparisonId,
    /// Digest of the verified patch diff applied only to the ephemeral copy.
    pub diff_digest: Sha256Digest,
    /// Digest of the resulting patched tree.
    pub applied_tree_digest: Sha256Digest,
    /// Unmodified base security check (`before.security = Fail` required).
    pub before_security: TestRecord,
    /// Unmodified base regression suite (`before.regression = Pass` required, non-empty).
    pub before_regression: TestRecord,
    /// Patched copy security check (`after.security = Pass` required).
    pub after_security: TestRecord,
    /// Patched copy regression suite (`after.regression = Pass` required, identical digest/count).
    pub after_regression: TestRecord,
}

/// Pure input structure evaluated by [`DecisionEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionInput {
    /// Attempt identifier.
    pub attempt_id: AttemptId,
    /// Candidate identifier.
    pub candidate_id: CandidateId,
    /// Immutable Git commit revision.
    pub repo_revision: GitCommitSha,
    /// Immutable base tree digest.
    pub base_tree_digest: Sha256Digest,
    /// Scope digest.
    pub scope_digest: Sha256Digest,
    /// Target resolution outcome.
    pub target_resolution: crate::types::TargetResolution,
    /// Resolved opaque target symbol handle (if resolved).
    pub target_symbol_id: Option<OpaqueSymbolId>,
    /// Pinned policy specification.
    pub policy: PolicySpec,
    /// Coverage report recomputed by `core-policy` (§4.4).
    pub coverage: CoverageReport,
    /// Facts collected for this attempt (order MUST not matter, V-I).
    pub facts: Vec<Fact>,
    /// Open/closed obligations.
    pub obligations: Vec<ObligationState>,
    /// Incidents recorded on this attempt.
    pub incidents: BTreeSet<IncidentCode>,
    /// Intentional `--static-only` mode (not an incident by itself, V-A).
    pub static_only: bool,
    /// Mitigation evidence (if any protection was proposed/checked).
    pub mitigation: Option<MitigationEvidence>,
    /// Previously frozen base assessment (required when applying `R-Fix`).
    pub frozen_base_assessment: Option<BaseAssessment>,
    /// Patch outcome status.
    pub patch_status: PatchStatus,
    /// Optional 2x2 fix comparison series.
    pub fix_comparison: Option<FixComparisonInput>,
    /// Remediation advice entries (validated, sorted, at most one per tier).
    pub remediation: Vec<RemediationAdvice>,
    /// Additional caveats.
    pub caveats: Vec<Caveat>,
    /// Additional uncertainty reasons.
    pub uncertainty_reasons: Vec<UncertaintyReason>,
}

/// Deterministic decision produced by [`DecisionEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutput {
    /// Recomputed coverage status (§4.4).
    pub coverage_status: CoverageStatus,
    /// Final verdict.
    pub verdict: FinalVerdict,
    /// Subject revision (`Patched` only for `R-Fix`).
    pub subject: VerdictSubject,
    /// Winning decision rule ID.
    pub decision_rule_id: DecisionRuleId,
    /// Proof origin of the final verdict.
    pub proof_origin: ProofOrigin,
    /// Advisory flag (`true` ONLY for `DismissedUnreachable` and `DismissedMitigated`).
    pub advisory: bool,
    /// Whether human review is required (§8.2).
    pub review_required: bool,
    /// Preserved base assessment (unchanged even after `R-Fix`).
    pub base_assessment: BaseAssessment,
    /// Finalized mitigation status.
    pub mitigation_status: MitigationStatus,
    /// Finalized patch status.
    pub patch_status: PatchStatus,
    /// Deduplicated, sorted admissible facts.
    pub facts: Vec<Fact>,
    /// Deduplicated, sorted caveats.
    pub caveats: Vec<Caveat>,
    /// Deduplicated, sorted uncertainty reasons.
    pub uncertainty_reasons: Vec<UncertaintyReason>,
    /// Deduplicated, tier-sorted remediation advice.
    pub remediation: Vec<RemediationAdvice>,
}

/// Pure decision engine contract (§2.1).
pub trait DecisionEngine {
    /// Computes a deterministic, order-independent decision without any external I/O.
    fn evaluate(&self, input: &DecisionInput) -> Result<DecisionOutput, PolicyError>;
}

/// Default pure implementation of [`DecisionEngine`] for policy v3.1.
#[derive(Debug, Default, Clone, Copy)]
pub struct PureDecisionEngine;

impl DecisionEngine for PureDecisionEngine {
    fn evaluate(&self, input: &DecisionInput) -> Result<DecisionOutput, PolicyError> {
        let coverage_status = recompute_coverage_status(&input.coverage);
        let validated_remediation =
            validate_and_sort_remediation(&input.policy, &input.remediation)?;
        let mut facts = validate_and_sort_facts(input)?;
        let caveats: BTreeSet<Caveat> = input.caveats.iter().cloned().collect();
        let mut uncertainties: BTreeSet<UncertaintyReason> =
            input.uncertainty_reasons.iter().cloned().collect();

        let has_blocking_incident = input.incidents.iter().any(|c| c.blocks_dismissal());
        let cancelled = input.incidents.contains(&IncidentCode::Cancelled);
        let open_dismissal_obligation = input
            .obligations
            .iter()
            .any(|o| o.required_for_dismissal && o.open);
        let failure_affected_open_obligation = input
            .obligations
            .iter()
            .any(|o| o.open && o.affected_by_failure);

        let dismissal_allowed = input.target_resolution == crate::types::TargetResolution::Resolved
            && input.target_symbol_id.is_some()
            && coverage_status == CoverageStatus::CompleteWithinScope
            && !open_dismissal_obligation
            && !has_blocking_incident;

        let admissible: Vec<&Fact> = facts
            .iter()
            .filter(|f| {
                f.status == FactStatus::Admissible
                    && f.subject == VerdictSubject::Base
                    && !f.evidence_refs.is_empty()
                    && is_claim_origin_compatible(f.claim, f.origin)
            })
            .collect();

        let static_witness_refs = collect_refs(&admissible, FactClaim::StaticReachableWitness);
        let static_absence_refs = collect_refs(&admissible, FactClaim::StaticAbsenceProof);
        let runtime_reachable_refs = collect_refs(&admissible, FactClaim::RuntimeReachable);
        let runtime_impact_refs = collect_refs(&admissible, FactClaim::RuntimeImpact);
        let has_disputed_attribution = admissible
            .iter()
            .any(|f| f.claim == FactClaim::AttributionDisputed);

        let has_valid_runtime_impact = !runtime_impact_refs.is_empty();
        let has_valid_absence = dismissal_allowed && !static_absence_refs.is_empty();
        let has_valid_positive_runtime =
            has_valid_runtime_impact || !runtime_reachable_refs.is_empty();
        let has_valid_positive_static = !static_witness_refs.is_empty();

        // Check autonomous conflict:
        // - disputed determining attribution, OR
        // - exhaustive absence proof AND valid positive runtime/static proof on same base (V-F).
        // NOTE: A refuted incomplete mitigation hypothesis does NOT trigger R-Conflict (V-J).
        let conflict = has_disputed_attribution
            || (has_valid_absence && (has_valid_positive_runtime || has_valid_positive_static));

        let mitigation_invoked = input
            .mitigation
            .as_ref()
            .is_some_and(|m| m.invoked_and_anchored);

        let mitigation_verified = dismissal_allowed
            && input
                .mitigation
                .as_ref()
                .is_some_and(|m| is_mitigation_verified(m, &input.base_tree_digest));

        let resolved_mitigation_status = if has_valid_runtime_impact && mitigation_invoked {
            // V-J / M-E: observed impact on base refutes proposed mitigation.
            MitigationStatus::Refuted
        } else if mitigation_verified {
            MitigationStatus::Verified
        } else if mitigation_invoked {
            MitigationStatus::Incomplete
        } else {
            MitigationStatus::NotInvoked
        };

        // Always compute base_assessment from pure rules 1–7, then verify any frozen snapshot.
        let computed_base = if conflict {
            add_uncertainty(
                &mut uncertainties,
                UncertaintyCode::ConflictingEvidence,
                "decision",
                "R-Conflict",
            );
            BaseAssessment {
                verdict: FinalVerdict::NeedsHumanReview,
                proof_origin: ProofOrigin::None,
                rule_id: DecisionRuleId::RConflict,
                evidence_refs: BTreeSet::new(),
            }
        } else if has_valid_runtime_impact {
            let mut refs = runtime_impact_refs.clone();
            let origin = if !static_witness_refs.is_empty() {
                refs.extend(static_witness_refs.iter().cloned());
                ProofOrigin::Both
            } else {
                ProofOrigin::RuntimeObserved
            };
            BaseAssessment {
                verdict: FinalVerdict::DemonstratedImpact,
                proof_origin: origin,
                rule_id: DecisionRuleId::RImpact,
                evidence_refs: refs,
            }
        } else if mitigation_invoked && !mitigation_verified {
            // Rule 3: R-Mitigation primes over R-Reachable (V-D, M-B, M-C).
            add_uncertainty(
                &mut uncertainties,
                UncertaintyCode::MitigationIncomplete,
                "mitigation",
                "R-Mitigation",
            );
            BaseAssessment {
                verdict: FinalVerdict::NeedsHumanReview,
                proof_origin: ProofOrigin::None,
                rule_id: DecisionRuleId::RMitigation,
                evidence_refs: BTreeSet::new(),
            }
        } else if mitigation_verified {
            let mut refs = static_witness_refs.clone();
            if let Some(m) = &input.mitigation {
                if let Some(r) = &m.dominance_ref {
                    refs.insert(r.clone());
                }
                if let Some(r) = &m.all_paths_ref {
                    refs.insert(r.clone());
                }
                if let Some(obs) = m.control_run.as_ref().and_then(|c| c.observed_ref.as_ref()) {
                    refs.insert(obs.clone());
                }
            }
            BaseAssessment {
                verdict: FinalVerdict::DismissedMitigated,
                proof_origin: ProofOrigin::Both,
                rule_id: DecisionRuleId::RProtected,
                evidence_refs: refs,
            }
        } else if has_valid_absence {
            BaseAssessment {
                verdict: FinalVerdict::DismissedUnreachable,
                proof_origin: ProofOrigin::Static,
                rule_id: DecisionRuleId::RAbsence,
                evidence_refs: static_absence_refs,
            }
        } else if !static_witness_refs.is_empty() || !runtime_reachable_refs.is_empty() {
            let mut refs = BTreeSet::new();
            let origin = match (
                !static_witness_refs.is_empty(),
                !runtime_reachable_refs.is_empty(),
            ) {
                (true, true) => {
                    refs.extend(static_witness_refs);
                    refs.extend(runtime_reachable_refs);
                    ProofOrigin::Both
                }
                (true, false) => {
                    refs.extend(static_witness_refs);
                    ProofOrigin::Static
                }
                (false, true) => {
                    refs.extend(runtime_reachable_refs);
                    ProofOrigin::RuntimeObserved
                }
                (false, false) => ProofOrigin::None,
            };
            BaseAssessment {
                verdict: FinalVerdict::ConfirmedReachable,
                proof_origin: origin,
                rule_id: DecisionRuleId::RReachable,
                evidence_refs: refs,
            }
        } else {
            if input.target_resolution != crate::types::TargetResolution::Resolved {
                add_uncertainty(
                    &mut uncertainties,
                    UncertaintyCode::TargetUnresolved,
                    "admission",
                    "target_resolution",
                );
            }
            if coverage_status != CoverageStatus::CompleteWithinScope {
                add_uncertainty(
                    &mut uncertainties,
                    UncertaintyCode::CoverageGap,
                    "coverage",
                    "coverage_report",
                );
            }
            BaseAssessment {
                verdict: FinalVerdict::NeedsHumanReview,
                proof_origin: ProofOrigin::None,
                rule_id: DecisionRuleId::RDefault,
                evidence_refs: BTreeSet::new(),
            }
        };

        let base_assessment = if let Some(frozen) = &input.frozen_base_assessment {
            if frozen.verdict == FinalVerdict::ValidatedFix
                || frozen.rule_id == DecisionRuleId::RFix
            {
                return Err(PolicyError::InvalidSchema(
                    "frozen_base_assessment cannot be ValidatedFix or R-Fix".into(),
                ));
            }
            if frozen != &computed_base {
                return Err(PolicyError::InvalidSchema(
                    "frozen_base_assessment does not match recomputed base assessment".into(),
                ));
            }
            frozen.clone()
        } else {
            computed_base
        };

        // Ensure coverage gaps stay explicitly surfaced even when a positive witness survives (C-B).
        if coverage_status != CoverageStatus::CompleteWithinScope
            && base_assessment.verdict != FinalVerdict::NeedsHumanReview
        {
            add_uncertainty(
                &mut uncertainties,
                UncertaintyCode::CoverageGap,
                "coverage",
                "coverage_report",
            );
        }

        // Post-base rule: R-Fix (§7.3, §8.1, E-E, E-F, X-06).
        let (verdict, subject, decision_rule_id, proof_origin, final_patch_status) =
            if base_assessment.verdict == FinalVerdict::DemonstratedImpact
                && !cancelled
                && input.patch_status == PatchStatus::Validated
                && input
                    .fix_comparison
                    .as_ref()
                    .is_some_and(|c| is_valid_fix_comparison(c, &input.base_tree_digest))
            {
                (
                    FinalVerdict::ValidatedFix,
                    VerdictSubject::Patched,
                    DecisionRuleId::RFix,
                    ProofOrigin::RuntimeObserved,
                    PatchStatus::Validated,
                )
            } else {
                let effective_patch_status = match input.patch_status {
                    PatchStatus::Validated => PatchStatus::AttemptedUnvalidated,
                    other => other,
                };
                if effective_patch_status == PatchStatus::AttemptedUnvalidated {
                    add_uncertainty(
                        &mut uncertainties,
                        UncertaintyCode::FixUnvalidated,
                        "patch",
                        "fix_comparison",
                    );
                }
                (
                    base_assessment.verdict,
                    VerdictSubject::Base,
                    base_assessment.rule_id,
                    base_assessment.proof_origin,
                    effective_patch_status,
                )
            };

        for rem in &validated_remediation {
            if let RemediationAdvice::Tier2VerifiedPatch { diff_digest, .. } = rem
                && (verdict != FinalVerdict::ValidatedFix
                    || final_patch_status != PatchStatus::Validated
                    || input.fix_comparison.as_ref().map(|c| &c.diff_digest) != Some(diff_digest))
            {
                return Err(PolicyError::InvalidSchema(
                    "Tier2VerifiedPatch requires ValidatedFix verdict and matching fix_comparison.diff_digest"
                        .into(),
                ));
            }
        }

        let advisory = verdict.is_advisory();

        // §8.2 exact review_required rule (intentional --static-only without incident does not force review, V-A).
        let review_required = verdict == FinalVerdict::NeedsHumanReview
            || cancelled
            || final_patch_status == PatchStatus::AttemptedUnvalidated
            || failure_affected_open_obligation
            || has_blocking_incident;

        // Sort/deduplicate deterministically (V-I).
        facts.sort();
        facts.dedup();
        let caveats_vec: Vec<Caveat> = caveats.drain_to_vec();
        let uncertainties_vec: Vec<UncertaintyReason> = uncertainties.drain_to_vec();

        Ok(DecisionOutput {
            coverage_status,
            verdict,
            subject,
            decision_rule_id,
            proof_origin,
            advisory,
            review_required,
            base_assessment,
            mitigation_status: resolved_mitigation_status,
            patch_status: final_patch_status,
            facts,
            caveats: caveats_vec,
            uncertainty_reasons: uncertainties_vec,
            remediation: validated_remediation,
        })
    }
}

trait DrainToVec<T> {
    fn drain_to_vec(self) -> Vec<T>;
}

impl<T> DrainToVec<T> for BTreeSet<T> {
    fn drain_to_vec(self) -> Vec<T> {
        self.into_iter().collect()
    }
}

fn validate_and_sort_facts(input: &DecisionInput) -> Result<Vec<Fact>, PolicyError> {
    for f in &input.facts {
        if f.attempt_id != input.attempt_id {
            return Err(PolicyError::FactIdentityMismatch("attempt_id"));
        }
        if f.candidate_id != input.candidate_id {
            return Err(PolicyError::FactIdentityMismatch("candidate_id"));
        }
        if f.repo_revision != input.repo_revision {
            return Err(PolicyError::FactIdentityMismatch("repo_revision"));
        }
        if f.base_tree_digest != input.base_tree_digest {
            return Err(PolicyError::FactIdentityMismatch("base_tree_digest"));
        }
        if f.scope_digest != input.scope_digest {
            return Err(PolicyError::FactIdentityMismatch("scope_digest"));
        }
    }
    let mut facts = input.facts.clone();
    facts.sort();
    facts.dedup();
    Ok(facts)
}

fn collect_refs(admissible: &[&Fact], claim: FactClaim) -> BTreeSet<ArtifactId> {
    let mut out = BTreeSet::new();
    for f in admissible {
        if f.claim == claim {
            out.extend(f.evidence_refs.iter().cloned());
        }
    }
    out
}

/// Returns `true` when `origin` is admissible to substantiate `claim` (§8.1).
pub const fn is_claim_origin_compatible(claim: FactClaim, origin: ProofOrigin) -> bool {
    match claim {
        FactClaim::StaticReachableWitness | FactClaim::StaticAbsenceProof => {
            matches!(origin, ProofOrigin::Static)
        }
        FactClaim::RuntimeReachable
        | FactClaim::RuntimeImpact
        | FactClaim::MitigationControlVerified => matches!(origin, ProofOrigin::RuntimeObserved),
        FactClaim::AttributionDisputed => true,
    }
}

fn is_mitigation_verified(m: &MitigationEvidence, base_tree_digest: &Sha256Digest) -> bool {
    if !m.invoked_and_anchored || m.status != MitigationStatus::Verified {
        return false;
    }
    if m.validated_path_count == 0 || m.dominance_ref.is_none() || m.all_paths_ref.is_none() {
        return false;
    }
    let Some(run) = &m.control_run else {
        return false;
    };
    run.subject == VerdictSubject::Base
        && &run.tree_digest == base_tree_digest
        && run.patch_digest.is_none()
        && run.reproducibility == Reproducibility::Reproducible
        && run.completion == CompletionStatus::Completed
        && run.availability_control_passed
        && run.assertion_result == AssertionResult::Pass
        && run.observed_ref.is_some()
}

fn is_valid_fix_comparison(comp: &FixComparisonInput, base_tree_digest: &Sha256Digest) -> bool {
    // A patch comparison must evaluate a tree that differs from the unmodified base.
    if &comp.applied_tree_digest == base_tree_digest {
        return false;
    }
    // §7.3 exact 2x2 table.
    if comp.before_security.status != TestStatus::Fail
        || comp.after_security.status != TestStatus::Pass
        || comp.before_regression.status != TestStatus::Pass
        || comp.after_regression.status != TestStatus::Pass
    {
        return false;
    }
    if comp.before_regression.test_count == 0
        || comp.before_regression.test_count != comp.after_regression.test_count
    {
        return false;
    }
    if comp.before_security.test_digest != comp.after_security.test_digest
        || comp.before_security.oracle_digest != comp.after_security.oracle_digest
        || comp.before_regression.test_digest != comp.after_regression.test_digest
        || comp.before_regression.oracle_digest != comp.after_regression.oracle_digest
    {
        return false;
    }
    if comp.before_security.test_digest.is_none()
        || comp.before_security.oracle_digest.is_none()
        || comp.before_regression.test_digest.is_none()
        || comp.before_regression.oracle_digest.is_none()
    {
        return false;
    }

    let sec_before_ok = verify_comparison_runs(
        &comp.before_security,
        comp,
        VerdictSubject::Base,
        base_tree_digest,
        None,
        AssertionResult::Fail,
    );
    let sec_after_ok = verify_comparison_runs(
        &comp.after_security,
        comp,
        VerdictSubject::Patched,
        &comp.applied_tree_digest,
        Some(&comp.diff_digest),
        AssertionResult::Pass,
    );
    let reg_before_ok = verify_comparison_runs(
        &comp.before_regression,
        comp,
        VerdictSubject::Base,
        base_tree_digest,
        None,
        AssertionResult::Pass,
    );
    let reg_after_ok = verify_comparison_runs(
        &comp.after_regression,
        comp,
        VerdictSubject::Patched,
        &comp.applied_tree_digest,
        Some(&comp.diff_digest),
        AssertionResult::Pass,
    );

    if !(sec_before_ok && sec_after_ok && reg_before_ok && reg_after_ok) {
        return false;
    }

    // All four runs must share the exact same environment, runner, and stimulus per pair (X-06).
    let Some(sb) = comp.before_security.runs.first() else {
        return false;
    };
    let Some(sa) = comp.after_security.runs.first() else {
        return false;
    };
    let Some(rb) = comp.before_regression.runs.first() else {
        return false;
    };
    let Some(ra) = comp.after_regression.runs.first() else {
        return false;
    };

    sb.environment_digest == sa.environment_digest
        && rb.environment_digest == ra.environment_digest
        && sb.environment_digest == rb.environment_digest
        && comp
            .before_security
            .runs
            .iter()
            .chain(&comp.after_security.runs)
            .chain(&comp.before_regression.runs)
            .chain(&comp.after_regression.runs)
            .all(|r| r.environment_digest == sb.environment_digest)
        && comp
            .before_security
            .runs
            .iter()
            .chain(&comp.after_security.runs)
            .all(|r| r.stimulus_digest == sb.stimulus_digest)
        && comp
            .before_regression
            .runs
            .iter()
            .chain(&comp.after_regression.runs)
            .all(|r| r.stimulus_digest == rb.stimulus_digest)
        && sb.test_digest == sa.test_digest
        && sb.oracle_digest == sa.oracle_digest
        && rb.test_digest == ra.test_digest
        && rb.oracle_digest == ra.oracle_digest
}

fn verify_comparison_runs(
    record: &TestRecord,
    comp: &FixComparisonInput,
    subject: VerdictSubject,
    tree_digest: &Sha256Digest,
    patch_digest: Option<&Sha256Digest>,
    expected_assertion: AssertionResult,
) -> bool {
    if record.runs.is_empty() {
        return false;
    }
    record.runs.iter().all(|run| {
        run.comparison_id.as_ref() == Some(&comp.comparison_id)
            && run.subject == subject
            && &run.tree_digest == tree_digest
            && run.patch_digest.as_ref() == patch_digest
            && run.reproducibility == Reproducibility::Reproducible
            && run.completion == CompletionStatus::Completed
            && run.availability_control_passed
            && run.assertion_result == expected_assertion
            && run.observed_ref.is_some()
            && Some(&run.test_digest) == record.test_digest.as_ref()
            && Some(&run.oracle_digest) == record.oracle_digest.as_ref()
    })
}

fn validate_and_sort_remediation(
    policy: &PolicySpec,
    items: &[RemediationAdvice],
) -> Result<Vec<RemediationAdvice>, PolicyError> {
    let mut seen_tiers = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let tier = item.tier();
        if tier == crate::types::RemediationTier::Tier3UnverifiedGuidance {
            if policy.is_watch_mode {
                return Err(PolicyError::Tier3ForbiddenInWatch);
            }
            if !policy.allow_unverified_guidance_tier3 {
                continue;
            }
        }
        if !seen_tiers.insert(tier) {
            return Err(PolicyError::DuplicateRemediationTier);
        }
        out.push(item.clone());
    }
    out.sort_by_key(RemediationAdvice::tier);
    Ok(out)
}

fn add_uncertainty(
    set: &mut BTreeSet<UncertaintyReason>,
    code: UncertaintyCode,
    subject: &str,
    evidence_id: &str,
) {
    if let Ok(subject_val) = NonEmptyString::parse(subject) {
        set.insert(UncertaintyReason {
            code,
            subject: subject_val,
            evidence_id: evidence_id.to_owned(),
            affected_claims: BTreeSet::new(),
        });
    }
}

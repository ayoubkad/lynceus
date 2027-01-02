//! Independent offline `verify-bundle` auditor (`docs/Architecture.md` v3.1 §9.3).
//!
//! Performs zero network, repo, Docker, model, or private-key operations, and never emits
//! a new security verdict on audit failure.

use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::{
    decode_coverage_report, decode_evidence_bundle, decode_seal, decode_transitions_prefix,
    encode_evidence_bundle, sha256_digest,
};
use crate::coverage::{CoverageReport, recompute_coverage_status};
use crate::decision::{
    DecisionEngine, DecisionInput, DecisionOutput, FixComparisonInput, MitigationEvidence,
    ObligationState, PolicySpec, PureDecisionEngine, is_claim_origin_compatible,
};
use crate::error::PolicyError;
use crate::fsm::{
    AttemptContext, AttemptEvent, BaseAssessmentSnapshot, PipelineState, SandboxPurpose,
    TransitionEffect, TransitionEnvelope, TransitionGuards, apply_transition,
};
use crate::ports::ArtifactStore;
use crate::sealing::{
    SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM, SEAL_SIGNATURE_ALGORITHM,
    verify_seal_with_public_key,
};
use crate::types::{
    ArtifactId, ArtifactKind, AttemptId, CandidateId, ComparisonId, EVIDENCE_BUNDLE_SCHEMA_V3_1,
    EvidenceBundle, FactStatus, FinalVerdict, GitCommitSha, MitigationStatus, NonEmptyString,
    PatchStatus, PolicyVersion, RemediationAdvice, RunRecord, Sha256Digest,
};

/// Independently trusted verifier configuration held outside the evidence bundle (§9.1, §9.3).
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    /// Allowed operator Ed25519 public keys (`key_id -> 32-byte verifying key`).
    pub allowed_keys: BTreeMap<NonEmptyString, [u8; 32]>,
    /// Revoked key IDs (always rejected unless independent proof exists; §9.2, X-11).
    pub revoked_key_ids: BTreeSet<NonEmptyString>,
    /// Authorized local policy implementations keyed by `(version, digest)`.
    pub trusted_policies: BTreeMap<(PolicyVersion, Sha256Digest), PolicySpec>,
    /// Maximum allowed bundle manifest byte size.
    pub max_manifest_bytes: usize,
    /// Maximum allowed detached seal byte size.
    pub max_seal_bytes: usize,
    /// Maximum allowed individual artifact byte size.
    pub max_artifact_bytes: usize,
    /// Whether revocation state is known to be fresh (§9.2).
    pub revocation_state_fresh: bool,
}

/// Caller-supplied identity expectations checked during offline audit (§9.3 step 1).
#[derive(Debug, Clone)]
pub struct VerificationExpectations {
    /// Expected attempt identifier.
    pub expected_attempt_id: AttemptId,
    /// Optional expected candidate identifier.
    pub expected_candidate_id: Option<CandidateId>,
    /// Optional expected pinned commit revision.
    pub expected_repo_revision: Option<GitCommitSha>,
    /// Optional expected canonical bundle digest.
    pub expected_bundle_digest: Option<Sha256Digest>,
}

/// Typed rejection reasons returned by [`verify_bundle_offline`] (§9.3 step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidEvidenceReason {
    /// Manifest, seal, or artifact exceeded configured read size limit.
    SizeLimitExceeded(&'static str),
    /// Non-canonical JSON, duplicate key, float, invalid Unicode, or out-of-range int.
    CanonicalJsonInvalid(String),
    /// Unknown/missing schema field or unsupported schema version.
    SchemaInvalid(String),
    /// Unexpected seal domain or algorithm.
    DomainOrAlgorithmMismatch(&'static str),
    /// Bundle identity did not match caller expectations (E-C).
    IdentityMismatch(&'static str),
    /// Manifest bytes differed from canonical RFC 8785 serialization.
    NonCanonicalManifest,
    /// Key is not present in the caller's trusted key store (E-C).
    UnknownKey(NonEmptyString),
    /// Key is revoked — rejected even if local `sealed_at` predates revocation (X-11).
    RevokedKey(NonEmptyString),
    /// Local revocation state is stale (§9.2).
    RevocationStateStale,
    /// Detached Ed25519 signature or digest binding failed (E-B).
    InvalidSignature(String),
    /// Policy version/digest is not authorized locally (§8.1, §9.3 step 4).
    UnknownPolicy,
    /// Referenced artifact was missing from the store (E-C).
    ArtifactMissing(ArtifactId),
    /// Stored artifact failed length or SHA-256 verification (E-B).
    ArtifactIntegrityMismatch(ArtifactId),
    /// Duplicate logical artifact ID inside `artifacts[]`.
    DuplicateArtifactId(ArtifactId),
    /// Manifest or seal appeared inside its own `artifacts[]` inventory (§9.1).
    SelfReferencingInventory,
    /// Transition prefix artifact was missing, unordered, mismatched, or exceeded `frozen_seq`.
    TransitionPrefixInvalid(&'static str),
    /// Pending/incomplete state illegally recorded as finalized.
    PendingStateInSealedBundle(&'static str),
    /// Recomputed coverage status differed from manifest.
    CoverageMismatch,
    /// Recomputed decision matrix differed from manifest (E-B).
    DecisionMismatch(&'static str),
    /// Remediation advice failed strict validation or watch-mode prohibition.
    RemediationMismatch(String),
}

/// Result of offline `verify-bundle` verification (§9.3 step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationResult {
    /// Bundle integrity, signature, provenance inventory, and decision replay all passed (E-A).
    ValidEvidence(DecisionOutput),
    /// Audit failed with typed reason; no new security verdict is produced.
    InvalidEvidence(InvalidEvidenceReason),
}

/// Independently verifies a sealed bundle, its detached seal, every referenced CAS object,
/// its transition prefix up to `frozen_seq`, and full deterministic decision replay (§9.3).
pub fn verify_bundle_offline(
    manifest_bytes: &[u8],
    seal_bytes: &[u8],
    artifacts: &dyn ArtifactStore,
    trust_policy: &TrustPolicy,
    expectations: &VerificationExpectations,
) -> VerificationResult {
    match verify_inner(
        manifest_bytes,
        seal_bytes,
        artifacts,
        trust_policy,
        expectations,
    ) {
        Ok(decision) => VerificationResult::ValidEvidence(decision),
        Err(reason) => VerificationResult::InvalidEvidence(reason),
    }
}

fn verify_inner(
    manifest_bytes: &[u8],
    seal_bytes: &[u8],
    artifacts: &dyn ArtifactStore,
    trust_policy: &TrustPolicy,
    expectations: &VerificationExpectations,
) -> Result<DecisionOutput, InvalidEvidenceReason> {
    // 1. Limits, schema, domain, algorithms, and caller identity expectations.
    if manifest_bytes.len() > trust_policy.max_manifest_bytes {
        return Err(InvalidEvidenceReason::SizeLimitExceeded("manifest"));
    }
    if seal_bytes.len() > trust_policy.max_seal_bytes {
        return Err(InvalidEvidenceReason::SizeLimitExceeded("seal"));
    }
    let seal = decode_seal(seal_bytes, trust_policy.max_seal_bytes)
        .map_err(|e| InvalidEvidenceReason::CanonicalJsonInvalid(e.to_string()))?;

    if seal.domain != SEAL_DOMAIN
        || seal.canonicalization_version != SEAL_CANONICALIZATION
        || seal.hash_algorithm != SEAL_HASH_ALGORITHM
        || seal.signature_algorithm != SEAL_SIGNATURE_ALGORITHM
    {
        return Err(InvalidEvidenceReason::DomainOrAlgorithmMismatch(
            "unexpected seal domain or algorithm",
        ));
    }

    let bundle = decode_evidence_bundle(manifest_bytes, trust_policy.max_manifest_bytes)
        .map_err(|e| InvalidEvidenceReason::SchemaInvalid(e.to_string()))?;
    if bundle.schema_version.as_str() != EVIDENCE_BUNDLE_SCHEMA_V3_1 {
        return Err(InvalidEvidenceReason::SchemaInvalid(
            "unsupported schema_version".into(),
        ));
    }

    if bundle.attempt_id != expectations.expected_attempt_id {
        return Err(InvalidEvidenceReason::IdentityMismatch("attempt_id"));
    }
    if let Some(cand) = &expectations.expected_candidate_id
        && &bundle.candidate_id != cand
    {
        return Err(InvalidEvidenceReason::IdentityMismatch("candidate_id"));
    }
    if let Some(rev) = &expectations.expected_repo_revision
        && &bundle.repo_revision != rev
    {
        return Err(InvalidEvidenceReason::IdentityMismatch("repo_revision"));
    }

    // 2. Canonical bytes, digest, revocation state, trusted key, and Ed25519 signature.
    let canonical_manifest = encode_evidence_bundle(&bundle)
        .map_err(|e| InvalidEvidenceReason::SchemaInvalid(e.to_string()))?;
    if canonical_manifest != manifest_bytes {
        return Err(InvalidEvidenceReason::NonCanonicalManifest);
    }

    let computed_digest = sha256_digest(manifest_bytes);
    if let Some(expected_digest) = &expectations.expected_bundle_digest
        && &computed_digest != expected_digest
    {
        return Err(InvalidEvidenceReason::IdentityMismatch("bundle_digest"));
    }
    if seal.bundle_digest != computed_digest {
        return Err(InvalidEvidenceReason::InvalidSignature(
            "seal bundle_digest does not match manifest SHA-256".into(),
        ));
    }

    if !trust_policy.revocation_state_fresh {
        return Err(InvalidEvidenceReason::RevocationStateStale);
    }
    // X-11: revoked keys are ALWAYS rejected regardless of local `sealed_at` timestamp.
    if trust_policy.revoked_key_ids.contains(&seal.key_id) {
        return Err(InvalidEvidenceReason::RevokedKey(seal.key_id));
    }
    let pubkey = trust_policy
        .allowed_keys
        .get(&seal.key_id)
        .ok_or_else(|| InvalidEvidenceReason::UnknownKey(seal.key_id.clone()))?;

    verify_seal_with_public_key(pubkey, &seal.key_id, &computed_digest, &seal)
        .map_err(|e| InvalidEvidenceReason::InvalidSignature(e.to_string()))?;

    // 3. Artifact inventory uniqueness, self-exclusion, byte length, digest, and transition prefix.
    let mut art_map: BTreeMap<ArtifactId, &crate::types::ArtifactRecord> = BTreeMap::new();
    let mut art_bytes: BTreeMap<ArtifactId, Vec<u8>> = BTreeMap::new();
    for rec in &bundle.artifacts {
        if matches!(
            rec.kind,
            ArtifactKind::BundleManifest | ArtifactKind::SealEnvelope
        ) {
            return Err(InvalidEvidenceReason::SelfReferencingInventory);
        }
        if art_map.insert(rec.id.clone(), rec).is_some() {
            return Err(InvalidEvidenceReason::DuplicateArtifactId(rec.id.clone()));
        }
        if rec.length > trust_policy.max_artifact_bytes as u64 {
            return Err(InvalidEvidenceReason::SizeLimitExceeded("artifact"));
        }
        if !artifacts
            .exists(&rec.digest)
            .map_err(|_| InvalidEvidenceReason::ArtifactMissing(rec.id.clone()))?
        {
            return Err(InvalidEvidenceReason::ArtifactMissing(rec.id.clone()));
        }
        let data = artifacts
            .get_verified(&rec.digest)
            .map_err(|_| InvalidEvidenceReason::ArtifactIntegrityMismatch(rec.id.clone()))?;
        if data.len() as u64 != rec.length {
            return Err(InvalidEvidenceReason::ArtifactIntegrityMismatch(
                rec.id.clone(),
            ));
        }
        art_bytes.insert(rec.id.clone(), data);
    }

    // Required artifact references must exist in the verified inventory.
    let cov_bytes = art_bytes.get(&bundle.coverage_report_ref).ok_or_else(|| {
        InvalidEvidenceReason::ArtifactMissing(bundle.coverage_report_ref.clone())
    })?;
    if !art_map.contains_key(&bundle.budgets_ref) {
        return Err(InvalidEvidenceReason::ArtifactMissing(
            bundle.budgets_ref.clone(),
        ));
    }
    let tr_bytes = art_bytes
        .get(&bundle.transitions_ref)
        .ok_or_else(|| InvalidEvidenceReason::ArtifactMissing(bundle.transitions_ref.clone()))?;

    let coverage_report = decode_coverage_report(cov_bytes, trust_policy.max_artifact_bytes)
        .map_err(|e| InvalidEvidenceReason::SchemaInvalid(e.to_string()))?;

    // Check optional and nested references resolve inside the verified inventory.
    verify_all_artifact_refs(&bundle, &coverage_report, &art_map)?;

    // 4. Load locally authorized exact policy and replay transitions, coverage, and decision matrix.
    let policy_spec = trust_policy
        .trusted_policies
        .get(&(bundle.policy_version.clone(), bundle.policy_digest.clone()))
        .ok_or(InvalidEvidenceReason::UnknownPolicy)?
        .clone();

    let prefix_summary = verify_transition_prefix(
        &bundle,
        tr_bytes,
        trust_policy.max_artifact_bytes,
        policy_spec.max_seal_retries,
    )?;

    for f in &bundle.facts {
        if f.status == FactStatus::Admissible
            && (f.evidence_refs.is_empty() || !is_claim_origin_compatible(f.claim, f.origin))
        {
            return Err(InvalidEvidenceReason::DecisionMismatch(
                "inadmissible fact claim/origin or empty evidence_refs",
            ));
        }
    }

    let recomputed_cov = recompute_coverage_status(&coverage_report);
    if recomputed_cov != bundle.coverage_status {
        return Err(InvalidEvidenceReason::CoverageMismatch);
    }

    let runs_by_id: BTreeMap<NonEmptyString, RunRecord> = bundle
        .runs
        .iter()
        .map(|r| (r.run_id.clone(), r.clone()))
        .collect();

    let mitigation = Some(MitigationEvidence {
        invoked_and_anchored: bundle.mitigation.invoked_and_anchored,
        validated_path_count: usize::try_from(bundle.mitigation.validated_path_count).map_err(
            |_| InvalidEvidenceReason::SchemaInvalid("validated_path_count overflow".into()),
        )?,
        dominance_ref: bundle.mitigation.dominance_ref.clone(),
        all_paths_ref: bundle.mitigation.all_paths_ref.clone(),
        control_run: bundle
            .mitigation
            .control_run_ref
            .as_ref()
            .and_then(|rid| runs_by_id.get(rid).cloned()),
        status: bundle.mitigation.status,
    });

    if bundle.mitigation.control_run_ref.is_some()
        && mitigation
            .as_ref()
            .and_then(|m| m.control_run.as_ref())
            .is_none()
    {
        return Err(InvalidEvidenceReason::PendingStateInSealedBundle(
            "control_run_ref not found in runs[]",
        ));
    }

    let fix_comparison = build_fix_comparison(&bundle)?;
    let obligations: Vec<ObligationState> = bundle
        .obligations
        .iter()
        .map(|o| ObligationState {
            name: o.name.clone(),
            open: o.open,
            required_for_dismissal: o.required_for_dismissal,
            affected_by_failure: o.affected_by_failure,
        })
        .collect();

    let decision_input = DecisionInput {
        attempt_id: bundle.attempt_id.clone(),
        candidate_id: bundle.candidate_id.clone(),
        repo_revision: bundle.repo_revision.clone(),
        base_tree_digest: bundle.base_tree_digest.clone(),
        scope_digest: bundle.scope_digest.clone(),
        target_resolution: bundle.target_resolution,
        target_symbol_id: bundle.target_symbol_id.clone(),
        policy: policy_spec,
        coverage: coverage_report,
        facts: bundle.facts.clone(),
        obligations,
        incidents: bundle.incidents.clone(),
        static_only: bundle.static_only,
        mitigation,
        // Replay base assessment strictly from facts/evidence — never trust the sealed one!
        frozen_base_assessment: None,
        patch_status: bundle.patch.status,
        fix_comparison,
        remediation: bundle.remediation.clone(),
        caveats: bundle.caveats.clone(),
        uncertainty_reasons: bundle.uncertainty_reasons.clone(),
    };

    let reproduced = PureDecisionEngine
        .evaluate(&decision_input)
        .map_err(|e| match e {
            PolicyError::Tier3ForbiddenInWatch
            | PolicyError::DuplicateRemediationTier
            | PolicyError::InvalidRemediationField { .. } => {
                InvalidEvidenceReason::RemediationMismatch(e.to_string())
            }
            PolicyError::FactIdentityMismatch(field) => {
                InvalidEvidenceReason::DecisionMismatch(field)
            }
            PolicyError::InvalidSchema(msg) => InvalidEvidenceReason::SchemaInvalid(msg),
            PolicyError::InvalidCanonicalJson(msg) => {
                InvalidEvidenceReason::CanonicalJsonInvalid(msg)
            }
            _ => InvalidEvidenceReason::DecisionMismatch("decision engine rejected bundle inputs"),
        })?;

    for frozen in &prefix_summary.frozen_bases {
        if frozen.rule_id != reproduced.base_assessment.rule_id
            || frozen.verdict != reproduced.base_assessment.verdict
            || frozen.proof_origin != reproduced.base_assessment.proof_origin
        {
            return Err(InvalidEvidenceReason::DecisionMismatch(
                "FixStarted.frozen_base disagrees with recomputed base_assessment",
            ));
        }
    }
    if bundle.verdict == FinalVerdict::ValidatedFix && prefix_summary.frozen_bases.is_empty() {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "ValidatedFix requires FixStarted transition in prefix",
        ));
    }

    compare_reproduced_with_bundle(&reproduced, &bundle)?;

    Ok(reproduced)
}

struct TransitionPrefixSummary {
    frozen_bases: Vec<BaseAssessmentSnapshot>,
}

fn verify_all_artifact_refs(
    bundle: &EvidenceBundle,
    coverage_report: &CoverageReport,
    art_map: &BTreeMap<ArtifactId, &crate::types::ArtifactRecord>,
) -> Result<(), InvalidEvidenceReason> {
    let ensure_present = |id: &ArtifactId| {
        if art_map.contains_key(id) {
            Ok(())
        } else {
            Err(InvalidEvidenceReason::ArtifactMissing(id.clone()))
        }
    };

    for rec in &bundle.artifacts {
        for parent in rec.provenance.parent_refs() {
            ensure_present(parent)?;
        }
    }

    for check in &coverage_report.checks {
        for r in &check.evidence_refs {
            ensure_present(r)?;
        }
    }
    for dep in &coverage_report.dependencies {
        if let Some(r) = &dep.evidence_ref {
            ensure_present(r)?;
        }
    }
    for issue in &coverage_report.issues {
        if let Some(r) = &issue.justification_ref {
            ensure_present(r)?;
        }
    }

    for opt_ref in [
        bundle.static_certificate_ref.as_ref(),
        bundle.mitigation.dominance_ref.as_ref(),
        bundle.mitigation.all_paths_ref.as_ref(),
        bundle.patch.application_ref.as_ref(),
        bundle.regression_scope_ref.as_ref(),
        bundle.routing_ref.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        ensure_present(opt_ref)?;
    }

    for fact in &bundle.facts {
        for r in &fact.evidence_refs {
            ensure_present(r)?;
        }
    }
    for r in &bundle.base_assessment.evidence_refs {
        ensure_present(r)?;
    }
    for run in bundle
        .runs
        .iter()
        .chain(&bundle.before_security.runs)
        .chain(&bundle.before_regression.runs)
        .chain(&bundle.after_security.runs)
        .chain(&bundle.after_regression.runs)
    {
        ensure_present(&run.expected_ref)?;
        if let Some(obs) = &run.observed_ref {
            let rec = art_map
                .get(obs)
                .ok_or_else(|| InvalidEvidenceReason::ArtifactMissing(obs.clone()))?;
            if rec.kind != ArtifactKind::RunRecord {
                return Err(InvalidEvidenceReason::DecisionMismatch(
                    "run observed_ref must reference ArtifactKind::RunRecord",
                ));
            }
        }
    }
    for rem in &bundle.remediation {
        match rem {
            RemediationAdvice::Tier1Upgrade(_) => {}
            RemediationAdvice::Tier2VerifiedPatch {
                patch_ref,
                diff_digest,
            } => {
                let rec = art_map
                    .get(patch_ref)
                    .ok_or_else(|| InvalidEvidenceReason::ArtifactMissing(patch_ref.clone()))?;
                if rec.kind != ArtifactKind::PatchDiff {
                    return Err(InvalidEvidenceReason::RemediationMismatch(
                        "Tier2VerifiedPatch patch_ref must reference ArtifactKind::PatchDiff"
                            .into(),
                    ));
                }
                if &rec.digest != diff_digest {
                    return Err(InvalidEvidenceReason::RemediationMismatch(
                        "Tier2VerifiedPatch diff_digest does not match referenced artifact digest"
                            .into(),
                    ));
                }
                if bundle.verdict != FinalVerdict::ValidatedFix
                    || bundle.patch.status != PatchStatus::Validated
                    || bundle.patch.diff_digest.as_ref() != Some(diff_digest)
                {
                    return Err(InvalidEvidenceReason::RemediationMismatch(
                        "Tier2VerifiedPatch requires ValidatedFix verdict and matching patch diff_digest"
                            .into(),
                    ));
                }
            }
            RemediationAdvice::Tier3UnverifiedGuidance { guidance_ref } => {
                ensure_present(guidance_ref)?;
            }
        }
    }
    for caveat in &bundle.caveats {
        ensure_present(&caveat.evidence_id)?;
    }
    Ok(())
}

fn verify_transition_prefix(
    bundle: &EvidenceBundle,
    bytes: &[u8],
    max_bytes: usize,
    max_seal_retries: u32,
) -> Result<TransitionPrefixSummary, InvalidEvidenceReason> {
    let transitions = decode_transitions_prefix(bytes, max_bytes).map_err(|_| {
        InvalidEvidenceReason::TransitionPrefixInvalid("malformed transition prefix")
    })?;
    if transitions.is_empty() {
        return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
            "empty transition prefix",
        ));
    }
    let mut ctx = AttemptContext::new_queued(bundle.attempt_id.clone(), max_seal_retries);
    let mut seen_events = BTreeSet::new();
    let mut frozen_bases = Vec::new();
    for t in &transitions {
        if t.attempt_id != bundle.attempt_id {
            return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "transition belongs to another attempt",
            ));
        }
        let expected_seq =
            ctx.seq
                .checked_add(1)
                .ok_or(InvalidEvidenceReason::TransitionPrefixInvalid(
                    "transition sequence overflow",
                ))?;
        if t.seq != expected_seq || t.seq > bundle.frozen_seq {
            return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "transition sequence not contiguous within frozen_seq",
            ));
        }
        if !seen_events.insert(t.event_id.clone()) {
            return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "duplicate event_id in transition prefix",
            ));
        }

        if bundle.static_only
            && matches!(
                &t.effect,
                TransitionEffect::FixStarted { .. }
                    | TransitionEffect::Moved {
                        to: PipelineState::Investigating
                            | PipelineState::MitigationPendingVerification
                            | PipelineState::LikelyReachable
                            | PipelineState::SandboxPending(_),
                    }
            )
        {
            return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "static_only bundle cannot contain model, sandbox, or fix transitions",
            ));
        }

        let (event, guards) =
            resolve_replay_event_and_guards(&ctx, &t.effect, bundle.mitigation.status)?;
        let env = TransitionEnvelope {
            attempt_id: t.attempt_id.clone(),
            event_id: t.event_id.clone(),
            expected_state: ctx.state,
            expected_seq: ctx.seq,
            payload_digest: t.payload_digest.clone(),
            event,
        };
        let outcome = apply_transition(&ctx, &env, &guards).map_err(|_| {
            InvalidEvidenceReason::TransitionPrefixInvalid("illegal FSM transition in prefix")
        })?;
        if outcome.replayed_duplicate || outcome.effect != t.effect || outcome.context.seq != t.seq
        {
            return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "replayed FSM effect does not match transition prefix",
            ));
        }
        if let TransitionEffect::FixStarted { frozen_base } = &outcome.effect {
            frozen_bases.push(frozen_base.clone());
        }
        ctx = outcome.context;
    }
    if ctx.seq != bundle.frozen_seq {
        return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
            "last transition seq does not equal frozen_seq",
        ));
    }
    if ctx.state != PipelineState::Sealing {
        return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
            "transition prefix must terminate in Sealing",
        ));
    }
    Ok(TransitionPrefixSummary { frozen_bases })
}

fn resolve_replay_event_and_guards(
    ctx: &AttemptContext,
    effect: &TransitionEffect,
    mitigation_status: MitigationStatus,
) -> Result<(AttemptEvent, TransitionGuards), InvalidEvidenceReason> {
    if ctx.state.is_terminal() {
        return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
            "transition after terminal state",
        ));
    }
    match effect {
        TransitionEffect::VerdictFinalized | TransitionEffect::PublicationAborted => {
            Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                "terminal transition forbidden in sealing prefix",
            ))
        }
        TransitionEffect::SchedulingClosed {
            to: PipelineState::Deciding,
        } => Ok((AttemptEvent::PriorityStop, TransitionGuards::default())),
        TransitionEffect::SchedulingClosed { .. } => Err(
            InvalidEvidenceReason::TransitionPrefixInvalid("invalid SchedulingClosed destination"),
        ),
        TransitionEffect::FixStarted { frozen_base } => Ok((
            AttemptEvent::DecideNext,
            TransitionGuards {
                fix_check_eligible: true,
                base_assessment: Some(frozen_base.clone()),
                ..TransitionGuards::default()
            },
        )),
        TransitionEffect::SealRetry { retry_count } => {
            if ctx.state != PipelineState::PublicationBlocked
                || *retry_count != ctx.seal_retry_count.saturating_add(1)
                || *retry_count > ctx.max_seal_retries
            {
                return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                    "invalid or excessive SealRetry in prefix",
                ));
            }
            Ok((
                AttemptEvent::RetrySealing,
                TransitionGuards {
                    frozen_content_reproducible: true,
                    ..TransitionGuards::default()
                },
            ))
        }
        TransitionEffect::Moved { to } => {
            if to.is_terminal() {
                return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                    "terminal state forbidden in sealing prefix",
                ));
            }
            let pair = match (ctx.state, *to) {
                (PipelineState::Queued, PipelineState::Analyzing) => {
                    (AttemptEvent::StartAnalysis, TransitionGuards::default())
                }
                (PipelineState::Analyzing, PipelineState::UnknownCoverageGap) => (
                    AttemptEvent::AnalysisCompleted,
                    TransitionGuards {
                        coverage_complete: false,
                        ..TransitionGuards::default()
                    },
                ),
                (PipelineState::Analyzing, PipelineState::Deciding) => (
                    AttemptEvent::AnalysisCompleted,
                    TransitionGuards {
                        coverage_complete: true,
                        ..TransitionGuards::default()
                    },
                ),
                (PipelineState::Analyzing, PipelineState::StaticReachable) => (
                    AttemptEvent::AnalysisCompleted,
                    TransitionGuards {
                        coverage_complete: true,
                        feasible_path_proven: true,
                        ..TransitionGuards::default()
                    },
                ),
                (PipelineState::Analyzing, PipelineState::Investigating) => (
                    AttemptEvent::AnalysisCompleted,
                    TransitionGuards {
                        coverage_complete: true,
                        target_resolved: true,
                        investigation_allowed: true,
                        ..TransitionGuards::default()
                    },
                ),
                (
                    PipelineState::StaticReachable | PipelineState::UnknownCoverageGap,
                    PipelineState::Investigating,
                ) => (
                    AttemptEvent::DecideNext,
                    TransitionGuards {
                        investigation_allowed: true,
                        target_resolved: true,
                        ..TransitionGuards::default()
                    },
                ),
                (
                    PipelineState::StaticReachable | PipelineState::UnknownCoverageGap,
                    PipelineState::Deciding,
                ) => (AttemptEvent::DecideNext, TransitionGuards::default()),
                (PipelineState::Investigating, PipelineState::MitigationPendingVerification) => {
                    (AttemptEvent::MitigationInvoked, TransitionGuards::default())
                }
                (PipelineState::Investigating, PipelineState::LikelyReachable) => (
                    AttemptEvent::HypothesisLikelyReachable,
                    TransitionGuards::default(),
                ),
                (PipelineState::Investigating, PipelineState::Deciding) => (
                    AttemptEvent::InvestigationFinished,
                    TransitionGuards::default(),
                ),
                (
                    PipelineState::MitigationPendingVerification,
                    PipelineState::SandboxPending(SandboxPurpose::Mitigation),
                ) => (
                    AttemptEvent::EvaluateMitigationPlan,
                    TransitionGuards {
                        mitigation_check_authorized: true,
                        ..TransitionGuards::default()
                    },
                ),
                (
                    PipelineState::MitigationPendingVerification,
                    PipelineState::SandboxPending(SandboxPurpose::Reachability),
                ) => (
                    AttemptEvent::EvaluateMitigationPlan,
                    TransitionGuards {
                        reachability_sandbox_authorized: true,
                        ..TransitionGuards::default()
                    },
                ),
                (PipelineState::MitigationPendingVerification, PipelineState::Deciding) => (
                    AttemptEvent::EvaluateMitigationPlan,
                    TransitionGuards::default(),
                ),
                (
                    PipelineState::LikelyReachable,
                    PipelineState::SandboxPending(SandboxPurpose::Reachability),
                ) => (
                    AttemptEvent::EvaluateReachabilityPlan,
                    TransitionGuards {
                        reachability_sandbox_authorized: true,
                        ..TransitionGuards::default()
                    },
                ),
                (PipelineState::LikelyReachable, PipelineState::Deciding) => (
                    AttemptEvent::EvaluateReachabilityPlan,
                    TransitionGuards::default(),
                ),
                (
                    PipelineState::SandboxPending(SandboxPurpose::Mitigation),
                    PipelineState::Deciding,
                ) => (
                    AttemptEvent::MitigationCheckFinished(mitigation_status),
                    TransitionGuards::default(),
                ),
                (
                    PipelineState::SandboxPending(SandboxPurpose::Reachability),
                    PipelineState::Deciding,
                ) => (
                    AttemptEvent::ReachabilityCheckFinished,
                    TransitionGuards::default(),
                ),
                (PipelineState::SandboxPending(SandboxPurpose::Fix), PipelineState::Deciding) => {
                    (AttemptEvent::FixCheckFinished, TransitionGuards::default())
                }
                (PipelineState::Deciding, PipelineState::Sealing) => {
                    (AttemptEvent::DecideNext, TransitionGuards::default())
                }
                (PipelineState::Sealing, PipelineState::PublicationBlocked) => (
                    AttemptEvent::CompleteSealing,
                    TransitionGuards {
                        seal_commit_succeeded: false,
                        ..TransitionGuards::default()
                    },
                ),
                _ => {
                    return Err(InvalidEvidenceReason::TransitionPrefixInvalid(
                        "illegal FSM transition in prefix",
                    ));
                }
            };
            Ok(pair)
        }
    }
}

fn build_fix_comparison(
    bundle: &EvidenceBundle,
) -> Result<Option<FixComparisonInput>, InvalidEvidenceReason> {
    if bundle.patch.status != PatchStatus::Validated {
        return Ok(None);
    }
    let comparison_id: ComparisonId =
        bundle
            .comparison_id
            .clone()
            .ok_or(InvalidEvidenceReason::DecisionMismatch(
                "ValidatedFix missing comparison_id",
            ))?;
    let diff_digest =
        bundle
            .patch
            .diff_digest
            .clone()
            .ok_or(InvalidEvidenceReason::DecisionMismatch(
                "ValidatedFix missing diff_digest",
            ))?;
    let applied_tree_digest =
        bundle
            .patch
            .applied_tree_digest
            .clone()
            .ok_or(InvalidEvidenceReason::DecisionMismatch(
                "ValidatedFix missing applied_tree_digest",
            ))?;
    Ok(Some(FixComparisonInput {
        comparison_id,
        diff_digest,
        applied_tree_digest,
        before_security: bundle.before_security.clone(),
        before_regression: bundle.before_regression.clone(),
        after_security: bundle.after_security.clone(),
        after_regression: bundle.after_regression.clone(),
    }))
}

fn compare_reproduced_with_bundle(
    reproduced: &DecisionOutput,
    bundle: &EvidenceBundle,
) -> Result<(), InvalidEvidenceReason> {
    if reproduced.verdict != bundle.verdict {
        return Err(InvalidEvidenceReason::DecisionMismatch("verdict"));
    }
    if reproduced.subject != bundle.subject {
        return Err(InvalidEvidenceReason::DecisionMismatch("subject"));
    }
    if reproduced.decision_rule_id != bundle.decision_rule_id {
        return Err(InvalidEvidenceReason::DecisionMismatch("decision_rule_id"));
    }
    if reproduced.proof_origin != bundle.proof_origin {
        return Err(InvalidEvidenceReason::DecisionMismatch("proof_origin"));
    }
    if reproduced.advisory != bundle.advisory {
        return Err(InvalidEvidenceReason::DecisionMismatch("advisory"));
    }
    if reproduced.review_required != bundle.review_required {
        return Err(InvalidEvidenceReason::DecisionMismatch("review_required"));
    }
    if reproduced.base_assessment != bundle.base_assessment {
        return Err(InvalidEvidenceReason::DecisionMismatch("base_assessment"));
    }
    if reproduced.mitigation_status != bundle.mitigation.status {
        return Err(InvalidEvidenceReason::DecisionMismatch("mitigation.status"));
    }
    if reproduced.patch_status != bundle.patch.status {
        return Err(InvalidEvidenceReason::DecisionMismatch("patch.status"));
    }
    if bundle.verdict == FinalVerdict::ValidatedFix
        && bundle.base_assessment.verdict != FinalVerdict::DemonstratedImpact
    {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "ValidatedFix without DemonstratedImpact base",
        ));
    }
    if (bundle.mitigation.status == MitigationStatus::NotInvoked
        && bundle.mitigation.invoked_and_anchored)
        || (bundle.mitigation.status != MitigationStatus::NotInvoked
            && !bundle.mitigation.invoked_and_anchored)
    {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "mitigation status inconsistency",
        ));
    }
    if bundle.mitigation.status == MitigationStatus::NotInvoked
        && bundle.mitigation.validated_path_count != 0
    {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "NotInvoked mitigation must have validated_path_count == 0",
        ));
    }
    if (bundle.mitigation.status == MitigationStatus::Verified
        || (bundle.mitigation.invoked_and_anchored && bundle.mitigation.validated_path_count > 0))
        && bundle.mitigation.validated_path_count as usize != bundle.validated_path_ids.len()
    {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "mitigation.validated_path_count does not match validated_path_ids length",
        ));
    }
    if reproduced.remediation != bundle.remediation {
        return Err(InvalidEvidenceReason::RemediationMismatch(
            "remediation does not match validated canonical order/policy".into(),
        ));
    }
    if reproduced.uncertainty_reasons != bundle.uncertainty_reasons {
        return Err(InvalidEvidenceReason::DecisionMismatch(
            "uncertainty_reasons",
        ));
    }
    Ok(())
}

//! Wave 1 audit regression suite for `crates/core-policy` (`docs/Architecture.md` v3.1).
//!
//! Covers: `F-02`, `F-03a`, `F-03b`, `F-03c`, `F-03d`, `F-05`, `F-06`,
//! `F-12`, `F-13`, `F-14a`, `F-14b`, `F-16`, `F-18c`, `F-18i`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use core_policy::{
    ArtifactId, ArtifactKind, ArtifactStore, AssertionResult, AttemptContext, AttemptEvent,
    AttemptId, BaseAssessment, BundleMitigation, BundlePatch, CandidateId, Caveat, CheckResult,
    ComparisonId, CompletionStatus, CoverageCheck, CoverageReport, DecisionEngine, DecisionInput,
    DecisionRuleId, DependencyRecord, DependencyTreatment, EVIDENCE_BUNDLE_SCHEMA_V3_1,
    Ed25519SealProvider, EventId, EvidenceBundle, Fact, FactClaim, FactStatus, FinalVerdict,
    FixComparisonInput, FsArtifactStore, GitCommitSha, InvalidEvidenceReason, LedgerStore,
    MitigationEvidence, MitigationStatus, NonEmptyString, ObligationKind, OpaqueSymbolId,
    PatchStatus, PipelineState, PolicyError, PolicySpec, PolicyVersion, ProofOrigin, Provenance,
    PureDecisionEngine, RecoveryAction, Relevance, RemediationAdvice, RepoId, Reproducibility,
    RunRecord, SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM, SEAL_SIGNATURE_ALGORITHM,
    SealEnvelope, SealProvider, SealedVerdictRecord, SecretRedactor, Sha256Digest, SourceType,
    SqliteLedgerStore, StoredTransition, TargetResolution, TestRecord, TestStatus,
    TransitionEffect, TransitionEnvelope, TransitionGuards, TrustLevel, TrustPolicy,
    VerdictSubject, VerificationExpectations, VerificationResult, apply_transition,
    encode_coverage_report, encode_evidence_bundle, encode_seal, encode_transitions_prefix,
    publish_bundle_atomic, sanitize_markdown, sha256_digest, verify_bundle_offline,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("lynceus-wave1-{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ne(s: &str) -> NonEmptyString {
    NonEmptyString::parse(s).unwrap()
}

fn aid(s: &str) -> ArtifactId {
    ArtifactId::parse(s).unwrap()
}

fn sha(ch: char) -> GitCommitSha {
    GitCommitSha::parse(std::iter::repeat_n(ch, 40).collect::<String>()).unwrap()
}

fn d(ch: char) -> Sha256Digest {
    Sha256Digest::parse(std::iter::repeat_n(ch, 64).collect::<String>()).unwrap()
}

fn complete_coverage(evidence_ref: &str) -> CoverageReport {
    CoverageReport {
        report_id: ne("cov-w1"),
        entry_inventory_verified: true,
        checks: ObligationKind::ALL
            .into_iter()
            .map(|obligation| CoverageCheck {
                obligation,
                subject_id: ne("mod:root"),
                result: CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid(evidence_ref)],
                reason: None,
            })
            .collect(),
        dependencies: vec![DependencyRecord {
            id: ne("dep:core"),
            relevance: Relevance::Relevant,
            treatment: DependencyTreatment::Analyzed,
            evidence_ref: Some(aid(evidence_ref)),
        }],
        issues: vec![],
        partial: false,
    }
}

fn policy_spec() -> PolicySpec {
    PolicySpec {
        version: PolicyVersion::parse("v3.1").unwrap(),
        digest: d('d'),
        max_seal_retries: 2,
        allow_unverified_guidance_tier3: true,
        is_watch_mode: false,
    }
}

fn empty_test_record() -> TestRecord {
    TestRecord {
        test_digest: None,
        oracle_digest: None,
        status: TestStatus::NotRun,
        runs: vec![],
        test_count: 0,
        reason: Some(ne("static-only")),
    }
}

fn base_decision_input() -> DecisionInput {
    DecisionInput {
        attempt_id: AttemptId::parse("att-w1").unwrap(),
        candidate_id: CandidateId::parse("cand-w1").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        target_resolution: TargetResolution::Resolved,
        target_symbol_id: Some(OpaqueSymbolId::parse("sym-1").unwrap()),
        policy: policy_spec(),
        coverage: complete_coverage("ev-cov"),
        facts: vec![],
        obligations: vec![],
        incidents: BTreeSet::new(),
        static_only: false,
        mitigation: None,
        frozen_base_assessment: None,
        patch_status: PatchStatus::NotRequested,
        fix_comparison: None,
        remediation: vec![],
        caveats: vec![],
        uncertainty_reasons: vec![],
    }
}

fn fact(
    att: &str,
    cand: &str,
    claim: FactClaim,
    origin: ProofOrigin,
    refs: BTreeSet<ArtifactId>,
) -> Fact {
    Fact {
        attempt_id: AttemptId::parse(att).unwrap(),
        candidate_id: CandidateId::parse(cand).unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        claim,
        subject: VerdictSubject::Base,
        origin,
        status: FactStatus::Admissible,
        evidence_refs: refs,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_run(
    run_id: &str,
    comparison_id: Option<&str>,
    subject: VerdictSubject,
    tree_digest: Sha256Digest,
    patch_digest: Option<Sha256Digest>,
    test_digest: Sha256Digest,
    stimulus_digest: Sha256Digest,
    oracle_digest: Sha256Digest,
    assertion_result: AssertionResult,
    expected_ref: &str,
    observed_ref: Option<&str>,
) -> RunRecord {
    RunRecord {
        run_id: ne(run_id),
        comparison_id: comparison_id.map(|s| ComparisonId::parse(s).unwrap()),
        subject,
        tree_digest,
        patch_digest,
        test_digest,
        stimulus_digest,
        oracle_digest,
        environment_digest: d('e'),
        reproducibility: Reproducibility::Reproducible,
        completion: CompletionStatus::Completed,
        assertion_result,
        availability_control_passed: true,
        expected_ref: aid(expected_ref),
        observed_ref: observed_ref.map(aid),
    }
}

fn valid_fix_comparison() -> FixComparisonInput {
    let cid = ComparisonId::parse("cmp-1").unwrap();
    let base_tree = d('b');
    let patched_tree = d('0');
    let diff = d('f');
    let sec_test = d('1');
    let sec_stim = d('2');
    let sec_oracle = d('3');
    let reg_test = d('4');
    let reg_stim = d('5');
    let reg_oracle = d('6');
    FixComparisonInput {
        comparison_id: cid,
        diff_digest: diff.clone(),
        applied_tree_digest: patched_tree.clone(),
        before_security: TestRecord {
            test_digest: Some(sec_test.clone()),
            oracle_digest: Some(sec_oracle.clone()),
            status: TestStatus::Fail,
            runs: vec![make_run(
                "sb-1",
                Some("cmp-1"),
                VerdictSubject::Base,
                base_tree.clone(),
                None,
                sec_test.clone(),
                sec_stim.clone(),
                sec_oracle.clone(),
                AssertionResult::Fail,
                "exp-s",
                Some("obs-sb"),
            )],
            test_count: 1,
            reason: None,
        },
        after_security: TestRecord {
            test_digest: Some(sec_test.clone()),
            oracle_digest: Some(sec_oracle.clone()),
            status: TestStatus::Pass,
            runs: vec![make_run(
                "sa-1",
                Some("cmp-1"),
                VerdictSubject::Patched,
                patched_tree.clone(),
                Some(diff.clone()),
                sec_test,
                sec_stim,
                sec_oracle,
                AssertionResult::Pass,
                "exp-s",
                Some("obs-sa"),
            )],
            test_count: 1,
            reason: None,
        },
        before_regression: TestRecord {
            test_digest: Some(reg_test.clone()),
            oracle_digest: Some(reg_oracle.clone()),
            status: TestStatus::Pass,
            runs: vec![make_run(
                "rb-1",
                Some("cmp-1"),
                VerdictSubject::Base,
                base_tree,
                None,
                reg_test.clone(),
                reg_stim.clone(),
                reg_oracle.clone(),
                AssertionResult::Pass,
                "exp-r",
                Some("obs-rb"),
            )],
            test_count: 3,
            reason: None,
        },
        after_regression: TestRecord {
            test_digest: Some(reg_test.clone()),
            oracle_digest: Some(reg_oracle.clone()),
            status: TestStatus::Pass,
            runs: vec![make_run(
                "ra-1",
                Some("cmp-1"),
                VerdictSubject::Patched,
                patched_tree,
                Some(diff),
                reg_test,
                reg_stim,
                reg_oracle,
                AssertionResult::Pass,
                "exp-r",
                Some("obs-ra"),
            )],
            test_count: 3,
            reason: None,
        },
    }
}

fn sign_bundle(signer: &Ed25519SealProvider, bundle: &EvidenceBundle) -> (Vec<u8>, Vec<u8>) {
    let manifest_bytes = encode_evidence_bundle(bundle).unwrap();
    let seal = signer
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: ne("2026-12-31T12:00:00Z"),
            bundle_digest: sha256_digest(&manifest_bytes),
        })
        .unwrap();
    let seal_bytes = encode_seal(&seal).unwrap();
    (manifest_bytes, seal_bytes)
}

fn trust_policy_for(signer: &Ed25519SealProvider, policy: &PolicySpec) -> TrustPolicy {
    TrustPolicy {
        allowed_keys: BTreeMap::from([(signer.public_key_id().clone(), signer.public_key_bytes())]),
        revoked_key_ids: BTreeSet::new(),
        trusted_policies: BTreeMap::from([(
            (policy.version.clone(), policy.digest.clone()),
            policy.clone(),
        )]),
        max_manifest_bytes: 2 * 1024 * 1024,
        max_seal_bytes: 16 * 1024,
        max_artifact_bytes: 2 * 1024 * 1024,
        revocation_state_fresh: true,
    }
}

fn expectations_for(att: &AttemptId) -> VerificationExpectations {
    VerificationExpectations {
        expected_attempt_id: att.clone(),
        expected_candidate_id: Some(CandidateId::parse("cand-w1").unwrap()),
        expected_repo_revision: Some(sha('a')),
        expected_bundle_digest: None,
    }
}

fn build_valid_bundle(
    cas: &mut dyn ArtifactStore,
    transitions: &[StoredTransition],
    facts: Vec<Fact>,
    caveats: Vec<Caveat>,
    runs: Vec<RunRecord>,
    remediation: Vec<RemediationAdvice>,
    mitigation: Option<MitigationEvidence>,
) -> (EvidenceBundle, PolicySpec) {
    let prov = Provenance::new(
        [TrustLevel::UntrustedRepo],
        Vec::<ArtifactId>::new(),
        ne("core-intel"),
        ne("0.1"),
    );
    let mut put = |id: &str, kind: ArtifactKind, bytes: &[u8]| {
        let dg = sha256_digest(bytes);
        cas.put_immutable(aid(id), kind, bytes, &dg, prov.clone())
            .unwrap()
    };

    let cov = complete_coverage("budgets");
    let cov_bytes = encode_coverage_report(&cov).unwrap();
    let cov_rec = put("cov-1", ArtifactKind::CoverageReport, &cov_bytes);
    let budgets_rec = put("budgets", ArtifactKind::StaticEvidence, br#"{"steps":10}"#);
    let ev_rec = put("ev-1", ArtifactKind::StaticEvidence, br#"{"ok":true}"#);
    let tr_bytes = encode_transitions_prefix(transitions).unwrap();
    let tr_rec = put("transitions", ArtifactKind::TransitionPrefix, &tr_bytes);
    let frozen_seq = transitions.last().map_or(0, |t| t.seq);

    let policy = policy_spec();
    let att = AttemptId::parse("att-w1").unwrap();
    let cand = CandidateId::parse("cand-w1").unwrap();
    let dec = PureDecisionEngine
        .evaluate(&DecisionInput {
            attempt_id: att.clone(),
            candidate_id: cand.clone(),
            repo_revision: sha('a'),
            base_tree_digest: d('b'),
            scope_digest: d('c'),
            target_resolution: TargetResolution::Resolved,
            target_symbol_id: Some(OpaqueSymbolId::parse("sym-1").unwrap()),
            policy: policy.clone(),
            coverage: cov,
            facts,
            obligations: vec![],
            incidents: BTreeSet::new(),
            static_only: true,
            mitigation: mitigation.clone(),
            frozen_base_assessment: None,
            patch_status: PatchStatus::NotRequested,
            fix_comparison: None,
            remediation: remediation.clone(),
            caveats: caveats.clone(),
            uncertainty_reasons: vec![],
        })
        .unwrap();

    let bundle_mitigation = match mitigation {
        Some(m) => BundleMitigation {
            status: dec.mitigation_status,
            invoked_and_anchored: m.invoked_and_anchored,
            validated_path_count: m.validated_path_count as u64,
            dominance_ref: m.dominance_ref,
            all_paths_ref: m.all_paths_ref,
            control_run_ref: m.control_run.map(|c| c.run_id),
        },
        None => BundleMitigation {
            status: MitigationStatus::NotInvoked,
            invoked_and_anchored: false,
            validated_path_count: 0,
            dominance_ref: None,
            all_paths_ref: None,
            control_run_ref: None,
        },
    };

    let bundle = EvidenceBundle {
        schema_version: ne(EVIDENCE_BUNDLE_SCHEMA_V3_1),
        attempt_id: att,
        candidate_id: cand,
        source_type: SourceType::Sarif,
        source_record_digest: d('7'),
        repo_id: RepoId::parse("repo-1").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        target_resolution: TargetResolution::Resolved,
        target_symbol_id: Some(OpaqueSymbolId::parse("sym-1").unwrap()),
        policy_version: policy.version.clone(),
        policy_digest: policy.digest.clone(),
        decision_rule_id: dec.decision_rule_id,
        isolation_profile: ne("core-napi"),
        static_only: true,
        verdict: dec.verdict,
        subject: dec.subject,
        advisory: dec.advisory,
        review_required: dec.review_required,
        proof_origin: dec.proof_origin,
        base_assessment: dec.base_assessment,
        facts: dec.facts,
        caveats: dec.caveats,
        uncertainty_reasons: dec.uncertainty_reasons,
        coverage_status: dec.coverage_status,
        coverage_assumptions: vec![],
        coverage_report_ref: aid("cov-1"),
        validated_path_ids: vec![],
        static_certificate_ref: None,
        mitigation_symbol_id: None,
        mitigation: bundle_mitigation,
        patch: BundlePatch {
            status: PatchStatus::NotRequested,
            diff_digest: None,
            applied_tree_digest: None,
            application_ref: None,
        },
        remediation,
        comparison_id: None,
        regression_scope_ref: None,
        before_security: empty_test_record(),
        before_regression: empty_test_record(),
        after_security: empty_test_record(),
        after_regression: empty_test_record(),
        runs,
        incidents: BTreeSet::new(),
        obligations: vec![],
        budgets_ref: aid("budgets"),
        routing_ref: None,
        transitions_ref: aid("transitions"),
        frozen_seq,
        artifacts: vec![cov_rec, budgets_rec, ev_rec, tr_rec],
    };
    (bundle, policy)
}

fn legal_sealing_prefix(att: &AttemptId) -> Vec<StoredTransition> {
    vec![
        StoredTransition {
            attempt_id: att.clone(),
            seq: 1,
            event_id: EventId::parse("e-1").unwrap(),
            payload_digest: d('1'),
            effect: TransitionEffect::Moved {
                to: PipelineState::Analyzing,
            },
        },
        StoredTransition {
            attempt_id: att.clone(),
            seq: 2,
            event_id: EventId::parse("e-2").unwrap(),
            payload_digest: d('2'),
            effect: TransitionEffect::Moved {
                to: PipelineState::Deciding,
            },
        },
        StoredTransition {
            attempt_id: att.clone(),
            seq: 3,
            event_id: EventId::parse("e-3").unwrap(),
            payload_digest: d('3'),
            effect: TransitionEffect::Moved {
                to: PipelineState::Sealing,
            },
        },
    ]
}

fn advance_to_sealing(ledger: &mut SqliteLedgerStore, att: &AttemptId) -> AttemptContext {
    ledger
        .create_attempt(AttemptContext::new_queued(att.clone(), 2))
        .unwrap();
    let (ctx, _) = ledger
        .append_event(
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-start").unwrap(),
                expected_state: PipelineState::Queued,
                expected_seq: 0,
                payload_digest: d('1'),
                event: AttemptEvent::StartAnalysis,
            },
            &TransitionGuards::default(),
        )
        .unwrap();
    let (ctx, _) = ledger
        .append_event(
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-an").unwrap(),
                expected_state: ctx.state,
                expected_seq: ctx.seq,
                payload_digest: d('2'),
                event: AttemptEvent::AnalysisCompleted,
            },
            &TransitionGuards {
                coverage_complete: true,
                target_resolved: true,
                absence_proven: true,
                ..TransitionGuards::default()
            },
        )
        .unwrap();
    let (ctx, _) = ledger
        .append_event(
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-seal").unwrap(),
                expected_state: ctx.state,
                expected_seq: ctx.seq,
                payload_digest: d('3'),
                event: AttemptEvent::DecideNext,
            },
            &TransitionGuards::default(),
        )
        .unwrap();
    ctx
}

fn put_prefix_artifact(
    cas: &mut dyn ArtifactStore,
    bundle: &mut EvidenceBundle,
    transitions: &[StoredTransition],
) {
    let bytes = encode_transitions_prefix(transitions).unwrap();
    let dg = sha256_digest(&bytes);
    let prov = Provenance::new(
        [TrustLevel::UntrustedRepo],
        Vec::<ArtifactId>::new(),
        ne("core-intel"),
        ne("0.1"),
    );
    let rec = cas
        .put_immutable(
            aid("transitions"),
            ArtifactKind::TransitionPrefix,
            &bytes,
            &dg,
            prov,
        )
        .unwrap();
    bundle.artifacts.retain(|a| a.id != aid("transitions"));
    bundle.artifacts.push(rec);
    bundle.frozen_seq = transitions.last().map_or(0, |t| t.seq);
}

// --- F-02: Verifier checks all artifact references and replays transition prefix ---

#[test]
fn f_02_verifier_rejects_dangling_artifact_refs_in_all_bundle_sections() {
    let dir = temp_dir("f-02-refs");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let prefix = legal_sealing_prefix(&att);

    // 1. Dangling ref in facts[] + base_assessment.
    let (mut b, policy) = build_valid_bundle(
        &mut cas,
        &prefix,
        vec![fact(
            "att-w1",
            "cand-w1",
            FactClaim::StaticAbsenceProof,
            ProofOrigin::Static,
            BTreeSet::from([aid("missing-fact-ev")]),
        )],
        vec![],
        vec![],
        vec![],
        None,
    );
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);
    let (mb, sb) = sign_bundle(&signer, &b);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-fact-ev"
        )))
    );

    // 2. Dangling ref only in base_assessment.evidence_refs (facts valid).
    b.facts = vec![fact(
        "att-w1",
        "cand-w1",
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        BTreeSet::from([aid("ev-1")]),
    )];
    b.base_assessment.evidence_refs = BTreeSet::from([aid("missing-base-ev")]);
    let (mb, sb) = sign_bundle(&signer, &b);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-base-ev"
        )))
    );

    // 3. Dangling expected_ref and observed_ref in runs[].
    let (mut b_run, _) = build_valid_bundle(
        &mut cas,
        &prefix,
        vec![],
        vec![],
        vec![make_run(
            "r-1",
            None,
            VerdictSubject::Base,
            d('b'),
            None,
            d('1'),
            d('2'),
            d('3'),
            AssertionResult::Pass,
            "missing-run-exp",
            Some("ev-1"),
        )],
        vec![],
        None,
    );
    let (mb, sb) = sign_bundle(&signer, &b_run);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-run-exp"
        )))
    );
    b_run.runs[0].expected_ref = aid("ev-1");
    b_run.runs[0].observed_ref = Some(aid("missing-run-obs"));
    let (mb, sb) = sign_bundle(&signer, &b_run);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-run-obs"
        )))
    );

    // 4. Dangling ref in remediation[] (Tier 2 and Tier 3).
    // Construct a valid bundle first and inject the dangling Tier 2 entry post-decision
    // so `PureDecisionEngine` preserves the M6C-04 invariant forbidding Tier2VerifiedPatch without ValidatedFix.
    let (mut b_t2, _) = build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
    b_t2.remediation = vec![RemediationAdvice::Tier2VerifiedPatch {
        patch_ref: aid("missing-patch"),
        diff_digest: d('f'),
    }];
    let (mb, sb) = sign_bundle(&signer, &b_t2);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-patch"
        )))
    );
    let (b_t3, _) = build_valid_bundle(
        &mut cas,
        &prefix,
        vec![],
        vec![],
        vec![],
        vec![RemediationAdvice::Tier3UnverifiedGuidance {
            guidance_ref: aid("missing-guidance"),
        }],
        None,
    );
    let (mb, sb) = sign_bundle(&signer, &b_t3);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-guidance"
        )))
    );

    // 5. Dangling ref in caveats[].
    let (b_cav, _) = build_valid_bundle(
        &mut cas,
        &prefix,
        vec![],
        vec![Caveat {
            code: ne("cav-1"),
            subject: ne("mod:a"),
            evidence_id: aid("missing-caveat"),
            detail: ne("limited scope"),
        }],
        vec![],
        vec![],
        None,
    );
    let (mb, sb) = sign_bundle(&signer, &b_cav);
    assert_eq!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
            "missing-caveat"
        )))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f_02_verifier_replays_transition_prefix_through_fsm_and_rejects_illegal_sequences() {
    let dir = temp_dir("f-02-fsm");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let good_prefix = legal_sealing_prefix(&att);
    let (base_bundle, policy) = build_valid_bundle(
        &mut cas,
        &good_prefix,
        vec![fact(
            "att-w1",
            "cand-w1",
            FactClaim::StaticAbsenceProof,
            ProofOrigin::Static,
            BTreeSet::from([aid("ev-1")]),
        )],
        vec![],
        vec![],
        vec![],
        None,
    );
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);

    // Sanity check: legal prefix passes.
    let (mb, sb) = sign_bundle(&signer, &base_bundle);
    assert!(matches!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::ValidEvidence(_)
    ));

    // Illegal cases.
    let bad_prefixes: Vec<(&str, Vec<StoredTransition>)> = vec![
        (
            "queued directly to sealing",
            vec![StoredTransition {
                attempt_id: att.clone(),
                seq: 1,
                event_id: EventId::parse("e-jump").unwrap(),
                payload_digest: d('1'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Sealing,
                },
            }],
        ),
        (
            "sequence gap",
            vec![
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 1,
                    event_id: EventId::parse("e-1").unwrap(),
                    payload_digest: d('1'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::Analyzing,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 3,
                    event_id: EventId::parse("e-3").unwrap(),
                    payload_digest: d('3'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::Sealing,
                    },
                },
            ],
        ),
        (
            "does not terminate in Sealing",
            vec![
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 1,
                    event_id: EventId::parse("e-1").unwrap(),
                    payload_digest: d('1'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::Analyzing,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 2,
                    event_id: EventId::parse("e-2").unwrap(),
                    payload_digest: d('2'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::Deciding,
                    },
                },
            ],
        ),
        (
            "contains Finalized",
            vec![
                good_prefix[0].clone(),
                good_prefix[1].clone(),
                good_prefix[2].clone(),
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 4,
                    event_id: EventId::parse("e-4").unwrap(),
                    payload_digest: d('4'),
                    effect: TransitionEffect::VerdictFinalized,
                },
            ],
        ),
        (
            "contains Aborted",
            vec![
                good_prefix[0].clone(),
                good_prefix[1].clone(),
                good_prefix[2].clone(),
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 4,
                    event_id: EventId::parse("e-4").unwrap(),
                    payload_digest: d('4'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::PublicationBlocked,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 5,
                    event_id: EventId::parse("e-5").unwrap(),
                    payload_digest: d('5'),
                    effect: TransitionEffect::PublicationAborted,
                },
            ],
        ),
        (
            "exceeds max_seal_retries",
            vec![
                good_prefix[0].clone(),
                good_prefix[1].clone(),
                good_prefix[2].clone(),
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 4,
                    event_id: EventId::parse("e-4").unwrap(),
                    payload_digest: d('4'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::PublicationBlocked,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 5,
                    event_id: EventId::parse("e-5").unwrap(),
                    payload_digest: d('5'),
                    effect: TransitionEffect::SealRetry { retry_count: 1 },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 6,
                    event_id: EventId::parse("e-6").unwrap(),
                    payload_digest: d('6'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::PublicationBlocked,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 7,
                    event_id: EventId::parse("e-7").unwrap(),
                    payload_digest: d('7'),
                    effect: TransitionEffect::SealRetry { retry_count: 2 },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 8,
                    event_id: EventId::parse("e-8").unwrap(),
                    payload_digest: d('8'),
                    effect: TransitionEffect::Moved {
                        to: PipelineState::PublicationBlocked,
                    },
                },
                StoredTransition {
                    attempt_id: att.clone(),
                    seq: 9,
                    event_id: EventId::parse("e-9").unwrap(),
                    payload_digest: d('9'),
                    effect: TransitionEffect::SealRetry { retry_count: 3 },
                },
            ],
        ),
    ];

    for (label, bad_prefix) in bad_prefixes {
        let mut b = base_bundle.clone();
        put_prefix_artifact(&mut cas, &mut b, &bad_prefix);
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(
                    InvalidEvidenceReason::TransitionPrefixInvalid(_)
                )
            ),
            "expected TransitionPrefixInvalid for case: {label}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// --- F-03a..d: Decision engine & verifier strict soundness ---

#[test]
fn f_03a_rejects_incompatible_claim_origin_and_empty_evidence_refs() {
    for (claim, origin, refs) in [
        (
            FactClaim::RuntimeImpact,
            ProofOrigin::Static,
            BTreeSet::from([aid("ev-1")]),
        ),
        (
            FactClaim::RuntimeImpact,
            ProofOrigin::Both,
            BTreeSet::from([aid("ev-1")]),
        ),
        (
            FactClaim::StaticAbsenceProof,
            ProofOrigin::RuntimeObserved,
            BTreeSet::from([aid("ev-1")]),
        ),
        (
            FactClaim::StaticReachableWitness,
            ProofOrigin::RuntimeObserved,
            BTreeSet::from([aid("ev-1")]),
        ),
        (
            FactClaim::RuntimeReachable,
            ProofOrigin::Static,
            BTreeSet::from([aid("ev-1")]),
        ),
        (
            FactClaim::RuntimeImpact,
            ProofOrigin::RuntimeObserved,
            BTreeSet::new(),
        ),
        (
            FactClaim::StaticAbsenceProof,
            ProofOrigin::Static,
            BTreeSet::new(),
        ),
    ] {
        let mut input = base_decision_input();
        input
            .facts
            .push(fact("att-w1", "cand-w1", claim, origin, refs));
        let out = PureDecisionEngine.evaluate(&input).unwrap();
        assert_eq!(
            out.verdict,
            FinalVerdict::NeedsHumanReview,
            "inadmissible ({claim:?}, {origin:?}) must fail closed"
        );
        assert_eq!(out.decision_rule_id, DecisionRuleId::RDefault);
        assert_eq!(out.proof_origin, ProofOrigin::None);
        assert!(out.review_required);
    }

    // Verifier also rejects signed bundle containing an inadmissible Admissible fact.
    let dir = temp_dir("f-03a-ver");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let prefix = legal_sealing_prefix(&att);
    let (bundle, policy) = build_valid_bundle(
        &mut cas,
        &prefix,
        vec![fact(
            "att-w1",
            "cand-w1",
            FactClaim::RuntimeImpact,
            ProofOrigin::Static,
            BTreeSet::from([aid("ev-1")]),
        )],
        vec![],
        vec![],
        vec![],
        None,
    );
    let (mb, sb) = sign_bundle(&signer, &bundle);
    assert!(matches!(
        verify_bundle_offline(
            &mb,
            &sb,
            &cas,
            &trust_policy_for(&signer, &policy),
            &expectations_for(&att)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f_03b_fix_comparison_checks_applied_tree_and_all_run_stimuli() {
    let base_impact = || {
        let mut input = base_decision_input();
        input.patch_status = PatchStatus::Validated;
        input.facts.push(fact(
            "att-w1",
            "cand-w1",
            FactClaim::RuntimeImpact,
            ProofOrigin::RuntimeObserved,
            BTreeSet::from([aid("imp-1")]),
        ));
        input
    };

    // Baseline sanity: valid comparison produces ValidatedFix.
    let mut ok = base_impact();
    ok.fix_comparison = Some(valid_fix_comparison());
    assert_eq!(
        PureDecisionEngine.evaluate(&ok).unwrap().verdict,
        FinalVerdict::ValidatedFix
    );

    // 1. No-op patch where applied_tree_digest == base_tree_digest.
    let mut same_tree = base_impact();
    let mut comp = valid_fix_comparison();
    comp.applied_tree_digest = d('b');
    for r in comp
        .after_security
        .runs
        .iter_mut()
        .chain(&mut comp.after_regression.runs)
    {
        r.tree_digest = d('b');
    }
    same_tree.fix_comparison = Some(comp);
    let out = PureDecisionEngine.evaluate(&same_tree).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.patch_status, PatchStatus::AttemptedUnvalidated);

    // 2. Second run in before_security has mismatched stimulus_digest.
    let mut sec_stim_bad = base_impact();
    let mut comp = valid_fix_comparison();
    let mut extra = comp.before_security.runs[0].clone();
    extra.run_id = ne("sb-2");
    extra.stimulus_digest = d('9');
    comp.before_security.runs.push(extra);
    sec_stim_bad.fix_comparison = Some(comp);
    assert_eq!(
        PureDecisionEngine.evaluate(&sec_stim_bad).unwrap().verdict,
        FinalVerdict::DemonstratedImpact
    );

    // 3. Second run in after_security has mismatched stimulus_digest.
    let mut sa_stim_bad = base_impact();
    let mut comp = valid_fix_comparison();
    let mut extra = comp.after_security.runs[0].clone();
    extra.run_id = ne("sa-2");
    extra.stimulus_digest = d('9');
    comp.after_security.runs.push(extra);
    sa_stim_bad.fix_comparison = Some(comp);
    assert_eq!(
        PureDecisionEngine.evaluate(&sa_stim_bad).unwrap().verdict,
        FinalVerdict::DemonstratedImpact
    );

    // 4. Regression pair stimulus_digest mismatch (first run).
    let mut reg_stim_bad = base_impact();
    let mut comp = valid_fix_comparison();
    comp.after_regression.runs[0].stimulus_digest = d('8');
    reg_stim_bad.fix_comparison = Some(comp);
    assert_eq!(
        PureDecisionEngine.evaluate(&reg_stim_bad).unwrap().verdict,
        FinalVerdict::DemonstratedImpact
    );

    // 5. Second run in before_regression has mismatched stimulus_digest.
    let mut reg_second_bad = base_impact();
    let mut comp = valid_fix_comparison();
    let mut extra = comp.before_regression.runs[0].clone();
    extra.run_id = ne("rb-2");
    extra.stimulus_digest = d('8');
    comp.before_regression.runs.push(extra);
    reg_second_bad.fix_comparison = Some(comp);
    assert_eq!(
        PureDecisionEngine
            .evaluate(&reg_second_bad)
            .unwrap()
            .verdict,
        FinalVerdict::DemonstratedImpact
    );
}

#[test]
fn f_03c_requires_invoked_and_anchored_for_mitigation_verified_and_verifier_consistency() {
    let ctrl = make_run(
        "ctrl-1",
        None,
        VerdictSubject::Base,
        d('b'),
        None,
        d('1'),
        d('2'),
        d('3'),
        AssertionResult::Pass,
        "ev-1",
        Some("ev-1"),
    );
    let mut input = base_decision_input();
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: false,
        validated_path_count: 1,
        dominance_ref: Some(aid("ev-1")),
        all_paths_ref: Some(aid("ev-1")),
        control_run: Some(ctrl),
        status: MitigationStatus::Verified,
    });
    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.mitigation_status, MitigationStatus::NotInvoked);

    // Verifier rejects bundle where status != NotInvoked while invoked_and_anchored == false.
    let dir = temp_dir("f-03c-ver");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let prefix = legal_sealing_prefix(&att);
    let (mut bundle, policy) =
        build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
    bundle.mitigation.status = MitigationStatus::Incomplete;
    bundle.mitigation.invoked_and_anchored = false;
    let (mb, sb) = sign_bundle(&signer, &bundle);
    assert!(matches!(
        verify_bundle_offline(
            &mb,
            &sb,
            &cas,
            &trust_policy_for(&signer, &policy),
            &expectations_for(&att)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f_03d_rejects_invalid_or_mismatched_frozen_base_assessment() {
    let mut rfix_base = base_decision_input();
    rfix_base.frozen_base_assessment = Some(BaseAssessment {
        verdict: FinalVerdict::ValidatedFix,
        proof_origin: ProofOrigin::RuntimeObserved,
        rule_id: DecisionRuleId::RFix,
        evidence_refs: BTreeSet::from([aid("imp-1")]),
    });
    assert!(matches!(
        PureDecisionEngine.evaluate(&rfix_base),
        Err(PolicyError::InvalidSchema(_))
    ));

    let mut mismatched = base_decision_input();
    mismatched.frozen_base_assessment = Some(BaseAssessment {
        verdict: FinalVerdict::DemonstratedImpact,
        proof_origin: ProofOrigin::RuntimeObserved,
        rule_id: DecisionRuleId::RImpact,
        evidence_refs: BTreeSet::from([aid("imp-1")]),
    });
    assert!(matches!(
        PureDecisionEngine.evaluate(&mismatched),
        Err(PolicyError::InvalidSchema(_))
    ));

    // Matching frozen base succeeds.
    let mut matching = base_decision_input();
    matching.facts.push(fact(
        "att-w1",
        "cand-w1",
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        BTreeSet::from([aid("imp-1")]),
    ));
    matching.frozen_base_assessment = Some(BaseAssessment {
        verdict: FinalVerdict::DemonstratedImpact,
        proof_origin: ProofOrigin::RuntimeObserved,
        rule_id: DecisionRuleId::RImpact,
        evidence_refs: BTreeSet::from([aid("imp-1")]),
    });
    let out = PureDecisionEngine.evaluate(&matching).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
}

// --- F-05 & F-18i: Markdown sanitizer bypasses and single-quote escaping ---

#[test]
fn f_05_and_f_18i_markdown_sanitizer_blocks_all_bypasses_and_escapes_single_quotes() {
    // 1. Nested-bracket images & linked images.
    for payload in [
        "![a [b]](https://evil.example/pixel.png)",
        "![outer ![inner](https://evil.example/1.png)](https://evil.example/2.png)",
        "[![tracker](https://evil.example/p.png)](https://docs.example.org/ok)",
    ] {
        let res = sanitize_markdown(payload, &["docs.example.org"], 1024);
        assert!(res.modified);
        assert!(
            !res.text.contains("evil.example"),
            "leaked image host for {payload}: {}",
            res.text
        );
    }

    // 2. Reference-style images and definitions.
    for payload in [
        "![alt][ref]\n\n[ref]: https://evil.example/pixel.png",
        "![alt][]\n\n[alt]: https://evil.example/pixel.png",
        "![alt]\n\n[alt]: https://evil.example/pixel.png",
        "[click][bad]\n\n[bad]: javascript:alert(1)",
        "[bad]:\nhttps://evil.example/pixel.png",
    ] {
        let res = sanitize_markdown(payload, &["docs.example.org"], 1024);
        assert!(res.modified);
        assert!(
            !res.text.contains("evil.example") && !res.text.contains("javascript:"),
            "leaked reference target for {payload:?}: {:?}",
            res.text
        );
    }

    // 3. Spaced closing tags.
    for payload in [
        "<script>alert(1)</script >ok",
        "<script>alert(1)</script\t\n>ok",
        "<SVG onload=1></svg   >ok",
        "<style>body{display:none}</STYLE  >ok",
    ] {
        let res = sanitize_markdown(payload, &[], 1024);
        assert!(res.modified);
        assert_eq!(res.text, "ok", "failed spaced closing tag for {payload:?}");
    }

    // 4. Bidi and non-ASCII in URLs.
    for payload in [
        "[x](https://docs.example.org/\u{202e}a)",
        "[x](https://docs.example.org/\u{200b}a)",
        "[x](https://docs.example.org/caf\u{00e9})",
        "[x](https://docs.example.org\u{ff0e}evil.com)",
    ] {
        let res = sanitize_markdown(payload, &["docs.example.org"], 1024);
        assert!(res.modified);
        assert_eq!(res.text, "x", "non-ASCII/bidi URL leaked for {payload:?}");
    }

    // 5. Strict numeric port validation (1..=65535, no leading zeros or garbage).
    for ok_url in [
        "[ok](https://docs.example.org:443/p)",
        "[ok](https://docs.example.org:1/p)",
        "[ok](https://docs.example.org:65535/p)",
    ] {
        let res = sanitize_markdown(ok_url, &["docs.example.org"], 1024);
        assert_eq!(res.text, ok_url);
    }
    for bad_port in [
        "[x](https://docs.example.org:0/p)",
        "[x](https://docs.example.org:65536/p)",
        "[x](https://docs.example.org:99999/p)",
        "[x](https://docs.example.org:abc/p)",
        "[x](https://docs.example.org:/p)",
        "[x](https://docs.example.org:443:80/p)",
        "[x](https://docs.example.org:0443/p)",
    ] {
        let res = sanitize_markdown(bad_port, &["docs.example.org"], 1024);
        assert!(res.modified);
        assert_eq!(res.text, "x", "invalid port leaked for {bad_port}");
    }

    // 6. Linear-time sanity check on repeated script blocks.
    let repeated = "<script>x</script>".repeat(4_000);
    let rep_res = sanitize_markdown(&repeated, &[], 1024);
    assert!(rep_res.modified);
    assert_eq!(rep_res.text, "");

    // F-18i: Single quote escaping in link labels and prose.
    let label_res = sanitize_markdown(
        "[a'b](https://docs.example.org/ok)",
        &["docs.example.org"],
        256,
    );
    assert!(label_res.modified);
    assert!(!label_res.text.contains('\''));
    assert_eq!(label_res.text, "[a&#x27;b](https://docs.example.org/ok)");

    let prose_res = sanitize_markdown("it's", &[], 256);
    assert!(prose_res.modified);
    assert_eq!(prose_res.text, "it&#x27;s");
}

// --- F-06: Redaction escapes, camelCase, hex secrets, and post-redaction / UTF-8 offsets ---

#[test]
fn f_06_redaction_escaped_quotes_camelcase_hex_and_accurate_truncation_offsets() {
    let r = SecretRedactor::default();

    // 1. Backslash-escaped quotes inside quoted assignments.
    let esc_dq = r.redact(br#"password="abc\"supersecret_tail""#, false, &[]);
    let out_dq = String::from_utf8(esc_dq.redacted_bytes).unwrap();
    assert!(!out_dq.contains("supersecret_tail"), "leaked: {out_dq}");
    assert_eq!(out_dq, r#"password="[REDACTED]""#);

    let esc_sq = r.redact(br#"token='it\'s_a_secret_val'"#, false, &[]);
    let out_sq = String::from_utf8(esc_sq.redacted_bytes).unwrap();
    assert!(!out_sq.contains("s_a_secret_val"), "leaked: {out_sq}");
    assert_eq!(out_sq, "token='[REDACTED]'");

    let esc_bs = r.redact(br#"password="abcd\\" after=visible"#, false, &[]);
    let out_bs = String::from_utf8(esc_bs.redacted_bytes).unwrap();
    assert_eq!(out_bs, r#"password="[REDACTED]" after=visible"#);

    // 2. camelCase secret key boundaries (preserving mytoken/tokenx non-matches).
    for input in [
        r#"apiKey="mysecretval1""#,
        r#"clientSecret="mysecretval2""#,
        r#"accessToken="mysecretval3""#,
        r#"dbPassword="mysecretval4""#,
        r#"myApiKey="mysecretval5""#,
        r#"authTokenValue="mysecretval6""#,
        r#"APIKey="mysecretval7""#,
    ] {
        let res = r.redact(input.as_bytes(), false, &[]);
        let out = String::from_utf8(res.redacted_bytes).unwrap();
        assert!(
            out.contains("[REDACTED]"),
            "expected camelCase redaction for {input}, got {out}"
        );
    }
    assert_eq!(r.redact(b"mytoken='abcdef'", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"tokenx='abcdef'", false, &[]).redaction_count, 0);

    // 3. Hex-secret detection (unlabeled 48-hex, labeled 64-hex & 40-hex; digest preserved).
    let hex48 = "9f3c7a1d8e2b4f605a9c1e3d7b2f4a8e6c0d9b3a1f7e5c2d";
    assert_eq!(r.redact(hex48.as_bytes(), false, &[]).redaction_count, 1);
    let hmac64 = "hmac=9f3c7a1d8e2b4f605a9c1e3d7b2f4a8e6c0d9b3a1f7e5c2d8a4e6b0c2d4f6a8b";
    assert_eq!(r.redact(hmac64.as_bytes(), false, &[]).redaction_count, 1);
    let sig64 = "signing_key=\"9f3c7a1d8e2b4f605a9c1e3d7b2f4a8e6c0d9b3a1f7e5c2d8a4e6b0c2d4f6a8b\"";
    assert_eq!(r.redact(sig64.as_bytes(), false, &[]).redaction_count, 1);
    let sec40 = "secret=9f3c7a1d8e2b4f605a9c1e3d7b2f4a8e6c0d9b3a";
    assert_eq!(r.redact(sec40.as_bytes(), false, &[]).redaction_count, 1);
    let digest64 = "digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(r.redact(digest64.as_bytes(), false, &[]).redaction_count, 0);

    // 4. Post-redaction offset tracking (expansion, shrinkage, and invalid UTF-8).
    // "abcdef" (6 bytes) expands to "[REDACTED]" (10 bytes), pushing "OK" (13..15) past byte 16.
    let expand = SecretRedactor::new(4.5, 24, 16).redact(
        b"token=abcdef OK",
        false,
        std::slice::from_ref(&(13..15)),
    );
    assert!(expand.truncated);
    assert!(expand.required_evidence_destroyed);

    let shrink = SecretRedactor::new(4.5, 24, 25).redact(
        b"token=01234567890123456789 OK pad_tail",
        false,
        std::slice::from_ref(&(27..29)),
    );
    assert!(shrink.truncated);
    assert!(!shrink.required_evidence_destroyed);

    let raw_utf8_bad = b"\xff\xff\xfftoken=abcdef OK";
    let bad_utf8_trunc = SecretRedactor::new(4.5, 24, 20).redact(
        raw_utf8_bad,
        false,
        std::slice::from_ref(&(16..18)),
    );
    assert_eq!(bad_utf8_trunc.rule_hits[0].raw_span, 9..15);
    assert!(bad_utf8_trunc.truncated);
    assert!(bad_utf8_trunc.required_evidence_destroyed);

    let bad_utf8_safe =
        SecretRedactor::default().redact(raw_utf8_bad, false, std::slice::from_ref(&(16..18)));
    assert_eq!(bad_utf8_safe.rule_hits[0].raw_span, 9..15);
    assert!(!bad_utf8_safe.required_evidence_destroyed);
}

// --- F-12: Strict npm/PyPI package names and SemVer 2.0.0 / PEP 440 parsing ---

#[test]
fn f_12_tier1_upgrade_enforces_strict_package_version_and_range_grammars() {
    for pkg in [
        "lodash",
        "@babel/core",
        "scikit-learn",
        "Flask_WTF",
        "zope.interface",
        "a",
    ] {
        assert!(
            RemediationAdvice::tier1_upgrade(pkg, "1.0.0", ">=1.0.1", Some("1.0.1".into()), true)
                .is_ok(),
            "expected valid package {pkg}"
        );
    }
    for bad_pkg in [
        "pkg<1",
        "pkg>1",
        "pkg!1",
        "pkg=1",
        "@scope",
        "@scope/",
        "@/name",
        "@UPPER/pkg",
        "foo/bar",
        "-pkg",
        "pkg-",
        ".pkg",
        "pkg..name",
        "free text",
    ] {
        assert!(
            matches!(
                RemediationAdvice::tier1_upgrade(bad_pkg, "1.0.0", ">=1.0.1", None, true),
                Err(PolicyError::InvalidRemediationField {
                    field: "package",
                    ..
                })
            ),
            "expected package rejected: {bad_pkg}"
        );
    }

    for ver in [
        "4.17.20",
        "0.0.0",
        "1.2.3-alpha.1",
        "1.2.3-0.3.7+build.42",
        "1.0",
        "2",
        "1.2.3a1",
        "1.2.3rc1",
        "1.2.3.post1",
        "1.2.3.dev0",
        "1.2.3+local.1",
    ] {
        assert!(
            RemediationAdvice::tier1_upgrade("pkg", ver, ">=1.0.0", Some(ver.into()), true).is_ok(),
            "expected valid version {ver}"
        );
    }
    for bad_ver in [
        ">=1.0.0", "<2.0.0", "!=1.0.0", "1!2.0.0", "01.2.3", "1.0.0-01", "1.2.3-", "1.2.3+",
        "1.2..3", "latest", "v1.2.3", "1.2.3.*", "^1.2.3", "~1.2.3",
    ] {
        assert!(
            matches!(
                RemediationAdvice::tier1_upgrade("pkg", bad_ver, ">=1.0.0", None, true),
                Err(PolicyError::InvalidRemediationField {
                    field: "installed",
                    ..
                })
            ),
            "expected installed rejected: {bad_ver}"
        );
        assert!(
            matches!(
                RemediationAdvice::tier1_upgrade(
                    "pkg",
                    "1.0.0",
                    ">=1.0.0",
                    Some(bad_ver.into()),
                    true
                ),
                Err(PolicyError::InvalidRemediationField {
                    field: "fixed_version",
                    ..
                })
            ),
            "expected fixed_version rejected: {bad_ver}"
        );
    }

    for range in [
        ">=4.17.21",
        ">=4.17.21,<5.0.0",
        "~=2.31.0",
        "==2.31.*",
        "!=2.30.0,>=2.29.0",
        "^1.2.3",
        "~1.2.3",
        "=1.2.3",
        "4.17.21",
    ] {
        assert!(
            RemediationAdvice::tier1_upgrade("pkg", "1.0.0", range, None, true).is_ok(),
            "expected valid range {range}"
        );
    }
    for bad_range in [
        ">=bad",
        "><1.0.0",
        ">=1.0.0,",
        ",>=1.0.0",
        "upgrade",
        "!1.0.0",
        "~=1",
        "~=1.2+local",
        ">=1.2.*",
        "==1.2.*.*",
        ">==1.0.0",
        "^1.0",
        "~1.0",
    ] {
        assert!(
            matches!(
                RemediationAdvice::tier1_upgrade("pkg", "1.0.0", bad_range, None, true),
                Err(PolicyError::InvalidRemediationField {
                    field: "fixed_range",
                    ..
                })
            ),
            "expected range rejected: {bad_range}"
        );
    }
}

// --- F-13: Analyzing -> Investigating requires target_resolved ---

#[test]
fn f_13_analyzing_to_investigating_requires_target_resolved() {
    let att = AttemptId::parse("att-f13").unwrap();
    let mut ctx = AttemptContext::new_queued(att.clone(), 2);
    ctx.state = PipelineState::Analyzing;
    ctx.seq = 1;
    let out = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att,
            event_id: EventId::parse("e-an").unwrap(),
            expected_state: PipelineState::Analyzing,
            expected_seq: 1,
            payload_digest: d('1'),
            event: AttemptEvent::AnalysisCompleted,
        },
        &TransitionGuards {
            coverage_complete: true,
            target_resolved: false,
            investigation_allowed: true,
            ..TransitionGuards::default()
        },
    )
    .unwrap();
    assert_eq!(out.context.state, PipelineState::Deciding);
}

// --- F-14a: seal_final_verdict checks attempt_id and frozen_seq ---

#[test]
fn f_14a_seal_final_verdict_checks_attempt_id_and_frozen_seq_atomically() {
    let dir = temp_dir("f-14a");
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-f14a").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let frozen_seq = ctx.frozen_seq.unwrap();
    let dg = d('e');
    let seal = signer
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: ne("2026-12-31T12:00:00Z"),
            bundle_digest: dg.clone(),
        })
        .unwrap();
    let final_env = TransitionEnvelope {
        attempt_id: att.clone(),
        event_id: EventId::parse("e-final").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: dg.clone(),
        event: AttemptEvent::CompleteSealing,
    };
    let guards = TransitionGuards {
        seal_commit_succeeded: true,
        ..TransitionGuards::default()
    };

    // 1. Mismatched attempt_id rejected with zero state mutation.
    let bad_att = SealedVerdictRecord {
        attempt_id: AttemptId::parse("att-other").unwrap(),
        manifest_digest: dg.clone(),
        seal: seal.clone(),
        frozen_seq,
    };
    assert!(matches!(
        ledger.seal_final_verdict(bad_att, &final_env, &guards),
        Err(PolicyError::AttemptMismatch { .. })
    ));
    let after = ledger.load_attempt(&att).unwrap().unwrap();
    assert_eq!(after.state, PipelineState::Sealing);
    assert_eq!(after.seq, ctx.seq);
    assert!(ledger.load_verdict(&att).unwrap().is_none());

    // 2. Mismatched frozen_seq rejected with zero state mutation.
    let bad_seq = SealedVerdictRecord {
        attempt_id: att.clone(),
        manifest_digest: dg,
        seal,
        frozen_seq: frozen_seq + 1,
    };
    assert!(matches!(
        ledger.seal_final_verdict(bad_seq, &final_env, &guards),
        Err(PolicyError::InvalidTransition { .. })
    ));
    let after = ledger.load_attempt(&att).unwrap().unwrap();
    assert_eq!(after.state, PipelineState::Sealing);
    assert_eq!(after.seq, ctx.seq);
    assert!(ledger.load_verdict(&att).unwrap().is_none());

    let _ = fs::remove_dir_all(&dir);
}

// --- F-14b & F-18c: recover_attempt verifies transitions artifact & uses clean manifest ArtifactId ---

struct FailingSigner {
    key_id: NonEmptyString,
}

impl SealProvider for FailingSigner {
    fn public_key_id(&self) -> &NonEmptyString {
        &self.key_id
    }
    fn sign_envelope(&self, _: &SealEnvelope) -> Result<core_policy::Seal, PolicyError> {
        Err(PolicyError::AdapterFailure("offline".into()))
    }
    fn verify_envelope(
        &self,
        _: &NonEmptyString,
        _: &Sha256Digest,
        _: &core_policy::Seal,
    ) -> Result<(), PolicyError> {
        Err(PolicyError::InvalidSignature("offline"))
    }
}

#[test]
fn f_14b_recover_attempt_verifies_transitions_artifact_and_bounds() {
    let dir = temp_dir("f-14b");
    let cas_root = dir.join("cas");
    let mut cas = FsArtifactStore::open(&cas_root).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let prefix = legal_sealing_prefix(&att);
    let (bundle, policy) =
        build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
    let _ = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &FailingSigner { key_id: ne("op-1") },
        &bundle,
        ne("2026-12-31T12:00:00Z"),
        EventId::parse("e-fin").unwrap(),
        EventId::parse("e-blk").unwrap(),
    );
    let intent = ledger.load_seal_intent(&att).unwrap().unwrap();
    assert_eq!(Some(intent.frozen_seq), ctx.frozen_seq);
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);

    let tr_hex = intent.transitions_digest.as_str();
    let tr_path = cas_root.join(&tr_hex[..2]).join(tr_hex);
    let orig_tr = fs::read(&tr_path).unwrap();

    // 1. Corrupted transitions artifact -> AbortPublication.
    fs::write(&tr_path, b"corrupted").unwrap();
    assert_eq!(
        ledger
            .recover_attempt(
                &att,
                &cas,
                &tp,
                &exp,
                EventId::parse("e-int-1").unwrap(),
                d('0'),
            )
            .unwrap(),
        RecoveryAction::AbortPublication
    );

    // 2. Oversized transitions artifact (beyond max_artifact_bytes) -> AbortPublication.
    fs::write(&tr_path, &orig_tr).unwrap();
    let mut tiny_tp = tp;
    tiny_tp.max_artifact_bytes = orig_tr.len().saturating_sub(1);
    assert_eq!(
        ledger
            .recover_attempt(
                &att,
                &cas,
                &tiny_tp,
                &exp,
                EventId::parse("e-int-2").unwrap(),
                d('0'),
            )
            .unwrap(),
        RecoveryAction::AbortPublication
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f_18c_recover_attempt_reports_manifest_id_not_error_text() {
    let dir = temp_dir("f-18c");
    let cas_root = dir.join("cas");
    let mut cas = FsArtifactStore::open(&cas_root).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let _ctx = advance_to_sealing(&mut ledger, &att);
    let prefix = legal_sealing_prefix(&att);
    let (bundle, policy) =
        build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
    let (verdict, _, _) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-31T12:00:00Z"),
        EventId::parse("e-fin").unwrap(),
        EventId::parse("e-blk").unwrap(),
    )
    .unwrap();
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);

    let mhex = verdict.manifest_digest.as_str();
    let mpath = cas_root.join(&mhex[..2]).join(mhex);

    // Corrupted manifest.
    fs::write(&mpath, b"corrupted").unwrap();
    assert_eq!(
        ledger
            .recover_attempt(
                &att,
                &cas,
                &tp,
                &exp,
                EventId::parse("e-int-c").unwrap(),
                d('0'),
            )
            .unwrap(),
        RecoveryAction::CorruptedFinalized(InvalidEvidenceReason::ArtifactIntegrityMismatch(aid(
            "manifest"
        )))
    );

    // Missing manifest.
    fs::remove_file(&mpath).unwrap();
    assert_eq!(
        ledger
            .recover_attempt(
                &att,
                &cas,
                &tp,
                &exp,
                EventId::parse("e-int-m").unwrap(),
                d('0'),
            )
            .unwrap(),
        RecoveryAction::CorruptedFinalized(InvalidEvidenceReason::ArtifactMissing(aid("manifest")))
    );

    let _ = fs::remove_dir_all(&dir);
}

// --- F-16: Symlink/non-regular/mode hardening in CAS and load_key ---

#[cfg(unix)]
#[test]
fn f_16_cas_and_load_key_reject_symlinks_non_regular_files_and_exec_mode() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("f-16");
    let cas_root = dir.join("cas");
    let mut cas = FsArtifactStore::open(&cas_root).unwrap();
    let payload = b"immutable-cas-payload";
    let dg = sha256_digest(payload);
    let prov = Provenance::new(
        [TrustLevel::UntrustedRepo],
        Vec::<ArtifactId>::new(),
        ne("test"),
        ne("1"),
    );
    cas.put_immutable(aid("obj"), ArtifactKind::StaticEvidence, payload, &dg, prov)
        .unwrap();

    let hex = dg.as_str();
    let obj_path = cas_root.join(&hex[..2]).join(hex);
    let target = dir.join("real-target");
    fs::write(&target, payload).unwrap();
    fs::remove_file(&obj_path).unwrap();
    symlink(&target, &obj_path).unwrap();

    assert!(!cas.exists(&dg).unwrap());
    assert!(matches!(
        cas.get_verified(&dg),
        Err(PolicyError::ArtifactIntegrityConflict(_))
    ));

    // Directory in CAS slot.
    fs::remove_file(&obj_path).unwrap();
    fs::create_dir(&obj_path).unwrap();
    assert!(!cas.exists(&dg).unwrap());
    assert!(matches!(
        cas.get_verified(&dg),
        Err(PolicyError::ArtifactIntegrityConflict(_))
    ));

    // Key file with owner-executable bit (0700) rejected.
    let key_path = dir.join("op.key");
    let _ = Ed25519SealProvider::generate_and_save_key(&key_path, ne("op-k")).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        Ed25519SealProvider::load_key(&key_path, ne("op-k")),
        Err(PolicyError::InvalidKeyFile(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

// --- Wave 3A / A-02: BaseAssessmentSnapshot strict validation ---

#[test]
fn a_02_base_snapshot_rejects_rfix_validated_fix_and_mismatched_tuples() {
    use core_policy::{BaseAssessmentSnapshot, apply_transition, decode_transition_guards};

    for bad_json in [
        r#"{"base_assessment":{"rule_id":"R-Fix","verdict":"ValidatedFix","proof_origin":"RuntimeObserved"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Fix","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Impact","verdict":"ValidatedFix","proof_origin":"RuntimeObserved"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Absence","verdict":"DemonstratedImpact","proof_origin":"Static"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"Static"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Protected","verdict":"DismissedMitigated","proof_origin":"Static"}}"#,
        r#"{"base_assessment":{"rule_id":"R-Default","verdict":"DismissedUnreachable","proof_origin":"None"}}"#,
    ] {
        let res = decode_transition_guards(bad_json.as_bytes(), 64 * 1024);
        assert!(
            matches!(res, Err(PolicyError::InvalidSchema(_))),
            "expected InvalidSchema for forged base_assessment {bad_json}, got {res:?}"
        );
    }

    let ok_guards = decode_transition_guards(
        br#"{"fix_check_eligible":true,"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#,
        64 * 1024,
    )
    .unwrap();
    assert_eq!(
        ok_guards.base_assessment,
        Some(BaseAssessmentSnapshot {
            rule_id: DecisionRuleId::RImpact,
            verdict: FinalVerdict::DemonstratedImpact,
            proof_origin: ProofOrigin::RuntimeObserved,
        })
    );

    // Direct FSM call must also reject ValidatedFix / R-Fix / non-RImpact on FixStarted.
    let mut ctx = AttemptContext::new_queued(AttemptId::parse("att-a02").unwrap(), 2);
    ctx.state = PipelineState::Deciding;
    ctx.seq = 3;
    for bad_snap in [
        BaseAssessmentSnapshot {
            rule_id: DecisionRuleId::RFix,
            verdict: FinalVerdict::ValidatedFix,
            proof_origin: ProofOrigin::RuntimeObserved,
        },
        BaseAssessmentSnapshot {
            rule_id: DecisionRuleId::RAbsence,
            verdict: FinalVerdict::DismissedUnreachable,
            proof_origin: ProofOrigin::Static,
        },
    ] {
        let env = TransitionEnvelope {
            attempt_id: ctx.attempt_id.clone(),
            event_id: EventId::parse("e-fix").unwrap(),
            expected_state: PipelineState::Deciding,
            expected_seq: 3,
            payload_digest: d('a'),
            event: AttemptEvent::DecideNext,
        };
        let guards = TransitionGuards {
            fix_check_eligible: true,
            base_assessment: Some(bad_snap.clone()),
            ..TransitionGuards::default()
        };
        let res = apply_transition(&ctx, &env, &guards);
        assert!(
            matches!(res, Err(PolicyError::InvalidTransition { .. })),
            "expected InvalidTransition for FixStarted snapshot {bad_snap:?}, got {res:?}"
        );
    }
}

// --- Wave 4A / D5 / E-B: Verifier cross-checks ---

#[test]
fn d_05_verifier_cross_checks_coverage_provenance_paths_tier2_frozen_base_and_static_only() {
    use core_policy::{BaseAssessmentSnapshot, CoverageIssue, decode_evidence_bundle};

    let dir = temp_dir("d-05");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let prefix = legal_sealing_prefix(&att);
    let policy = policy_spec();
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);

    // 1. Dangling ref in coverage_report (checks, dependencies, issues).
    for kind in 0..3 {
        let (mut b, _) =
            build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
        let mut cov = complete_coverage("budgets");
        let missing = match kind {
            0 => {
                cov.checks[0].evidence_refs.push(aid("missing-cov-check"));
                aid("missing-cov-check")
            }
            1 => {
                cov.dependencies[0].evidence_ref = Some(aid("missing-cov-dep"));
                aid("missing-cov-dep")
            }
            _ => {
                cov.issues.push(CoverageIssue {
                    id: ne("iss-1"),
                    site_or_module: ne("mod:a"),
                    is_failure: false,
                    relevance: Relevance::NotRelevant,
                    justification_ref: Some(aid("missing-cov-issue")),
                });
                aid("missing-cov-issue")
            }
        };
        let cov_bytes = encode_coverage_report(&cov).unwrap();
        let cov_dg = sha256_digest(&cov_bytes);
        let cov_prov = Provenance::new(
            [TrustLevel::UntrustedRepo],
            Vec::<ArtifactId>::new(),
            ne("core-intel"),
            ne("0.1"),
        );
        let cov_rec = cas
            .put_immutable(
                aid("cov-d5"),
                ArtifactKind::CoverageReport,
                &cov_bytes,
                &cov_dg,
                cov_prov,
            )
            .unwrap();
        b.coverage_report_ref = aid("cov-d5");
        b.artifacts.retain(|a| a.id != aid("cov-1"));
        b.artifacts.push(cov_rec);
        let (mb, sb) = sign_bundle(&signer, &b);
        assert_eq!(
            verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
            VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(missing)),
            "case {kind}"
        );
    }

    // 2. Dangling provenance.parent_refs entry.
    {
        let (mut b, _) =
            build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
        let ev_bytes = br#"{"with_parent":true}"#;
        let ev_dg = sha256_digest(ev_bytes);
        let bad_prov = Provenance::new(
            [TrustLevel::UntrustedRepo],
            [aid("ghost-parent")],
            ne("core-intel"),
            ne("0.1"),
        );
        let ev_rec = cas
            .put_immutable(
                aid("ev-1"),
                ArtifactKind::StaticEvidence,
                ev_bytes,
                &ev_dg,
                bad_prov,
            )
            .unwrap();
        b.artifacts.retain(|a| a.id != aid("ev-1"));
        b.artifacts.push(ev_rec);
        let (mb, sb) = sign_bundle(&signer, &b);
        assert_eq!(
            verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
            VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(aid(
                "ghost-parent"
            )))
        );
    }

    // 3. validated_path_count mismatch on Verified mitigation (+ replay without hardcoded Incomplete).
    {
        let ctrl = make_run(
            "ctrl-d5",
            None,
            VerdictSubject::Base,
            d('b'),
            None,
            d('1'),
            d('2'),
            d('3'),
            AssertionResult::Pass,
            "ev-1",
            Some("obs-ctrl-d5"),
        );
        let mit_prefix = vec![
            StoredTransition {
                attempt_id: att.clone(),
                seq: 1,
                event_id: EventId::parse("em-1").unwrap(),
                payload_digest: d('1'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Analyzing,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 2,
                event_id: EventId::parse("em-2").unwrap(),
                payload_digest: d('2'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Investigating,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 3,
                event_id: EventId::parse("em-3").unwrap(),
                payload_digest: d('3'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::MitigationPendingVerification,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 4,
                event_id: EventId::parse("em-4").unwrap(),
                payload_digest: d('4'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::SandboxPending(core_policy::SandboxPurpose::Mitigation),
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 5,
                event_id: EventId::parse("em-5").unwrap(),
                payload_digest: d('5'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Deciding,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 6,
                event_id: EventId::parse("em-6").unwrap(),
                payload_digest: d('6'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Sealing,
                },
            },
        ];
        let mit = MitigationEvidence {
            invoked_and_anchored: true,
            validated_path_count: 1,
            dominance_ref: Some(aid("ev-1")),
            all_paths_ref: Some(aid("ev-1")),
            control_run: Some(ctrl.clone()),
            status: MitigationStatus::Verified,
        };
        let (mut b, _) = build_valid_bundle(
            &mut cas,
            &mit_prefix,
            vec![],
            vec![],
            vec![ctrl],
            vec![],
            Some(mit),
        );
        let obs_bytes = br#"{"run":"ctrl-d5"}"#;
        let obs_rec = cas
            .put_immutable(
                aid("obs-ctrl-d5"),
                ArtifactKind::RunRecord,
                obs_bytes,
                &sha256_digest(obs_bytes),
                Provenance::new(
                    [TrustLevel::UntrustedSandboxOutput],
                    Vec::<ArtifactId>::new(),
                    ne("sandbox"),
                    ne("1"),
                ),
            )
            .unwrap();
        b.artifacts.push(obs_rec);
        b.static_only = false;
        // Mismatched validated_path_ids length (0 != 1) MUST be rejected.
        b.validated_path_ids = vec![];
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(matches!(
            verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
            VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(_))
        ));

        // Matching validated_path_ids length (1 == 1) verifies cleanly.
        b.validated_path_ids = vec![vec![ne("entry"), ne("guard"), ne("sink")]];
        let (mb_ok, sb_ok) = sign_bundle(&signer, &b);
        assert!(matches!(
            verify_bundle_offline(&mb_ok, &sb_ok, &cas, &tp, &exp),
            VerificationResult::ValidEvidence(_)
        ));
    }

    // 4. Tier2VerifiedPatch: wrong ArtifactKind, wrong diff_digest, and non-ValidatedFix verdict.
    {
        let diff_bytes = b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n";
        let diff_dg = sha256_digest(diff_bytes);
        let prov = Provenance::new(
            [TrustLevel::UntrustedModel],
            Vec::<ArtifactId>::new(),
            ne("patch-gen"),
            ne("1"),
        );
        let patch_rec = cas
            .put_immutable(
                aid("patch-art"),
                ArtifactKind::PatchDiff,
                diff_bytes,
                &diff_dg,
                prov,
            )
            .unwrap();

        // 4a. Non-PatchDiff artifact kind (`ev-1` is StaticEvidence).
        let (mut b, _) =
            build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
        let ev_dg = b
            .artifacts
            .iter()
            .find(|a| a.id == aid("ev-1"))
            .unwrap()
            .digest
            .clone();
        b.remediation = vec![RemediationAdvice::Tier2VerifiedPatch {
            patch_ref: aid("ev-1"),
            diff_digest: ev_dg,
        }];
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(InvalidEvidenceReason::RemediationMismatch(_))
            ),
            "non-PatchDiff Tier2VerifiedPatch must fail with RemediationMismatch"
        );

        // 4b. Mismatched diff_digest on real PatchDiff artifact.
        b.artifacts.push(patch_rec);
        b.remediation = vec![RemediationAdvice::Tier2VerifiedPatch {
            patch_ref: aid("patch-art"),
            diff_digest: d('9'),
        }];
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(InvalidEvidenceReason::RemediationMismatch(_))
            ),
            "mismatched diff_digest Tier2VerifiedPatch must fail with RemediationMismatch"
        );

        // 4c. Matching PatchDiff digest but verdict is NOT ValidatedFix.
        b.remediation = vec![RemediationAdvice::Tier2VerifiedPatch {
            patch_ref: aid("patch-art"),
            diff_digest: diff_dg,
        }];
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(InvalidEvidenceReason::RemediationMismatch(_))
            ),
            "Tier2VerifiedPatch on non-ValidatedFix must fail with RemediationMismatch"
        );
    }

    // 5. PureDecisionEngine error mapping: FactIdentityMismatch must NOT map to RemediationMismatch.
    {
        let (mut b, _) =
            build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![], vec![], None);
        b.facts.push(fact(
            "wrong-att",
            "cand-w1",
            FactClaim::StaticReachableWitness,
            ProofOrigin::Static,
            BTreeSet::from([aid("ev-1")]),
        ));
        let (mb, sb) = sign_bundle(&signer, &b);
        assert_eq!(
            verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
            VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(
                "attempt_id"
            ))
        );
    }

    // 6. FixStarted.frozen_base disagreeing with recomputed base_assessment MUST fail.
    {
        let fix_prefix = vec![
            StoredTransition {
                attempt_id: att.clone(),
                seq: 1,
                event_id: EventId::parse("ef-1").unwrap(),
                payload_digest: d('1'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Analyzing,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 2,
                event_id: EventId::parse("ef-2").unwrap(),
                payload_digest: d('2'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Deciding,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 3,
                event_id: EventId::parse("ef-3").unwrap(),
                payload_digest: d('3'),
                effect: TransitionEffect::FixStarted {
                    frozen_base: BaseAssessmentSnapshot {
                        rule_id: DecisionRuleId::RImpact,
                        verdict: FinalVerdict::DemonstratedImpact,
                        proof_origin: ProofOrigin::RuntimeObserved,
                    },
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 4,
                event_id: EventId::parse("ef-4").unwrap(),
                payload_digest: d('4'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Deciding,
                },
            },
            StoredTransition {
                attempt_id: att.clone(),
                seq: 5,
                event_id: EventId::parse("ef-5").unwrap(),
                payload_digest: d('5'),
                effect: TransitionEffect::Moved {
                    to: PipelineState::Sealing,
                },
            },
        ];
        // Base bundle has NO runtime impact (recomputed base is R-Default / NeedsHumanReview).
        let (mut b, _) =
            build_valid_bundle(&mut cas, &fix_prefix, vec![], vec![], vec![], vec![], None);
        b.static_only = false;
        let (mb, sb) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(_))
            ),
            "mismatched FixStarted.frozen_base must be rejected"
        );

        // 7. static_only: true bundle containing dynamic/model/fix transitions MUST fail.
        b.static_only = true;
        let (mb_so, sb_so) = sign_bundle(&signer, &b);
        assert!(
            matches!(
                verify_bundle_offline(&mb_so, &sb_so, &cas, &tp, &exp),
                VerificationResult::InvalidEvidence(
                    InvalidEvidenceReason::TransitionPrefixInvalid(_)
                )
            ),
            "static_only bundle with FixStarted transition must be rejected"
        );
        // Ensure canonical roundtrip sanity on decoded bundle.
        assert!(
            decode_evidence_bundle(&mb_so, 2 * 1024 * 1024)
                .unwrap()
                .static_only
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p1_budgets_settle_tokens_is_atomic_on_overspend() {
    use core_policy::Budgets;

    let mut budgets = Budgets::new(2, 10, 1_000, 1);
    let mut r = budgets.reserve_tokens(5, 10).unwrap();
    assert_eq!(
        budgets.settle_tokens(&mut r, Some(11)),
        Err(PolicyError::BudgetExhausted(
            "attested tokens exceeded max_tokens"
        ))
    );
    // Zero state mutation on overspend: reservation remains held and unsettled.
    assert_eq!(budgets.accounted_tokens(), 5);
    assert_eq!(budgets.settle_tokens(&mut r, Some(4)), Ok(()));
    assert_eq!(budgets.accounted_tokens(), 4);
}

#[test]
fn p1_tier1_upgrade_struct_exposes_validated_getters() {
    use core_policy::Tier1Upgrade;

    let u =
        Tier1Upgrade::new("@scope/pkg", "1.2.3", ">=1.2.4", Some("1.2.4".into()), true).unwrap();
    assert_eq!(u.package(), "@scope/pkg");
    assert_eq!(u.installed(), "1.2.3");
    assert_eq!(u.fixed_range(), ">=1.2.4");
    assert_eq!(u.fixed_version(), Some("1.2.4"));
    assert!(u.direct());
    assert!(matches!(
        RemediationAdvice::Tier1Upgrade(u),
        RemediationAdvice::Tier1Upgrade(_)
    ));
    assert!(Tier1Upgrade::new("Bad Pkg", "1.2.3", ">=1.2.4", None, true).is_err());
}

#[test]
fn p1_policy_gate_grant_constructor_and_getters() {
    use core_policy::{CapabilityGrant, Operation, Role, SessionId};

    let sess = SessionId::parse("sess-p1").unwrap();
    let att = AttemptId::parse("att-p1").unwrap();
    let rev = sha('a');

    assert_eq!(
        CapabilityGrant::issue(
            sess.clone(),
            Role::Quarantined,
            att.clone(),
            rev.clone(),
            Operation::ReadSymbolSlice,
            1024,
            1000,
        ),
        Err(PolicyError::CapabilityDenied(
            "quarantined role has zero tool access"
        ))
    );
    assert_eq!(
        CapabilityGrant::issue(
            sess.clone(),
            Role::Investigator,
            att.clone(),
            rev.clone(),
            Operation::ReadSymbolSlice,
            0,
            1000,
        ),
        Err(PolicyError::CapabilityDenied(
            "max_read_limit must be positive"
        ))
    );
    assert_eq!(
        CapabilityGrant::issue(
            sess.clone(),
            Role::Investigator,
            att.clone(),
            rev.clone(),
            Operation::ReadSymbolSlice,
            1024,
            0,
        ),
        Err(PolicyError::CapabilityDenied(
            "expires_at_ms must be positive"
        ))
    );

    let mut grant = CapabilityGrant::issue(
        sess.clone(),
        Role::Investigator,
        att.clone(),
        rev.clone(),
        Operation::ReadSymbolSlice,
        1024,
        1000,
    )
    .unwrap();
    assert_eq!(grant.session_id(), &sess);
    assert_eq!(grant.role(), Role::Investigator);
    assert_eq!(grant.attempt_id(), &att);
    assert_eq!(grant.revision(), &rev);
    assert_eq!(grant.operation(), Operation::ReadSymbolSlice);
    assert_eq!(grant.max_read_limit(), 1024);
    assert_eq!(grant.expires_at_ms(), 1000);
    assert!(!grant.is_revoked());
    grant.revoke();
    assert!(grant.is_revoked());
}

#[test]
fn pass2a_p2_3_verify_bundle_offline_rejects_non_run_record_observed_ref() {
    let dir = temp_dir("pass2a-p2-3-obs");
    let mut cas = FsArtifactStore::open(dir.join("cas")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let att = AttemptId::parse("att-w1").unwrap();
    let prefix = legal_sealing_prefix(&att);
    let run = make_run(
        "r-obs-kind",
        None,
        VerdictSubject::Base,
        d('b'),
        None,
        d('1'),
        d('2'),
        d('3'),
        AssertionResult::Pass,
        "ev-1",
        Some("ev-1"), // ev-1 is ArtifactKind::StaticEvidence, NOT RunRecord
    );
    let (bundle, policy) =
        build_valid_bundle(&mut cas, &prefix, vec![], vec![], vec![run], vec![], None);
    let (mb, sb) = sign_bundle(&signer, &bundle);
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att);
    let res = verify_bundle_offline(&mb, &sb, &cas, &tp, &exp);
    assert!(
        matches!(
            res,
            VerificationResult::InvalidEvidence(InvalidEvidenceReason::DecisionMismatch(_))
        ),
        "observed_ref pointing to StaticEvidence must be rejected, got {res:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

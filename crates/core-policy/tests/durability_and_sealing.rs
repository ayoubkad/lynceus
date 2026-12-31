//! Milestone 2 acceptance tests (`docs/Architecture.md` v3.1 §9, §10, §12).
//!
//! Covers: E-A, E-B, E-C, E-G, X-07, X-08, X-11, X-13, key permissions,
//! WAL/FULL/FK pragma verification, and crash recovery (§10.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use core_policy::{
    ArtifactId, ArtifactKind, ArtifactRecord, ArtifactStore, AttemptContext, AttemptEvent,
    AttemptId, BundleMitigation, BundlePatch, CandidateId, CheckResult, CoverageCheck,
    CoverageReport, DecisionEngine, DecisionInput, DecisionRuleId, DependencyRecord,
    DependencyTreatment, EVIDENCE_BUNDLE_SCHEMA_V3_1, Ed25519SealProvider, EventId, EvidenceBundle,
    Fact, FactClaim, FactStatus, FinalVerdict, FsArtifactStore, GitCommitSha,
    InvalidEvidenceReason, JcsValue, LedgerStore, MitigationStatus, NonEmptyString, ObligationKind,
    OpaqueSymbolId, PatchStatus, PipelineState, PolicyError, PolicySpec, PolicyVersion,
    ProofOrigin, Provenance, PureDecisionEngine, RecoveryAction, Relevance, RemediationAdvice,
    RepoId, SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM, SEAL_SIGNATURE_ALGORITHM,
    Seal, SealEnvelope, SealProvider, SealedVerdictRecord, Sha256Digest, SourceType,
    SqliteLedgerStore, StoredTransition, TargetResolution, TestRecord, TestStatus,
    TransitionEffect, TransitionEnvelope, TransitionGuards, TrustLevel, TrustPolicy,
    VerdictSubject, VerificationExpectations, VerificationResult, decode_evidence_bundle,
    encode_coverage_report, encode_evidence_bundle, encode_seal, parse_strict_json,
    publish_bundle_atomic, sha256_digest, to_jcs_bytes, verify_bundle_offline,
};
use rusqlite::Connection;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("lynceus-m2-{prefix}-{pid}-{n}"));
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

fn complete_coverage() -> CoverageReport {
    CoverageReport {
        report_id: ne("cov-m2"),
        entry_inventory_verified: true,
        checks: ObligationKind::ALL
            .into_iter()
            .map(|obligation| CoverageCheck {
                obligation,
                subject_id: ne("mod:root"),
                result: CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid("budgets")],
                reason: None,
            })
            .collect(),
        dependencies: vec![DependencyRecord {
            id: ne("dep:core"),
            relevance: Relevance::Relevant,
            treatment: DependencyTreatment::Analyzed,
            evidence_ref: Some(aid("budgets")),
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
        allow_unverified_guidance_tier3: false,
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

fn advance_to_sealing(ledger: &mut dyn LedgerStore, att: &AttemptId) -> AttemptContext {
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
                event_id: EventId::parse("e-analyzed").unwrap(),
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
    assert_eq!(ctx.state, PipelineState::Deciding);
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
    assert_eq!(ctx.state, PipelineState::Sealing);
    ctx
}

fn build_bundle_and_artifacts(
    cas: &mut dyn ArtifactStore,
    ledger: &mut SqliteLedgerStore,
    att: &AttemptId,
    frozen_seq: u64,
) -> (EvidenceBundle, PolicySpec) {
    let cov = complete_coverage();
    let cov_bytes = encode_coverage_report(&cov).unwrap();
    let cov_digest = sha256_digest(&cov_bytes);
    let prov = Provenance::new(
        [TrustLevel::UntrustedRepo],
        Vec::<ArtifactId>::new(),
        ne("core-intel"),
        ne("0.1"),
    );
    let cov_rec = cas
        .put_immutable(
            aid("cov-1"),
            ArtifactKind::CoverageReport,
            &cov_bytes,
            &cov_digest,
            prov.clone(),
        )
        .unwrap();
    ledger.record_artifact_link(att, &cov_rec).unwrap();

    let budgets_bytes = br#"{"max_steps":20,"max_tokens":10000}"#;
    let budgets_digest = sha256_digest(budgets_bytes);
    let budgets_rec = cas
        .put_immutable(
            aid("budgets"),
            ArtifactKind::StaticEvidence,
            budgets_bytes,
            &budgets_digest,
            prov.clone(),
        )
        .unwrap();
    ledger.record_artifact_link(att, &budgets_rec).unwrap();

    let abs_bytes = br#"{"exhaustive_absence":true}"#;
    let abs_digest = sha256_digest(abs_bytes);
    let abs_rec = cas
        .put_immutable(
            aid("abs-1"),
            ArtifactKind::StaticEvidence,
            abs_bytes,
            &abs_digest,
            prov,
        )
        .unwrap();
    ledger.record_artifact_link(att, &abs_rec).unwrap();

    let policy = policy_spec();
    let f = Fact {
        attempt_id: att.clone(),
        candidate_id: CandidateId::parse("cand-m2").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        claim: FactClaim::StaticAbsenceProof,
        subject: VerdictSubject::Base,
        origin: ProofOrigin::Static,
        status: FactStatus::Admissible,
        evidence_refs: BTreeSet::from([aid("abs-1")]),
    };

    let rem = vec![
        RemediationAdvice::tier1_upgrade(
            "lodash",
            "4.17.20",
            ">=4.17.21",
            Some("4.17.21".into()),
            true,
        )
        .unwrap(),
    ];

    let dec = PureDecisionEngine
        .evaluate(&DecisionInput {
            attempt_id: att.clone(),
            candidate_id: CandidateId::parse("cand-m2").unwrap(),
            repo_revision: sha('a'),
            base_tree_digest: d('b'),
            scope_digest: d('c'),
            target_resolution: TargetResolution::Resolved,
            target_symbol_id: Some(OpaqueSymbolId::parse("sym-42").unwrap()),
            policy: policy.clone(),
            coverage: cov,
            facts: vec![f.clone()],
            obligations: vec![],
            incidents: BTreeSet::new(),
            static_only: true,
            mitigation: None,
            frozen_base_assessment: None,
            patch_status: PatchStatus::NotRequested,
            fix_comparison: None,
            remediation: rem.clone(),
            caveats: vec![],
            uncertainty_reasons: vec![],
        })
        .unwrap();

    let bundle = EvidenceBundle {
        schema_version: ne(EVIDENCE_BUNDLE_SCHEMA_V3_1),
        attempt_id: att.clone(),
        candidate_id: CandidateId::parse("cand-m2").unwrap(),
        source_type: SourceType::Sarif,
        source_record_digest: d('7'),
        repo_id: RepoId::parse("repo-1").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        target_resolution: TargetResolution::Resolved,
        target_symbol_id: Some(OpaqueSymbolId::parse("sym-42").unwrap()),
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
        coverage_assumptions: vec![ne("assumption-b"), ne("assumption-a")],
        coverage_report_ref: aid("cov-1"),
        validated_path_ids: vec![vec![ne("entry"), ne("mid"), ne("sink")]],
        static_certificate_ref: Some(aid("abs-1")),
        mitigation_symbol_id: None,
        mitigation: BundleMitigation {
            status: MitigationStatus::NotInvoked,
            invoked_and_anchored: false,
            validated_path_count: 0,
            dominance_ref: None,
            all_paths_ref: None,
            control_run_ref: None,
        },
        patch: BundlePatch {
            status: PatchStatus::NotRequested,
            diff_digest: None,
            applied_tree_digest: None,
            application_ref: None,
        },
        remediation: rem,
        comparison_id: None,
        regression_scope_ref: None,
        before_security: empty_test_record(),
        before_regression: empty_test_record(),
        after_security: empty_test_record(),
        after_regression: empty_test_record(),
        runs: vec![],
        incidents: BTreeSet::new(),
        obligations: vec![],
        budgets_ref: aid("budgets"),
        routing_ref: None,
        transitions_ref: aid("transitions"),
        frozen_seq,
        artifacts: vec![abs_rec, budgets_rec, cov_rec],
    };

    (bundle, policy)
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

fn expectations_for(
    att: &AttemptId,
    bundle_digest: Option<Sha256Digest>,
) -> VerificationExpectations {
    VerificationExpectations {
        expected_attempt_id: att.clone(),
        expected_candidate_id: Some(CandidateId::parse("cand-m2").unwrap()),
        expected_repo_revision: Some(sha('a')),
        expected_bundle_digest: bundle_digest,
    }
}

// --- E-A: Intact bundle replays identically offline ---

#[test]
fn e_a_intact_sealed_bundle_verifies_and_reproduces_decision_offline() {
    let dir = temp_dir("e-a");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();

    let (jm, sync, fk) = ledger.durability_pragmas().unwrap();
    assert_eq!(jm.to_ascii_lowercase(), "wal");
    assert_eq!(sync, 2); // FULL
    assert_eq!(fk, 1); // ON

    let key_path = dir.join("operator.key");
    let signer = Ed25519SealProvider::generate_and_save_key(&key_path, ne("op-1")).unwrap();
    // Must refuse to overwrite existing key.
    assert!(matches!(
        Ed25519SealProvider::generate_and_save_key(&key_path, ne("op-1")),
        Err(PolicyError::KeyAlreadyExists(_))
    ));
    let reloaded = Ed25519SealProvider::load_key(&key_path, ne("op-1")).unwrap();
    assert_eq!(reloaded.public_key_bytes(), signer.public_key_bytes());

    let att = AttemptId::parse("att-ea").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());

    let (verdict_rec, manifest_bytes, seal_bytes) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-30T16:45:00Z"),
        EventId::parse("e-final").unwrap(),
        EventId::parse("e-block").unwrap(),
    )
    .unwrap();

    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att, Some(verdict_rec.manifest_digest.clone()));
    let res = verify_bundle_offline(&manifest_bytes, &seal_bytes, &cas, &tp, &exp);
    match res {
        VerificationResult::ValidEvidence(reproduced) => {
            assert_eq!(reproduced.verdict, FinalVerdict::DismissedUnreachable);
            assert_eq!(reproduced.decision_rule_id, DecisionRuleId::RAbsence);
            assert_eq!(reproduced.proof_origin, ProofOrigin::Static);
            assert!(reproduced.advisory);
        }
        VerificationResult::InvalidEvidence(r) => panic!("expected ValidEvidence, got {r:?}"),
    }

    // Recovery on finalized bundle reports FinalizedVerified.
    let rec_action = ledger
        .recover_attempt(
            &att,
            &cas,
            &tp,
            &exp,
            EventId::parse("e-int").unwrap(),
            d('0'),
        )
        .unwrap();
    assert_eq!(rec_action, RecoveryAction::FinalizedVerified);

    let _ = fs::remove_dir_all(&dir);
}

// --- E-B: Tampering with verdict/policy/revision/remediation/artifact rejected ---

#[test]
fn e_b_tampered_bundle_or_artifact_rejected_even_with_recomputed_hashes() {
    let dir = temp_dir("e-b");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();
    let attacker = Ed25519SealProvider::generate(ne("op-1")).unwrap();

    let att = AttemptId::parse("att-eb").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    let (_rec, manifest_bytes, seal_bytes) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-30T16:45:00Z"),
        EventId::parse("e-final").unwrap(),
        EventId::parse("e-block").unwrap(),
    )
    .unwrap();
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att, None);

    // 1. Tamper verdict and recompute seal's bundle_digest (keeping original signature).
    let mut tampered = decode_evidence_bundle(&manifest_bytes, 1024 * 1024).unwrap();
    tampered.verdict = FinalVerdict::ConfirmedReachable;
    let tampered_bytes = encode_evidence_bundle(&tampered).unwrap();
    let mut fake_seal = core_policy::decode_seal(&seal_bytes, 16 * 1024).unwrap();
    fake_seal.bundle_digest = sha256_digest(&tampered_bytes);
    let fake_seal_bytes = encode_seal(&fake_seal).unwrap();
    assert!(matches!(
        verify_bundle_offline(&tampered_bytes, &fake_seal_bytes, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::InvalidSignature(_))
    ));

    // 2. Attacker re-signs tampered policy/revision/remediation with rogue key.
    let mut tampered_rev = decode_evidence_bundle(&manifest_bytes, 1024 * 1024).unwrap();
    tampered_rev.repo_revision = sha('f');
    tampered_rev.remediation.clear();
    let tr_bytes = encode_evidence_bundle(&tampered_rev).unwrap();
    let rogue_seal = attacker
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: ne("op-1"),
            sealed_at_rfc3339: ne("2026-12-30T16:45:00Z"),
            bundle_digest: sha256_digest(&tr_bytes),
        })
        .unwrap();
    let rogue_seal_bytes = encode_seal(&rogue_seal).unwrap();
    let mut exp_any_rev = exp.clone();
    exp_any_rev.expected_repo_revision = None;
    assert!(matches!(
        verify_bundle_offline(&tr_bytes, &rogue_seal_bytes, &cas, &tp, &exp_any_rev),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::InvalidSignature(_))
    ));

    // 3. Tamper underlying CAS object on disk directly.
    let abs_digest = decode_evidence_bundle(&manifest_bytes, 1024 * 1024)
        .unwrap()
        .artifacts
        .into_iter()
        .find(|a| a.id == aid("abs-1"))
        .unwrap()
        .digest;
    let hex = abs_digest.as_str();
    let obj_path = dir.join("objects/sha256").join(&hex[..2]).join(hex);
    fs::write(&obj_path, b"corrupted").unwrap();
    assert!(matches!(
        verify_bundle_offline(&manifest_bytes, &seal_bytes, &cas, &tp, &exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactIntegrityMismatch(_))
    ));

    // Finalized attempt recovery reports CorruptedFinalized (never rewrites history!).
    assert!(matches!(
        ledger
            .recover_attempt(
                &att,
                &cas,
                &tp,
                &exp,
                EventId::parse("e-rec").unwrap(),
                d('0')
            )
            .unwrap(),
        RecoveryAction::CorruptedFinalized(_)
    ));

    let _ = fs::remove_dir_all(&dir);
}

// --- E-C: Missing artifact, unknown key, wrong attempt rejected ---

#[test]
fn e_c_missing_report_unknown_key_and_wrong_attempt_rejected() {
    let dir = temp_dir("e-c");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-unknown")).unwrap();

    let att = AttemptId::parse("att-ec").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    let (_rec, manifest_bytes, seal_bytes) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-30T16:45:00Z"),
        EventId::parse("e-final").unwrap(),
        EventId::parse("e-block").unwrap(),
    )
    .unwrap();

    // Unknown key.
    let tp_no_key = TrustPolicy {
        allowed_keys: BTreeMap::new(),
        revoked_key_ids: BTreeSet::new(),
        trusted_policies: BTreeMap::from([(
            (policy.version.clone(), policy.digest.clone()),
            policy.clone(),
        )]),
        max_manifest_bytes: 1024 * 1024,
        max_seal_bytes: 16 * 1024,
        max_artifact_bytes: 1024 * 1024,
        revocation_state_fresh: true,
    };
    assert!(matches!(
        verify_bundle_offline(
            &manifest_bytes,
            &seal_bytes,
            &cas,
            &tp_no_key,
            &expectations_for(&att, None)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::UnknownKey(_))
    ));

    // Wrong expected attempt_id.
    let tp = trust_policy_for(&signer, &policy);
    let wrong_exp = expectations_for(&AttemptId::parse("att-other").unwrap(), None);
    assert!(matches!(
        verify_bundle_offline(&manifest_bytes, &seal_bytes, &cas, &tp, &wrong_exp),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::IdentityMismatch("attempt_id"))
    ));

    // Missing coverage report artifact.
    let empty_cas = FsArtifactStore::open(dir.join("empty-cas")).unwrap();
    assert!(matches!(
        verify_bundle_offline(
            &manifest_bytes,
            &seal_bytes,
            &empty_cas,
            &tp,
            &expectations_for(&att, None)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::ArtifactMissing(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

// --- E-G: Append-only triggers block UPDATE/DELETE/INSERT OR REPLACE & signer failure blocks pub ---

struct FailingSigner {
    key_id: NonEmptyString,
}

impl SealProvider for FailingSigner {
    fn public_key_id(&self) -> &NonEmptyString {
        &self.key_id
    }
    fn sign_envelope(&self, _envelope: &SealEnvelope) -> Result<Seal, PolicyError> {
        Err(PolicyError::AdapterFailure("signer offline".into()))
    }
    fn verify_envelope(
        &self,
        _: &NonEmptyString,
        _: &Sha256Digest,
        _: &Seal,
    ) -> Result<(), PolicyError> {
        Err(PolicyError::InvalidSignature("signer offline"))
    }
}

#[test]
fn e_g_triggers_block_rewrite_and_signer_failure_blocks_publication() {
    let dir = temp_dir("e-g");
    let db_path = dir.join("ledger.sqlite");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(&db_path).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();

    // Signer outage -> PublicationBlocked, NO verdict, NO unsigned downgrade.
    let att_fail = AttemptId::parse("att-eg-fail").unwrap();
    let ctx_fail = advance_to_sealing(&mut ledger, &att_fail);
    let (bundle_fail, _) = build_bundle_and_artifacts(
        &mut cas,
        &mut ledger,
        &att_fail,
        ctx_fail.frozen_seq.unwrap(),
    );
    let fail_signer = FailingSigner { key_id: ne("op-1") };
    assert_eq!(
        publish_bundle_atomic(
            &mut ledger,
            &mut cas,
            &fail_signer,
            &bundle_fail,
            ne("2026-12-30T16:45:00Z"),
            EventId::parse("e-final").unwrap(),
            EventId::parse("e-block").unwrap(),
        ),
        Err(PolicyError::AdapterFailure("signer offline".into()))
    );
    assert_eq!(
        ledger.load_attempt(&att_fail).unwrap().unwrap().state,
        PipelineState::PublicationBlocked
    );
    assert!(ledger.load_verdict(&att_fail).unwrap().is_none());

    // Finalize another attempt, then prove SQL UPDATE / DELETE / INSERT OR REPLACE all fail.
    let att = AttemptId::parse("att-eg-ok").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, _) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-30T16:45:00Z"),
        EventId::parse("e-final-ok").unwrap(),
        EventId::parse("e-block-ok").unwrap(),
    )
    .unwrap();

    let raw = Connection::open(&db_path).unwrap();
    let final_seq = ledger.load_attempt(&att).unwrap().unwrap().seq;
    let trans_before = ledger.load_transitions_prefix(&att, final_seq).unwrap();
    let verdict_before = ledger.load_verdict(&att).unwrap().unwrap();
    let assert_trigger_abort = |res: rusqlite::Result<usize>| match res {
        Err(rusqlite::Error::SqliteFailure(err, Some(msg))) => {
            assert_eq!(err.code, rusqlite::ErrorCode::ConstraintViolation);
            assert!(
                msg.contains("append-only") || msg.contains("immutable") || msg.contains("forbid"),
                "unexpected trigger message: {msg}"
            );
        }
        other => panic!("expected append-only constraint violation, got {other:?}"),
    };
    assert_trigger_abort(raw.execute(
        "UPDATE transitions SET effect_json = '{}' WHERE attempt_id = 'att-eg-ok'",
        [],
    ));
    assert_trigger_abort(raw.execute("DELETE FROM transitions WHERE attempt_id = 'att-eg-ok'", []));
    assert_trigger_abort(raw.execute(
        "INSERT OR REPLACE INTO transitions (attempt_id, seq, event_id, payload_digest, from_state, to_state, effect_json)
         VALUES ('att-eg-ok', 1, 'e-start', '1111111111111111111111111111111111111111111111111111111111111111', 'Queued', 'Analyzing', '{}')",
        [],
    ));
    assert_trigger_abort(raw.execute(
        "UPDATE sealed_verdicts SET manifest_digest = 'dead' WHERE attempt_id = 'att-eg-ok'",
        [],
    ));
    assert_trigger_abort(raw.execute(
        "DELETE FROM sealed_verdicts WHERE attempt_id = 'att-eg-ok'",
        [],
    ));
    assert_trigger_abort(raw.execute(
        "INSERT OR REPLACE INTO sealed_verdicts (attempt_id, manifest_digest, bundle_digest, seal_json, frozen_seq)
         VALUES ('att-eg-ok', 'a', 'b', '{}', 1)",
        [],
    ));
    // Verify zero state mutation after all 6 rejected SQL rewrites.
    assert_eq!(
        ledger.load_transitions_prefix(&att, final_seq).unwrap(),
        trans_before
    );
    assert_eq!(ledger.load_verdict(&att).unwrap(), Some(verdict_before));

    let _ = fs::remove_dir_all(&dir);
}

// --- X-07: Crash before commit (0 visible) & after commit / lost ack (1 visible, no duplicate) ---

#[test]
fn x_07_crash_before_and_after_commit_and_idempotent_retry() {
    let dir = temp_dir("x-07");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-1")).unwrap();

    // Crash BEFORE final commit (signer fails -> PublicationBlocked, 0 verdicts visible).
    let att = AttemptId::parse("att-x07").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    let fail_signer = FailingSigner { key_id: ne("op-1") };
    assert_eq!(
        publish_bundle_atomic(
            &mut ledger,
            &mut cas,
            &fail_signer,
            &bundle,
            ne("2026-12-30T16:50:00Z"),
            EventId::parse("e-fin-1").unwrap(),
            EventId::parse("e-blk-1").unwrap(),
        ),
        Err(PolicyError::AdapterFailure("signer offline".into()))
    );
    assert!(ledger.load_verdict(&att).unwrap().is_none());

    // Recover -> RetrySealingFromIntent with exact frozen bundle_digest.
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att, None);
    let intent_before = match ledger
        .recover_attempt(
            &att,
            &cas,
            &tp,
            &exp,
            EventId::parse("e-int").unwrap(),
            d('0'),
        )
        .unwrap()
    {
        RecoveryAction::RetrySealingFromIntent(i) => i,
        other => panic!("expected RetrySealingFromIntent, got {other:?}"),
    };

    // Move PublicationBlocked -> Sealing, retry with healthy signer -> identical bundle_digest!
    let blocked = ledger.load_attempt(&att).unwrap().unwrap();
    ledger
        .append_event(
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-retry-1").unwrap(),
                expected_state: blocked.state,
                expected_seq: blocked.seq,
                payload_digest: intent_before.bundle_digest.clone(),
                event: AttemptEvent::RetrySealing,
            },
            &TransitionGuards {
                frozen_content_reproducible: true,
                ..TransitionGuards::default()
            },
        )
        .unwrap();

    let (verdict_rec, _, _) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        intent_before.sealed_at_rfc3339,
        EventId::parse("e-fin-2").unwrap(),
        EventId::parse("e-blk-2").unwrap(),
    )
    .unwrap();
    assert_eq!(verdict_rec.manifest_digest, intent_before.bundle_digest);
    assert!(ledger.load_verdict(&att).unwrap().is_some());

    // Simulated lost-ack replay of the exact same final event -> duplicate replay, 1 verdict.
    let finalized = ledger.load_attempt(&att).unwrap().unwrap();
    let replay_env = TransitionEnvelope {
        attempt_id: att.clone(),
        event_id: EventId::parse("e-fin-2").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: finalized.seq - 1,
        payload_digest: verdict_rec.manifest_digest.clone(),
        event: AttemptEvent::CompleteSealing,
    };
    let (replayed, _) = ledger
        .append_event(&replay_env, &TransitionGuards::default())
        .unwrap();
    assert_eq!(replayed.state, PipelineState::Finalized);
    assert_eq!(replayed.seq, finalized.seq);

    // Working-state crash recovery test (Interrupted -> Deciding with scheduling_closed=true).
    let att_work = AttemptId::parse("att-x07-work").unwrap();
    ledger
        .create_attempt(AttemptContext::new_queued(att_work.clone(), 2))
        .unwrap();
    let work_rec = ledger
        .recover_attempt(
            &att_work,
            &cas,
            &tp,
            &expectations_for(&att_work, None),
            EventId::parse("e-crash").unwrap(),
            d('9'),
        )
        .unwrap();
    match work_rec {
        RecoveryAction::InterruptedToDeciding(c) => {
            assert_eq!(c.state, PipelineState::Deciding);
            assert!(c.scheduling_closed);
        }
        other => panic!("expected InterruptedToDeciding, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

// --- X-08: RFC 8785 JCS determinism, UTF-16 ordering, ordered arrays, strict rejection ---

#[test]
fn x_08_jcs_determinism_utf16_order_array_order_and_strict_rejections() {
    // UTF-16 code unit ordering: U+E000 (0xE000) sorts AFTER U+1F600 (high surrogate 0xD83D)!
    // Raw UTF-8 byte order would wrongly sort U+E000 (0xEE ...) BEFORE U+1F600 (0xF0 ...).
    let raw = r#"{"\uE000":1,"\uD83D\uDE00":2}"#;
    let parsed = parse_strict_json(raw.as_bytes(), 1024).unwrap();
    let canonical = String::from_utf8(to_jcs_bytes(&parsed)).unwrap();
    assert_eq!(canonical, "{\"😀\":2,\"\u{e000}\":1}");

    // Strict parser rejections (§9.2) with exact error variants.
    assert!(matches!(
        parse_strict_json(br#"{"a":1,"a":2}"#, 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("duplicate")
    ));
    assert!(matches!(
        parse_strict_json(br#"{"x":1.5}"#, 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("floating-point")
    ));
    assert!(matches!(
        parse_strict_json(br#"{"x":1e2}"#, 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("floating-point")
    ));
    assert!(matches!(
        parse_strict_json(br#"{"x":-0}"#, 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("negative zero")
    ));
    assert_eq!(
        parse_strict_json(br#"{"x":9007199254740992}"#, 1024),
        Err(PolicyError::IntegerOutOfSafeRange(9_007_199_254_740_992))
    );
    assert_eq!(
        parse_strict_json(br#"{"x":-9007199254740992}"#, 1024),
        Err(PolicyError::IntegerOutOfSafeRange(-9_007_199_254_740_992))
    );
    assert!(matches!(
        parse_strict_json(br#"{"x":"\uD800"}"#, 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("surrogate")
    ));
    assert!(matches!(
        parse_strict_json(&[0xff, 0xfe], 1024),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("UTF-8")
    ));
    assert!(matches!(
        parse_strict_json(br#"{"x":9007199254740991}"#, 1024).unwrap(),
        JcsValue::Object(ref m) if m.get("x") == Some(&JcsValue::Int(core_policy::SafeJsonInt::parse(9_007_199_254_740_991).unwrap()))
    ));

    // Ordered arrays MUST NOT be permuted, while sets are canonicalized identically.
    let dir = temp_dir("x-08");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let att = AttemptId::parse("att-x08").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (mut b1, _) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    let mut b2 = b1.clone();
    b2.coverage_assumptions.reverse();
    b2.artifacts.reverse();
    assert_eq!(
        encode_evidence_bundle(&b1).unwrap(),
        encode_evidence_bundle(&b2).unwrap()
    );

    // Reversing ordered path array changes canonical bytes!
    let orig_bytes = encode_evidence_bundle(&b1).unwrap();
    b1.validated_path_ids[0].reverse();
    assert_ne!(orig_bytes, encode_evidence_bundle(&b1).unwrap());

    // Unknown schema field rejected with InvalidSchema.
    let mut bad = String::from_utf8(orig_bytes).unwrap();
    bad.pop();
    bad.push_str(r#","unexpected_field":1}"#);
    assert!(matches!(
        decode_evidence_bundle(bad.as_bytes(), 1024 * 1024),
        Err(PolicyError::InvalidSchema(ref m)) if m.contains("unexpected_field")
    ));

    let _ = fs::remove_dir_all(&dir);
}

// --- X-11: Local sealed_at predating revocation never rescues a revoked key ---

#[test]
fn x_11_revoked_key_rejected_even_when_sealed_at_predates_revocation() {
    let dir = temp_dir("x-11");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-revoked")).unwrap();

    let att = AttemptId::parse("att-x11").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att);
    let (bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att, ctx.frozen_seq.unwrap());
    let (_rec, manifest_bytes, seal_bytes) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2025-01-01T00:00:00Z"), // Predates revocation!
        EventId::parse("e-final").unwrap(),
        EventId::parse("e-block").unwrap(),
    )
    .unwrap();

    let mut tp = trust_policy_for(&signer, &policy);
    tp.revoked_key_ids.insert(ne("op-revoked"));
    assert!(matches!(
        verify_bundle_offline(
            &manifest_bytes,
            &seal_bytes,
            &cas,
            &tp,
            &expectations_for(&att, None)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::RevokedKey(_))
    ));

    // Stale revocation state also fails closed (§9.2).
    tp.revoked_key_ids.clear();
    tp.revocation_state_fresh = false;
    assert!(matches!(
        verify_bundle_offline(
            &manifest_bytes,
            &seal_bytes,
            &cas,
            &tp,
            &expectations_for(&att, None)
        ),
        VerificationResult::InvalidEvidence(InvalidEvidenceReason::RevocationStateStale)
    ));

    let _ = fs::remove_dir_all(&dir);
}

// --- X-13: Shared port contract suite across in-memory AND SQLite/CAS/Ed25519 adapters ---

fn run_artifact_store_contract(store: &mut dyn ArtifactStore) {
    let payload = br#"{"contract":"cas"}"#;
    let dg = sha256_digest(payload);
    let prov = Provenance::new([TrustLevel::UntrustedRepo], [], ne("test"), ne("1.0"));
    let rec = store
        .put_immutable(
            aid("c1"),
            ArtifactKind::StaticEvidence,
            payload,
            &dg,
            prov.clone(),
        )
        .unwrap();
    assert_eq!(rec.length, payload.len() as u64);
    assert!(store.exists(&dg).unwrap());
    assert_eq!(store.get_verified(&dg).unwrap(), payload);
    // Identical write is idempotent; conflicting bytes rejected with zero mutation.
    let dup = store
        .put_immutable(
            aid("c1"),
            ArtifactKind::StaticEvidence,
            payload,
            &dg,
            prov.clone(),
        )
        .unwrap();
    assert_eq!(dup, rec);
    assert!(matches!(
        store.put_immutable(aid("c1"), ArtifactKind::StaticEvidence, b"wrong", &dg, prov),
        Err(PolicyError::ArtifactIntegrityConflict(_))
    ));
    assert_eq!(store.get_verified(&dg).unwrap(), payload);
}

fn run_ledger_store_contract(ledger: &mut dyn LedgerStore, signer: &dyn SealProvider) {
    let att = AttemptId::parse("att-contract").unwrap();
    let ctx = advance_to_sealing(ledger, &att);
    let dg = d('e');
    let seal = signer
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: ne("2026-12-30T16:55:00Z"),
            bundle_digest: dg.clone(),
        })
        .unwrap();
    signer
        .verify_envelope(signer.public_key_id(), &dg, &seal)
        .unwrap();

    let rec = SealedVerdictRecord {
        attempt_id: att.clone(),
        manifest_digest: dg.clone(),
        seal,
        frozen_seq: ctx.frozen_seq.unwrap(),
    };
    let final_env = TransitionEnvelope {
        attempt_id: att.clone(),
        event_id: EventId::parse("e-final").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: dg,
        event: AttemptEvent::CompleteSealing,
    };
    let guards = TransitionGuards {
        seal_commit_succeeded: true,
        ..TransitionGuards::default()
    };
    let finalized = ledger
        .seal_final_verdict(rec.clone(), &final_env, &guards)
        .unwrap();
    assert_eq!(finalized.state, PipelineState::Finalized);
    assert!(matches!(
        ledger.seal_final_verdict(rec, &final_env, &guards),
        Err(PolicyError::VerdictAlreadySealed(_))
    ));
    let prefix = ledger
        .load_transitions_prefix(&att, ctx.frozen_seq.unwrap())
        .unwrap();
    assert_eq!(prefix.len() as u64, ctx.frozen_seq.unwrap());
}

struct FailingCas;

impl ArtifactStore for FailingCas {
    fn put_immutable(
        &mut self,
        _: ArtifactId,
        _: ArtifactKind,
        _: &[u8],
        _: &Sha256Digest,
        _: Provenance,
    ) -> Result<ArtifactRecord, PolicyError> {
        Err(PolicyError::AdapterFailure("disk full".into()))
    }
    fn get_verified(&self, _: &Sha256Digest) -> Result<Vec<u8>, PolicyError> {
        Err(PolicyError::AdapterFailure("disk full".into()))
    }
    fn exists(&self, _: &Sha256Digest) -> Result<bool, PolicyError> {
        Ok(false)
    }
}

struct MemCasContract(BTreeMap<Sha256Digest, Vec<u8>>);
impl ArtifactStore for MemCasContract {
    fn put_immutable(
        &mut self,
        id: ArtifactId,
        kind: ArtifactKind,
        bytes: &[u8],
        expected: &Sha256Digest,
        provenance: Provenance,
    ) -> Result<ArtifactRecord, PolicyError> {
        if &sha256_digest(bytes) != expected {
            return Err(PolicyError::ArtifactIntegrityConflict("digest mismatch"));
        }
        if let Some(prev) = self.0.get(expected)
            && prev != bytes
        {
            return Err(PolicyError::ArtifactIntegrityConflict("conflict"));
        }
        self.0.insert(expected.clone(), bytes.to_vec());
        Ok(ArtifactRecord {
            id,
            kind,
            digest: expected.clone(),
            length: bytes.len() as u64,
            provenance,
        })
    }
    fn get_verified(&self, digest: &Sha256Digest) -> Result<Vec<u8>, PolicyError> {
        let data = self
            .0
            .get(digest)
            .cloned()
            .ok_or(PolicyError::NotFound("artifact"))?;
        if &sha256_digest(&data) != digest {
            return Err(PolicyError::ArtifactIntegrityConflict("corrupted"));
        }
        Ok(data)
    }
    fn exists(&self, digest: &Sha256Digest) -> Result<bool, PolicyError> {
        Ok(self.0.contains_key(digest))
    }
}

struct MemLedgerContract {
    attempts: BTreeMap<AttemptId, AttemptContext>,
    transitions: BTreeMap<AttemptId, Vec<StoredTransition>>,
    verdicts: BTreeMap<AttemptId, SealedVerdictRecord>,
}
impl LedgerStore for MemLedgerContract {
    fn load_attempt(&self, id: &AttemptId) -> Result<Option<AttemptContext>, PolicyError> {
        Ok(self.attempts.get(id).cloned())
    }
    fn create_attempt(&mut self, ctx: AttemptContext) -> Result<(), PolicyError> {
        self.attempts.insert(ctx.attempt_id.clone(), ctx);
        Ok(())
    }
    fn append_event(
        &mut self,
        env: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<(AttemptContext, TransitionEffect), PolicyError> {
        let cur = self
            .attempts
            .get(&env.attempt_id)
            .ok_or(PolicyError::NotFound("attempt"))?;
        let out = core_policy::apply_transition(cur, env, guards)?;
        if !out.replayed_duplicate {
            self.transitions
                .entry(env.attempt_id.clone())
                .or_default()
                .push(StoredTransition {
                    attempt_id: env.attempt_id.clone(),
                    seq: out.context.seq,
                    event_id: env.event_id.clone(),
                    payload_digest: env.payload_digest.clone(),
                    effect: out.effect.clone(),
                });
            self.attempts
                .insert(env.attempt_id.clone(), out.context.clone());
        }
        Ok((out.context, out.effect))
    }
    fn seal_final_verdict(
        &mut self,
        rec: SealedVerdictRecord,
        env: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<AttemptContext, PolicyError> {
        if self.verdicts.contains_key(&rec.attempt_id) {
            return Err(PolicyError::VerdictAlreadySealed(rec.attempt_id));
        }
        let (ctx, _) = self.append_event(env, guards)?;
        self.verdicts.insert(rec.attempt_id.clone(), rec);
        Ok(ctx)
    }
    fn load_verdict(&self, id: &AttemptId) -> Result<Option<SealedVerdictRecord>, PolicyError> {
        Ok(self.verdicts.get(id).cloned())
    }
    fn load_transitions_prefix(
        &self,
        id: &AttemptId,
        max_seq: u64,
    ) -> Result<Vec<StoredTransition>, PolicyError> {
        Ok(self
            .transitions
            .get(id)
            .into_iter()
            .flatten()
            .filter(|t| t.seq <= max_seq)
            .cloned()
            .collect())
    }
}

#[test]
fn x_13_shared_port_contracts_and_failing_storage_produces_zero_partial_pub() {
    let dir = temp_dir("x-13");
    let signer = Ed25519SealProvider::generate(ne("op-c")).unwrap();

    // Run identical contracts on in-memory fakes AND real SQLite/CAS adapters.
    let mut mem_cas = MemCasContract(BTreeMap::new());
    let mut fs_cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    run_artifact_store_contract(&mut mem_cas);
    run_artifact_store_contract(&mut fs_cas);

    let mut mem_ledger = MemLedgerContract {
        attempts: BTreeMap::new(),
        transitions: BTreeMap::new(),
        verdicts: BTreeMap::new(),
    };
    let mut sql_ledger = SqliteLedgerStore::open(dir.join("contract.sqlite")).unwrap();
    run_ledger_store_contract(&mut mem_ledger, &signer);
    run_ledger_store_contract(&mut sql_ledger, &signer);

    // Failing CAS during publish_bundle_atomic yields zero partial verdict.
    let att_f = AttemptId::parse("att-cas-fail").unwrap();
    let ctx_f = advance_to_sealing(&mut sql_ledger, &att_f);
    let (bundle_f, _) = build_bundle_and_artifacts(
        &mut fs_cas,
        &mut sql_ledger,
        &att_f,
        ctx_f.frozen_seq.unwrap(),
    );
    let mut bad_cas = FailingCas;
    assert_eq!(
        publish_bundle_atomic(
            &mut sql_ledger,
            &mut bad_cas,
            &signer,
            &bundle_f,
            ne("2026-12-30T16:55:00Z"),
            EventId::parse("e-f").unwrap(),
            EventId::parse("e-b").unwrap(),
        ),
        Err(PolicyError::AdapterFailure("disk full".into()))
    );
    assert_eq!(
        sql_ledger.load_attempt(&att_f).unwrap().unwrap().state,
        PipelineState::PublicationBlocked
    );
    assert!(sql_ledger.load_verdict(&att_f).unwrap().is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn operator_key_enforces_0600_and_rejects_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("key-perms");
    let key_path = dir.join("operator.key");
    let _ = Ed25519SealProvider::generate_and_save_key(&key_path, ne("op-k")).unwrap();
    let mode = fs::symlink_metadata(&key_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // Reject overly permissive key file.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Ed25519SealProvider::load_key(&key_path, ne("op-k")),
        Err(PolicyError::InvalidKeyFile(_))
    ));

    // Reject symlink.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let link_path = dir.join("link.key");
    symlink(&key_path, &link_path).unwrap();
    assert!(matches!(
        Ed25519SealProvider::load_key(&link_path, ne("op-k")),
        Err(PolicyError::InvalidKeyFile(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn independent_golden_vectors_rfc8785_rfc8032_and_nist_sha256() {
    // NIST FIPS 180-4 SHA-256 golden vectors.
    assert_eq!(
        sha256_digest(b"").as_str(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_digest(b"abc").as_str(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // RFC 8785 §3.2.3 key sorting golden vector (UTF-16 code units).
    let raw = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#;
    let parsed = parse_strict_json(raw.as_bytes(), 1024).unwrap();
    let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
    assert_eq!(String::from_utf8(to_jcs_bytes(&parsed)).unwrap(), expected);

    // RFC 8785 §3.2.2.2 string escaping golden vector.
    let esc_in = "\"\\u0000\\u0008\\u0009\\u000a\\u000c\\u000d\\u001f\\\"\\\\\"";
    let esc_val = parse_strict_json(esc_in.as_bytes(), 256).unwrap();
    assert_eq!(
        String::from_utf8(to_jcs_bytes(&esc_val)).unwrap(),
        "\"\\u0000\\b\\t\\n\\f\\r\\u001f\\\"\\\\\""
    );

    // RFC 8032 §7.1 Test Vector 1 public key derivation from 32-byte seed.
    let seed: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let expected_pk: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let provider = Ed25519SealProvider::from_seed_bytes(ne("rfc8032-tv1"), &seed);
    assert_eq!(provider.public_key_bytes(), expected_pk);

    // Sign a canonical unsigned envelope with the RFC 8032 TV1 key and verify strict acceptance
    // plus rejection of a single flipped signature bit.
    let tv1_seal = provider
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: ne("rfc8032-tv1"),
            sealed_at_rfc3339: ne("2026-12-30T16:45:00Z"),
            bundle_digest: d('a'),
        })
        .unwrap();
    assert_eq!(
        core_policy::verify_seal_with_public_key(
            &expected_pk,
            &ne("rfc8032-tv1"),
            &d('a'),
            &tv1_seal
        ),
        Ok(())
    );
    let mut flipped_b64 = tv1_seal.signature_b64.as_str().to_owned();
    let flip = if flipped_b64.starts_with('A') {
        'B'
    } else {
        'A'
    };
    flipped_b64.replace_range(0..1, &flip.to_string());
    let mut bad_seal = tv1_seal;
    bad_seal.signature_b64 = ne(&flipped_b64);
    assert_eq!(
        core_policy::verify_seal_with_public_key(
            &expected_pk,
            &ne("rfc8032-tv1"),
            &d('a'),
            &bad_seal
        ),
        Err(PolicyError::InvalidSignature(
            "Ed25519 signature verification failed"
        ))
    );
}

#[test]
fn x_09_sandbox_containers_registry_persists_across_ledger_reopen() {
    let dir = temp_dir("sandbox-containers");
    let ledger_path = dir.join("ledger.sqlite");
    let att = AttemptId::parse("att-sc-1").unwrap();
    let att2 = AttemptId::parse("att-sc-2").unwrap();

    {
        let mut ledger = SqliteLedgerStore::open(&ledger_path).unwrap();
        ledger
            .create_attempt(AttemptContext::new_queued(att.clone(), 2))
            .unwrap();
        ledger
            .create_attempt(AttemptContext::new_queued(att2.clone(), 2))
            .unwrap();
        ledger
            .register_sandbox_container(&att, "cid-1", "reachability", 100)
            .unwrap();
        // Idempotent duplicate for same attempt and active state.
        ledger
            .register_sandbox_container(&att, "cid-1", "reachability", 100)
            .unwrap();
        // Cross-attempt collision rejected.
        assert!(
            ledger
                .register_sandbox_container(&att2, "cid-1", "reachability", 101)
                .is_err()
        );
    }

    // Reopen simulates process restart.
    let mut reopened = SqliteLedgerStore::open(&ledger_path).unwrap();
    let active = reopened.list_active_sandbox_containers().unwrap();
    assert_eq!(
        active,
        vec![(att, "cid-1".to_owned(), "reachability".to_owned(), 100)]
    );
    assert!(
        reopened
            .mark_sandbox_container_removed("cid-1", 250)
            .unwrap()
    );
    assert!(
        !reopened
            .mark_sandbox_container_removed("cid-1", 260)
            .unwrap()
    );
    assert!(
        reopened
            .list_active_sandbox_containers()
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}

// --- Wave 4A / P1: seal_final_verdict digest parity & stale transitions_ref ---

#[test]
fn p1_seal_final_verdict_enforces_digest_parity_and_publish_replaces_stale_transitions_ref() {
    let dir = temp_dir("p1-ledger");
    let mut cas = FsArtifactStore::open(dir.join("objects/sha256")).unwrap();
    let mut ledger = SqliteLedgerStore::open(dir.join("ledger.sqlite")).unwrap();
    let signer = Ed25519SealProvider::generate(ne("op-p1")).unwrap();

    // 1. seal_final_verdict rejects manifest_digest != seal.bundle_digest and
    //    final_envelope.payload_digest != manifest_digest with zero DB mutation.
    let att_par = AttemptId::parse("att-p1-parity").unwrap();
    let ctx = advance_to_sealing(&mut ledger, &att_par);
    let frozen_seq = ctx.frozen_seq.unwrap();
    let real_md = d('1');
    let wrong_bd = d('2');
    let bad_seal = signer
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: ne("2026-12-31T12:00:00Z"),
            bundle_digest: wrong_bd,
        })
        .unwrap();
    let env_match_md = TransitionEnvelope {
        attempt_id: att_par.clone(),
        event_id: EventId::parse("e-par-1").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: real_md.clone(),
        event: AttemptEvent::CompleteSealing,
    };
    let fin_guards = TransitionGuards {
        seal_commit_succeeded: true,
        ..TransitionGuards::default()
    };
    assert!(matches!(
        ledger.seal_final_verdict(
            SealedVerdictRecord {
                attempt_id: att_par.clone(),
                manifest_digest: real_md.clone(),
                seal: bad_seal,
                frozen_seq,
            },
            &env_match_md,
            &fin_guards,
        ),
        Err(PolicyError::ArtifactIntegrityConflict(_))
    ));
    assert_eq!(
        ledger.load_attempt(&att_par).unwrap().unwrap().state,
        PipelineState::Sealing
    );
    assert!(ledger.load_verdict(&att_par).unwrap().is_none());

    let ok_seal = signer
        .sign_envelope(&SealEnvelope {
            domain: SEAL_DOMAIN.into(),
            canonicalization_version: SEAL_CANONICALIZATION.into(),
            hash_algorithm: SEAL_HASH_ALGORITHM.into(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.into(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: ne("2026-12-31T12:00:00Z"),
            bundle_digest: real_md.clone(),
        })
        .unwrap();
    let env_wrong_pd = TransitionEnvelope {
        attempt_id: att_par.clone(),
        event_id: EventId::parse("e-par-2").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: d('3'),
        event: AttemptEvent::CompleteSealing,
    };
    assert!(matches!(
        ledger.seal_final_verdict(
            SealedVerdictRecord {
                attempt_id: att_par.clone(),
                manifest_digest: real_md,
                seal: ok_seal,
                frozen_seq,
            },
            &env_wrong_pd,
            &fin_guards,
        ),
        Err(PolicyError::ArtifactIntegrityConflict(_))
    ));
    assert_eq!(
        ledger.load_attempt(&att_par).unwrap().unwrap().state,
        PipelineState::Sealing
    );
    assert!(ledger.load_verdict(&att_par).unwrap().is_none());

    // 2. publish_bundle_atomic MUST NOT keep a stale transitions_ref entry in bundle.artifacts.
    let att_tr = AttemptId::parse("att-p1-stale").unwrap();
    let ctx_tr = advance_to_sealing(&mut ledger, &att_tr);
    let (mut bundle, policy) =
        build_bundle_and_artifacts(&mut cas, &mut ledger, &att_tr, ctx_tr.frozen_seq.unwrap());
    let stale_bytes = b"stale-prefix";
    let stale_dg = sha256_digest(stale_bytes);
    let stale_prov = Provenance::new(
        Vec::<TrustLevel>::new(),
        Vec::<ArtifactId>::new(),
        ne("stale"),
        ne("0"),
    );
    bundle.artifacts.push(ArtifactRecord {
        id: bundle.transitions_ref.clone(),
        kind: ArtifactKind::TransitionPrefix,
        digest: stale_dg.clone(),
        length: stale_bytes.len() as u64,
        provenance: stale_prov,
    });
    let (rec, mb, sb) = publish_bundle_atomic(
        &mut ledger,
        &mut cas,
        &signer,
        &bundle,
        ne("2026-12-31T12:00:00Z"),
        EventId::parse("e-st-fin").unwrap(),
        EventId::parse("e-st-blk").unwrap(),
    )
    .unwrap();
    let decoded = decode_evidence_bundle(&mb, 2 * 1024 * 1024).unwrap();
    let tr_entries: Vec<_> = decoded
        .artifacts
        .iter()
        .filter(|a| a.id == bundle.transitions_ref)
        .collect();
    assert_eq!(tr_entries.len(), 1);
    assert_ne!(
        tr_entries[0].digest, stale_dg,
        "stale transitions_ref survived publish_bundle_atomic"
    );
    let tp = trust_policy_for(&signer, &policy);
    let exp = expectations_for(&att_tr, Some(rec.manifest_digest));
    assert!(matches!(
        verify_bundle_offline(&mb, &sb, &cas, &tp, &exp),
        VerificationResult::ValidEvidence(_)
    ));

    let _ = fs::remove_dir_all(&dir);
}

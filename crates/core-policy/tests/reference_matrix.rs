//! Reference acceptance tests for `core-policy` (`docs/Architecture.md` v3.1 §12).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use core_policy::{
    ArtifactId, ArtifactKind, ArtifactRecord, ArtifactStore, AssertionResult, AttemptContext,
    AttemptEvent, AttemptId, Budgets, CandidateId, CapabilityGrant, CapabilityRequest,
    CertificateKey, CheckResult, ComparisonId, CompletionStatus, CoverageCheck, CoverageIssue,
    CoverageReport, CoverageStatus, DecisionEngine, DecisionInput, DecisionRuleId,
    DefaultPolicyGate, DependencyRecord, DependencyTreatment, EventId, Fact, FactClaim, FactStatus,
    FinalVerdict, FixComparisonInput, GitCommitSha, IncidentCode, LedgerStore, MitigationEvidence,
    MitigationStatus, NetworkMethod, NonEmptyString, ObligationKind, OpaqueSymbolId, Operation,
    PatchStatus, PipelineState, PolicyError, PolicyGate, PolicySpec, PolicyVersion, ProofOrigin,
    Provenance, PureDecisionEngine, Relevance, RemediationAdvice, Reproducibility, Role, RunRecord,
    SafeJsonInt, SandboxPurpose, Seal, SealEnvelope, SealProvider, SealedVerdictRecord, SessionId,
    Sha256Digest, SingleUseAuth, SingleUseAuthRequest, StoredTransition, TargetResolution,
    TestRecord, TestStatus, TransitionEffect, TransitionEnvelope, TransitionGuards, TrustLevel,
    UncertaintyCode, VerdictSubject, apply_transition, can_reuse_certificate,
    recompute_coverage_status,
};

fn digest(ch: char) -> Sha256Digest {
    Sha256Digest::parse(std::iter::repeat_n(ch, 64).collect::<String>()).unwrap()
}

fn sha(ch: char) -> GitCommitSha {
    GitCommitSha::parse(std::iter::repeat_n(ch, 40).collect::<String>()).unwrap()
}

fn ne(s: &str) -> NonEmptyString {
    NonEmptyString::parse(s).unwrap()
}

fn aid(s: &str) -> ArtifactId {
    ArtifactId::parse(s).unwrap()
}

fn complete_coverage() -> CoverageReport {
    CoverageReport {
        report_id: ne("cov-1"),
        entry_inventory_verified: true,
        checks: ObligationKind::ALL
            .into_iter()
            .map(|obligation| CoverageCheck {
                obligation,
                subject_id: ne("mod:root"),
                result: CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid("ev-cov")],
                reason: None,
            })
            .collect(),
        dependencies: vec![DependencyRecord {
            id: ne("dep:core"),
            relevance: Relevance::Relevant,
            treatment: DependencyTreatment::Analyzed,
            evidence_ref: Some(aid("ev-dep")),
        }],
        issues: vec![],
        partial: false,
    }
}

fn base_input() -> DecisionInput {
    DecisionInput {
        attempt_id: AttemptId::parse("att-1").unwrap(),
        candidate_id: CandidateId::parse("cand-1").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: digest('b'),
        scope_digest: digest('c'),
        target_resolution: TargetResolution::Resolved,
        target_symbol_id: Some(OpaqueSymbolId::parse("sym-01").unwrap()),
        policy: PolicySpec {
            version: PolicyVersion::parse("v3.1").unwrap(),
            digest: digest('d'),
            max_seal_retries: 3,
            allow_unverified_guidance_tier3: false,
            is_watch_mode: false,
        },
        coverage: complete_coverage(),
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

fn fact(claim: FactClaim, origin: ProofOrigin, ev: &str) -> Fact {
    Fact {
        attempt_id: AttemptId::parse("att-1").unwrap(),
        candidate_id: CandidateId::parse("cand-1").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: digest('b'),
        scope_digest: digest('c'),
        claim,
        subject: VerdictSubject::Base,
        origin,
        status: FactStatus::Admissible,
        evidence_refs: BTreeSet::from([aid(ev)]),
    }
}

#[expect(clippy::too_many_arguments, reason = "concise test fixture builder")]
fn run_record(
    run_id: &str,
    comparison_id: Option<ComparisonId>,
    subject: VerdictSubject,
    tree_digest: Sha256Digest,
    patch_digest: Option<Sha256Digest>,
    test_digest: Sha256Digest,
    env_digest: Sha256Digest,
    assertion_result: AssertionResult,
) -> RunRecord {
    RunRecord {
        run_id: ne(run_id),
        comparison_id,
        subject,
        tree_digest,
        patch_digest,
        test_digest,
        stimulus_digest: digest('5'),
        oracle_digest: digest('6'),
        environment_digest: env_digest,
        reproducibility: Reproducibility::Reproducible,
        completion: CompletionStatus::Completed,
        assertion_result,
        availability_control_passed: true,
        expected_ref: aid("exp-1"),
        observed_ref: Some(aid(&format!("obs-{run_id}"))),
    }
}

fn valid_fix_comparison() -> FixComparisonInput {
    let cid = ComparisonId::parse("cmp-1").unwrap();
    let diff = digest('9');
    let patched_tree = digest('8');
    let sec_test = digest('1');
    let reg_test = digest('2');
    let env = digest('3');

    FixComparisonInput {
        comparison_id: cid.clone(),
        diff_digest: diff.clone(),
        applied_tree_digest: patched_tree.clone(),
        before_security: TestRecord {
            test_digest: Some(sec_test.clone()),
            oracle_digest: Some(digest('6')),
            status: TestStatus::Fail,
            runs: vec![run_record(
                "sec-before",
                Some(cid.clone()),
                VerdictSubject::Base,
                digest('b'),
                None,
                sec_test.clone(),
                env.clone(),
                AssertionResult::Fail,
            )],
            test_count: 1,
            reason: None,
        },
        after_security: TestRecord {
            test_digest: Some(sec_test.clone()),
            oracle_digest: Some(digest('6')),
            status: TestStatus::Pass,
            runs: vec![run_record(
                "sec-after",
                Some(cid.clone()),
                VerdictSubject::Patched,
                patched_tree.clone(),
                Some(diff.clone()),
                sec_test,
                env.clone(),
                AssertionResult::Pass,
            )],
            test_count: 1,
            reason: None,
        },
        before_regression: TestRecord {
            test_digest: Some(reg_test.clone()),
            oracle_digest: Some(digest('6')),
            status: TestStatus::Pass,
            runs: vec![run_record(
                "reg-before",
                Some(cid.clone()),
                VerdictSubject::Base,
                digest('b'),
                None,
                reg_test.clone(),
                env.clone(),
                AssertionResult::Pass,
            )],
            test_count: 12,
            reason: None,
        },
        after_regression: TestRecord {
            test_digest: Some(reg_test.clone()),
            oracle_digest: Some(digest('6')),
            status: TestStatus::Pass,
            runs: vec![run_record(
                "reg-after",
                Some(cid),
                VerdictSubject::Patched,
                patched_tree,
                Some(diff),
                reg_test,
                env,
                AssertionResult::Pass,
            )],
            test_count: 12,
            reason: None,
        },
    }
}

// --- Coverage cases (C-A .. C-F) ---

#[test]
fn c_a_empty_gaps_with_unverified_inventory_is_indeterminate() {
    let mut cov = complete_coverage();
    cov.entry_inventory_verified = false;
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::Indeterminate
    );
}

#[test]
fn c_a_missing_obligation_is_indeterminate() {
    let mut cov = complete_coverage();
    cov.checks
        .retain(|c| c.obligation != ObligationKind::IndirectCalls);
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::Indeterminate
    );
}

#[test]
fn c_b_relevant_failure_is_incomplete_and_preserves_positive_witness() {
    let mut input = base_input();
    input.coverage.issues.push(CoverageIssue {
        id: ne("gap-1"),
        site_or_module: ne("mod:cb"),
        is_failure: true,
        relevance: Relevance::Relevant,
        justification_ref: None,
    });
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    input.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.coverage_status, CoverageStatus::Incomplete);
    assert_eq!(out.verdict, FinalVerdict::ConfirmedReachable);
    assert!(!out.advisory);
    assert!(
        out.uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );
}

#[test]
fn c_c_unresolved_relevant_dependency_blocks_dismissal() {
    let mut input = base_input();
    input.coverage.dependencies.push(DependencyRecord {
        id: ne("dep:opaque"),
        relevance: Relevance::Unknown, // Unknown treated as Relevant (§4.4)
        treatment: DependencyTreatment::Unresolved,
        evidence_ref: None,
    });
    input.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.coverage_status, CoverageStatus::Indeterminate);
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RDefault);
}

#[test]
fn c_d_proven_irrelevant_module_issue_allows_complete_scope() {
    let mut cov = complete_coverage();
    cov.issues.push(CoverageIssue {
        id: ne("gap-unrelated"),
        site_or_module: ne("mod:docs-gen"),
        is_failure: true,
        relevance: Relevance::NotRelevant,
        justification_ref: Some(aid("proof-irrel")),
    });
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::CompleteWithinScope
    );
}

#[test]
fn c_e_resolved_complete_absence_produces_advisory_dismissed_unreachable() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    input.static_only = true;

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DismissedUnreachable);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RAbsence);
    assert_eq!(out.proof_origin, ProofOrigin::Static);
    assert!(out.advisory);
    assert!(!out.review_required);
}

#[test]
fn c_f_certificate_invalidated_when_configuration_changes() {
    let k1 = CertificateKey {
        repo_revision: sha('a'),
        scope_digest: digest('b'),
        target_digest: digest('c'),
        configuration_digest: digest('1'),
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: digest('d'),
        analyzers_digest: digest('e'),
        summaries_digest: digest('f'),
    };
    let mut k2 = k1.clone();
    k2.configuration_digest = digest('2');
    assert!(can_reuse_certificate(&k1, &k1));
    assert!(!can_reuse_certificate(&k1, &k2));
}

// --- FSM cases (M-A, M-F, M-G, X-14) ---

#[test]
fn m_a_and_x_14_mitigation_transition_and_reachability_fallback() {
    let att = AttemptId::parse("att-fsm").unwrap();
    let ctx = AttemptContext::new_queued(att.clone(), 2);
    let guards = TransitionGuards::default();

    let ctx = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("e1").unwrap(),
            expected_state: PipelineState::Queued,
            expected_seq: 0,
            payload_digest: digest('1'),
            event: AttemptEvent::StartAnalysis,
        },
        &guards,
    )
    .unwrap()
    .context;

    let mut inv_guards = guards.clone();
    inv_guards.coverage_complete = true;
    inv_guards.target_resolved = true;
    inv_guards.investigation_allowed = true;

    let ctx = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("e2").unwrap(),
            expected_state: PipelineState::Analyzing,
            expected_seq: 1,
            payload_digest: digest('2'),
            event: AttemptEvent::AnalysisCompleted,
        },
        &inv_guards,
    )
    .unwrap()
    .context;
    assert_eq!(ctx.state, PipelineState::Investigating);

    // M-A: anchored mitigation routes through MitigationPendingVerification.
    let ctx = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("e3").unwrap(),
            expected_state: PipelineState::Investigating,
            expected_seq: 2,
            payload_digest: digest('3'),
            event: AttemptEvent::MitigationInvoked,
        },
        &inv_guards,
    )
    .unwrap()
    .context;
    assert_eq!(ctx.state, PipelineState::MitigationPendingVerification);

    // X-14: when mitigation check is unavailable, fall back to SandboxPending(Reachability).
    let mut fallback_guards = inv_guards;
    fallback_guards.mitigation_check_authorized = false;
    fallback_guards.reachability_sandbox_authorized = true;
    let ctx = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att,
            event_id: EventId::parse("e4").unwrap(),
            expected_state: PipelineState::MitigationPendingVerification,
            expected_seq: 3,
            payload_digest: digest('4'),
            event: AttemptEvent::EvaluateMitigationPlan,
        },
        &fallback_guards,
    )
    .unwrap()
    .context;
    assert_eq!(
        ctx.state,
        PipelineState::SandboxPending(SandboxPurpose::Reachability)
    );
}

#[test]
fn m_f_concurrent_and_duplicate_events_are_safe() {
    let att = AttemptId::parse("att-mf").unwrap();
    let ctx0 = AttemptContext::new_queued(att.clone(), 2);
    let e1 = TransitionEnvelope {
        attempt_id: att.clone(),
        event_id: EventId::parse("evt-1").unwrap(),
        expected_state: PipelineState::Queued,
        expected_seq: 0,
        payload_digest: digest('a'),
        event: AttemptEvent::StartAnalysis,
    };
    let out1 = apply_transition(&ctx0, &e1, &TransitionGuards::default()).unwrap();
    assert!(!out1.replayed_duplicate);
    assert_eq!(out1.context.seq, 1);

    // Strict duplicate returns memoized effect without advancing seq.
    let dup = apply_transition(&out1.context, &e1, &TransitionGuards::default()).unwrap();
    assert!(dup.replayed_duplicate);
    assert_eq!(dup.context.seq, 1);

    // Divergent reuse of same event_id is rejected.
    let mut divergent = e1.clone();
    divergent.payload_digest = digest('b');
    let err =
        apply_transition(&out1.context, &divergent, &TransitionGuards::default()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::DivergentEventReuse {
            attempt_id: att.clone(),
            event_id: EventId::parse("evt-1").unwrap(),
        }
    );

    // Stale concurrent event is rejected.
    let stale = TransitionEnvelope {
        attempt_id: att,
        event_id: EventId::parse("evt-2").unwrap(),
        expected_state: PipelineState::Queued,
        expected_seq: 0,
        payload_digest: digest('c'),
        event: AttemptEvent::PriorityStop,
    };
    let err = apply_transition(&out1.context, &stale, &TransitionGuards::default()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::ConcurrencyConflict {
            expected_state: PipelineState::Queued,
            actual_state: PipelineState::Analyzing,
            expected_seq: 0,
            actual_seq: 1,
        }
    );
}

#[test]
fn m_g_publication_blocked_retries_bounded_then_aborts() {
    let att = AttemptId::parse("att-mg").unwrap();
    let mut ctx = AttemptContext::new_queued(att.clone(), 1);
    ctx.state = PipelineState::Sealing;
    ctx.seq = 5;
    ctx.frozen_seq = Some(5);

    let fail_guards = TransitionGuards {
        seal_commit_succeeded: false,
        frozen_content_reproducible: true,
        ..TransitionGuards::default()
    };

    let ctx = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("s1").unwrap(),
            expected_state: PipelineState::Sealing,
            expected_seq: 5,
            payload_digest: digest('1'),
            event: AttemptEvent::CompleteSealing,
        },
        &fail_guards,
    )
    .unwrap()
    .context;
    assert_eq!(ctx.state, PipelineState::PublicationBlocked);

    // Retry #1 allowed.
    let out = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("r1").unwrap(),
            expected_state: PipelineState::PublicationBlocked,
            expected_seq: 6,
            payload_digest: digest('2'),
            event: AttemptEvent::RetrySealing,
        },
        &fail_guards,
    )
    .unwrap();
    assert_eq!(out.context.state, PipelineState::Sealing);
    assert_eq!(out.effect, TransitionEffect::SealRetry { retry_count: 1 });

    // Fails again.
    let ctx = apply_transition(
        &out.context,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("s2").unwrap(),
            expected_state: PipelineState::Sealing,
            expected_seq: 7,
            payload_digest: digest('3'),
            event: AttemptEvent::CompleteSealing,
        },
        &fail_guards,
    )
    .unwrap()
    .context;
    assert_eq!(ctx.state, PipelineState::PublicationBlocked);

    // Retry #2 exceeds max_seal_retries=1 -> Aborted.
    let out = apply_transition(
        &ctx,
        &TransitionEnvelope {
            attempt_id: att,
            event_id: EventId::parse("r2").unwrap(),
            expected_state: PipelineState::PublicationBlocked,
            expected_seq: 8,
            payload_digest: digest('4'),
            event: AttemptEvent::RetrySealing,
        },
        &fail_guards,
    )
    .unwrap();
    assert_eq!(out.context.state, PipelineState::Aborted);
    assert_eq!(out.effect, TransitionEffect::PublicationAborted);
}

// --- Mitigation & Decision Matrix (M-B..M-E, E-E, E-F, V-A..V-J, X-06) ---

#[test]
fn m_d_verified_mitigation_produces_advisory_dismissed_mitigated() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: true,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: Some(aid("all-1")),
        control_run: Some(run_record(
            "mit-ctrl",
            None,
            VerdictSubject::Base,
            digest('b'),
            None,
            digest('7'),
            digest('3'),
            AssertionResult::Pass,
        )),
        status: MitigationStatus::Verified,
    });

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DismissedMitigated);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RProtected);
    assert_eq!(out.proof_origin, ProofOrigin::Both);
    assert!(out.advisory);
    assert!(!out.review_required);
}

#[test]
fn m_b_m_c_v_d_incomplete_mitigation_primes_over_reachable() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    input.incidents.insert(IncidentCode::Timeout);
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: true,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: None, // unproven universality (M-B)
        control_run: None,   // interrupted (M-C)
        status: MitigationStatus::Incomplete,
    });

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RMitigation);
    assert_eq!(out.mitigation_status, MitigationStatus::Incomplete);
    assert!(out.review_required);
    assert!(
        out.uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::MitigationIncomplete)
    );
}

#[test]
fn m_e_and_v_j_impact_refutes_incomplete_mitigation_without_conflict() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: true,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: None,
        control_run: None,
        status: MitigationStatus::Incomplete,
    });

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RImpact);
    assert_eq!(out.proof_origin, ProofOrigin::Both);
    assert_eq!(out.mitigation_status, MitigationStatus::Refuted);
}

#[test]
fn e_f_validated_fix_preserves_base_assessment() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.patch_status = PatchStatus::Validated;
    input.fix_comparison = Some(valid_fix_comparison());

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::ValidatedFix);
    assert_eq!(out.subject, VerdictSubject::Patched);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RFix);
    assert_eq!(out.proof_origin, ProofOrigin::RuntimeObserved);
    assert_eq!(
        out.base_assessment.verdict,
        FinalVerdict::DemonstratedImpact
    );
    assert_eq!(out.base_assessment.rule_id, DecisionRuleId::RImpact);
    assert!(!out.advisory);
}

#[test]
fn e_e_and_x_06_mismatched_regression_blocks_validated_fix() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.patch_status = PatchStatus::Validated;
    let mut cmp = valid_fix_comparison();
    // Simulate a modified regression test digest between before and after (X-06 / E-E).
    cmp.after_regression.test_digest = Some(digest('f'));
    input.fix_comparison = Some(cmp);

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.subject, VerdictSubject::Base);
    assert_eq!(out.patch_status, PatchStatus::AttemptedUnvalidated);
    assert!(out.review_required);
}

#[test]
fn v_a_static_only_reachable_does_not_force_review() {
    let mut input = base_input();
    input.static_only = true;
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::ConfirmedReachable);
    assert_eq!(out.proof_origin, ProofOrigin::Static);
    assert!(!out.review_required);
}

#[test]
fn v_f_autonomous_absence_and_runtime_impact_trigger_r_conflict() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RConflict);
    assert_eq!(out.proof_origin, ProofOrigin::None);
}

#[test]
fn v_g_cancelled_during_fix_keeps_base_impact_and_requires_review() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.incidents.insert(IncidentCode::Cancelled);
    input.patch_status = PatchStatus::Validated;
    input.fix_comparison = Some(valid_fix_comparison());

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.patch_status, PatchStatus::AttemptedUnvalidated);
    assert!(out.review_required);
}

#[test]
fn v_i_fact_arrival_order_does_not_change_decision() {
    let f1 = fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    );
    let f2 = fact(
        FactClaim::RuntimeReachable,
        ProofOrigin::RuntimeObserved,
        "rt-1",
    );
    let f3 = fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    );

    let mut a = base_input();
    a.facts = vec![f1.clone(), f2.clone(), f3.clone()];
    let mut b = base_input();
    b.facts = vec![f3, f1, f2];

    assert_eq!(
        PureDecisionEngine.evaluate(&a).unwrap(),
        PureDecisionEngine.evaluate(&b).unwrap()
    );
}

// --- Capabilities, Single-Use Auth, Budgets, Provenance, Remediation (F-C, F-D, W-C, X-02, X-04) ---

#[test]
fn f_c_and_x_02_quarantined_denied_and_provenance_union_preserved() {
    let gate = DefaultPolicyGate;
    assert_eq!(
        CapabilityGrant::issue(
            SessionId::parse("sess-1").unwrap(),
            Role::Quarantined,
            AttemptId::parse("att-1").unwrap(),
            sha('a'),
            Operation::ReadSymbolSlice,
            1024,
            10_000,
        ),
        Err(PolicyError::CapabilityDenied(
            "quarantined role has zero tool access"
        ))
    );
    let grant = CapabilityGrant::issue(
        SessionId::parse("sess-1").unwrap(),
        Role::Investigator,
        AttemptId::parse("att-1").unwrap(),
        sha('a'),
        Operation::ReadSymbolSlice,
        1024,
        10_000,
    )
    .unwrap();
    let req = CapabilityRequest {
        session_id: SessionId::parse("sess-1").unwrap(),
        role: Role::Quarantined,
        attempt_id: AttemptId::parse("att-1").unwrap(),
        revision: sha('a'),
        operation: Operation::ReadSymbolSlice,
        requested_read_limit: 128,
        now_ms: 100,
    };
    assert_eq!(
        gate.authorize_capability(&grant, &req),
        Err(PolicyError::CapabilityDenied(
            "quarantined role has zero tool access"
        ))
    );

    let p1 = Provenance::new(
        [TrustLevel::UntrustedIntel],
        [aid("alert-1")],
        ne("ingest"),
        ne("1.0"),
    );
    let p2 = Provenance::new(
        [TrustLevel::UntrustedRepo],
        [aid("ast-1")],
        ne("sanitize"),
        ne("1.0"),
    );
    let combined = Provenance::combine(
        &[(&aid("alert-1"), &p1), (&aid("ast-1"), &p2)],
        [TrustLevel::UntrustedModel],
        ne("extract"),
        ne("1.0"),
    );
    assert!(combined.origins().contains(&TrustLevel::UntrustedIntel));
    assert!(combined.origins().contains(&TrustLevel::UntrustedRepo));
    assert!(combined.origins().contains(&TrustLevel::UntrustedModel));
    assert!(combined.is_tainted());
}

#[test]
fn f_c_and_f_d_single_use_auth_blocks_replay_and_remote_in_local_only() {
    let gate = DefaultPolicyGate;
    let mut remote_auth = SingleUseAuth::issue(
        Operation::ModelCall,
        ne("anthropic-api"),
        false,
        NetworkMethod::Post,
        SessionId::parse("sess-1").unwrap(),
        digest('9'),
        ne("nonce-1"),
        5_000,
    );
    let req = SingleUseAuthRequest {
        operation: Operation::ModelCall,
        destination: ne("anthropic-api"),
        method: NetworkMethod::Post,
        session_id: SessionId::parse("sess-1").unwrap(),
        payload_digest: digest('9'),
        nonce: ne("nonce-1"),
        now_ms: 100,
    };
    // Blocked in --local-only mode (F-D).
    assert_eq!(
        gate.consume_outbound_auth(&mut remote_auth, &req, true),
        Err(PolicyError::AuthorizationDenied(
            "remote destination blocked by --local-only"
        ))
    );
    assert!(!remote_auth.is_consumed());
    // Allowed once without --local-only, then replay rejected (F-C).
    assert_eq!(
        gate.consume_outbound_auth(&mut remote_auth, &req, false),
        Ok(())
    );
    assert!(remote_auth.is_consumed());
    assert_eq!(
        gate.consume_outbound_auth(&mut remote_auth, &req, false),
        Err(PolicyError::AuthorizationDenied(
            "authorization already consumed"
        ))
    );
    assert!(remote_auth.is_consumed());
}

#[test]
fn x_04_budget_retains_unknown_usage_and_isolates_closing_envelope() {
    let mut budgets = Budgets::new(2, 100, 1_000, 3);
    budgets.consume_step(10).unwrap();
    let mut r1 = budgets.reserve_tokens(60, 20).unwrap();
    // Unknown usage keeps full conservative reservation of 60.
    budgets.settle_tokens(&mut r1, None).unwrap();
    assert_eq!(budgets.accounted_tokens(), 60);
    // Next reservation of 50 fails (60 + 50 > 100) with zero mutation.
    assert_eq!(
        budgets.reserve_tokens(50, 30),
        Err(PolicyError::BudgetExhausted(
            "max_tokens reservation exceeded"
        ))
    );
    assert_eq!(budgets.accounted_tokens(), 60);
    // Closing envelope remains available for arbitration/sealing.
    assert_eq!(budgets.consume_closing_step(), Ok(()));
    assert_eq!(budgets.used_closing_steps(), 1);
    assert_eq!(budgets.used_steps(), 1);
}

#[test]
fn w_c_remediation_rejects_free_prose_and_safe_int_bounds() {
    assert_eq!(
        RemediationAdvice::tier1_upgrade("pkg", "1.0.0\nrm -rf /", ">=1.1.0", None, true),
        Err(PolicyError::InvalidRemediationField {
            field: "installed",
            value: "1.0.0\nrm -rf /".to_owned(),
        })
    );
    assert_eq!(
        RemediationAdvice::tier1_upgrade(
            "lodash",
            "4.17.20",
            ">=4.17.21",
            Some("4.17.21".into()),
            true
        ),
        Ok(RemediationAdvice::Tier1Upgrade(
            core_policy::Tier1Upgrade::new(
                "lodash",
                "4.17.20",
                ">=4.17.21",
                Some("4.17.21".into()),
                true,
            )
            .unwrap()
        ))
    );
    assert_eq!(
        SafeJsonInt::parse(9_007_199_254_740_991).map(SafeJsonInt::get),
        Ok(9_007_199_254_740_991)
    );
    assert_eq!(
        SafeJsonInt::parse(-9_007_199_254_740_991).map(SafeJsonInt::get),
        Ok(-9_007_199_254_740_991)
    );
    assert_eq!(
        SafeJsonInt::parse(9_007_199_254_740_992),
        Err(PolicyError::IntegerOutOfSafeRange(9_007_199_254_740_992))
    );
    assert_eq!(
        SafeJsonInt::parse(-9_007_199_254_740_992),
        Err(PolicyError::IntegerOutOfSafeRange(-9_007_199_254_740_992))
    );
}

#[test]
fn x_13_fact_identity_mismatch_rejected_and_watch_forbids_tier3() {
    let mut input = base_input();
    let mut wrong = fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    );
    wrong.candidate_id = CandidateId::parse("cand-other").unwrap();
    input.facts.push(wrong);
    assert!(matches!(
        PureDecisionEngine.evaluate(&input),
        Err(PolicyError::FactIdentityMismatch("candidate_id"))
    ));

    let mut watch_input = base_input();
    watch_input.policy.is_watch_mode = true;
    watch_input
        .remediation
        .push(RemediationAdvice::Tier3UnverifiedGuidance {
            guidance_ref: aid("g-1"),
        });
    assert!(matches!(
        PureDecisionEngine.evaluate(&watch_input),
        Err(PolicyError::Tier3ForbiddenInWatch)
    ));
}

// --- X-13 In-memory port contract tests ---

struct MemLedger {
    attempts: BTreeMap<AttemptId, AttemptContext>,
    transitions: BTreeMap<AttemptId, Vec<StoredTransition>>,
    verdicts: BTreeMap<AttemptId, SealedVerdictRecord>,
}

impl MemLedger {
    fn new() -> Self {
        Self {
            attempts: BTreeMap::new(),
            transitions: BTreeMap::new(),
            verdicts: BTreeMap::new(),
        }
    }
}

impl LedgerStore for MemLedger {
    fn load_attempt(&self, attempt_id: &AttemptId) -> Result<Option<AttemptContext>, PolicyError> {
        Ok(self.attempts.get(attempt_id).cloned())
    }

    fn create_attempt(&mut self, ctx: AttemptContext) -> Result<(), PolicyError> {
        if self.attempts.contains_key(&ctx.attempt_id) {
            return Err(PolicyError::AdapterFailure("attempt already exists".into()));
        }
        self.attempts.insert(ctx.attempt_id.clone(), ctx);
        Ok(())
    }

    fn append_event(
        &mut self,
        envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<(AttemptContext, TransitionEffect), PolicyError> {
        let current = self
            .attempts
            .get(&envelope.attempt_id)
            .ok_or(PolicyError::NotFound("attempt"))?;
        let outcome = apply_transition(current, envelope, guards)?;
        if !outcome.replayed_duplicate {
            self.transitions
                .entry(envelope.attempt_id.clone())
                .or_default()
                .push(StoredTransition {
                    attempt_id: envelope.attempt_id.clone(),
                    seq: outcome.context.seq,
                    event_id: envelope.event_id.clone(),
                    payload_digest: envelope.payload_digest.clone(),
                    effect: outcome.effect.clone(),
                });
            self.attempts
                .insert(envelope.attempt_id.clone(), outcome.context.clone());
        }
        Ok((outcome.context, outcome.effect))
    }

    fn seal_final_verdict(
        &mut self,
        record: SealedVerdictRecord,
        final_envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<AttemptContext, PolicyError> {
        if self.verdicts.contains_key(&record.attempt_id) {
            return Err(PolicyError::VerdictAlreadySealed(record.attempt_id));
        }
        let (ctx, _) = self.append_event(final_envelope, guards)?;
        if ctx.state != PipelineState::Finalized {
            return Err(PolicyError::InvalidTransition {
                from: ctx.state,
                reason: "seal_final_verdict must reach Finalized",
            });
        }
        self.verdicts.insert(record.attempt_id.clone(), record);
        Ok(ctx)
    }

    fn load_verdict(
        &self,
        attempt_id: &AttemptId,
    ) -> Result<Option<SealedVerdictRecord>, PolicyError> {
        Ok(self.verdicts.get(attempt_id).cloned())
    }

    fn load_transitions_prefix(
        &self,
        attempt_id: &AttemptId,
        max_seq: u64,
    ) -> Result<Vec<StoredTransition>, PolicyError> {
        Ok(self
            .transitions
            .get(attempt_id)
            .into_iter()
            .flatten()
            .filter(|t| t.seq <= max_seq)
            .cloned()
            .collect())
    }
}

struct MemCas {
    blobs: BTreeMap<Sha256Digest, Vec<u8>>,
}

impl ArtifactStore for MemCas {
    fn put_immutable(
        &mut self,
        id: ArtifactId,
        kind: ArtifactKind,
        bytes: &[u8],
        expected_digest: &Sha256Digest,
        provenance: Provenance,
    ) -> Result<ArtifactRecord, PolicyError> {
        if let Some(existing) = self.blobs.get(expected_digest) {
            if existing != bytes {
                return Err(PolicyError::ArtifactIntegrityConflict(
                    "conflicting bytes for digest",
                ));
            }
        } else {
            self.blobs.insert(expected_digest.clone(), bytes.to_vec());
        }
        Ok(ArtifactRecord {
            id,
            kind,
            digest: expected_digest.clone(),
            length: bytes.len() as u64,
            provenance,
        })
    }

    fn get_verified(&self, digest: &Sha256Digest) -> Result<Vec<u8>, PolicyError> {
        self.blobs
            .get(digest)
            .cloned()
            .ok_or(PolicyError::NotFound("artifact"))
    }

    fn exists(&self, digest: &Sha256Digest) -> Result<bool, PolicyError> {
        Ok(self.blobs.contains_key(digest))
    }
}

struct FakeSigner {
    key_id: NonEmptyString,
}

impl SealProvider for FakeSigner {
    fn public_key_id(&self) -> &NonEmptyString {
        &self.key_id
    }

    fn sign_envelope(&self, envelope: &SealEnvelope) -> Result<Seal, PolicyError> {
        Ok(Seal {
            domain: envelope.domain.clone(),
            canonicalization_version: envelope.canonicalization_version.clone(),
            hash_algorithm: envelope.hash_algorithm.clone(),
            signature_algorithm: envelope.signature_algorithm.clone(),
            key_id: envelope.key_id.clone(),
            sealed_at_rfc3339: envelope.sealed_at_rfc3339.clone(),
            bundle_digest: envelope.bundle_digest.clone(),
            signature_b64: ne("ZmFrZS1zaWc="),
        })
    }

    fn verify_envelope(
        &self,
        expected_key_id: &NonEmptyString,
        bundle_digest: &Sha256Digest,
        seal: &Seal,
    ) -> Result<(), PolicyError> {
        if &seal.key_id != expected_key_id || &seal.bundle_digest != bundle_digest {
            return Err(PolicyError::InvalidSignature("key or digest mismatch"));
        }
        Ok(())
    }
}

#[test]
fn x_13_in_memory_port_contracts_enforce_single_seal_and_immutable_cas() {
    let mut cas = MemCas {
        blobs: BTreeMap::new(),
    };
    let d = digest('a');
    let prov = Provenance::new([TrustLevel::UntrustedRepo], [], ne("test"), ne("1.0"));
    cas.put_immutable(
        aid("a1"),
        ArtifactKind::BundleManifest,
        b"{}",
        &d,
        prov.clone(),
    )
    .unwrap();
    // Idempotent identical write succeeds; conflicting write fails with zero mutation.
    let dup_rec = cas
        .put_immutable(
            aid("a1"),
            ArtifactKind::BundleManifest,
            b"{}",
            &d,
            prov.clone(),
        )
        .unwrap();
    assert_eq!(dup_rec.digest, d);
    assert_eq!(dup_rec.length, 2);
    assert_eq!(
        cas.put_immutable(
            aid("a1"),
            ArtifactKind::BundleManifest,
            b"tampered",
            &d,
            prov
        ),
        Err(PolicyError::ArtifactIntegrityConflict(
            "conflicting bytes for digest"
        ))
    );
    assert_eq!(cas.get_verified(&d).unwrap(), b"{}");

    let signer = FakeSigner {
        key_id: ne("op-key-1"),
    };
    let seal = signer
        .sign_envelope(&SealEnvelope {
            domain: "EvidenceBundle".into(),
            canonicalization_version: "RFC8785".into(),
            hash_algorithm: "sha256".into(),
            signature_algorithm: "ed25519".into(),
            key_id: ne("op-key-1"),
            sealed_at_rfc3339: ne("2026-12-30T16:15:00Z"),
            bundle_digest: d.clone(),
        })
        .unwrap();
    assert_eq!(signer.verify_envelope(&ne("op-key-1"), &d, &seal), Ok(()));
    assert_eq!(
        signer.verify_envelope(&ne("wrong-key"), &d, &seal),
        Err(PolicyError::InvalidSignature("key or digest mismatch"))
    );

    let att = AttemptId::parse("att-port").unwrap();
    let mut ctx = AttemptContext::new_queued(att.clone(), 2);
    ctx.state = PipelineState::Sealing;
    ctx.seq = 3;
    ctx.frozen_seq = Some(3);
    let mut ledger = MemLedger::new();
    ledger.create_attempt(ctx).unwrap();

    let final_env = TransitionEnvelope {
        attempt_id: att.clone(),
        event_id: EventId::parse("fin-1").unwrap(),
        expected_state: PipelineState::Sealing,
        expected_seq: 3,
        payload_digest: d.clone(),
        event: AttemptEvent::CompleteSealing,
    };
    let rec = SealedVerdictRecord {
        attempt_id: att.clone(),
        manifest_digest: d,
        seal,
        frozen_seq: 3,
    };
    let guards = TransitionGuards {
        seal_commit_succeeded: true,
        ..TransitionGuards::default()
    };
    let finalized = ledger
        .seal_final_verdict(rec.clone(), &final_env, &guards)
        .unwrap();
    assert_eq!(finalized.state, PipelineState::Finalized);
    assert_eq!(ledger.load_verdict(&att).unwrap(), Some(rec.clone()));
    assert_eq!(
        ledger.seal_final_verdict(rec.clone(), &final_env, &guards),
        Err(PolicyError::VerdictAlreadySealed(att.clone()))
    );
    assert_eq!(ledger.load_verdict(&att).unwrap(), Some(rec));
    assert_eq!(ledger.load_attempt(&att).unwrap().unwrap().seq, 4);
}

#[test]
fn v_b_v_c_v_h_and_e_d_decision_origin_and_inconclusive_rules() {
    // V-B: runtime reachable alone -> RuntimeObserved; with static witness -> Both.
    let mut vb = base_input();
    vb.facts.push(fact(
        FactClaim::RuntimeReachable,
        ProofOrigin::RuntimeObserved,
        "rt-1",
    ));
    let out1 = PureDecisionEngine.evaluate(&vb).unwrap();
    assert_eq!(out1.verdict, FinalVerdict::ConfirmedReachable);
    assert_eq!(out1.proof_origin, ProofOrigin::RuntimeObserved);
    vb.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    let out2 = PureDecisionEngine.evaluate(&vb).unwrap();
    assert_eq!(out2.verdict, FinalVerdict::ConfirmedReachable);
    assert_eq!(out2.proof_origin, ProofOrigin::Both);

    // V-C: infra error with valid static witness -> ConfirmedReachable + review_required; without -> NeedsHumanReview.
    let mut vc = base_input();
    vc.incidents.insert(IncidentCode::InfraError);
    vc.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    let out_with = PureDecisionEngine.evaluate(&vc).unwrap();
    assert_eq!(out_with.verdict, FinalVerdict::ConfirmedReachable);
    assert!(out_with.review_required);
    vc.facts.clear();
    let out_without = PureDecisionEngine.evaluate(&vc).unwrap();
    assert_eq!(out_without.verdict, FinalVerdict::NeedsHumanReview);
    assert!(out_without.review_required);

    // V-H: negative/excluded observation without coverage/proof -> NeedsHumanReview.
    let mut vh = base_input();
    vh.coverage.entry_inventory_verified = false;
    let mut excluded = fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "excl-1",
    );
    excluded.status = FactStatus::Excluded;
    vh.facts.push(excluded);
    let out_vh = PureDecisionEngine.evaluate(&vh).unwrap();
    assert_eq!(out_vh.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out_vh.decision_rule_id, DecisionRuleId::RDefault);
    assert_eq!(out_vh.proof_origin, ProofOrigin::None);
    assert!(out_vh.review_required);
    assert!(!out_vh.advisory);

    // E-D: control run with Inconclusive oracle cannot verify mitigation.
    let mut ed = base_input();
    let mut ctrl = run_record(
        "mit-ed",
        None,
        VerdictSubject::Base,
        digest('b'),
        None,
        digest('7'),
        digest('3'),
        AssertionResult::Inconclusive,
    );
    ctrl.availability_control_passed = false;
    ed.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: true,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: Some(aid("all-1")),
        control_run: Some(ctrl),
        status: MitigationStatus::Verified,
    });
    let out_ed = PureDecisionEngine.evaluate(&ed).unwrap();
    assert_eq!(out_ed.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out_ed.decision_rule_id, DecisionRuleId::RMitigation);
}

#[test]
fn v3_policy_rule_aliases_map_for_replay_readability() {
    assert_eq!(
        DecisionRuleId::from_policy_label("R-Mitigated"),
        Some(DecisionRuleId::RProtected)
    );
    assert_eq!(
        DecisionRuleId::from_policy_label("R-Unreachable"),
        Some(DecisionRuleId::RAbsence)
    );
    assert_eq!(
        DecisionRuleId::from_policy_label("R-Protected"),
        Some(DecisionRuleId::RProtected)
    );
    assert_eq!(
        DecisionRuleId::from_policy_label("R-Absence"),
        Some(DecisionRuleId::RAbsence)
    );
    assert_eq!(DecisionRuleId::from_policy_label("R-Unknown"), None);
}

#[test]
fn e_e_empty_regression_suite_blocks_validated_fix() {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.patch_status = PatchStatus::Validated;
    let mut cmp = valid_fix_comparison();
    cmp.before_regression.test_count = 0;
    cmp.after_regression.test_count = 0;
    input.fix_comparison = Some(cmp);

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.patch_status, PatchStatus::AttemptedUnvalidated);
    assert!(out.review_required);
}

#[test]
fn m_h_gap_plus_valid_witness_without_anchored_mitigation_keeps_confirmed_reachable() {
    let mut input = base_input();
    input.coverage.issues.push(CoverageIssue {
        id: ne("gap-mh"),
        site_or_module: ne("mod:app"),
        is_failure: false,
        relevance: Relevance::Relevant,
        justification_ref: None,
    });
    input.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-mh",
    ));
    // Unverified/unanchored claim is not admitted as mitigation -> stays ConfirmedReachable.
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: false,
        validated_path_count: 0,
        dominance_ref: None,
        all_paths_ref: None,
        control_run: None,
        status: MitigationStatus::NotInvoked,
    });

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::ConfirmedReachable);
    assert_eq!(out.proof_origin, ProofOrigin::Static);
}

#[test]
fn v_e_non_reproducible_observation_excluded_yields_needs_human_review() {
    // §7.2 / §12 V-E: observation from a non-reproducible environment is excluded;
    // with no independent admissible proof, verdict must be NeedsHumanReview.
    let mut input = base_input();
    let mut non_repro_fact = fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "nr-1",
    );
    non_repro_fact.status = FactStatus::Excluded;
    input.facts.push(non_repro_fact);

    // Also confirm a non-reproducible mitigation control run cannot verify a mitigation.
    let mut nr_ctrl = run_record(
        "mit-nr",
        None,
        VerdictSubject::Base,
        digest('b'),
        None,
        digest('7'),
        digest('3'),
        AssertionResult::Pass,
    );
    nr_ctrl.reproducibility = Reproducibility::NonReproducible;
    input.mitigation = Some(MitigationEvidence {
        invoked_and_anchored: false,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: Some(aid("all-1")),
        control_run: Some(nr_ctrl),
        status: MitigationStatus::Verified,
    });

    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RDefault);
    assert_eq!(out.proof_origin, ProofOrigin::None);
    assert!(out.review_required);

    // Anchored mitigation with non-reproducible control run cannot be verified either (V-E).
    let mut anchored_nr = input;
    if let Some(m) = anchored_nr.mitigation.as_mut() {
        m.invoked_and_anchored = true;
    }
    let out_anchored = PureDecisionEngine.evaluate(&anchored_nr).unwrap();
    assert_eq!(out_anchored.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out_anchored.decision_rule_id, DecisionRuleId::RMitigation);
    assert_eq!(out_anchored.mitigation_status, MitigationStatus::Incomplete);
    assert_eq!(out_anchored.proof_origin, ProofOrigin::None);
    assert!(out_anchored.review_required);
}

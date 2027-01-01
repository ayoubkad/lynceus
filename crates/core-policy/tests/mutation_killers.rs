//! Targeted spec-driven tests killing surviving mutants in `core-policy`
//! (`docs/Architecture.md` v3.1 §3.2–§3.3, §4.4, §6, §7.2–§7.3, §8, §11.2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use core_policy::{
    ArtifactId, AssertionResult, AttemptContext, AttemptEvent, AttemptId, BaseAssessmentSnapshot,
    Budgets, CandidateId, CapabilityGrant, CapabilityRequest, CheckResult, ComparisonId,
    CompletionStatus, CoverageCheck, CoverageIssue, CoverageReport, CoverageStatus, DecisionEngine,
    DecisionInput, DecisionRuleId, DefaultPolicyGate, DependencyRecord, DependencyTreatment,
    EventId, Fact, FactClaim, FactStatus, FinalVerdict, FixComparisonInput, GitCommitSha,
    MitigationEvidence, MitigationStatus, NetworkMethod, NonEmptyString, ObligationKind,
    ObligationState, OpaqueSymbolId, Operation, PatchStatus, PipelineState, PolicyError,
    PolicyGate, PolicySpec, PolicyVersion, ProofOrigin, PureDecisionEngine, Relevance,
    RemediationAdvice, Reproducibility, Role, RunRecord, SandboxPurpose, SessionId, Sha256Digest,
    SingleUseAuth, SingleUseAuthRequest, TargetResolution, TestRecord, TestStatus,
    TransitionEffect, TransitionEnvelope, TransitionGuards, UncertaintyCode, VerdictSubject,
    apply_transition, recompute_coverage_status, sanitize_log, sanitize_markdown,
};

fn d(ch: char) -> Sha256Digest {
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
        report_id: ne("cov-mk"),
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
        attempt_id: AttemptId::parse("att-mk").unwrap(),
        candidate_id: CandidateId::parse("cand-mk").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        target_resolution: TargetResolution::Resolved,
        target_symbol_id: Some(OpaqueSymbolId::parse("sym-mk").unwrap()),
        policy: PolicySpec {
            version: PolicyVersion::parse("v3.1").unwrap(),
            digest: d('d'),
            max_seal_retries: 2,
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
        attempt_id: AttemptId::parse("att-mk").unwrap(),
        candidate_id: CandidateId::parse("cand-mk").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        claim,
        subject: VerdictSubject::Base,
        origin,
        status: FactStatus::Admissible,
        evidence_refs: BTreeSet::from([aid(ev)]),
    }
}

#[expect(clippy::too_many_arguments, reason = "concise test fixture builder")]
fn run_rec(
    run_id: &str,
    cmp: Option<ComparisonId>,
    subject: VerdictSubject,
    tree: Sha256Digest,
    patch: Option<Sha256Digest>,
    test: Sha256Digest,
    env: Sha256Digest,
    assertion: AssertionResult,
) -> RunRecord {
    RunRecord {
        run_id: ne(run_id),
        comparison_id: cmp,
        subject,
        tree_digest: tree,
        patch_digest: patch,
        test_digest: test,
        stimulus_digest: d('5'),
        oracle_digest: d('6'),
        environment_digest: env,
        reproducibility: Reproducibility::Reproducible,
        completion: CompletionStatus::Completed,
        assertion_result: assertion,
        availability_control_passed: true,
        expected_ref: aid("exp-mk"),
        observed_ref: Some(aid(&format!("obs-{run_id}"))),
    }
}

fn valid_cmp() -> FixComparisonInput {
    let cid = ComparisonId::parse("cmp-mk").unwrap();
    let diff = d('9');
    let patched = d('8');
    let sec = d('1');
    let reg = d('2');
    let env = d('3');
    FixComparisonInput {
        comparison_id: cid.clone(),
        diff_digest: diff.clone(),
        applied_tree_digest: patched.clone(),
        before_security: TestRecord {
            test_digest: Some(sec.clone()),
            oracle_digest: Some(d('6')),
            status: TestStatus::Fail,
            runs: vec![run_rec(
                "sb",
                Some(cid.clone()),
                VerdictSubject::Base,
                d('b'),
                None,
                sec.clone(),
                env.clone(),
                AssertionResult::Fail,
            )],
            test_count: 1,
            reason: None,
        },
        after_security: TestRecord {
            test_digest: Some(sec.clone()),
            oracle_digest: Some(d('6')),
            status: TestStatus::Pass,
            runs: vec![run_rec(
                "sa",
                Some(cid.clone()),
                VerdictSubject::Patched,
                patched.clone(),
                Some(diff.clone()),
                sec,
                env.clone(),
                AssertionResult::Pass,
            )],
            test_count: 1,
            reason: None,
        },
        before_regression: TestRecord {
            test_digest: Some(reg.clone()),
            oracle_digest: Some(d('6')),
            status: TestStatus::Pass,
            runs: vec![run_rec(
                "rb",
                Some(cid.clone()),
                VerdictSubject::Base,
                d('b'),
                None,
                reg.clone(),
                env.clone(),
                AssertionResult::Pass,
            )],
            test_count: 5,
            reason: None,
        },
        after_regression: TestRecord {
            test_digest: Some(reg.clone()),
            oracle_digest: Some(d('6')),
            status: TestStatus::Pass,
            runs: vec![run_rec(
                "ra",
                Some(cid),
                VerdictSubject::Patched,
                patched,
                Some(diff),
                reg,
                env,
                AssertionResult::Pass,
            )],
            test_count: 5,
            reason: None,
        },
    }
}

fn eval_fix_rejected(cmp: FixComparisonInput) {
    let mut input = base_input();
    input.facts.push(fact(
        FactClaim::RuntimeImpact,
        ProofOrigin::RuntimeObserved,
        "imp-1",
    ));
    input.patch_status = PatchStatus::Validated;
    input.fix_comparison = Some(cmp);
    let out = PureDecisionEngine.evaluate(&input).unwrap();
    assert_eq!(out.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(out.subject, VerdictSubject::Base);
    assert_eq!(out.patch_status, PatchStatus::AttemptedUnvalidated);
    assert!(out.review_required);
    assert!(
        out.uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::FixUnvalidated)
    );
}

#[test]
fn coverage_not_applicable_and_unjustified_not_relevant_are_indeterminate() {
    // NotApplicable requires BOTH reason AND evidence_refs.
    let mut cov = complete_coverage();
    cov.checks[0].result = CheckResult::NotApplicable;
    cov.checks[0].reason = Some(ne("no indirect calls"));
    cov.checks[0].evidence_refs.clear();
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::Indeterminate
    );

    cov.checks[0].reason = None;
    cov.checks[0].evidence_refs = vec![aid("ev-na")];
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::Indeterminate
    );

    cov.checks[0].reason = Some(ne("justified"));
    assert_eq!(
        recompute_coverage_status(&cov),
        CoverageStatus::CompleteWithinScope
    );

    // Issue marked NotRelevant WITHOUT justification_ref is NOT ignored.
    let mut cov_issue = complete_coverage();
    cov_issue.issues.push(CoverageIssue {
        id: ne("iss-unjust"),
        site_or_module: ne("mod:x"),
        is_failure: true,
        relevance: Relevance::NotRelevant,
        justification_ref: None,
    });
    assert_eq!(
        recompute_coverage_status(&cov_issue),
        CoverageStatus::Incomplete
    );

    // Dependency marked NotRelevant WITHOUT evidence_ref is NOT ignored; WITH evidence_ref IS ignored.
    let mut cov_dep = complete_coverage();
    cov_dep.dependencies.push(DependencyRecord {
        id: ne("dep:unjust"),
        relevance: Relevance::NotRelevant,
        treatment: DependencyTreatment::Unresolved,
        evidence_ref: None,
    });
    assert_eq!(
        recompute_coverage_status(&cov_dep),
        CoverageStatus::Indeterminate
    );
    cov_dep.dependencies[1].evidence_ref = Some(aid("ev-irrel"));
    assert_eq!(
        recompute_coverage_status(&cov_dep),
        CoverageStatus::CompleteWithinScope
    );
}

#[test]
fn decision_matrix_dismissal_guards_rdefault_uncertainties_mitigation_and_tier3() {
    // Missing target_symbol_id with Resolved blocks dismissal; Missing target with Some(symbol) also blocks dismissal.
    let mut no_sym = base_input();
    no_sym.target_symbol_id = None;
    no_sym.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    let out = PureDecisionEngine.evaluate(&no_sym).unwrap();
    assert_eq!(out.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out.decision_rule_id, DecisionRuleId::RDefault);

    let mut missing_with_sym = base_input();
    missing_with_sym.target_resolution = TargetResolution::Missing;
    missing_with_sym.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    let out_mws = PureDecisionEngine.evaluate(&missing_with_sym).unwrap();
    assert_eq!(out_mws.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(out_mws.decision_rule_id, DecisionRuleId::RDefault);

    // Open obligation required_for_dismissal blocks dismissal; affected_by_failure=false alone doesn't force review on Reachable.
    let mut open_ob = base_input();
    open_ob.obligations.push(ObligationState {
        name: ne("ob-dismiss"),
        open: true,
        required_for_dismissal: true,
        affected_by_failure: false,
    });
    open_ob.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    assert_eq!(
        PureDecisionEngine.evaluate(&open_ob).unwrap().verdict,
        FinalVerdict::NeedsHumanReview
    );

    // Closed obligation required_for_dismissal=true MUST still allow dismissal.
    let mut closed_ob = base_input();
    closed_ob.obligations.push(ObligationState {
        name: ne("ob-closed"),
        open: false,
        required_for_dismissal: true,
        affected_by_failure: false,
    });
    closed_ob.facts.push(fact(
        FactClaim::StaticAbsenceProof,
        ProofOrigin::Static,
        "abs-1",
    ));
    assert_eq!(
        PureDecisionEngine.evaluate(&closed_ob).unwrap().verdict,
        FinalVerdict::DismissedUnreachable
    );

    let mut non_fail_open = base_input();
    non_fail_open.obligations.push(ObligationState {
        name: ne("ob-open"),
        open: true,
        required_for_dismissal: false,
        affected_by_failure: false,
    });
    non_fail_open.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    assert!(
        !PureDecisionEngine
            .evaluate(&non_fail_open)
            .unwrap()
            .review_required
    );

    // R-Default with Resolved + complete coverage adds NEITHER TargetUnresolved NOR CoverageGap.
    let out_clean = PureDecisionEngine.evaluate(&base_input()).unwrap();
    assert_eq!(out_clean.decision_rule_id, DecisionRuleId::RDefault);
    assert!(!out_clean.uncertainty_reasons.iter().any(|u| matches!(
        u.code,
        UncertaintyCode::TargetUnresolved | UncertaintyCode::CoverageGap
    )));

    // R-Default with Missing target adds TargetUnresolved but NOT CoverageGap.
    let mut miss_target = base_input();
    miss_target.target_resolution = TargetResolution::Missing;
    miss_target.target_symbol_id = None;
    let out_miss = PureDecisionEngine.evaluate(&miss_target).unwrap();
    assert!(
        out_miss
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::TargetUnresolved)
    );
    assert!(
        !out_miss
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );

    // Complete coverage + positive witness must NOT add CoverageGap.
    let mut complete_wit = base_input();
    complete_wit.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    assert!(
        !PureDecisionEngine
            .evaluate(&complete_wit)
            .unwrap()
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );

    // R-Default with incomplete coverage adds CoverageGap; positive witness with incomplete coverage also adds CoverageGap.
    let mut gap_only = base_input();
    gap_only.coverage.entry_inventory_verified = false;
    assert!(
        PureDecisionEngine
            .evaluate(&gap_only)
            .unwrap()
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );
    gap_only.facts.push(fact(
        FactClaim::StaticReachableWitness,
        ProofOrigin::Static,
        "w-1",
    ));
    let out_gap_wit = PureDecisionEngine.evaluate(&gap_only).unwrap();
    assert_eq!(out_gap_wit.verdict, FinalVerdict::ConfirmedReachable);
    assert!(
        out_gap_wit
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );
    // Incomplete coverage + R-Conflict (NeedsHumanReview) does not add extra CoverageGap.
    let mut gap_conflict = base_input();
    gap_conflict.coverage.entry_inventory_verified = false;
    gap_conflict.facts.push(fact(
        FactClaim::AttributionDisputed,
        ProofOrigin::None,
        "disp-1",
    ));
    let out_gc = PureDecisionEngine.evaluate(&gap_conflict).unwrap();
    assert_eq!(out_gc.decision_rule_id, DecisionRuleId::RConflict);
    assert!(
        !out_gc
            .uncertainty_reasons
            .iter()
            .any(|u| u.code == UncertaintyCode::CoverageGap)
    );

    // Mitigation missing dominance_ref or all_paths_ref or path_count==0 fails verification.
    let base_mit = MitigationEvidence {
        invoked_and_anchored: true,
        validated_path_count: 1,
        dominance_ref: Some(aid("dom-1")),
        all_paths_ref: Some(aid("all-1")),
        control_run: Some(run_rec(
            "mit-1",
            None,
            VerdictSubject::Base,
            d('b'),
            None,
            d('7'),
            d('3'),
            AssertionResult::Pass,
        )),
        status: MitigationStatus::Verified,
    };
    for mut bad_mit in [base_mit.clone(), base_mit.clone(), base_mit] {
        static IDX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        match IDX.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => bad_mit.dominance_ref = None,
            1 => bad_mit.all_paths_ref = None,
            _ => bad_mit.validated_path_count = 0,
        }
        let mut inp = base_input();
        inp.mitigation = Some(bad_mit);
        let res = PureDecisionEngine.evaluate(&inp).unwrap();
        assert_eq!(res.decision_rule_id, DecisionRuleId::RMitigation);
        assert_eq!(res.mitigation_status, MitigationStatus::Incomplete);
    }

    // Tier 3 allowed outside watch when policy enables it, omitted when disabled.
    let mut t3_off = base_input();
    t3_off
        .remediation
        .push(RemediationAdvice::Tier3UnverifiedGuidance {
            guidance_ref: aid("g-1"),
        });
    assert!(
        PureDecisionEngine
            .evaluate(&t3_off)
            .unwrap()
            .remediation
            .is_empty()
    );

    let mut t3_on = t3_off;
    t3_on.policy.allow_unverified_guidance_tier3 = true;
    assert_eq!(
        PureDecisionEngine
            .evaluate(&t3_on)
            .unwrap()
            .remediation
            .len(),
        1
    );
}

#[test]
fn decision_matrix_fix_comparison_rejects_every_single_mismatch() {
    // Status mismatches on each of the 4 slots.
    let mut c = valid_cmp();
    c.before_security.status = TestStatus::Pass;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_security.status = TestStatus::Fail;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_regression.status = TestStatus::Fail;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_regression.status = TestStatus::Fail;
    eval_fix_rejected(c);

    // Regression test_count mismatch.
    let mut c = valid_cmp();
    c.after_regression.test_count = 4;
    eval_fix_rejected(c);

    // Test & oracle digest mismatches and None values.
    let mut c = valid_cmp();
    c.after_security.test_digest = Some(d('e'));
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_security.oracle_digest = Some(d('e'));
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_regression.oracle_digest = Some(d('e'));
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.test_digest = None;
    c.after_security.test_digest = None;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.oracle_digest = None;
    c.after_security.oracle_digest = None;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_regression.test_digest = None;
    c.after_regression.test_digest = None;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_regression.oracle_digest = None;
    c.after_regression.oracle_digest = None;
    eval_fix_rejected(c);

    // Individual run-level field violations inside verify_comparison_runs.
    let mut c = valid_cmp();
    c.before_security.runs.clear();
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].comparison_id = Some(ComparisonId::parse("other").unwrap());
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].subject = VerdictSubject::Patched;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].tree_digest = d('f');
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_security.runs[0].patch_digest = Some(d('f'));
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].reproducibility = Reproducibility::NonReproducible;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].completion = CompletionStatus::TimedOut;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].availability_control_passed = false;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].assertion_result = AssertionResult::Pass;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].observed_ref = None;
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].test_digest = d('f');
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_security.runs[0].oracle_digest = d('f');
    eval_fix_rejected(c);

    // Cross-slot environment and stimulus mismatches (including extra run in Vec).
    let mut c = valid_cmp();
    c.after_security.runs[0].environment_digest = d('f');
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.before_regression.runs[0].environment_digest = d('f');
    c.after_regression.runs[0].environment_digest = d('f');
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    let mut extra = c.after_regression.runs[0].clone();
    extra.run_id = ne("ra-extra");
    extra.environment_digest = d('f');
    c.after_regression.runs.push(extra);
    eval_fix_rejected(c);

    let mut c = valid_cmp();
    c.after_security.runs[0].stimulus_digest = d('f');
    eval_fix_rejected(c);

    // Non-matching after_regression slot alone also fails.
    let mut c = valid_cmp();
    c.after_regression.runs[0].tree_digest = d('f');
    eval_fix_rejected(c);
}

#[test]
fn fsm_terminal_priority_stop_and_guard_branches() {
    let att = AttemptId::parse("att-fsm-mk").unwrap();

    // Terminal states ignore further events (exact is_terminal & error reason checks).
    assert!(!PipelineState::Queued.is_terminal());
    for term in [PipelineState::Finalized, PipelineState::Aborted] {
        assert!(term.is_terminal());
        let mut ctx = AttemptContext::new_queued(att.clone(), 2);
        ctx.state = term;
        ctx.seq = 5;
        let err = apply_transition(
            &ctx,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-term").unwrap(),
                expected_state: term,
                expected_seq: 5,
                payload_digest: d('1'),
                event: AttemptEvent::StartAnalysis,
            },
            &TransitionGuards::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            PolicyError::InvalidTransition {
                from: term,
                reason: "terminal state ignores further events",
            }
        );
    }

    // Optimistic concurrency rejects state-only AND seq-only mismatches.
    let queued = AttemptContext::new_queued(att.clone(), 2);
    assert_eq!(
        apply_transition(
            &queued,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-bad-state").unwrap(),
                expected_state: PipelineState::Analyzing,
                expected_seq: 0,
                payload_digest: d('1'),
                event: AttemptEvent::StartAnalysis,
            },
            &TransitionGuards::default(),
        ),
        Err(PolicyError::ConcurrencyConflict {
            expected_state: PipelineState::Analyzing,
            actual_state: PipelineState::Queued,
            expected_seq: 0,
            actual_seq: 0,
        })
    );
    assert_eq!(
        apply_transition(
            &queued,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-bad-seq").unwrap(),
                expected_state: PipelineState::Queued,
                expected_seq: 1,
                payload_digest: d('1'),
                event: AttemptEvent::StartAnalysis,
            },
            &TransitionGuards::default(),
        ),
        Err(PolicyError::ConcurrencyConflict {
            expected_state: PipelineState::Queued,
            actual_state: PipelineState::Queued,
            expected_seq: 1,
            actual_seq: 0,
        })
    );

    // PriorityStop allowed in Deciding (closes scheduling), rejected in Sealing.
    let mut deciding = AttemptContext::new_queued(att.clone(), 2);
    deciding.state = PipelineState::Deciding;
    deciding.seq = 2;
    let out = apply_transition(
        &deciding,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("e-stop-d").unwrap(),
            expected_state: PipelineState::Deciding,
            expected_seq: 2,
            payload_digest: d('2'),
            event: AttemptEvent::PriorityStop,
        },
        &TransitionGuards::default(),
    )
    .unwrap();
    assert_eq!(out.context.state, PipelineState::Deciding);
    assert!(out.context.scheduling_closed);
    assert_eq!(
        out.effect,
        TransitionEffect::SchedulingClosed {
            to: PipelineState::Deciding
        }
    );

    let mut sealing = AttemptContext::new_queued(att.clone(), 2);
    sealing.state = PipelineState::Sealing;
    sealing.seq = 3;
    assert!(matches!(
        apply_transition(
            &sealing,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-stop-s").unwrap(),
                expected_state: PipelineState::Sealing,
                expected_seq: 3,
                payload_digest: d('3'),
                event: AttemptEvent::PriorityStop,
            },
            &TransitionGuards::default(),
        ),
        Err(PolicyError::InvalidTransition {
            from: PipelineState::Sealing,
            ..
        })
    ));

    // Analyzing: scheduling_closed prevents Investigating.
    let mut an = AttemptContext::new_queued(att.clone(), 2);
    an.state = PipelineState::Analyzing;
    an.seq = 1;
    an.scheduling_closed = true;
    let out = apply_transition(
        &an,
        &TransitionEnvelope {
            attempt_id: att.clone(),
            event_id: EventId::parse("e-an").unwrap(),
            expected_state: PipelineState::Analyzing,
            expected_seq: 1,
            payload_digest: d('4'),
            event: AttemptEvent::AnalysisCompleted,
        },
        &TransitionGuards {
            coverage_complete: true,
            investigation_allowed: true,
            ..TransitionGuards::default()
        },
    )
    .unwrap();
    assert_eq!(out.context.state, PipelineState::Deciding);

    // UnknownCoverageGap requires investigation_allowed && target_resolved && !scheduling_closed.
    for (allowed, resolved, closed, expected) in [
        (true, true, false, PipelineState::Investigating),
        (true, false, false, PipelineState::Deciding),
        (false, true, false, PipelineState::Deciding),
        (true, true, true, PipelineState::Deciding),
    ] {
        let mut ctx = AttemptContext::new_queued(att.clone(), 2);
        ctx.state = PipelineState::UnknownCoverageGap;
        ctx.seq = 2;
        ctx.scheduling_closed = closed;
        let out = apply_transition(
            &ctx,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-gap").unwrap(),
                expected_state: PipelineState::UnknownCoverageGap,
                expected_seq: 2,
                payload_digest: d('5'),
                event: AttemptEvent::DecideNext,
            },
            &TransitionGuards {
                investigation_allowed: allowed,
                target_resolved: resolved,
                ..TransitionGuards::default()
            },
        )
        .unwrap();
        assert_eq!(out.context.state, expected);
    }

    // LikelyReachable requires !scheduling_closed && reachability_sandbox_authorized.
    for (closed, auth, expected) in [
        (
            false,
            true,
            PipelineState::SandboxPending(SandboxPurpose::Reachability),
        ),
        (true, true, PipelineState::Deciding),
        (false, false, PipelineState::Deciding),
    ] {
        let mut ctx = AttemptContext::new_queued(att.clone(), 2);
        ctx.state = PipelineState::LikelyReachable;
        ctx.seq = 3;
        ctx.scheduling_closed = closed;
        let out = apply_transition(
            &ctx,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-lr").unwrap(),
                expected_state: PipelineState::LikelyReachable,
                expected_seq: 3,
                payload_digest: d('6'),
                event: AttemptEvent::EvaluateReachabilityPlan,
            },
            &TransitionGuards {
                reachability_sandbox_authorized: auth,
                ..TransitionGuards::default()
            },
        )
        .unwrap();
        assert_eq!(out.context.state, expected);
    }

    // Deciding -> Fix blocked when scheduling_closed OR fix_started.
    for (closed, started, expected) in [
        (
            false,
            false,
            PipelineState::SandboxPending(SandboxPurpose::Fix),
        ),
        (true, false, PipelineState::Sealing),
        (false, true, PipelineState::Sealing),
    ] {
        let mut ctx = AttemptContext::new_queued(att.clone(), 2);
        ctx.state = PipelineState::Deciding;
        ctx.seq = 4;
        ctx.scheduling_closed = closed;
        ctx.fix_started = started;
        let out = apply_transition(
            &ctx,
            &TransitionEnvelope {
                attempt_id: att.clone(),
                event_id: EventId::parse("e-dec").unwrap(),
                expected_state: PipelineState::Deciding,
                expected_seq: 4,
                payload_digest: d('7'),
                event: AttemptEvent::DecideNext,
            },
            &TransitionGuards {
                fix_check_eligible: true,
                base_assessment: Some(BaseAssessmentSnapshot {
                    rule_id: DecisionRuleId::RImpact,
                    verdict: FinalVerdict::DemonstratedImpact,
                    proof_origin: ProofOrigin::RuntimeObserved,
                }),
                ..TransitionGuards::default()
            },
        )
        .unwrap();
        assert_eq!(out.context.state, expected);
    }
}

#[test]
fn policy_gate_checks_every_binding_boundary_and_budget_accounting() {
    let gate = DefaultPolicyGate;
    let base_req = SingleUseAuthRequest {
        operation: Operation::ModelCall,
        destination: ne("local-llm"),
        method: NetworkMethod::Post,
        session_id: SessionId::parse("s-1").unwrap(),
        payload_digest: d('1'),
        nonce: ne("n-1"),
        now_ms: 99,
    };
    let make_auth = |loopback: bool| {
        SingleUseAuth::issue(
            Operation::ModelCall,
            ne("local-llm"),
            loopback,
            NetworkMethod::Post,
            SessionId::parse("s-1").unwrap(),
            d('1'),
            ne("n-1"),
            100,
        )
    };
    // Exact mismatch of each binding field leaves auth unconsumed.
    for case in 0..6 {
        let mut auth = make_auth(true);
        let mut req = base_req.clone();
        match case {
            0 => req.operation = Operation::IntelFetch,
            1 => req.destination = ne("other"),
            2 => req.method = NetworkMethod::Get,
            3 => req.session_id = SessionId::parse("s-2").unwrap(),
            4 => req.payload_digest = d('2'),
            _ => req.nonce = ne("n-2"),
        }
        assert_eq!(
            gate.consume_outbound_auth(&mut auth, &req, true),
            Err(PolicyError::AuthorizationDenied(
                "authorization binding mismatch"
            ))
        );
        assert!(!auth.is_consumed());
    }
    // Loopback allowed in local_only mode.
    let mut local_auth = make_auth(true);
    assert_eq!(
        gate.consume_outbound_auth(&mut local_auth, &base_req, true),
        Ok(())
    );
    assert!(local_auth.is_consumed());

    // CapabilityGrant: exact role/quarantined/revoked/expiry/field/read_limit checks.
    let valid_grant = CapabilityGrant::issue(
        SessionId::parse("s-1").unwrap(),
        Role::Investigator,
        AttemptId::parse("a-1").unwrap(),
        sha('a'),
        Operation::ReadSymbolSlice,
        512,
        100,
    )
    .unwrap();
    let valid_req = CapabilityRequest {
        session_id: SessionId::parse("s-1").unwrap(),
        role: Role::Investigator,
        attempt_id: AttemptId::parse("a-1").unwrap(),
        revision: sha('a'),
        operation: Operation::ReadSymbolSlice,
        requested_read_limit: 512,
        now_ms: 99,
    };
    assert_eq!(gate.authorize_capability(&valid_grant, &valid_req), Ok(()));

    // Quarantined denied at BOTH grant issuance AND request authorization.
    assert_eq!(
        CapabilityGrant::issue(
            SessionId::parse("s-1").unwrap(),
            Role::Quarantined,
            AttemptId::parse("a-1").unwrap(),
            sha('a'),
            Operation::ReadSymbolSlice,
            512,
            100,
        ),
        Err(PolicyError::CapabilityDenied(
            "quarantined role has zero tool access"
        ))
    );
    let mut r_q = valid_req.clone();
    r_q.role = Role::Quarantined;
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_q),
        Err(PolicyError::CapabilityDenied(
            "quarantined role has zero tool access"
        ))
    );

    // Revoked, expiry exact boundary, each field mismatch, and read limit +1.
    let mut g_rev = valid_grant.clone();
    g_rev.revoke();
    assert_eq!(
        gate.authorize_capability(&g_rev, &valid_req),
        Err(PolicyError::CapabilityDenied("capability revoked"))
    );

    let mut r_exp = valid_req.clone();
    r_exp.now_ms = 100;
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_exp),
        Err(PolicyError::CapabilityDenied("capability expired"))
    );

    let mut r_sess = valid_req.clone();
    r_sess.session_id = SessionId::parse("s-2").unwrap();
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_sess),
        Err(PolicyError::CapabilityDenied("session mismatch"))
    );
    let mut r_role = valid_req.clone();
    r_role.role = Role::Skeptic;
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_role),
        Err(PolicyError::CapabilityDenied("role mismatch"))
    );
    let mut r_att = valid_req.clone();
    r_att.attempt_id = AttemptId::parse("a-2").unwrap();
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_att),
        Err(PolicyError::CapabilityDenied("attempt mismatch"))
    );
    let mut r_rev = valid_req.clone();
    r_rev.revision = sha('b');
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_rev),
        Err(PolicyError::CapabilityDenied("revision mismatch"))
    );
    let mut r_op = valid_req.clone();
    r_op.operation = Operation::ProposePatch;
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_op),
        Err(PolicyError::CapabilityDenied("operation mismatch"))
    );
    let mut r_lim = valid_req;
    r_lim.requested_read_limit = 513;
    assert_eq!(
        gate.authorize_capability(&valid_grant, &r_lim),
        Err(PolicyError::CapabilityDenied("read limit exceeded"))
    );

    // Budgets exact boundaries, reservation.reserved(), double-settle, and overspend.
    let mut budgets = Budgets::new(2, 100, 1_000, 1);
    assert_eq!(budgets.used_steps(), 0);
    assert_eq!(budgets.used_closing_steps(), 0);
    let mut r1 = budgets.reserve_tokens(100, 10).unwrap();
    assert_eq!(r1.reserved(), 100);
    assert_eq!(budgets.settle_tokens(&mut r1, Some(100)), Ok(()));
    assert_eq!(budgets.accounted_tokens(), 100);
    assert_eq!(
        budgets.settle_tokens(&mut r1, Some(1)),
        Err(PolicyError::BudgetExhausted(
            "token reservation already settled"
        ))
    );
    let mut b2 = Budgets::new(2, 10, 1_000, 1);
    let mut r2 = b2.reserve_tokens(5, 10).unwrap();
    assert_eq!(
        b2.settle_tokens(&mut r2, Some(11)),
        Err(PolicyError::BudgetExhausted(
            "attested tokens exceeded max_tokens"
        ))
    );
}

#[test]
fn output_sanitize_boundaries_for_markdown_links_urls_html_logs_and_utf8_truncation() {
    // Standalone `!` preserved; markdown image removed preserving exact surrounding text.
    let img = sanitize_markdown("A!B ![alt](https://evil.invalid/x.png) C", &[], 256);
    assert_eq!(img.text, "A!B  C");
    assert!(img.modified);

    // Unclosed image/link syntax kept as safe escaped text; bidi stripped in prose and link label.
    let unclosed = sanitize_markdown(
        "![alt](unclosed [a\nb](https://docs.example.org) \u{200b}ok",
        &["docs.example.org"],
        256,
    );
    assert!(!unclosed.text.contains('\u{200b}'));
    assert!(unclosed.text.contains("ok"));

    let bidi_label = sanitize_markdown(
        "[hi\u{202e}there](https://docs.example.org/p)",
        &["docs.example.org"],
        256,
    );
    assert_eq!(bidi_label.text, "[hithere](https://docs.example.org/p)");
    assert!(bidi_label.modified);

    // Nested parens on a disallowed URL must strip the entire URL including `/c)` (proves depth tracking).
    let nested_disallowed = sanitize_markdown(
        "[wiki](https://evil.invalid/a(b)/c)",
        &["docs.example.org"],
        256,
    );
    assert_eq!(nested_disallowed.text, "wiki");
    let nested = sanitize_markdown(
        "[wiki](https://docs.example.org/a(b)/c)",
        &["docs.example.org"],
        256,
    );
    assert_eq!(nested.text, "[wiki](https://docs.example.org/a(b)/c)");
    assert_eq!(
        sanitize_markdown("abc[unclosed", &[], 64).text,
        "abc[unclosed"
    );
    assert_eq!(sanitize_markdown("[lbl]x)", &[], 64).text, "[lbl]x)");
    assert_eq!(
        sanitize_markdown(
            "[lbl](https://docs.example.org/a",
            &["docs.example.org"],
            64
        )
        .text,
        "[lbl](https://docs.example.org/a"
    );
    assert_eq!(
        sanitize_markdown("[empty](https:///path)", &["docs.example.org"], 64).text,
        "empty"
    );

    let nl_url = sanitize_markdown(
        "[x](https://docs.example.org/\nfoo)",
        &["docs.example.org"],
        256,
    );
    // Wave 4A: multiline Markdown links are parsed and URLs with embedded newlines are stripped.
    assert_eq!(nl_url.text, "x");
    assert!(nl_url.modified);

    for bad_url in [
        "[x](https://docs.example.org/\"a)",
        "[x](https://docs.example.org/'a)",
        "[x](https://docs.example.org/<a)",
        "[x](https://docs.example.org/>a)",
        "[x](https://docs.example.org/a b)",
        "[x](https://docs.example.org/a\x7fb)",
    ] {
        let res = sanitize_markdown(bad_url, &["docs.example.org"], 256);
        assert_eq!(res.text, "x", "expected URL stripped for {bad_url:?}");
        assert!(res.modified);
    }

    let http_wild = sanitize_markdown(
        "[sub](http://sub.example.org/p) [apex](https://example.org/q) [fake](https://notexample.org/r)",
        &["*.example.org"],
        256,
    );
    assert!(http_wild.text.contains("[sub](http://sub.example.org/p)"));
    assert!(http_wild.text.contains("[apex](https://example.org/q)"));
    assert!(!http_wild.text.contains("notexample.org"));

    // Unclosed <script> opening tag stripped cleanly; tag without '>' dropped to EOF; unclosed <img stripped.
    let unclosed_script = sanitize_markdown("ok<SCRIPT>alert(1)", &[], 256);
    assert_eq!(unclosed_script.text, "okalert(1)");
    let open_only_script = sanitize_markdown("ok<SCRIPT src=x", &[], 256);
    assert_eq!(open_only_script.text, "ok");
    let unclosed_img = sanitize_markdown("ok<img src=x", &[], 256);
    assert_eq!(unclosed_img.text, "ok");
    let self_close = sanitize_markdown("ok<script/>after", &[], 256);
    assert_eq!(self_close.text, "okafter");

    // Log sanitizer: OSC terminated by ESC \, stray ESC + non-\, and space (0x20) preserved.
    // Exact trailing text preserved after <img ...>; OSC with stray ESC X before ST; 2-byte char truncated to 1 byte.
    assert_eq!(
        sanitize_markdown("pre<img src=x>post", &[], 64).text,
        "prepost"
    );
    let osc_stray_esc = sanitize_log("a\x1b]0;\x1bXignored\x1b\\after", 64);
    assert_eq!(osc_stray_esc.text, "aafter");
    assert!(osc_stray_esc.modified);

    let osc_st = sanitize_log("a\x1b]0;title\x1b\\b c\x1bX", 64);
    assert_eq!(osc_st.text, "ab c");
    assert!(osc_st.modified);
    let ctrl_1f = sanitize_log("a\x1fb c", 64);
    assert_eq!(ctrl_1f.text, "ab c");

    // UTF-8 truncation landing strictly INSIDE a 2-byte character ('é' at bytes 1..3), and to 1 byte (< char width).
    let single_byte = sanitize_markdown("é", &[], 1);
    assert!(single_byte.truncated);
    assert_eq!(single_byte.text, "");
    let mid_char = sanitize_markdown("héllo", &[], 2);
    assert!(mid_char.truncated);
    assert_eq!(mid_char.text, "h");
    assert_eq!(mid_char.text.len(), 1);
    let exact_fit = sanitize_markdown("hello", &[], 5);
    assert!(!exact_fit.truncated);
    assert_eq!(exact_fit.text, "hello");
}

#[test]
fn redaction_exact_rules_boundaries_placeholders_and_spans() {
    use core_policy::SecretRedactor;
    let r = SecretRedactor::default();

    // PEM: valid block preserves surrounding text; unclosed block redacted to EOF; non-private skipped.
    let pem_ok = "pre-----BEGIN RSA PRIVATE KEY-----\nKEYDATA\n-----END RSA PRIVATE KEY-----post";
    let res = r.redact(pem_ok.as_bytes(), false, &[]);
    assert_eq!(res.rule_hits.len(), 1);
    assert_eq!(res.rule_hits[0].rule, "pem_private_key");
    assert_eq!(
        String::from_utf8(res.redacted_bytes).unwrap(),
        "pre[REDACTED]post"
    );

    let pem_unclosed = "x-----BEGIN EC PRIVATE KEY-----\nKEYDATA";
    let res = r.redact(pem_unclosed.as_bytes(), false, &[]);
    assert_eq!(res.rule_hits.len(), 1);
    assert_eq!(res.rule_hits[0].rule, "pem_private_key");
    assert_eq!(
        String::from_utf8(res.redacted_bytes).unwrap(),
        "x[REDACTED]"
    );

    let pem_pub = "-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----";
    let res = r.redact(pem_pub.as_bytes(), false, &[]);
    assert_eq!(res.redaction_count, 0);

    // Prefixed tokens: exact length & boundary checks.
    for (input, expected_rule) in [
        ("AKIAIOSFODNN7EXAMPLE!", Some("aws_access_key")),
        ("ASIAIOSFODNN7EXAMPLE!", Some("aws_access_key")),
        ("xAKIAIOSFODNN7EXAMPLE", None),
        ("_AKIAIOSFODNN7EXAMPLE", None),
        ("AKIAIOSFODNN7EXAMPLEZ", None),
        ("ghp_12345678901234567890", Some("github_token")),
        ("ghp_1234567890123456789", None),
        ("gho_12345678901234567890", Some("github_token")),
        ("ghs_12345678901234567890", Some("github_token")),
        ("ghu_12345678901234567890", Some("github_token")),
        ("ghr_12345678901234567890", Some("github_token")),
        ("github_pat_12345678901234567890", Some("github_pat")),
        ("github_pat_1234567890123456789", None),
        ("sk-12345678901234567890", Some("provider_sk_key")),
        ("sk-1234567890123456789", None),
        (
            "AIzaSyA12345678901234567890123456789012",
            Some("google_api_key"),
        ),
        ("AIzaSyA1234567890123456789012345678901", None),
        ("AIzaSyA123456789012345678901234567890123", None),
    ] {
        let res = r.redact(input.as_bytes(), false, &[]);
        match expected_rule {
            Some(rule) => {
                assert_eq!(res.rule_hits.len(), 1, "expected hit for {input}");
                assert_eq!(res.rule_hits[0].rule, rule, "wrong rule for {input}");
            }
            None => assert_eq!(
                res.redaction_count, 0,
                "unexpected hit for {input}: {:?}",
                res.rule_hits
            ),
        }
    }

    // Bearer & JWT exact rules and placeholders.
    let bearer_ok = r.redact(b"Authorization: Bearer 1234567890ab tail", false, &[]);
    assert_eq!(bearer_ok.rule_hits[0].rule, "bearer_token");
    assert_eq!(
        String::from_utf8(bearer_ok.redacted_bytes).unwrap(),
        "Authorization: Bearer [REDACTED] tail"
    );
    assert_eq!(
        r.redact(b"Bearer 1234567890a", false, &[]).redaction_count,
        0
    );
    for ph in [
        "${TOKEN_VAR_12}",
        "<MY_TOKEN_VAL>",
        "[REDACTED_XX]",
        "changeme1234",
    ] {
        let msg = if ph == "changeme1234" {
            "Bearer changeme".to_owned()
        } else {
            format!("Bearer {ph}")
        };
        assert_eq!(
            r.redact(msg.as_bytes(), false, &[]).redaction_count,
            0,
            "placeholder {msg} should pass"
        );
    }
    assert_eq!(r.redact(b"secret=example", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"secret=changeme", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"secret=${FOO}", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"secret=<BAR>", false, &[]).redaction_count, 0);

    let jwt = "eyJhbGciOi.eyJzdWIiOi.TJVA95OrM7";
    let jwt_res = r.redact(format!("x {jwt} y").as_bytes(), false, &[]);
    assert_eq!(jwt_res.rule_hits.len(), 1);
    assert_eq!(jwt_res.rule_hits[0].rule, "jwt_token");
    assert_eq!(
        String::from_utf8(jwt_res.redacted_bytes).unwrap(),
        "x [REDACTED] y"
    );
    assert_eq!(
        r.redact(format!("a{jwt}").as_bytes(), false, &[])
            .redaction_count,
        0
    );
    assert_eq!(
        r.redact(b"eyJ1234.eyJ12345678.eyJ123456789", false, &[])
            .redaction_count,
        0
    );
    assert_eq!(
        r.redact(b"eyJ12345678.eyJ1234.eyJ123456789", false, &[])
            .redaction_count,
        0
    );
    assert_eq!(
        r.redact(b"eyJ12345678.eyJ12345678.1234567", false, &[])
            .redaction_count,
        0
    );
    assert_eq!(
        r.redact(b"eyJ12345678.eyJ12345678.12345678.extra", false, &[])
            .redaction_count,
        0
    );

    // Generic secret assignments: JSON key quote, tab/space padding, single quote, unquoted, length 5 vs 6, word boundary.
    let json_assign = r.redact(b"{\"api_key\" \t: \t\"123456\"}", false, &[]);
    assert_eq!(
        String::from_utf8(json_assign.redacted_bytes).unwrap(),
        "{\"api_key\" \t: \t\"[REDACTED]\"}"
    );
    let sq_assign = r.redact(b"token='abcdef'", false, &[]);
    assert_eq!(
        String::from_utf8(sq_assign.redacted_bytes).unwrap(),
        "token='[REDACTED]'"
    );
    assert_eq!(r.redact(b"token='abcde'", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"mytoken='abcdef'", false, &[]).redaction_count, 0);
    assert_eq!(r.redact(b"tokenx='abcdef'", false, &[]).redaction_count, 0);
    let uq_assign = r.redact(b"passwd=abcdef,ok=1", false, &[]);
    assert_eq!(
        String::from_utf8(uq_assign.redacted_bytes).unwrap(),
        "passwd=[REDACTED],ok=1"
    );

    // Overlapping hits merge into 1; adjacent non-overlapping stay 2.
    let overlap = r.redact(
        b"password=\"ghp_1234567890abcdefghijklmnopqrstuvwx\"",
        false,
        &[],
    );
    assert_eq!(overlap.redaction_count, 1);
    let two = r.redact(b"AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLE", false, &[]);
    assert_eq!(two.redaction_count, 2);

    // Required-span exact boundaries (adjacent does NOT destroy evidence; overlap DOES).
    let sample = b"token=abcdef tail"; // value span is 6..12
    assert!(
        !r.redact(sample, false, std::slice::from_ref(&(0..6)))
            .required_evidence_destroyed
    );
    assert!(
        !r.redact(sample, false, std::slice::from_ref(&(12..17)))
            .required_evidence_destroyed
    );
    assert!(
        r.redact(sample, false, std::slice::from_ref(&(5..7)))
            .required_evidence_destroyed
    );
    assert!(
        !r.redact(b"clean diff line", true, &[])
            .required_evidence_destroyed
    );

    // High-entropy false-positive guards: 40-hex Git SHA, 64-hex SHA-256, UUID, 2-class string, len boundaries, >512.
    let git_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4";
    assert_eq!(r.redact(git_sha.as_bytes(), false, &[]).redaction_count, 0);
    let sha256_mix = "A1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    assert_eq!(
        r.redact(sha256_mix.as_bytes(), false, &[]).redaction_count,
        0
    );
    let uuid = "550E8400-e29b-41d4-a716-446655440000";
    assert_eq!(r.redact(uuid.as_bytes(), false, &[]).redaction_count, 0);
    let short_ent = "z9Q2mK7xP4wL8vR1nB6tY3j"; // 23 bytes < min_len 24
    assert_eq!(
        r.redact(short_ent.as_bytes(), false, &[]).redaction_count,
        0
    );
    let min_ent = "z9Q2mK7xP4wL8vR1nB6tY3jH"; // 24 bytes == min_len 24
    assert_eq!(r.redact(min_ent.as_bytes(), false, &[]).redaction_count, 1);
    let two_class = "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpP"; // only upper+lower (2 classes)
    assert_eq!(
        r.redact(two_class.as_bytes(), false, &[]).redaction_count,
        0
    );
    let over_512 = "z9Q2mK7xP4wL8vR1nB6tY3jH".repeat(22); // 528 > 512
    // Wave 4A: oversized tokens are scanned in overlapping 512B windows so padding cannot evade redaction.
    let over_512_res = r.redact(over_512.as_bytes(), false, &[]);
    assert_eq!(over_512_res.redaction_count, 1);
    assert_eq!(over_512_res.redacted_bytes, b"[REDACTED]");

    // Truncation exact fit vs mid-UTF-8 vs required span boundary.
    let small = SecretRedactor::new(4.5, 24, 5);
    assert!(
        !small
            .redact(b"hello", false, std::slice::from_ref(&(0..5)))
            .truncated
    );
    assert!(
        !small
            .redact(b"hello", false, std::slice::from_ref(&(0..5)))
            .required_evidence_destroyed
    );
    let tr_mid = SecretRedactor::new(4.5, 24, 2).redact(
        "héllo".as_bytes(),
        false,
        std::slice::from_ref(&(0..2)),
    );
    assert!(tr_mid.truncated);
    assert_eq!(String::from_utf8(tr_mid.redacted_bytes).unwrap(), "h");
    assert!(!tr_mid.required_evidence_destroyed);
    let tr_req = SecretRedactor::new(4.5, 24, 5).redact(
        b"hello world",
        false,
        std::slice::from_ref(&(0..6)),
    );
    assert!(tr_req.truncated);
    assert!(tr_req.required_evidence_destroyed);
    let tr_exact = SecretRedactor::new(4.5, 24, 5).redact(
        b"hello world",
        false,
        std::slice::from_ref(&(0..5)),
    );
    assert!(tr_exact.truncated);
    assert!(!tr_exact.required_evidence_destroyed);
}

#[test]
fn canonical_strict_json_and_rfc3339_boundaries() {
    use core_policy::{JcsValue, parse_strict_json, to_jcs_bytes, validate_rfc3339_utc};

    // Exact max_bytes boundary vs max_bytes + 1.
    let ok = parse_strict_json(b" 123 ", 5).unwrap();
    assert_eq!(to_jcs_bytes(&ok), b"123");
    assert!(matches!(
        parse_strict_json(b" 123 ", 4),
        Err(PolicyError::InvalidCanonicalJson(_))
    ));

    // Escaped slash and unescaped control characters inside strings.
    let slash = parse_strict_json(br#""a\/b""#, 16).unwrap();
    assert_eq!(slash, JcsValue::String("a/b".into()));
    assert!(matches!(
        parse_strict_json(b"\"a\x1fb\"", 16),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("control")
    ));
    assert!(matches!(
        parse_strict_json(b"\"a\x00b\"", 16),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("control")
    ));
    // Non-ASCII 2-byte char boundary (U+0080 = 0xC2 0x80) and surrogate pair decoding.
    let emoji = parse_strict_json(br#""\uD83D\uDE00""#, 32).unwrap();
    assert_eq!(emoji, JcsValue::String("😀".into()));
    let latin = parse_strict_json("\"\\u0080\u{0080}\"".as_bytes(), 32).unwrap();
    assert_eq!(latin, JcsValue::String("\u{0080}\u{0080}".into()));

    // Wrong delimiters / missing colon / array trailing.
    assert!(matches!(
        parse_strict_json(br#"{"a" 1}"#, 16),
        Err(PolicyError::InvalidCanonicalJson(_))
    ));
    assert!(matches!(
        parse_strict_json(br#"[1;2]"#, 16),
        Err(PolicyError::InvalidCanonicalJson(_))
    ));

    // Nesting depth exact boundary: MAX_NESTING_DEPTH (64) allowed, 65 rejected.
    let depth_ok = format!("{}0{}", "[".repeat(64), "]".repeat(64));
    assert!(matches!(
        parse_strict_json(depth_ok.as_bytes(), 256),
        Ok(JcsValue::Array(_))
    ));
    let depth_bad = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    assert!(matches!(
        parse_strict_json(depth_bad.as_bytes(), 256),
        Err(PolicyError::InvalidCanonicalJson(ref m)) if m.contains("depth")
    ));

    // RFC 3339 UTC exact boundaries: valid leap years, 30-day months, bounds, fractional seconds.
    for good in [
        "2024-02-29T00:00:00Z", // div 4, not 100
        "2000-02-29T23:59:59Z", // div 400
        "2025-04-30T12:30:45Z", // 30-day month
        "2025-01-31T00:00:00.1Z",
        "2025-01-31T00:00:00.123456789Z",
    ] {
        assert_eq!(validate_rfc3339_utc(good), Ok(()), "expected valid: {good}");
    }
    for bad in [
        "2025-02-29T00:00:00",  // missing Z
        "2025-02-29 00:00:00Z", // missing T
        "2025-02-29T00:00Z",    // len < 20
        "2025/02/28T00:00:00Z", // bad first -
        "2025-02/28T00:00:00Z", // bad second -
        "2025-02-28T00.00:00Z", // bad first :
        "2025-02-28T00:00.00Z", // bad second :
        "1900-02-29T00:00:00Z", // century non-leap
        "2025-02-29T00:00:00Z", // non-leap Feb 29
        "2025-04-31T00:00:00Z", // April 31
        "2025-01-00T00:00:00Z", // day 0
        "2025-01-32T00:00:00Z", // day 32
        "2025-13-01T00:00:00Z", // month 13
        "2025-01-01T24:00:00Z", // hour 24
        "2025-01-01T00:60:00Z", // min 60
        "2025-01-01T00:00:60Z", // sec 60
        "2025-01-01T00:00:00+00:00",
        "2025-01-01T00:00:00x1Z",
        "2025-01-01T00:00:00.Z",
        "2025-01-01T00:00:00.1234567890Z",
        "2025-01-01T00:00:00.12aZ",
    ] {
        assert_eq!(
            validate_rfc3339_utc(bad),
            Err(PolicyError::InvalidTimestamp(bad.to_owned())),
            "expected invalid: {bad}"
        );
    }
}

#[test]
fn canonical_codecs_round_trip_every_enum_variant() {
    use core_policy::{
        ArtifactKind, ArtifactRecord, BundleMitigation, BundleObligation, BundlePatch, Caveat,
        EVIDENCE_BUNDLE_SCHEMA_V3_1, EvidenceBundle, IncidentCode, Provenance, RepoId, SourceType,
        StoredTransition, TrustLevel, UncertaintyReason, canonical::decode_transition_effect,
        canonical::encode_transition_effect, decode_coverage_report, decode_evidence_bundle,
        decode_transitions_prefix, encode_coverage_report, encode_evidence_bundle,
        encode_transitions_prefix,
    };

    // CoverageReport round-trip covering all CheckResult, Relevance, and DependencyTreatment variants.
    let cov = CoverageReport {
        report_id: ne("cov-all"),
        entry_inventory_verified: true,
        checks: vec![
            CoverageCheck {
                obligation: ObligationKind::FilesAndConfigurations,
                subject_id: ne("s1"),
                result: CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid("e1")],
                reason: None,
            },
            CoverageCheck {
                obligation: ObligationKind::EntryPoints,
                subject_id: ne("s2"),
                result: CheckResult::Failed,
                relevance: Relevance::NotRelevant,
                evidence_refs: vec![],
                reason: None,
            },
            CoverageCheck {
                obligation: ObligationKind::Dependencies,
                subject_id: ne("s3"),
                result: CheckResult::Unknown,
                relevance: Relevance::Unknown,
                evidence_refs: vec![],
                reason: None,
            },
            CoverageCheck {
                obligation: ObligationKind::Resolution,
                subject_id: ne("s4"),
                result: CheckResult::NotApplicable,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid("e2")],
                reason: Some(ne("n/a")),
            },
        ],
        dependencies: vec![
            DependencyRecord {
                id: ne("d1"),
                relevance: Relevance::Relevant,
                treatment: DependencyTreatment::Analyzed,
                evidence_ref: None,
            },
            DependencyRecord {
                id: ne("d2"),
                relevance: Relevance::NotRelevant,
                treatment: DependencyTreatment::Modeled,
                evidence_ref: None,
            },
            DependencyRecord {
                id: ne("d3"),
                relevance: Relevance::Unknown,
                treatment: DependencyTreatment::ExcludedWithProof,
                evidence_ref: Some(aid("e3")),
            },
            DependencyRecord {
                id: ne("d4"),
                relevance: Relevance::Relevant,
                treatment: DependencyTreatment::Unresolved,
                evidence_ref: None,
            },
        ],
        issues: vec![],
        partial: false,
    };
    let cov_bytes = encode_coverage_report(&cov).unwrap();
    assert_eq!(decode_coverage_report(&cov_bytes, 16 * 1024).unwrap(), cov);

    // Every PipelineState & TransitionEffect variant round-trips cleanly.
    let all_states = [
        PipelineState::Queued,
        PipelineState::Analyzing,
        PipelineState::UnknownCoverageGap,
        PipelineState::StaticReachable,
        PipelineState::Investigating,
        PipelineState::MitigationPendingVerification,
        PipelineState::LikelyReachable,
        PipelineState::SandboxPending(SandboxPurpose::Reachability),
        PipelineState::SandboxPending(SandboxPurpose::Mitigation),
        PipelineState::SandboxPending(SandboxPurpose::Fix),
        PipelineState::Deciding,
        PipelineState::Sealing,
        PipelineState::PublicationBlocked,
        PipelineState::Finalized,
        PipelineState::Aborted,
    ];
    for st in all_states {
        let eff = TransitionEffect::Moved { to: st };
        let enc = encode_transition_effect(&eff).unwrap();
        assert_eq!(decode_transition_effect(&enc).unwrap(), eff);
    }
    let transitions: Vec<StoredTransition> = vec![
        StoredTransition {
            attempt_id: AttemptId::parse("att-tr").unwrap(),
            seq: 1,
            event_id: EventId::parse("e1").unwrap(),
            payload_digest: d('1'),
            effect: TransitionEffect::SchedulingClosed {
                to: PipelineState::Deciding,
            },
        },
        StoredTransition {
            attempt_id: AttemptId::parse("att-tr").unwrap(),
            seq: 2,
            event_id: EventId::parse("e2").unwrap(),
            payload_digest: d('2'),
            effect: TransitionEffect::FixStarted {
                frozen_base: BaseAssessmentSnapshot {
                    rule_id: DecisionRuleId::RImpact,
                    verdict: FinalVerdict::DemonstratedImpact,
                    proof_origin: ProofOrigin::RuntimeObserved,
                },
            },
        },
        StoredTransition {
            attempt_id: AttemptId::parse("att-tr").unwrap(),
            seq: 3,
            event_id: EventId::parse("e3").unwrap(),
            payload_digest: d('3'),
            effect: TransitionEffect::SealRetry { retry_count: 2 },
        },
        StoredTransition {
            attempt_id: AttemptId::parse("att-tr").unwrap(),
            seq: 4,
            event_id: EventId::parse("e4").unwrap(),
            payload_digest: d('4'),
            effect: TransitionEffect::VerdictFinalized,
        },
        StoredTransition {
            attempt_id: AttemptId::parse("att-tr").unwrap(),
            seq: 5,
            event_id: EventId::parse("e5").unwrap(),
            payload_digest: d('5'),
            effect: TransitionEffect::PublicationAborted,
        },
    ];
    let tr_bytes = encode_transitions_prefix(&transitions).unwrap();
    assert_eq!(
        decode_transitions_prefix(&tr_bytes, 16 * 1024).unwrap(),
        transitions
    );

    // EvidenceBundle round-trip exercising every remaining enum variant across all fields.
    let all_runs = vec![
        RunRecord {
            reproducibility: Reproducibility::Reproducible,
            completion: CompletionStatus::Completed,
            assertion_result: AssertionResult::Pass,
            ..run_rec(
                "r1",
                None,
                VerdictSubject::Base,
                d('b'),
                None,
                d('1'),
                d('3'),
                AssertionResult::Pass,
            )
        },
        RunRecord {
            reproducibility: Reproducibility::NonReproducible,
            completion: CompletionStatus::TimedOut,
            assertion_result: AssertionResult::Fail,
            ..run_rec(
                "r2",
                None,
                VerdictSubject::Patched,
                d('8'),
                Some(d('9')),
                d('1'),
                d('3'),
                AssertionResult::Fail,
            )
        },
        RunRecord {
            reproducibility: Reproducibility::Reproducible,
            completion: CompletionStatus::Cancelled,
            assertion_result: AssertionResult::Inconclusive,
            ..run_rec(
                "r3",
                None,
                VerdictSubject::Base,
                d('b'),
                None,
                d('1'),
                d('3'),
                AssertionResult::Inconclusive,
            )
        },
        RunRecord {
            completion: CompletionStatus::Crashed,
            ..run_rec(
                "r4",
                None,
                VerdictSubject::Base,
                d('b'),
                None,
                d('1'),
                d('3'),
                AssertionResult::Pass,
            )
        },
        RunRecord {
            completion: CompletionStatus::InfraFailed,
            ..run_rec(
                "r5",
                None,
                VerdictSubject::Base,
                d('b'),
                None,
                d('1'),
                d('3'),
                AssertionResult::Pass,
            )
        },
    ];
    let mk_fact = |claim: FactClaim, origin: ProofOrigin, status: FactStatus, ev: &str| Fact {
        attempt_id: AttemptId::parse("att-rt").unwrap(),
        candidate_id: CandidateId::parse("cand-rt").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        claim,
        subject: VerdictSubject::Base,
        origin,
        status,
        evidence_refs: BTreeSet::from([aid(ev)]),
    };
    let all_unc = [
        UncertaintyCode::CoverageGap,
        UncertaintyCode::TargetUnresolved,
        UncertaintyCode::MitigationIncomplete,
        UncertaintyCode::ConflictingEvidence,
        UncertaintyCode::UnverifiedClaim,
        UncertaintyCode::ModelOutputInvalid,
        UncertaintyCode::InfraError,
        UncertaintyCode::Timeout,
        UncertaintyCode::BudgetExhausted,
        UncertaintyCode::Cancelled,
        UncertaintyCode::InconclusiveObservation,
        UncertaintyCode::FixUnvalidated,
    ];
    let all_incidents: BTreeSet<IncidentCode> = [
        IncidentCode::Cancelled,
        IncidentCode::Timeout,
        IncidentCode::BudgetExhausted,
        IncidentCode::IsolationCheckFailed,
        IncidentCode::CircuitBreakerOpen,
        IncidentCode::InfraError,
        IncidentCode::ModelOutputInvalid,
        IncidentCode::Interrupted,
    ]
    .into_iter()
    .collect();
    let all_art_kinds = [
        ArtifactKind::CoverageReport,
        ArtifactKind::StaticEvidence,
        ArtifactKind::RunRecord,
        ArtifactKind::PatchDiff,
        ArtifactKind::BundleManifest,
        ArtifactKind::SealEnvelope,
        ArtifactKind::RemediationGuidance,
        ArtifactKind::TransitionPrefix,
    ];
    let full_bundle = EvidenceBundle {
        schema_version: ne(EVIDENCE_BUNDLE_SCHEMA_V3_1),
        attempt_id: AttemptId::parse("att-rt").unwrap(),
        candidate_id: CandidateId::parse("cand-rt").unwrap(),
        source_type: SourceType::AiFlow,
        source_record_digest: d('7'),
        repo_id: RepoId::parse("repo-rt").unwrap(),
        repo_revision: sha('a'),
        base_tree_digest: d('b'),
        scope_digest: d('c'),
        target_resolution: TargetResolution::Ambiguous,
        target_symbol_id: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: d('d'),
        decision_rule_id: DecisionRuleId::RDefault,
        isolation_profile: ne("core-napi"),
        static_only: false,
        verdict: FinalVerdict::NeedsHumanReview,
        subject: VerdictSubject::Patched,
        advisory: false,
        review_required: true,
        proof_origin: ProofOrigin::Both,
        base_assessment: core_policy::BaseAssessment {
            verdict: FinalVerdict::ValidatedFix,
            proof_origin: ProofOrigin::None,
            rule_id: DecisionRuleId::RImpact,
            evidence_refs: BTreeSet::from([aid("a1")]),
        },
        facts: vec![
            mk_fact(
                FactClaim::StaticReachableWitness,
                ProofOrigin::Static,
                FactStatus::Admissible,
                "f1",
            ),
            mk_fact(
                FactClaim::StaticAbsenceProof,
                ProofOrigin::None,
                FactStatus::Excluded,
                "f2",
            ),
            mk_fact(
                FactClaim::RuntimeReachable,
                ProofOrigin::RuntimeObserved,
                FactStatus::Admissible,
                "f3",
            ),
            mk_fact(
                FactClaim::RuntimeImpact,
                ProofOrigin::Both,
                FactStatus::Admissible,
                "f4",
            ),
            mk_fact(
                FactClaim::MitigationControlVerified,
                ProofOrigin::Both,
                FactStatus::Admissible,
                "f5",
            ),
            mk_fact(
                FactClaim::AttributionDisputed,
                ProofOrigin::None,
                FactStatus::Admissible,
                "f6",
            ),
        ],
        caveats: vec![Caveat {
            code: ne("cav-1"),
            subject: ne("s"),
            evidence_id: aid("c1"),
            detail: ne("detail"),
        }],
        uncertainty_reasons: all_unc
            .into_iter()
            .enumerate()
            .map(|(i, code)| UncertaintyReason {
                code,
                subject: ne(&format!("p{i}")),
                evidence_id: format!("u{i}"),
                affected_claims: BTreeSet::from([ne("claim-a")]),
            })
            .collect(),
        coverage_status: CoverageStatus::Indeterminate,
        coverage_assumptions: vec![ne("a1")],
        coverage_report_ref: aid("cov-ref"),
        validated_path_ids: vec![vec![ne("n1")]],
        static_certificate_ref: None,
        mitigation_symbol_id: None,
        mitigation: BundleMitigation {
            status: MitigationStatus::Refuted,
            invoked_and_anchored: true,
            validated_path_count: 1,
            dominance_ref: None,
            all_paths_ref: None,
            control_run_ref: None,
        },
        patch: BundlePatch {
            status: PatchStatus::AttemptedUnvalidated,
            diff_digest: None,
            applied_tree_digest: None,
            application_ref: None,
        },
        remediation: vec![
            RemediationAdvice::tier1_upgrade("pkg", "1.0.0", ">=1.1.0", None, false).unwrap(),
            RemediationAdvice::Tier2VerifiedPatch {
                patch_ref: aid("p2"),
                diff_digest: d('9'),
            },
            RemediationAdvice::Tier3UnverifiedGuidance {
                guidance_ref: aid("g3"),
            },
        ],
        comparison_id: None,
        regression_scope_ref: None,
        before_security: TestRecord {
            test_digest: None,
            oracle_digest: None,
            status: TestStatus::Pass,
            runs: vec![all_runs[0].clone()],
            test_count: 1,
            reason: None,
        },
        before_regression: TestRecord {
            test_digest: None,
            oracle_digest: None,
            status: TestStatus::Fail,
            runs: vec![all_runs[1].clone()],
            test_count: 1,
            reason: None,
        },
        after_security: TestRecord {
            test_digest: None,
            oracle_digest: None,
            status: TestStatus::Inconclusive,
            runs: vec![all_runs[2].clone()],
            test_count: 0,
            reason: None,
        },
        after_regression: TestRecord {
            test_digest: None,
            oracle_digest: None,
            status: TestStatus::NotApplicable,
            runs: vec![],
            test_count: 0,
            reason: Some(ne("n/a")),
        },
        runs: all_runs,
        incidents: all_incidents,
        obligations: vec![BundleObligation {
            name: ne("o1"),
            open: true,
            required_for_dismissal: true,
            affected_by_failure: true,
        }],
        budgets_ref: aid("bud"),
        routing_ref: None,
        transitions_ref: aid("tr"),
        frozen_seq: 5,
        artifacts: all_art_kinds
            .into_iter()
            .enumerate()
            .map(|(i, kind)| ArtifactRecord {
                id: aid(&format!("art-{i}")),
                kind,
                digest: d('a'),
                length: i as u64,
                provenance: Provenance::new(
                    [
                        TrustLevel::UntrustedIntel,
                        TrustLevel::UntrustedRepo,
                        TrustLevel::UntrustedSandboxOutput,
                        TrustLevel::UntrustedModel,
                    ],
                    [aid("parent-0")],
                    ne("t"),
                    ne("1"),
                ),
            })
            .collect(),
    };
    let encoded = encode_evidence_bundle(&full_bundle).unwrap();
    let decoded = decode_evidence_bundle(&encoded, 1024 * 1024).unwrap();
    assert_eq!(decoded.source_type, SourceType::AiFlow);
    assert_eq!(decoded.target_resolution, TargetResolution::Ambiguous);
    assert_eq!(decoded.verdict, FinalVerdict::NeedsHumanReview);
    assert_eq!(decoded.subject, VerdictSubject::Patched);
    assert_eq!(decoded.coverage_status, CoverageStatus::Indeterminate);
    assert_eq!(decoded.mitigation.status, MitigationStatus::Refuted);
    assert_eq!(decoded.patch.status, PatchStatus::AttemptedUnvalidated);
    assert_eq!(decoded.incidents.len(), 8);
    assert_eq!(decoded.uncertainty_reasons.len(), 12);
    assert_eq!(decoded.artifacts.len(), 8);
    assert_eq!(decoded.runs.len(), 5);
    assert_eq!(decoded.facts.len(), 6);
    assert_eq!(decoded.remediation.len(), 3);

    // Quick swap check for remaining enum variants (Osv, Ghsa, Missing, DemonstratedImpact, DismissedMitigated, Incomplete, Unavailable, Validated).
    let mut b2 = full_bundle;
    b2.source_type = SourceType::Osv;
    b2.target_resolution = TargetResolution::Missing;
    b2.verdict = FinalVerdict::DemonstratedImpact;
    b2.coverage_status = CoverageStatus::Incomplete;
    b2.mitigation.status = MitigationStatus::Verified;
    b2.patch.status = PatchStatus::Unavailable;
    let d2 = decode_evidence_bundle(&encode_evidence_bundle(&b2).unwrap(), 1024 * 1024).unwrap();
    assert_eq!(d2.source_type, SourceType::Osv);
    assert_eq!(d2.target_resolution, TargetResolution::Missing);
    assert_eq!(d2.verdict, FinalVerdict::DemonstratedImpact);
    assert_eq!(d2.coverage_status, CoverageStatus::Incomplete);
    assert_eq!(d2.mitigation.status, MitigationStatus::Verified);
    assert_eq!(d2.patch.status, PatchStatus::Unavailable);

    b2.source_type = SourceType::Ghsa;
    b2.verdict = FinalVerdict::DismissedMitigated;
    b2.mitigation.status = MitigationStatus::Incomplete;
    b2.patch.status = PatchStatus::Validated;
    let d3 = decode_evidence_bundle(&encode_evidence_bundle(&b2).unwrap(), 1024 * 1024).unwrap();
    assert_eq!(d3.source_type, SourceType::Ghsa);
    assert_eq!(d3.verdict, FinalVerdict::DismissedMitigated);
    assert_eq!(d3.mitigation.status, MitigationStatus::Incomplete);
    assert_eq!(d3.patch.status, PatchStatus::Validated);
}

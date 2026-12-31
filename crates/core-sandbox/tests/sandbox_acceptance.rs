//! Acceptance and contract tests for `core-sandbox` (E-D, E-E, E-F, W-F, X-06, X-09, X-13).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use core_policy::{
    ArtifactId, AttemptId, CandidateId, ComparisonId, CoverageCheck, CoverageReport,
    DecisionEngine, DecisionInput, DecisionRuleId, Fact, FactClaim, FactStatus, FinalVerdict,
    GitCommitSha, NonEmptyString, ObligationKind, OpaqueSymbolId, PatchStatus, PolicySpec,
    PolicyVersion, ProofOrigin, PureDecisionEngine, Relevance, SecretRedactor, Sha256Digest,
    TargetResolution, TestStatus, VerdictSubject, sha256_digest,
};
use core_sandbox::{
    AuthorizedPatchDiff, BollardContainerEngine, BreakerState, CanaryProbeReport, CircuitBreaker,
    ComparisonSeries, ComparisonSlot, ContainerEngine, ContainerInfo, EvaluationContext,
    HardenedContainerSpec, LABEL_MANAGED, MAX_REPAIRS_AFTER_INITIAL, OracleSpec,
    RawContainerExecution, RepairTracker, ResourceQuotas, ResourceRegistry, SandboxError,
    SandboxRunner, TrustedObservation, evaluate_observation, validate_and_apply_diff,
};

const PINNED_IMAGE: &str =
    "lynceus-runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Default)]
struct FakeState {
    daemon_id: String,
    fail_create_remaining: u32,
    fail_remove_ids: BTreeSet<String>,
    next_id: u64,
    containers: BTreeMap<String, ContainerInfo>,
    canary_report: Option<CanaryProbeReport>,
    exec_result: Option<RawContainerExecution>,
    daemon_calls: u32,
}

#[derive(Clone)]
struct FakeEngine {
    state: Arc<Mutex<FakeState>>,
}

impl FakeEngine {
    fn healthy() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeState {
                daemon_id: "fake-daemon-1".into(),
                canary_report: Some(good_canary_report()),
                exec_result: Some(RawContainerExecution {
                    exit_code: Some(0),
                    stdout: b"SUCCESS: all checks passed!".to_vec(),
                    stderr: b"token=ghp_1234567890abcdefghijklmnopqrstuvwx".to_vec(),
                    output_truncated: false,
                    timed_out: false,
                    oom_killed: false,
                }),
                ..Default::default()
            })),
        }
    }
}

impl ContainerEngine for FakeEngine {
    fn daemon_id(&self) -> Result<String, SandboxError> {
        Ok(self.state.lock().unwrap().daemon_id.clone())
    }

    fn create_container(
        &self,
        name: &str,
        spec: &HardenedContainerSpec,
    ) -> Result<String, SandboxError> {
        spec.validate()?;
        let mut st = self.state.lock().unwrap();
        st.daemon_calls += 1;
        if st.fail_create_remaining > 0 {
            st.fail_create_remaining -= 1;
            return Err(SandboxError::DaemonError("simulated daemon outage".into()));
        }
        st.next_id += 1;
        let id = format!("cid-{}", st.next_id);
        let labels: HashMap<String, String> = spec
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        st.containers.insert(
            id.clone(),
            ContainerInfo {
                id: id.clone(),
                name: Some(name.to_owned()),
                state: "created".into(),
                labels,
            },
        );
        Ok(id)
    }

    fn start_container(&self, id: &str) -> Result<(), SandboxError> {
        let mut st = self.state.lock().unwrap();
        let entry = st
            .containers
            .get_mut(id)
            .ok_or_else(|| SandboxError::DaemonError("container not found".into()))?;
        entry.state = "running".into();
        Ok(())
    }

    fn wait_and_collect(
        &self,
        _id: &str,
        _timeout_ms: u64,
        _max_output_bytes: usize,
    ) -> Result<RawContainerExecution, SandboxError> {
        Ok(self.state.lock().unwrap().exec_result.clone().unwrap())
    }

    fn execute_canary_probe(
        &self,
        _id: &str,
        _timeout_ms: u64,
    ) -> Result<CanaryProbeReport, SandboxError> {
        Ok(self.state.lock().unwrap().canary_report.clone().unwrap())
    }

    fn kill_container(&self, id: &str) -> Result<(), SandboxError> {
        if let Some(c) = self.state.lock().unwrap().containers.get_mut(id) {
            c.state = "exited".into();
        }
        Ok(())
    }

    fn remove_container(&self, id: &str) -> Result<(), SandboxError> {
        let mut st = self.state.lock().unwrap();
        if st.fail_remove_ids.contains(id) {
            return Err(SandboxError::DaemonError("simulated remove failure".into()));
        }
        st.containers.remove(id);
        Ok(())
    }

    fn list_managed_containers(&self) -> Result<Vec<ContainerInfo>, SandboxError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .containers
            .values()
            .filter(|c| c.labels.get(LABEL_MANAGED).map(String::as_str) == Some("true"))
            .cloned()
            .collect())
    }
}

fn good_canary_report() -> CanaryProbeReport {
    CanaryProbeReport {
        effective_uid: 65532,
        effective_gid: 65532,
        repo_ro_write_errno: Some("EROFS".into()),
        has_default_route: false,
        egress_blocked: true,
        dns_failure_only: false,
        readonly_rootfs_enforced: true,
        cap_drop_all_enforced: true,
        no_new_privs_enforced: true,
        memory_limit_enforced: true,
        pids_limit_enforced: true,
    }
}

fn sample_spec(attempt_id: &AttemptId, purpose: &str) -> HardenedContainerSpec {
    HardenedContainerSpec::build(
        PINNED_IMAGE,
        vec!["python3".into(), "/repo-ro/runner.py".into()],
        65532,
        65532,
        Path::new("/tmp/lynceus-snap-readonly"),
        ResourceQuotas::default_p0(),
        BTreeMap::new(),
        &core_policy::SessionId::parse("sess-test").unwrap(),
        attempt_id,
        purpose,
    )
    .unwrap()
}

fn sample_oracle(id: &str) -> OracleSpec {
    OracleSpec {
        oracle_id: id.into(),
        property_name: "no_command_injection".into(),
        stimulus_digest: sha256_digest(b"stimulus-1"),
        expected_pass_signal_digest: sha256_digest(b"pass-signal"),
        expected_fail_signal_digest: sha256_digest(b"fail-signal"),
        require_liveness: true,
        expected_ref: ArtifactId::parse("oracle-spec-1").unwrap(),
    }
}

fn complete_coverage() -> CoverageReport {
    let ev = ArtifactId::parse("ev-1").unwrap();
    CoverageReport {
        report_id: NonEmptyString::parse("cov-1").unwrap(),
        entry_inventory_verified: true,
        checks: ObligationKind::ALL
            .iter()
            .map(|&ob| CoverageCheck {
                obligation: ob,
                subject_id: NonEmptyString::parse("subj").unwrap(),
                result: core_policy::CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![ev.clone()],
                reason: None,
            })
            .collect(),
        dependencies: Vec::new(),
        issues: Vec::new(),
        partial: false,
    }
}

fn policy_spec() -> PolicySpec {
    PolicySpec {
        version: PolicyVersion::parse("v3.1").unwrap(),
        digest: sha256_digest(b"policy-v3.1"),
        max_seal_retries: 3,
        allow_unverified_guidance_tier3: false,
        is_watch_mode: false,
    }
}

#[test]
fn hardened_spec_and_bollard_body_enforce_all_section_7_1_controls() {
    let att = AttemptId::parse("att-spec").unwrap();
    let spec = sample_spec(&att, "reachability");
    let body = BollardContainerEngine::build_create_body(&spec).unwrap();
    let hc = body.host_config.unwrap();
    assert_eq!(body.network_disabled, Some(true));
    assert_eq!(hc.network_mode.as_deref(), Some("none"));
    assert_eq!(hc.readonly_rootfs, Some(true));
    assert_eq!(hc.cap_drop.as_deref(), Some(&["ALL".to_owned()][..]));
    assert_eq!(
        hc.security_opt.as_deref(),
        Some(&["no-new-privileges:true".to_owned()][..])
    );
    assert_eq!(hc.privileged, Some(false));
    assert!(hc.binds.unwrap()[0].ends_with(":/repo-ro:ro,rprivate"));
    assert!(hc.tmpfs.unwrap().contains_key("/work"));
    assert_eq!(body.user.as_deref(), Some("65532:65532"));

    // Reject unpinned image tag, root UID, shell wrapper, and secret env var.
    let mut bad = spec.clone();
    bad.image_digest_ref = "python:3.12".into();
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("@sha256:")
    ));

    let mut bad = spec.clone();
    bad.uid = 0;
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("non-root")
    ));

    let mut bad = spec.clone();
    bad.argv = vec!["/bin/sh".into(), "-c".into(), "echo hi".into()];
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("shell-wrapped")
    ));

    let mut bad = spec.clone();
    bad.env.insert("OPENAI_API_KEY".into(), "sk-secret".into());
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("OPENAI_API_KEY")
    ));
    assert_eq!(spec.validate(), Ok(()));
}

#[test]
fn e_d_exit_zero_and_success_stdout_without_oracle_is_inconclusive() {
    let oracle = sample_oracle("sec-oracle");
    let raw = RawContainerExecution {
        exit_code: Some(0),
        stdout: b"ALL TESTS PASSED - VULN FIXED".to_vec(),
        stderr: b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ".to_vec(),
        output_truncated: false,
        timed_out: false,
        oom_killed: false,
    };
    let tree = sha256_digest(b"tree");
    let test_d = sha256_digest(b"test");
    let env_d = sha256_digest(b"env");
    let ctx = EvaluationContext {
        run_id: "run-ed",
        comparison_id: None,
        subject: VerdictSubject::Base,
        tree_digest: &tree,
        patch_digest: None,
        test_digest: &test_d,
        environment_digest: &env_d,
        reproducible: true,
    };

    let eval = evaluate_observation(&ctx, &oracle, &raw, None, &SecretRedactor::default()).unwrap();
    assert_eq!(eval.test_status, TestStatus::Inconclusive);
    assert_eq!(
        eval.run_record.assertion_result,
        core_policy::AssertionResult::Inconclusive
    );
    assert!(eval.run_record.observed_ref.is_none());
    assert!(
        eval.diagnostic_provenance
            .origins()
            .contains(&core_policy::TrustLevel::UntrustedSandboxOutput)
    );
    assert!(!String::from_utf8_lossy(&eval.redacted_stderr.redacted_bytes).contains("TJVA95Or"));

    // Unverified attribution or missing liveness also yields Inconclusive.
    let bad_obs = TrustedObservation {
        run_id: "run-ed".into(),
        collector_id: "ctrl-1".into(),
        property_name: oracle.property_name.clone(),
        stimulus_digest: oracle.stimulus_digest.clone(),
        observed_signal_digest: oracle.expected_pass_signal_digest.clone(),
        attribution_verified: true,
        liveness_confirmed: false,
        reproducible: true,
        observed_ref: ArtifactId::parse("obs-1").unwrap(),
    };
    let eval2 = evaluate_observation(
        &ctx,
        &oracle,
        &raw,
        Some(&bad_obs),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(eval2.test_status, TestStatus::Inconclusive);
}

#[test]
fn e_e_and_e_f_differential_fix_comparison_and_diff_scope_validation() {
    // 1. Apply unified diff cleanly to an ephemeral copy without mutating base.
    let mut base_files = BTreeMap::new();
    base_files.insert(
        "app.py".to_owned(),
        b"def run(x):\n    return eval(x)\n".to_vec(),
    );
    let diff = AuthorizedPatchDiff {
        unified_diff: b"--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def run(x):\n-    return eval(x)\n+    return str(x)\n".to_vec(),
        allowed_paths: BTreeSet::from(["app.py".to_owned()]),
    };
    let applied = validate_and_apply_diff(&base_files, &diff, &SecretRedactor::default()).unwrap();
    assert_eq!(applied.modified_paths, vec!["app.py".to_owned()]);
    assert!(String::from_utf8_lossy(&base_files["app.py"]).contains("eval(x)"));
    assert!(String::from_utf8_lossy(&applied.patched_files["app.py"]).contains("str(x)"));

    // Diff touching out-of-scope file or secret-redacted diff rejected with zero mutation.
    let base_snapshot = base_files.clone();
    let out_of_scope = AuthorizedPatchDiff {
        unified_diff: diff.unified_diff.clone(),
        allowed_paths: BTreeSet::from(["other.py".to_owned()]),
    };
    assert!(matches!(
        validate_and_apply_diff(&base_files, &out_of_scope, &SecretRedactor::default()),
        Err(SandboxError::PatchRejected(ref m)) if m.contains("out-of-scope")
    ));
    assert_eq!(base_files, base_snapshot);

    let secret_diff = AuthorizedPatchDiff {
        unified_diff: b"--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def run(x):\n-    return eval(x)\n+    return 'ghp_1234567890abcdefghijklmnopqrstuvwx'\n".to_vec(),
        allowed_paths: BTreeSet::from(["app.py".to_owned()]),
    };
    assert!(matches!(
        validate_and_apply_diff(&base_files, &secret_diff, &SecretRedactor::default()),
        Err(SandboxError::PatchRejected(ref m)) if m.contains("redaction")
    ));
    assert_eq!(base_files, base_snapshot);

    // 2. Complete 2x2 matrix -> ValidatedFix preserving base_assessment (E-F).
    let cmp_id = ComparisonId::parse("cmp-1").unwrap();
    let env_d = sha256_digest(b"env-pinned");
    let sec_test = sha256_digest(b"sec-test");
    let sec_oracle = sample_oracle("sec");
    let reg_test = sha256_digest(b"reg-test");
    let reg_oracle = OracleSpec {
        oracle_id: "reg".into(),
        property_name: "regression_suite".into(),
        stimulus_digest: sha256_digest(b"reg-stim"),
        expected_pass_signal_digest: sha256_digest(b"reg-pass"),
        expected_fail_signal_digest: sha256_digest(b"reg-fail"),
        require_liveness: true,
        expected_ref: ArtifactId::parse("reg-spec").unwrap(),
    };
    let base_tree = sha256_digest(b"base-tree");
    let att_id = AttemptId::parse("att-fix").unwrap();
    let cand_id = CandidateId::parse("cand-fix").unwrap();
    let rev = GitCommitSha::parse("a".repeat(40)).unwrap();

    let mut series = ComparisonSeries::new(
        cmp_id.clone(),
        applied.diff_digest.clone(),
        applied.applied_tree_digest.clone(),
        env_d.clone(),
        sec_test.clone(),
        sec_oracle.oracle_digest(),
        reg_test.clone(),
        reg_oracle.oracle_digest(),
        3,
        Some("mit-ctrl-run".into()),
    )
    .unwrap();

    let make_eval = |run_id: &str,
                     subject: VerdictSubject,
                     tree: &Sha256Digest,
                     patch: Option<&Sha256Digest>,
                     test_d: &Sha256Digest,
                     oracle: &OracleSpec,
                     signal: &Sha256Digest| {
        let ctx = EvaluationContext {
            run_id,
            comparison_id: Some(&cmp_id),
            subject,
            tree_digest: tree,
            patch_digest: patch,
            test_digest: test_d,
            environment_digest: &env_d,
            reproducible: true,
        };
        let raw = RawContainerExecution {
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            output_truncated: false,
            timed_out: false,
            oom_killed: false,
        };
        let obs = TrustedObservation {
            run_id: run_id.into(),
            collector_id: "oracle-ctrl".into(),
            property_name: oracle.property_name.clone(),
            stimulus_digest: oracle.stimulus_digest.clone(),
            observed_signal_digest: signal.clone(),
            attribution_verified: true,
            liveness_confirmed: true,
            reproducible: true,
            observed_ref: ArtifactId::parse(format!("obs-{run_id}")).unwrap(),
        };
        evaluate_observation(&ctx, oracle, &raw, Some(&obs), &SecretRedactor::default()).unwrap()
    };

    // Mitigation control run MUST NOT populate before.security (§7.3).
    let mit_eval = make_eval(
        "mit-ctrl-run",
        VerdictSubject::Base,
        &base_tree,
        None,
        &sec_test,
        &sec_oracle,
        &sec_oracle.expected_fail_signal_digest,
    );
    assert!(matches!(
        series.record_slot(
            ComparisonSlot::BeforeSecurity,
            mit_eval.run_record,
            mit_eval.test_status,
            1,
            None
        ),
        Err(SandboxError::ComparisonInvalid(ref m)) if m.contains("control_run_ref")
    ));
    assert!(!series.is_complete());
    assert_eq!(
        series.to_fix_comparison_input().before_security.status,
        TestStatus::NotRun
    );

    let b_sec = make_eval(
        "b-sec",
        VerdictSubject::Base,
        &base_tree,
        None,
        &sec_test,
        &sec_oracle,
        &sec_oracle.expected_fail_signal_digest,
    );
    let b_reg = make_eval(
        "b-reg",
        VerdictSubject::Base,
        &base_tree,
        None,
        &reg_test,
        &reg_oracle,
        &reg_oracle.expected_pass_signal_digest,
    );
    let a_sec = make_eval(
        "a-sec",
        VerdictSubject::Patched,
        &applied.applied_tree_digest,
        Some(&applied.diff_digest),
        &sec_test,
        &sec_oracle,
        &sec_oracle.expected_pass_signal_digest,
    );
    let a_reg = make_eval(
        "a-reg",
        VerdictSubject::Patched,
        &applied.applied_tree_digest,
        Some(&applied.diff_digest),
        &reg_test,
        &reg_oracle,
        &reg_oracle.expected_pass_signal_digest,
    );

    series
        .record_slot(
            ComparisonSlot::BeforeSecurity,
            b_sec.run_record,
            b_sec.test_status,
            1,
            None,
        )
        .unwrap();
    series
        .record_slot(
            ComparisonSlot::BeforeRegression,
            b_reg.run_record,
            b_reg.test_status,
            3,
            None,
        )
        .unwrap();
    series
        .record_slot(
            ComparisonSlot::AfterSecurity,
            a_sec.run_record,
            a_sec.test_status,
            1,
            None,
        )
        .unwrap();

    let impact_fact = Fact {
        attempt_id: att_id.clone(),
        candidate_id: cand_id.clone(),
        repo_revision: rev.clone(),
        base_tree_digest: base_tree.clone(),
        scope_digest: base_tree.clone(),
        claim: FactClaim::RuntimeImpact,
        subject: VerdictSubject::Base,
        origin: ProofOrigin::RuntimeObserved,
        status: FactStatus::Admissible,
        evidence_refs: BTreeSet::from([ArtifactId::parse("obs-b-sec").unwrap()]),
    };

    // E-E: Missing `after.regression` forbids ValidatedFix, preserves DemonstratedImpact!
    let incomplete_dec = PureDecisionEngine
        .evaluate(&DecisionInput {
            attempt_id: att_id.clone(),
            candidate_id: cand_id.clone(),
            repo_revision: rev.clone(),
            base_tree_digest: base_tree.clone(),
            scope_digest: base_tree.clone(),
            target_resolution: TargetResolution::Resolved,
            target_symbol_id: Some(OpaqueSymbolId::parse("sym_1").unwrap()),
            policy: policy_spec(),
            coverage: complete_coverage(),
            facts: vec![impact_fact.clone()],
            obligations: Vec::new(),
            incidents: BTreeSet::new(),
            static_only: false,
            mitigation: None,
            frozen_base_assessment: None,
            patch_status: PatchStatus::AttemptedUnvalidated,
            fix_comparison: Some(series.to_fix_comparison_input()),
            remediation: Vec::new(),
            caveats: Vec::new(),
            uncertainty_reasons: Vec::new(),
        })
        .unwrap();
    assert_eq!(incomplete_dec.verdict, FinalVerdict::DemonstratedImpact);

    // E-F: Complete matching 4-check yields ValidatedFix on Patched copy, preserving base_assessment.
    series
        .record_slot(
            ComparisonSlot::AfterRegression,
            a_reg.run_record,
            a_reg.test_status,
            3,
            None,
        )
        .unwrap();
    assert!(series.is_complete());
    let fix_dec = PureDecisionEngine
        .evaluate(&DecisionInput {
            attempt_id: att_id,
            candidate_id: cand_id,
            repo_revision: rev,
            base_tree_digest: base_tree.clone(),
            scope_digest: base_tree,
            target_resolution: TargetResolution::Resolved,
            target_symbol_id: Some(OpaqueSymbolId::parse("sym_1").unwrap()),
            policy: policy_spec(),
            coverage: complete_coverage(),
            facts: vec![impact_fact],
            obligations: Vec::new(),
            incidents: BTreeSet::new(),
            static_only: false,
            mitigation: None,
            frozen_base_assessment: None,
            patch_status: PatchStatus::Validated,
            fix_comparison: Some(series.to_fix_comparison_input()),
            remediation: Vec::new(),
            caveats: Vec::new(),
            uncertainty_reasons: Vec::new(),
        })
        .unwrap();
    assert_eq!(fix_dec.verdict, FinalVerdict::ValidatedFix);
    assert_eq!(fix_dec.subject, VerdictSubject::Patched);
    assert_eq!(
        fix_dec.base_assessment.verdict,
        FinalVerdict::DemonstratedImpact
    );
    assert_eq!(fix_dec.base_assessment.rule_id, DecisionRuleId::RImpact);
}

#[test]
fn w_f_circuit_breaker_opens_after_3_daemon_failures_and_probes_half_open() {
    let engine = FakeEngine::healthy();
    let breaker = CircuitBreaker::new(3, 5_000).unwrap();
    let mut runner = SandboxRunner::new(engine.clone(), breaker);
    let att = AttemptId::parse("att-wf").unwrap();
    let spec = sample_spec(&att, "canary");
    runner
        .verify_session_isolation(&att, &spec, "canary-wf")
        .unwrap();

    // Functional test failure / Inconclusive MUST NOT trip the breaker.
    let oracle = sample_oracle("wf");
    let tree = sha256_digest(b"t");
    let td = sha256_digest(b"td");
    let env_d = sha256_digest(b"e");
    let ctx = EvaluationContext {
        run_id: "r-func",
        comparison_id: None,
        subject: VerdictSubject::Base,
        tree_digest: &tree,
        patch_digest: None,
        test_digest: &td,
        environment_digest: &env_d,
        reproducible: true,
    };
    let ev = runner
        .execute_verified_run(100, &att, "c-ok", &spec, &ctx, &oracle, None)
        .unwrap();
    assert_eq!(ev.test_status, TestStatus::Inconclusive);
    assert_eq!(runner.circuit_breaker().consecutive_failures(), 0);
    assert_eq!(runner.circuit_breaker().state(), BreakerState::Closed);

    // 3 consecutive daemon failures open the circuit; remaining 17 candidates short-circuit immediately.
    engine.state.lock().unwrap().fail_create_remaining = 3;
    for i in 0..3 {
        let err = runner
            .execute_verified_run(
                1_000 + i * 10,
                &att,
                &format!("c-fail-{i}"),
                &spec,
                &ctx,
                &oracle,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::DaemonError(_)));
    }
    assert!(matches!(
        runner.circuit_breaker().state(),
        BreakerState::Open { .. }
    ));

    let calls_when_opened = engine.state.lock().unwrap().daemon_calls;
    for i in 3..20 {
        let err = runner
            .execute_verified_run(
                2_000 + i * 10,
                &att,
                &format!("c-skip-{i}"),
                &spec,
                &ctx,
                &oracle,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::CircuitBreakerOpen { .. }));
    }
    assert_eq!(engine.state.lock().unwrap().daemon_calls, calls_when_opened);

    // After cooldown, single Half-Open probe succeeds and resets Closed (counter = 0).
    let recovered = runner
        .execute_verified_run(7_000, &att, "c-probe", &spec, &ctx, &oracle, None)
        .unwrap();
    assert_eq!(recovered.test_status, TestStatus::Inconclusive);
    assert_eq!(runner.circuit_breaker().state(), BreakerState::Closed);
    assert_eq!(runner.circuit_breaker().consecutive_failures(), 0);
}

#[test]
fn x_06_repair_tracker_caps_at_2_forbids_oracle_mutation_and_resets_series_on_test_change() {
    let cmp1 = ComparisonId::parse("cmp-1").unwrap();
    let cmp2 = ComparisonId::parse("cmp-2").unwrap();
    let sec_o = sha256_digest(b"sec-oracle");
    let reg_o = sha256_digest(b"reg-oracle");
    let sec_t1 = sha256_digest(b"sec-test-1");
    let sec_t2 = sha256_digest(b"sec-test-2");
    let reg_t = sha256_digest(b"reg-test");
    let initial = ComparisonSeries::new(
        cmp1.clone(),
        sha256_digest(b"diff"),
        sha256_digest(b"tree"),
        sha256_digest(b"env"),
        sec_t1.clone(),
        sec_o.clone(),
        reg_t.clone(),
        reg_o.clone(),
        2,
        None,
    )
    .unwrap();
    let mut tracker = RepairTracker::new(initial);

    // Oracle weakening rejected outright with zero state mutation.
    let snap_before_oracle = tracker.active_series.clone();
    let bad_oracle = tracker.apply_repair(
        cmp2.clone(),
        sec_t1.clone(),
        sha256_digest(b"weakened-oracle"),
        reg_t.clone(),
        reg_o.clone(),
        2,
    );
    assert!(matches!(bad_oracle, Err(SandboxError::RepairRejected(_))));
    assert_eq!(tracker.repairs_used, 0);
    assert_eq!(tracker.active_series, snap_before_oracle);
    assert!(tracker.archived_series.is_empty());

    // Changed test_digest reusing same comparison_id rejected with zero state mutation.
    let same_id = tracker.apply_repair(
        cmp1,
        sec_t2.clone(),
        sec_o.clone(),
        reg_t.clone(),
        reg_o.clone(),
        2,
    );
    assert!(matches!(same_id, Err(SandboxError::RepairRejected(_))));
    assert_eq!(tracker.repairs_used, 0);
    assert_eq!(tracker.active_series, snap_before_oracle);
    assert!(tracker.archived_series.is_empty());

    // Valid repair 1 with new test_digest archives series 1 and requires fresh 4 checks.
    let reset = tracker
        .apply_repair(
            cmp2.clone(),
            sec_t2.clone(),
            sec_o.clone(),
            reg_t.clone(),
            reg_o.clone(),
            2,
        )
        .unwrap();
    assert!(reset);
    assert_eq!(tracker.archived_series.len(), 1);
    assert!(!tracker.active_series.is_complete());
    assert_eq!(tracker.active_series.comparison_id, cmp2);

    // Valid repair 2 (same test digest, syntax-only).
    let reset2 = tracker
        .apply_repair(
            ComparisonId::parse("cmp-3").unwrap(),
            sec_t2.clone(),
            sec_o.clone(),
            reg_t.clone(),
            reg_o.clone(),
            2,
        )
        .unwrap();
    assert!(!reset2);
    assert_eq!(tracker.repairs_used, MAX_REPAIRS_AFTER_INITIAL);

    // 3rd repair rejected with zero state mutation.
    let snap_after_cap = tracker.active_series.clone();
    let third = tracker.apply_repair(
        ComparisonId::parse("cmp-4").unwrap(),
        sec_t2,
        sec_o,
        reg_t,
        reg_o,
        2,
    );
    assert!(matches!(third, Err(SandboxError::RepairRejected(_))));
    assert_eq!(tracker.repairs_used, MAX_REPAIRS_AFTER_INITIAL);
    assert_eq!(tracker.active_series, snap_after_cap);
    assert_eq!(tracker.archived_series.len(), 1);
}

#[test]
fn x_09_isolation_canary_failure_permanently_disables_session_and_reconciles_orphans() {
    // 1. DNS-only failure does NOT pass canary and permanently overrides Circuit Breaker.
    let engine = FakeEngine::healthy();
    let mut bad_canary = good_canary_report();
    bad_canary.dns_failure_only = true;
    engine.state.lock().unwrap().canary_report = Some(bad_canary);
    let mut runner = SandboxRunner::new(engine, CircuitBreaker::new(3, 1_000).unwrap());
    let att = AttemptId::parse("att-x09").unwrap();
    let spec = sample_spec(&att, "canary");

    let err = runner
        .verify_session_isolation(&att, &spec, "canary-bad")
        .unwrap_err();
    assert!(matches!(err, SandboxError::IsolationCheckFailed(_)));
    assert!(runner.circuit_breaker().is_session_disabled());

    // Subsequent calls remain permanently blocked even after cooldown.
    let oracle = sample_oracle("x09");
    let d = sha256_digest(b"d");
    let ctx = EvaluationContext {
        run_id: "r-x09",
        comparison_id: None,
        subject: VerdictSubject::Base,
        tree_digest: &d,
        patch_digest: None,
        test_digest: &d,
        environment_digest: &d,
        reproducible: true,
    };
    let blocked = runner
        .execute_verified_run(999_999, &att, "c-blocked", &spec, &ctx, &oracle, None)
        .unwrap_err();
    assert!(matches!(blocked, SandboxError::IsolationCheckFailed(_)));

    // 2. Startup reconciliation detects & removes abandoned containers; alerts on unconfirmed removal.
    let engine2 = FakeEngine::healthy();
    let mut labels = HashMap::new();
    labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
    engine2.state.lock().unwrap().containers.insert(
        "orphan-1".into(),
        ContainerInfo {
            id: "orphan-1".into(),
            name: Some("lynceus-orphan-1".into()),
            state: "exited".into(),
            labels: labels.clone(),
        },
    );
    let mut reg = ResourceRegistry::new();
    let rep = reg.reconcile_abandoned_containers(&engine2).unwrap();
    assert_eq!(rep.discovered_orphans, vec!["orphan-1".to_owned()]);
    assert_eq!(rep.removed_containers, vec!["orphan-1".to_owned()]);
    assert!(engine2.list_managed_containers().unwrap().is_empty());

    // Stuck orphan emits CleanupUnconfirmed alert.
    engine2.state.lock().unwrap().containers.insert(
        "orphan-stuck".into(),
        ContainerInfo {
            id: "orphan-stuck".into(),
            name: Some("lynceus-orphan-stuck".into()),
            state: "running".into(),
            labels,
        },
    );
    engine2
        .state
        .lock()
        .unwrap()
        .fail_remove_ids
        .insert("orphan-stuck".into());
    let alert = reg.reconcile_abandoned_containers(&engine2).unwrap_err();
    assert!(matches!(alert, SandboxError::CleanupUnconfirmed { .. }));
}

#[test]
fn x_13_container_engine_contract_suite_fake_and_live_ignore_marker() {
    let engine = FakeEngine::healthy();
    let att = AttemptId::parse("att-x13").unwrap();
    let spec = sample_spec(&att, "contract");
    let cid = engine.create_container("contract-test", &spec).unwrap();
    assert_eq!(engine.list_managed_containers().unwrap().len(), 1);
    engine.start_container(&cid).unwrap();
    let exec = engine.wait_and_collect(&cid, 5_000, 1024).unwrap();
    assert_eq!(exec.exit_code, Some(0));
    engine.kill_container(&cid).unwrap();
    engine.remove_container(&cid).unwrap();
    assert!(engine.list_managed_containers().unwrap().is_empty());
}

#[test]
#[ignore = "requires a running local Docker daemon; skipped when Docker is unavailable"]
fn x_13_live_docker_daemon_ping_and_list() {
    let engine = BollardContainerEngine::connect_local().unwrap();
    let daemon_id = engine.daemon_id().unwrap();
    assert!(!daemon_id.is_empty());
    let _managed = engine.list_managed_containers().unwrap();
}

#[test]
fn mutation_killing_boundaries_for_spec_oracle_comparison_and_runner() {
    // 1. ResourceQuotas constants, default_p0 exact values, and validate() boundaries (0, max, max+1).
    assert_eq!(
        core_sandbox::spec::MAX_WORK_TMPFS_BYTES,
        2 * 1024 * 1024 * 1024
    );
    assert_eq!(core_sandbox::spec::MAX_MEMORY_BYTES, 8 * 1024 * 1024 * 1024);
    assert_eq!(core_sandbox::spec::MAX_CAPTURE_BYTES, 16 * 1024 * 1024);

    let defaults = ResourceQuotas::default_p0();
    assert_eq!(defaults.cpu_quota_us, 100_000);
    assert_eq!(defaults.cpu_period_us, 100_000);
    assert_eq!(defaults.memory_bytes, 512 * 1024 * 1024);
    assert_eq!(defaults.pids_limit, 128);
    assert_eq!(defaults.work_tmpfs_bytes, 128 * 1024 * 1024);
    assert!(defaults.work_tmpfs_noexec);
    assert_eq!(defaults.max_output_bytes, 1024 * 1024);
    assert_eq!(defaults.timeout_ms, 30_000);
    assert_eq!(defaults.validate(), Ok(()));

    let mut q = defaults.clone();
    q.cpu_quota_us = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.cpu_period_us = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.memory_bytes = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q.memory_bytes = core_sandbox::spec::MAX_MEMORY_BYTES;
    assert_eq!(q.validate(), Ok(()));
    q.memory_bytes = core_sandbox::spec::MAX_MEMORY_BYTES + 1;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.pids_limit = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.work_tmpfs_bytes = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q.work_tmpfs_bytes = core_sandbox::spec::MAX_WORK_TMPFS_BYTES;
    assert_eq!(q.validate(), Ok(()));
    q.work_tmpfs_bytes = core_sandbox::spec::MAX_WORK_TMPFS_BYTES + 1;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.max_output_bytes = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q.max_output_bytes = core_sandbox::spec::MAX_CAPTURE_BYTES;
    assert_eq!(q.validate(), Ok(()));
    q.max_output_bytes = core_sandbox::spec::MAX_CAPTURE_BYTES + 1;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));
    q = defaults.clone();
    q.timeout_ms = 0;
    assert!(matches!(
        q.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));

    // 2. HardenedContainerSpec boundaries: uid/gid=0, path checks, shell wrappers, benign env, tmpfs opts.
    let att = AttemptId::parse("att-mut").unwrap();
    let mut spec = sample_spec(&att, "mut");
    assert_eq!(
        spec.work_tmpfs_options(),
        "rw,nosuid,nodev,noexec,size=134217728,mode=1700"
    );
    spec.quotas.work_tmpfs_noexec = false;
    assert_eq!(
        spec.work_tmpfs_options(),
        "rw,nosuid,nodev,size=134217728,mode=1700"
    );
    spec.env.insert("SYNTHETIC_MODE".into(), "test".into());
    assert_eq!(spec.validate(), Ok(()));

    let mut bad = spec.clone();
    bad.uid = 65532;
    bad.gid = 0;
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidContainerSpec(_))
    ));

    let mut bad_empty_argv = spec.clone();
    bad_empty_argv.argv = Vec::new();
    assert!(matches!(
        bad_empty_argv.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("argv")
    ));
    let mut bad_blank_argv = spec.clone();
    bad_blank_argv.argv = vec!["   ".into()];
    assert!(matches!(
        bad_blank_argv.validate(),
        Err(SandboxError::InvalidContainerSpec(ref m)) if m.contains("argv")
    ));

    for bad_path in ["", "/tmp/a:b", "/var/run/docker.sock"] {
        let mut b = spec.clone();
        b.repo_ro_host_path = bad_path.into();
        assert!(
            matches!(b.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected rejection for path {bad_path:?}"
        );
    }

    for blocked_argv in [
        vec!["sh".into(), "-c".into(), "id".into()],
        vec!["bash".into(), "-lc".into(), "id".into()],
        vec!["cmd.exe".into(), "/C".into(), "dir".into()],
    ] {
        let mut b = spec.clone();
        b.argv = blocked_argv;
        assert!(matches!(
            b.validate(),
            Err(SandboxError::InvalidContainerSpec(_))
        ));
    }
    for allowed_argv in [
        vec!["python3".into(), "-c".into(), "print(1)".into()],
        vec!["/bin/sh".into(), "script.sh".into()],
    ] {
        let mut ok = spec.clone();
        ok.argv = allowed_argv;
        assert_eq!(ok.validate(), Ok(()));
    }

    // 3. Oracle boundaries: oom_killed vs exit_code=None, ctx vs obs reproducibility, property vs stimulus.
    let oracle = sample_oracle("mut-oracle");
    let tree = sha256_digest(b"tree");
    let td = sha256_digest(b"td");
    let env_d = sha256_digest(b"env");
    let ctx_repro = EvaluationContext {
        run_id: "r-mut",
        comparison_id: None,
        subject: VerdictSubject::Base,
        tree_digest: &tree,
        patch_digest: None,
        test_digest: &td,
        environment_digest: &env_d,
        reproducible: true,
    };
    let good_obs = TrustedObservation {
        run_id: "r-mut".into(),
        collector_id: "ctrl".into(),
        property_name: oracle.property_name.clone(),
        stimulus_digest: oracle.stimulus_digest.clone(),
        observed_signal_digest: oracle.expected_pass_signal_digest.clone(),
        attribution_verified: true,
        liveness_confirmed: true,
        reproducible: true,
        observed_ref: ArtifactId::parse("obs-mut").unwrap(),
    };
    let raw_oom = RawContainerExecution {
        exit_code: Some(0),
        stdout: vec![],
        stderr: vec![],
        output_truncated: false,
        timed_out: false,
        oom_killed: true,
    };
    let ev_oom = evaluate_observation(
        &ctx_repro,
        &oracle,
        &raw_oom,
        Some(&good_obs),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(
        ev_oom.run_record.completion,
        core_policy::CompletionStatus::Crashed
    );
    assert_eq!(ev_oom.test_status, TestStatus::Inconclusive);

    let raw_none_exit = RawContainerExecution {
        exit_code: None,
        oom_killed: false,
        ..raw_oom
    };
    let ev_none = evaluate_observation(
        &ctx_repro,
        &oracle,
        &raw_none_exit,
        Some(&good_obs),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(
        ev_none.run_record.completion,
        core_policy::CompletionStatus::Crashed
    );
    assert_eq!(ev_none.test_status, TestStatus::Inconclusive);

    let raw_ok = RawContainerExecution {
        exit_code: Some(0),
        stdout: vec![],
        stderr: vec![],
        output_truncated: false,
        timed_out: false,
        oom_killed: false,
    };
    let mut obs_nr = good_obs.clone();
    obs_nr.reproducible = false;
    let ev_obs_nr = evaluate_observation(
        &ctx_repro,
        &oracle,
        &raw_ok,
        Some(&obs_nr),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(
        ev_obs_nr.run_record.reproducibility,
        core_policy::Reproducibility::NonReproducible
    );
    assert_eq!(ev_obs_nr.test_status, TestStatus::Inconclusive);

    let ctx_nr = EvaluationContext {
        reproducible: false,
        ..ctx_repro
    };
    let ev_ctx_nr = evaluate_observation(
        &ctx_nr,
        &oracle,
        &raw_ok,
        Some(&good_obs),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(
        ev_ctx_nr.run_record.reproducibility,
        core_policy::Reproducibility::NonReproducible
    );
    assert_eq!(ev_ctx_nr.test_status, TestStatus::Inconclusive);

    let mut obs_prop = good_obs.clone();
    obs_prop.property_name = "wrong_prop".into();
    let ev_prop = evaluate_observation(
        &ctx_repro,
        &oracle,
        &raw_ok,
        Some(&obs_prop),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(ev_prop.test_status, TestStatus::Inconclusive);

    let mut obs_stim = good_obs.clone();
    obs_stim.stimulus_digest = sha256_digest(b"wrong-stim");
    let ev_stim = evaluate_observation(
        &ctx_repro,
        &oracle,
        &raw_ok,
        Some(&obs_stim),
        &SecretRedactor::default(),
    )
    .unwrap();
    assert_eq!(ev_stim.test_status, TestStatus::Inconclusive);

    // 4. ComparisonSeries::is_complete() partial fills and Fail regression test_count exemption.
    let cmp_id = ComparisonId::parse("cmp-mut").unwrap();
    let patched_tree = sha256_digest(b"patched-tree");
    let diff_d = sha256_digest(b"diff-d");
    let reg_d = sha256_digest(b"reg-d");
    let reg_oracle = sha256_digest(b"reg-o");
    let make_run =
        |id: &str, subject: VerdictSubject, test_d: &Sha256Digest, oracle_d: &Sha256Digest| {
            core_policy::RunRecord {
                run_id: NonEmptyString::parse(id).unwrap(),
                comparison_id: Some(cmp_id.clone()),
                subject,
                tree_digest: if subject == VerdictSubject::Base {
                    tree.clone()
                } else {
                    patched_tree.clone()
                },
                patch_digest: (subject == VerdictSubject::Patched).then(|| diff_d.clone()),
                test_digest: test_d.clone(),
                stimulus_digest: oracle.stimulus_digest.clone(),
                oracle_digest: oracle_d.clone(),
                environment_digest: env_d.clone(),
                reproducibility: core_policy::Reproducibility::Reproducible,
                completion: core_policy::CompletionStatus::Completed,
                assertion_result: core_policy::AssertionResult::Pass,
                availability_control_passed: true,
                expected_ref: ArtifactId::parse("exp-m").unwrap(),
                observed_ref: Some(ArtifactId::parse(format!("obs-{id}")).unwrap()),
            }
        };
    let mut series = ComparisonSeries::new(
        cmp_id.clone(),
        diff_d.clone(),
        patched_tree.clone(),
        env_d.clone(),
        td.clone(),
        oracle.oracle_digest(),
        reg_d.clone(),
        reg_oracle.clone(),
        4,
        None,
    )
    .unwrap();
    assert!(!series.is_complete());
    series
        .record_slot(
            ComparisonSlot::BeforeSecurity,
            make_run("bs", VerdictSubject::Base, &td, &oracle.oracle_digest()),
            TestStatus::Fail,
            1,
            None,
        )
        .unwrap();
    assert!(!series.is_complete());
    // Regression failure with partial count (2 != 4) is allowed; only Pass enforces full count.
    series
        .record_slot(
            ComparisonSlot::BeforeRegression,
            make_run("br", VerdictSubject::Base, &reg_d, &reg_oracle),
            TestStatus::Fail,
            2,
            None,
        )
        .unwrap();
    assert!(!series.is_complete());
    // Regression Pass with mismatched count (2 != 4) must be rejected.
    assert!(matches!(
        series.record_slot(
            ComparisonSlot::BeforeRegression,
            make_run("br2", VerdictSubject::Base, &reg_d, &reg_oracle),
            TestStatus::Pass,
            2,
            None
        ),
        Err(SandboxError::ComparisonInvalid(_))
    ));
    series
        .record_slot(
            ComparisonSlot::AfterSecurity,
            make_run("as", VerdictSubject::Patched, &td, &oracle.oracle_digest()),
            TestStatus::Pass,
            1,
            None,
        )
        .unwrap();
    assert!(!series.is_complete());
    series
        .record_slot(
            ComparisonSlot::AfterRegression,
            make_run("ar", VerdictSubject::Patched, &reg_d, &reg_oracle),
            TestStatus::Pass,
            4,
            None,
        )
        .unwrap();
    assert!(series.is_complete());

    // 5. SandboxRunner::verified_canary(), reconcile_abandoned_containers(), and profile mismatch rejection.
    let engine = FakeEngine::healthy();
    let mut orphan_labels = HashMap::new();
    orphan_labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
    engine.state.lock().unwrap().containers.insert(
        "orphan-runner".into(),
        ContainerInfo {
            id: "orphan-runner".into(),
            name: Some("lynceus-orphan-runner".into()),
            state: "exited".into(),
            labels: orphan_labels,
        },
    );
    let mut runner = SandboxRunner::new(engine, CircuitBreaker::new(3, 1_000).unwrap());
    assert!(runner.verified_canary().is_none());
    let rep = runner.reconcile_abandoned_containers().unwrap();
    assert_eq!(rep.discovered_orphans, vec!["orphan-runner".to_owned()]);
    assert_eq!(rep.removed_containers, vec!["orphan-runner".to_owned()]);

    let canary_spec = sample_spec(&att, "canary");
    runner
        .verify_session_isolation(&att, &canary_spec, "canary-mut")
        .unwrap();
    assert_eq!(
        runner.verified_canary().unwrap().profile_digest,
        canary_spec.profile_digest("fake-daemon-1")
    );
    // Changing profile (e.g. UID) invalidates canary and permanently disables session.
    let mut different_profile = canary_spec;
    different_profile.uid = 65533;
    let err = runner
        .execute_verified_run(
            10,
            &att,
            "c-diff",
            &different_profile,
            &ctx_repro,
            &oracle,
            None,
        )
        .unwrap_err();
    assert!(matches!(err, SandboxError::IsolationCheckFailed(_)));
    assert!(runner.circuit_breaker().is_session_disabled());
}

#[test]
fn x_06_repair_tracker_rejects_regression_count_change_when_test_digest_unchanged() {
    let cmp1 = ComparisonId::parse("cmp-rc-1").unwrap();
    let cmp2 = ComparisonId::parse("cmp-rc-2").unwrap();
    let sec_o = sha256_digest(b"sec-oracle");
    let reg_o = sha256_digest(b"reg-oracle");
    let sec_t = sha256_digest(b"sec-test");
    let reg_t = sha256_digest(b"reg-test");
    let initial = ComparisonSeries::new(
        cmp1,
        sha256_digest(b"diff"),
        sha256_digest(b"tree"),
        sha256_digest(b"env"),
        sec_t.clone(),
        sec_o.clone(),
        reg_t.clone(),
        reg_o.clone(),
        3,
        None,
    )
    .unwrap();
    let mut tracker = RepairTracker::new(initial);
    let snap = tracker.active_series.clone();

    for bad_count in [0usize, 2, 4] {
        let err = tracker
            .apply_repair(
                cmp2.clone(),
                sec_t.clone(),
                sec_o.clone(),
                reg_t.clone(),
                reg_o.clone(),
                bad_count,
            )
            .unwrap_err();
        assert!(
            matches!(err, SandboxError::RepairRejected(ref m) if m.contains("regression test count")),
            "expected RepairRejected for bad_count={bad_count}, got {err:?}"
        );
        assert_eq!(tracker.repairs_used, 0);
        assert_eq!(tracker.active_series, snap);
        assert!(tracker.archived_series.is_empty());
    }

    // Matching count (3) still succeeds cleanly.
    let reset = tracker
        .apply_repair(cmp2, sec_t, sec_o, reg_t, reg_o, 3)
        .unwrap();
    assert!(!reset);
    assert_eq!(tracker.repairs_used, 1);
}

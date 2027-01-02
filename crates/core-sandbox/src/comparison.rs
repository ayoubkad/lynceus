//! 2x2 Differential Fix Verification Controller, Bounded Test Repair Loop, and
//! `SandboxRunner` orchestrator (`docs/Architecture.md` v3.1 §7.1–§7.3, A8, O6, E-E, E-F, W-F, X-06, X-09).

use std::collections::BTreeSet;

use core_policy::{
    AttemptId, ComparisonId, FixComparisonInput, NonEmptyString, RunRecord, SecretRedactor,
    Sha256Digest, TestRecord, TestStatus, VerdictSubject,
};

use crate::circuit_breaker::CircuitBreaker;
use crate::engine::{ContainerEngine, RawContainerExecution};
use crate::error::SandboxError;
use crate::isolation::{
    ContainerLifecycleHook, NoopLifecycleHook, VerifiedCanary, run_isolation_canary,
};
use crate::oracle::{
    EvaluationContext, OracleEvaluation, OracleSpec, TrustedObservation, evaluate_observation,
};
use crate::registry::ResourceRegistry;
use crate::spec::{HardenedContainerSpec, LABEL_PURPOSE};

/// Maximum syntax/import test repairs permitted after the initial attempt (§7.3, X-06).
pub const MAX_REPAIRS_AFTER_INITIAL: u32 = 2;

/// Slot inside the 2x2 differential fix comparison matrix (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComparisonSlot {
    /// Unmodified base security check (`Fail` required for `R-Fix`).
    BeforeSecurity,
    /// Unmodified base regression suite (`Pass` required for `R-Fix`).
    BeforeRegression,
    /// Patched copy security check (`Pass` required for `R-Fix`).
    AfterSecurity,
    /// Patched copy regression suite (`Pass` required for `R-Fix`).
    AfterRegression,
}

/// Pinned series binding all four checks of a 2x2 fix comparison (§7.3, E-E, E-F, X-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonSeries {
    /// Single comparison series ID shared by all four runs.
    pub comparison_id: ComparisonId,
    /// Digest of the verified patch diff applied to the ephemeral copy.
    pub diff_digest: Sha256Digest,
    /// Resulting patched tree digest.
    pub applied_tree_digest: Sha256Digest,
    /// Environment digest required identically on every run in the series.
    pub environment_digest: Sha256Digest,
    /// Security test digest shared by `before.security` and `after.security`.
    pub security_test_digest: Sha256Digest,
    /// Security oracle digest pinned across all repairs (NEVER weakened!).
    pub security_oracle_digest: Sha256Digest,
    /// Regression suite digest shared by `before.regression` and `after.regression`.
    pub regression_suite_digest: Sha256Digest,
    /// Regression oracle digest pinned across all repairs.
    pub regression_oracle_digest: Sha256Digest,
    /// Non-empty expected regression test count.
    pub regression_test_count: usize,
    /// Optional mitigation control run ID kept strictly separate from `before.security` (§7.3).
    pub excluded_mitigation_control_run_id: Option<String>,
    before_security: Option<TestRecord>,
    before_regression: Option<TestRecord>,
    after_security: Option<TestRecord>,
    after_regression: Option<TestRecord>,
}

impl ComparisonSeries {
    /// Creates an empty comparison series pinned to exact diff, environment, test, and oracle digests.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        comparison_id: ComparisonId,
        diff_digest: Sha256Digest,
        applied_tree_digest: Sha256Digest,
        environment_digest: Sha256Digest,
        security_test_digest: Sha256Digest,
        security_oracle_digest: Sha256Digest,
        regression_suite_digest: Sha256Digest,
        regression_oracle_digest: Sha256Digest,
        regression_test_count: usize,
        excluded_mitigation_control_run_id: Option<String>,
    ) -> Result<Self, SandboxError> {
        if regression_test_count == 0 {
            return Err(SandboxError::ComparisonInvalid(
                "regression suite test count must be >= 1 (§7.3, E-E)".into(),
            ));
        }
        Ok(Self {
            comparison_id,
            diff_digest,
            applied_tree_digest,
            environment_digest,
            security_test_digest,
            security_oracle_digest,
            regression_suite_digest,
            regression_oracle_digest,
            regression_test_count,
            excluded_mitigation_control_run_id,
            before_security: None,
            before_regression: None,
            after_security: None,
            after_regression: None,
        })
    }

    /// Records a single run outcome into its designated slot while strictly rejecting:
    /// - `mitigation.control_run_ref` submitted as `before.security` (§7.3).
    /// - Cross-series mixing (`run.comparison_id != self.comparison_id`, X-06).
    /// - Environment, subject, test, or oracle digest mismatches (E-E, X-06).
    pub fn record_slot(
        &mut self,
        slot: ComparisonSlot,
        run: RunRecord,
        status: TestStatus,
        actual_test_count: usize,
        reason: Option<NonEmptyString>,
    ) -> Result<(), SandboxError> {
        if run.comparison_id.as_ref() != Some(&self.comparison_id) {
            return Err(SandboxError::ComparisonInvalid(
                "run comparison_id does not match active series (cross-series mixing forbidden, X-06)"
                    .into(),
            ));
        }
        if run.environment_digest != self.environment_digest {
            return Err(SandboxError::ComparisonInvalid(
                "run environment_digest differs from pinned comparison environment".into(),
            ));
        }
        if slot == ComparisonSlot::BeforeSecurity
            && self
                .excluded_mitigation_control_run_id
                .as_deref()
                .is_some_and(|cid| cid == run.run_id.as_str())
        {
            return Err(SandboxError::ComparisonInvalid(
                "mitigation.control_run_ref must NEVER populate before.security (§7.3)".into(),
            ));
        }

        let (expected_subject, expected_test, expected_oracle) = match slot {
            ComparisonSlot::BeforeSecurity => (
                VerdictSubject::Base,
                &self.security_test_digest,
                &self.security_oracle_digest,
            ),
            ComparisonSlot::BeforeRegression => (
                VerdictSubject::Base,
                &self.regression_suite_digest,
                &self.regression_oracle_digest,
            ),
            ComparisonSlot::AfterSecurity => (
                VerdictSubject::Patched,
                &self.security_test_digest,
                &self.security_oracle_digest,
            ),
            ComparisonSlot::AfterRegression => (
                VerdictSubject::Patched,
                &self.regression_suite_digest,
                &self.regression_oracle_digest,
            ),
        };
        if run.subject != expected_subject {
            return Err(SandboxError::ComparisonInvalid(format!(
                "slot {slot:?} requires subject {expected_subject:?}, got {:?}",
                run.subject
            )));
        }
        if &run.test_digest != expected_test {
            return Err(SandboxError::ComparisonInvalid(format!(
                "slot {slot:?} test_digest disagrees with pinned series digest"
            )));
        }
        if &run.oracle_digest != expected_oracle {
            return Err(SandboxError::ComparisonInvalid(format!(
                "slot {slot:?} oracle_digest disagrees with pinned oracle digest"
            )));
        }
        if matches!(
            slot,
            ComparisonSlot::BeforeRegression | ComparisonSlot::AfterRegression
        ) && status == TestStatus::Pass
            && actual_test_count != self.regression_test_count
        {
            return Err(SandboxError::ComparisonInvalid(format!(
                "regression test count mismatch: expected {}, got {actual_test_count} (E-E)",
                self.regression_test_count
            )));
        }

        let rec = TestRecord {
            test_digest: Some(run.test_digest.clone()),
            oracle_digest: Some(run.oracle_digest.clone()),
            status,
            runs: vec![run],
            test_count: actual_test_count,
            reason,
        };
        match slot {
            ComparisonSlot::BeforeSecurity => self.before_security = Some(rec),
            ComparisonSlot::BeforeRegression => self.before_regression = Some(rec),
            ComparisonSlot::AfterSecurity => self.after_security = Some(rec),
            ComparisonSlot::AfterRegression => self.after_regression = Some(rec),
        }
        Ok(())
    }

    /// Exports a `core_policy::FixComparisonInput` filling any unexecuted slot as `NotRun`
    /// so `PureDecisionEngine` can fail closed (`E-E`) or validate `R-Fix` (`E-F`).
    pub fn to_fix_comparison_input(&self) -> FixComparisonInput {
        let not_run = |msg: &str| TestRecord {
            test_digest: None,
            oracle_digest: None,
            status: TestStatus::NotRun,
            runs: Vec::new(),
            test_count: 0,
            reason: NonEmptyString::parse(msg).ok(),
        };
        FixComparisonInput {
            comparison_id: self.comparison_id.clone(),
            diff_digest: self.diff_digest.clone(),
            applied_tree_digest: self.applied_tree_digest.clone(),
            before_security: self
                .before_security
                .clone()
                .unwrap_or_else(|| not_run("before.security not executed")),
            before_regression: self
                .before_regression
                .clone()
                .unwrap_or_else(|| not_run("before.regression not executed")),
            after_security: self
                .after_security
                .clone()
                .unwrap_or_else(|| not_run("after.security not executed")),
            after_regression: self
                .after_regression
                .clone()
                .unwrap_or_else(|| not_run("after.regression not executed")),
        }
    }

    /// Returns `true` only when all four comparison slots have been recorded.
    pub const fn is_complete(&self) -> bool {
        self.before_security.is_some()
            && self.before_regression.is_some()
            && self.after_security.is_some()
            && self.after_regression.is_some()
    }
}

/// Bounded test repair tracker enforcing §7.3 & X-06 invariants:
///
/// - Maximum 2 syntax/import repairs after the initial attempt.
/// - Zero oracle mutations or assertion weakening.
/// - Any `test_digest` change archives the prior series and forces all 4 checks under a fresh
///   `comparison_id` (zero cross-series mixing).
#[derive(Debug, Clone)]
pub struct RepairTracker {
    /// Active comparison series.
    pub active_series: ComparisonSeries,
    /// Archived invalidated series (audit trail).
    pub archived_series: Vec<ComparisonSeries>,
    /// All historical comparison IDs ever used in this tracker (prevents `cmp-1 -> cmp-2 -> cmp-1`).
    seen_comparison_ids: BTreeSet<ComparisonId>,
    /// Number of repairs already consumed (`0..=2`).
    pub repairs_used: u32,
}

impl RepairTracker {
    /// Wraps an initial [`ComparisonSeries`] with `repairs_used = 0`.
    pub fn new(initial: ComparisonSeries) -> Self {
        let mut seen_comparison_ids = BTreeSet::new();
        seen_comparison_ids.insert(initial.comparison_id.clone());
        Self {
            active_series: initial,
            archived_series: Vec::new(),
            seen_comparison_ids,
            repairs_used: 0,
        }
    }

    /// Attempts a bounded syntax/import test repair.
    ///
    /// Rejects repairs after [`MAX_REPAIRS_AFTER_INITIAL`], rejects any oracle digest change,
    /// and if `new_security_test_digest` or `new_regression_suite_digest` changed, archives
    /// `active_series` and installs a fresh empty series under `new_comparison_id` (X-06).
    pub fn apply_repair(
        &mut self,
        new_comparison_id: ComparisonId,
        new_security_test_digest: Sha256Digest,
        new_security_oracle_digest: Sha256Digest,
        new_regression_suite_digest: Sha256Digest,
        new_regression_oracle_digest: Sha256Digest,
        new_regression_test_count: usize,
    ) -> Result<bool, SandboxError> {
        if self.repairs_used >= MAX_REPAIRS_AFTER_INITIAL {
            return Err(SandboxError::RepairRejected(format!(
                "repair limit exceeded (max {MAX_REPAIRS_AFTER_INITIAL} repairs after initial attempt, X-06)"
            )));
        }
        if new_security_oracle_digest != self.active_series.security_oracle_digest
            || new_regression_oracle_digest != self.active_series.regression_oracle_digest
        {
            return Err(SandboxError::RepairRejected(
                "oracle modification or assertion weakening is strictly forbidden during repair (§7.3, X-06)"
                    .into(),
            ));
        }

        let test_changed = new_security_test_digest != self.active_series.security_test_digest
            || new_regression_suite_digest != self.active_series.regression_suite_digest;

        if test_changed {
            if self.seen_comparison_ids.contains(&new_comparison_id) {
                return Err(SandboxError::RepairRejected(
                    "changed test_digest requires a fresh unused comparison_id (X-06)".into(),
                ));
            }
            let fresh = ComparisonSeries::new(
                new_comparison_id.clone(),
                self.active_series.diff_digest.clone(),
                self.active_series.applied_tree_digest.clone(),
                self.active_series.environment_digest.clone(),
                new_security_test_digest,
                new_security_oracle_digest,
                new_regression_suite_digest,
                new_regression_oracle_digest,
                new_regression_test_count,
                self.active_series
                    .excluded_mitigation_control_run_id
                    .clone(),
            )?;
            self.seen_comparison_ids.insert(new_comparison_id);
            self.repairs_used += 1;
            let old = std::mem::replace(&mut self.active_series, fresh);
            self.archived_series.push(old);
            Ok(true)
        } else {
            if new_regression_test_count != self.active_series.regression_test_count {
                return Err(SandboxError::RepairRejected(format!(
                    "regression test count changed without changing suite digest (expected {}, got {new_regression_test_count}, §7.3)",
                    self.active_series.regression_test_count
                )));
            }
            self.repairs_used += 1;
            Ok(false)
        }
    }
}

/// High-level sandbox runner composing `ContainerEngine`, `ResourceRegistry`,
/// `CircuitBreaker`, startup canary state, and `SecretRedactor`.
pub struct SandboxRunner<E: ContainerEngine> {
    engine: E,
    registry: ResourceRegistry,
    breaker: CircuitBreaker,
    canary: Option<VerifiedCanary>,
    redactor: SecretRedactor,
}

impl<E: ContainerEngine> SandboxRunner<E> {
    /// Creates a new runner with an unverified canary (must pass before any dynamic run!).
    pub fn new(engine: E, breaker: CircuitBreaker) -> Self {
        Self {
            engine,
            registry: ResourceRegistry::new(),
            breaker,
            canary: None,
            redactor: SecretRedactor::default(),
        }
    }

    /// Installs a previously verified session canary that will still be checked against
    /// the active `profile_digest` and `daemon_id` prior to every execution (§7.1, X-09).
    pub fn with_verified_canary(mut self, canary: Option<VerifiedCanary>) -> Self {
        self.canary = canary;
        self
    }

    /// Borrows the in-memory Circuit Breaker (for status inspection).
    pub const fn circuit_breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    /// Borrows the resource registry.
    pub const fn registry(&self) -> &ResourceRegistry {
        &self.registry
    }

    /// Returns the verified canary report if the startup self-test passed.
    pub const fn verified_canary(&self) -> Option<&VerifiedCanary> {
        self.canary.as_ref()
    }

    /// Reconciles and removes abandoned containers from prior crashed runs (X-09).
    pub fn reconcile_abandoned_containers(
        &mut self,
    ) -> Result<crate::registry::ReconciliationReport, SandboxError> {
        self.registry.reconcile_abandoned_containers(&self.engine)
    }

    /// Reconciles abandoned containers combining daemon labels and durable registry rows (X-09).
    pub fn reconcile_abandoned_with_persisted(
        &mut self,
        persisted_active: &[(AttemptId, String)],
    ) -> Result<crate::registry::ReconciliationReport, SandboxError> {
        self.registry
            .reconcile_abandoned_with_persisted(&self.engine, persisted_active)
    }

    /// Runs the hardened startup isolation canary; failure permanently disables the session (X-09).
    pub fn verify_session_isolation(
        &mut self,
        canary_attempt_id: &AttemptId,
        canary_spec: &HardenedContainerSpec,
        canary_name: &str,
    ) -> Result<&VerifiedCanary, SandboxError> {
        let verified = run_isolation_canary(
            &self.engine,
            &mut self.registry,
            &mut self.breaker,
            canary_attempt_id,
            canary_spec,
            canary_name,
        )?;
        self.canary = Some(verified);
        self.canary
            .as_ref()
            .ok_or_else(|| SandboxError::IsolationCheckFailed("canary state missing".into()))
    }

    /// Executes one hardened ephemeral container run guarded by:
    /// 1. Validated startup canary matching the current profile & daemon ID (X-09).
    /// 2. In-memory Circuit Breaker (`W-F`).
    /// 3. Pre-execution container spec validation (§7.1).
    /// 4. Guaranteed forced teardown on success, error, or timeout.
    /// 5. Independent out-of-band oracle evaluation (§7.2, E-D).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_verified_run(
        &mut self,
        now_ms: u64,
        attempt_id: &AttemptId,
        container_name: &str,
        spec: &HardenedContainerSpec,
        eval_ctx: &EvaluationContext<'_>,
        oracle: &OracleSpec,
        observation: Option<&TrustedObservation>,
    ) -> Result<OracleEvaluation, SandboxError> {
        let mut noop = NoopLifecycleHook;
        self.execute_verified_run_with_hook(
            now_ms,
            attempt_id,
            container_name,
            spec,
            eval_ctx,
            oracle,
            observation,
            &mut noop,
        )
    }

    /// Executes a hardened ephemeral container run guarded by the verified startup canary,
    /// in-memory Circuit Breaker, spec validation, and guaranteed forced teardown, returning
    /// raw bounded diagnostic output for trusted out-of-band oracle evaluation (§7.1–§7.2).
    pub fn execute_ephemeral_with_hook(
        &mut self,
        now_ms: u64,
        attempt_id: &AttemptId,
        container_name: &str,
        spec: &HardenedContainerSpec,
        hook: &mut dyn ContainerLifecycleHook,
    ) -> Result<RawContainerExecution, SandboxError> {
        spec.validate()?;

        // Check Circuit Breaker & permanent isolation-failure override BEFORE daemon calls.
        let _is_probe = self.breaker.before_call(now_ms)?;

        // Ensure startup canary passed for this exact profile and daemon ID.
        let daemon_id = match self.engine.daemon_id() {
            Ok(id) => id,
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                return Err(err);
            }
        };
        let profile_digest = spec.profile_digest(&daemon_id);
        match &self.canary {
            Some(c) if c.profile_digest == profile_digest => {}
            _ => {
                self.canary = None;
                let err = SandboxError::IsolationCheckFailed(
                    "startup isolation canary not verified for current image/profile/daemon (§7.1, X-09)"
                        .into(),
                );
                self.breaker.disable_session_permanently(err.to_string());
                return Err(err);
            }
        }

        match self.run_ephemeral_container(attempt_id, container_name, spec, hook) {
            Ok(r) => {
                self.breaker.record_success();
                Ok(r)
            }
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                Err(err)
            }
        }
    }

    /// Variant of [`Self::execute_verified_run`] invoking `hook` before container start
    /// and after confirmed teardown so active container IDs are persisted durably (X-09).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_verified_run_with_hook(
        &mut self,
        now_ms: u64,
        attempt_id: &AttemptId,
        container_name: &str,
        spec: &HardenedContainerSpec,
        eval_ctx: &EvaluationContext<'_>,
        oracle: &OracleSpec,
        observation: Option<&TrustedObservation>,
        hook: &mut dyn ContainerLifecycleHook,
    ) -> Result<OracleEvaluation, SandboxError> {
        let raw_exec =
            self.execute_ephemeral_with_hook(now_ms, attempt_id, container_name, spec, hook)?;
        // Note: functional test failures or Inconclusive oracle evaluations NEVER trip the breaker.
        evaluate_observation(eval_ctx, oracle, &raw_exec, observation, &self.redactor)
    }

    fn run_ephemeral_container(
        &mut self,
        attempt_id: &AttemptId,
        container_name: &str,
        spec: &HardenedContainerSpec,
        hook: &mut dyn ContainerLifecycleHook,
    ) -> Result<RawContainerExecution, SandboxError> {
        let id = self.engine.create_container(container_name, spec)?;
        self.registry.register(attempt_id, id.clone());
        let purpose = spec
            .labels
            .get(LABEL_PURPOSE)
            .map(String::as_str)
            .unwrap_or("sandbox");
        if let Err(err) = hook.on_container_created(attempt_id, &id, purpose) {
            let td = self
                .registry
                .teardown_container(&self.engine, attempt_id, &id);
            return match td {
                Ok(()) => Err(err),
                Err(td_err) => Err(td_err),
            };
        }
        let outcome = self.engine.start_container(&id).and_then(|()| {
            self.engine
                .wait_and_collect(&id, spec.quotas.timeout_ms, spec.quotas.max_output_bytes)
        });
        let teardown = self
            .registry
            .teardown_container(&self.engine, attempt_id, &id);
        let removed_hook = if teardown.is_ok() {
            hook.on_container_removed(&id)
        } else {
            Ok(())
        };
        match (outcome, teardown, removed_hook) {
            (Ok(raw), Ok(()), Ok(())) => Ok(raw),
            (Ok(_), Ok(()), Err(hook_err)) => Err(hook_err),
            (Ok(_), Err(td_err), _) => Err(td_err),
            (Err(exec_err), Ok(()), Ok(())) => Err(exec_err),
            (Err(exec_err), Ok(()), Err(hook_err)) => Err(SandboxError::CleanupUnconfirmed {
                container_ids: vec![id],
                detail: format!("{hook_err}; execution also failed: {exec_err}"),
            }),
            (Err(exec_err), Err(td_err), _) => match td_err {
                SandboxError::CleanupUnconfirmed {
                    container_ids,
                    detail,
                } => Err(SandboxError::CleanupUnconfirmed {
                    container_ids,
                    detail: format!("{detail}; execution also failed: {exec_err}"),
                }),
                other => Err(other),
            },
        }
    }
}

//! Independent out-of-band oracle evaluation and attribution
//! (`docs/Architecture.md` v3.1 §7.2, A7, E-D, V-E).
//!
//! `stdout`, `stderr` (redacted and marked `UntrustedSandboxOutput`), and exit code `0` are
//! strictly diagnostic and can NEVER produce `TestStatus::Pass` or populate `observed_ref`.

use std::collections::BTreeMap;

use core_policy::{
    ArtifactId, AssertionResult, ComparisonId, CompletionStatus, JcsValue, NonEmptyString,
    Provenance, RedactionResult, Reproducibility, RunRecord, SecretRedactor, Sha256Digest,
    TestStatus, TrustLevel, VerdictSubject, sha256_digest, to_jcs_bytes,
};

use crate::engine::RawContainerExecution;
use crate::error::SandboxError;

/// Pre-declared independent oracle specification bound to a stimulus and expected signal (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleSpec {
    /// Logical oracle identifier.
    pub oracle_id: String,
    /// Security or regression property checked.
    pub property_name: String,
    /// SHA-256 digest of the stimulus injected by the trusted controller.
    pub stimulus_digest: Sha256Digest,
    /// Expected out-of-band signal digest when the property holds (`Pass`).
    pub expected_pass_signal_digest: Sha256Digest,
    /// Expected out-of-band signal digest when a violation is reproduced (`Fail`).
    pub expected_fail_signal_digest: Sha256Digest,
    /// Whether an independent positive liveness/availability check is required.
    pub require_liveness: bool,
    /// Artifact ID referencing the expected oracle specification.
    pub expected_ref: ArtifactId,
}

impl OracleSpec {
    /// Computes the canonical SHA-256 `oracle_digest` used across `RunRecord` and repair guards.
    pub fn oracle_digest(&self) -> Sha256Digest {
        let mut map = BTreeMap::new();
        map.insert(
            "expected_fail_signal".to_owned(),
            JcsValue::String(self.expected_fail_signal_digest.as_str().to_owned()),
        );
        map.insert(
            "expected_pass_signal".to_owned(),
            JcsValue::String(self.expected_pass_signal_digest.as_str().to_owned()),
        );
        map.insert(
            "oracle_id".to_owned(),
            JcsValue::String(self.oracle_id.clone()),
        );
        map.insert(
            "property_name".to_owned(),
            JcsValue::String(self.property_name.clone()),
        );
        map.insert(
            "require_liveness".to_owned(),
            JcsValue::Bool(self.require_liveness),
        );
        map.insert(
            "stimulus_digest".to_owned(),
            JcsValue::String(self.stimulus_digest.as_str().to_owned()),
        );
        sha256_digest(&to_jcs_bytes(&JcsValue::Object(map)))
    }
}

/// Out-of-band observation collected by a trusted controller separate from tested code (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedObservation {
    /// Run identifier matching the execution being evaluated.
    pub run_id: String,
    /// Trusted collector identifier (must be non-empty).
    pub collector_id: String,
    /// Property name observed.
    pub property_name: String,
    /// Stimulus digest bound to the observation.
    pub stimulus_digest: Sha256Digest,
    /// Signal digest captured out-of-band by the trusted controller.
    pub observed_signal_digest: Sha256Digest,
    /// Whether the trusted controller confirmed execution attribution to this run.
    pub attribution_verified: bool,
    /// Whether the positive availability/liveness check succeeded.
    pub liveness_confirmed: bool,
    /// Whether the execution environment was pinned and reproducible.
    pub reproducible: bool,
    /// Artifact ID referencing the stored trusted observation record.
    pub observed_ref: ArtifactId,
}

/// Complete outcome combining the trusted `RunRecord`, `TestStatus`, and redacted diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleEvaluation {
    /// Resulting `core-policy` run record.
    pub run_record: RunRecord,
    /// Resulting slot status (`Pass`, `Fail`, or `Inconclusive`).
    pub test_status: TestStatus,
    /// Redacted untrusted stdout diagnostic (never used as oracle proof).
    pub redacted_stdout: RedactionResult,
    /// Redacted untrusted stderr diagnostic (never used as oracle proof).
    pub redacted_stderr: RedactionResult,
    /// Provenance attached to the redacted diagnostic output (`UntrustedSandboxOutput`).
    pub diagnostic_provenance: Provenance,
    /// Diagnostic exit code returned by Docker (`None` if killed or timed out).
    /// NEVER establishes `TestStatus::Pass` without an independent oracle (§7.2, E-D).
    pub exit_code: Option<i64>,
    /// Whether execution was terminated due to timeout.
    pub timed_out: bool,
    /// Whether execution was terminated by cgroup OOM killer.
    pub oom_killed: bool,
    /// Whether captured stdout/stderr was truncated at `max_output_bytes`.
    pub output_truncated: bool,
    /// Human-readable explanation when `test_status == Inconclusive`.
    pub inconclusive_reason: Option<String>,
}

/// Context binding a container execution to its identity digests and optional series.
pub struct EvaluationContext<'a> {
    /// Unique run identifier.
    pub run_id: &'a str,
    /// Optional comparison series ID (required for `R-Fix`).
    pub comparison_id: Option<&'a ComparisonId>,
    /// Subject revision (`Base` or `Patched`).
    pub subject: VerdictSubject,
    /// Mounted tree digest (or patched copy tree digest).
    pub tree_digest: &'a Sha256Digest,
    /// Applied diff digest (only for `VerdictSubject::Patched`).
    pub patch_digest: Option<&'a Sha256Digest>,
    /// Digest of the test suite/case.
    pub test_digest: &'a Sha256Digest,
    /// Pinned environment digest.
    pub environment_digest: &'a Sha256Digest,
    /// Reproducibility rating of the execution environment.
    pub reproducible: bool,
}

/// Evaluates an execution strictly via the independent out-of-band oracle (§7.2, E-D, V-E).
///
/// Untrusted `stdout`, `stderr`, and `exit_code == 0` are redacted for diagnostics only and
/// can NEVER produce `TestStatus::Pass` or `TestStatus::Fail` on their own.
pub fn evaluate_observation(
    ctx: &EvaluationContext<'_>,
    oracle: &OracleSpec,
    raw_exec: &RawContainerExecution,
    observation: Option<&TrustedObservation>,
    redactor: &SecretRedactor,
) -> Result<OracleEvaluation, SandboxError> {
    let redacted_stdout = redactor.redact(&raw_exec.stdout, false, &[]);
    let redacted_stderr = redactor.redact(&raw_exec.stderr, false, &[]);
    let diag_parent = ArtifactId::parse(format!("sandbox-raw-{}", ctx.run_id))?;
    let diagnostic_provenance = Provenance::new(
        [TrustLevel::UntrustedSandboxOutput],
        [diag_parent],
        NonEmptyString::parse("sandbox-diagnostic-redact")?,
        NonEmptyString::parse("1")?,
    );

    let completion = if raw_exec.timed_out {
        CompletionStatus::TimedOut
    } else if raw_exec.oom_killed
        || raw_exec.exit_code.is_none()
        || raw_exec.exit_code.is_some_and(|c| !(0..=125).contains(&c))
    {
        CompletionStatus::Crashed
    } else {
        CompletionStatus::Completed
    };

    let (assertion_result, test_status, observed_ref, availability_ok, inconclusive_reason) =
        classify_oracle(
            ctx,
            oracle,
            completion,
            raw_exec.output_truncated,
            observation,
        );

    let reproducibility = if ctx.reproducible && observation.is_some_and(|o| o.reproducible) {
        Reproducibility::Reproducible
    } else {
        Reproducibility::NonReproducible
    };

    let run_record = RunRecord {
        run_id: NonEmptyString::parse(ctx.run_id)?,
        comparison_id: ctx.comparison_id.cloned(),
        subject: ctx.subject,
        tree_digest: ctx.tree_digest.clone(),
        patch_digest: ctx.patch_digest.cloned(),
        test_digest: ctx.test_digest.clone(),
        stimulus_digest: oracle.stimulus_digest.clone(),
        oracle_digest: oracle.oracle_digest(),
        environment_digest: ctx.environment_digest.clone(),
        reproducibility,
        completion,
        assertion_result,
        availability_control_passed: availability_ok,
        expected_ref: oracle.expected_ref.clone(),
        observed_ref,
    };

    Ok(OracleEvaluation {
        run_record,
        test_status,
        redacted_stdout,
        redacted_stderr,
        diagnostic_provenance,
        exit_code: raw_exec.exit_code,
        timed_out: raw_exec.timed_out,
        oom_killed: raw_exec.oom_killed,
        output_truncated: raw_exec.output_truncated,
        inconclusive_reason,
    })
}

fn classify_oracle(
    ctx: &EvaluationContext<'_>,
    oracle: &OracleSpec,
    completion: CompletionStatus,
    output_truncated: bool,
    observation: Option<&TrustedObservation>,
) -> (
    AssertionResult,
    TestStatus,
    Option<ArtifactId>,
    bool,
    Option<String>,
) {
    if completion != CompletionStatus::Completed {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some(format!("run did not complete cleanly ({completion:?})")),
        );
    }
    if output_truncated {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some("run output was truncated; result is inconclusive (§7.2)".into()),
        );
    }
    let Some(obs) = observation else {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some(
                "missing independent out-of-band oracle observation (exit code/stdout ignored per §7.2, E-D)"
                    .into(),
            ),
        );
    };
    if obs.collector_id.trim().is_empty() {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some("oracle collector_id is empty".into()),
        );
    }
    if obs.run_id != ctx.run_id {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some("observation run_id does not match execution run_id".into()),
        );
    }
    if !obs.attribution_verified {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some("oracle observation attribution is unverified".into()),
        );
    }
    if !ctx.reproducible || !obs.reproducible {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            obs.liveness_confirmed,
            Some("execution environment is non-reproducible (V-E)".into()),
        );
    }
    if obs.property_name != oracle.property_name || obs.stimulus_digest != oracle.stimulus_digest {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            obs.liveness_confirmed,
            Some("observation property or stimulus digest disagrees with oracle spec".into()),
        );
    }
    if oracle.require_liveness && !obs.liveness_confirmed {
        return (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            false,
            Some("positive liveness/availability control did not pass".into()),
        );
    }

    if obs.observed_signal_digest == oracle.expected_pass_signal_digest {
        (
            AssertionResult::Pass,
            TestStatus::Pass,
            Some(obs.observed_ref.clone()),
            obs.liveness_confirmed,
            None,
        )
    } else if obs.observed_signal_digest == oracle.expected_fail_signal_digest {
        (
            AssertionResult::Fail,
            TestStatus::Fail,
            Some(obs.observed_ref.clone()),
            obs.liveness_confirmed,
            None,
        )
    } else {
        (
            AssertionResult::Inconclusive,
            TestStatus::Inconclusive,
            None,
            obs.liveness_confirmed,
            Some("observed signal matched neither expected pass nor expected fail digest".into()),
        )
    }
}

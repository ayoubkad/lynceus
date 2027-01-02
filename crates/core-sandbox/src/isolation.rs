//! Startup isolation self-test / canary (`docs/Architecture.md` v3.1 §7.1, A6, X-09).
//!
//! Launches a canary container under the exact hardened profile and verifies all 5 host
//! guarantees directly. Any failed or unverifiable check permanently disables sandbox
//! execution for the active session (cannot be bypassed by the Circuit Breaker).

use core_policy::{AttemptId, Sha256Digest};

use crate::circuit_breaker::CircuitBreaker;
use crate::engine::{CanaryProbeReport, ContainerEngine};
use crate::error::SandboxError;
use crate::registry::ResourceRegistry;
use crate::spec::HardenedContainerSpec;

/// Verified state recorded once the startup canary passes for a specific profile fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCanary {
    /// Canonical SHA-256 fingerprint covering daemon ID, image digest, UID/GID, and quotas.
    pub profile_digest: Sha256Digest,
    /// Observed canary report.
    pub report: CanaryProbeReport,
}

/// Optional durable persistence hook invoked before container start and after teardown (X-09).
pub trait ContainerLifecycleHook {
    /// Persists an active container ID durably BEFORE `start_container` is invoked.
    /// Returning `Err` aborts startup and forces removal of the unstarted container.
    fn on_container_created(
        &mut self,
        attempt_id: &AttemptId,
        container_id: &str,
        purpose: &str,
    ) -> Result<(), SandboxError>;

    /// Marks a container ID as confirmed removed after teardown succeeds.
    fn on_container_removed(&mut self, container_id: &str) -> Result<(), SandboxError>;
}

/// No-op lifecycle hook for in-memory tests and callers without a durable ledger.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLifecycleHook;

impl ContainerLifecycleHook for NoopLifecycleHook {
    fn on_container_created(
        &mut self,
        _attempt_id: &AttemptId,
        _container_id: &str,
        _purpose: &str,
    ) -> Result<(), SandboxError> {
        Ok(())
    }

    fn on_container_removed(&mut self, _container_id: &str) -> Result<(), SandboxError> {
        Ok(())
    }
}

/// Runs the hardened startup isolation canary and validates all 5 normative guarantees (§7.1):
///
/// 1. Non-root effective UID/GID (`uid != 0 && gid != 0`).
/// 2. Real write refusal on `/repo-ro` (`EACCES` or `EROFS`).
/// 3. No external default route and active egress block against controlled target (DNS failure alone is rejected).
/// 4. Effective read-only rootfs, `--cap-drop=ALL`, `no-new-privileges`, memory, and PIDs limits.
/// 5. Clean forced teardown confirmation.
///
/// On failure, permanently disables `breaker` for the session and returns
/// [`SandboxError::IsolationCheckFailed`] (X-09).
pub fn run_isolation_canary(
    engine: &dyn ContainerEngine,
    registry: &mut ResourceRegistry,
    breaker: &mut CircuitBreaker,
    canary_attempt_id: &AttemptId,
    canary_spec: &HardenedContainerSpec,
    canary_name: &str,
) -> Result<VerifiedCanary, SandboxError> {
    let mut noop = NoopLifecycleHook;
    run_isolation_canary_with_hook(
        engine,
        registry,
        breaker,
        canary_attempt_id,
        canary_spec,
        canary_name,
        &mut noop,
    )
}

/// Variant of [`run_isolation_canary`] that invokes `hook` before container start and after
/// confirmed teardown so active container IDs survive crashes/restarts (X-09).
pub fn run_isolation_canary_with_hook(
    engine: &dyn ContainerEngine,
    registry: &mut ResourceRegistry,
    breaker: &mut CircuitBreaker,
    canary_attempt_id: &AttemptId,
    canary_spec: &HardenedContainerSpec,
    canary_name: &str,
    hook: &mut dyn ContainerLifecycleHook,
) -> Result<VerifiedCanary, SandboxError> {
    if let Err(err) = canary_spec.validate() {
        breaker.disable_session_permanently(err.to_string());
        return Err(SandboxError::IsolationCheckFailed(err.to_string()));
    }
    if breaker.is_session_disabled() {
        return Err(SandboxError::IsolationCheckFailed(
            "session sandbox already permanently disabled".into(),
        ));
    }

    let daemon_id = match engine.daemon_id() {
        Ok(id) => id,
        Err(err) => {
            breaker.disable_session_permanently(format!("canary daemon_id check failed: {err}"));
            return Err(SandboxError::IsolationCheckFailed(err.to_string()));
        }
    };
    let profile_digest = canary_spec.profile_digest(&daemon_id);

    if let Err(err) = engine.verify_image_available(&canary_spec.image_digest_ref) {
        breaker.disable_session_permanently(format!("canary image check failed: {err}"));
        return Err(SandboxError::IsolationCheckFailed(err.to_string()));
    }

    let container_id = match engine.create_container(canary_name, canary_spec) {
        Ok(id) => id,
        Err(err) => {
            breaker.disable_session_permanently(format!("canary create failed: {err}"));
            return Err(SandboxError::IsolationCheckFailed(err.to_string()));
        }
    };
    registry.register(canary_attempt_id, container_id.clone());

    if let Err(err) = hook.on_container_created(canary_attempt_id, &container_id, "canary") {
        let _ = registry.teardown_container(engine, canary_attempt_id, &container_id);
        breaker.disable_session_permanently(format!("canary persist failed: {err}"));
        return Err(SandboxError::IsolationCheckFailed(err.to_string()));
    }

    let probe_res = engine
        .start_container(&container_id)
        .and_then(|()| engine.execute_canary_probe_with_quotas(&container_id, &canary_spec.quotas));

    // Always execute guaranteed teardown before evaluating probe results.
    let teardown_res = registry.teardown_container(engine, canary_attempt_id, &container_id);
    let removed_hook_res = if teardown_res.is_ok() {
        hook.on_container_removed(&container_id)
    } else {
        Ok(())
    };

    let report = match probe_res {
        Ok(r) => r,
        Err(err) => {
            breaker.disable_session_permanently(format!("canary execution failed: {err}"));
            return Err(SandboxError::IsolationCheckFailed(err.to_string()));
        }
    };

    if let Err(err) = teardown_res {
        breaker.disable_session_permanently(format!("canary teardown unconfirmed: {err}"));
        return Err(SandboxError::IsolationCheckFailed(err.to_string()));
    }

    if let Err(err) = removed_hook_res {
        breaker.disable_session_permanently(format!("canary removal persist failed: {err}"));
        return Err(SandboxError::IsolationCheckFailed(err.to_string()));
    }

    if let Err(reason) = verify_canary_guarantees(&report) {
        breaker.disable_session_permanently(reason.clone());
        return Err(SandboxError::IsolationCheckFailed(reason));
    }

    Ok(VerifiedCanary {
        profile_digest,
        report,
    })
}

fn verify_canary_guarantees(report: &CanaryProbeReport) -> Result<(), String> {
    if report.effective_uid == 0 || report.effective_gid == 0 {
        return Err(format!(
            "canary ran with privileged uid/gid ({}:{})",
            report.effective_uid, report.effective_gid
        ));
    }
    match report.repo_ro_write_errno.as_deref() {
        Some("EACCES" | "EROFS") => {}
        other => {
            return Err(format!(
                "canary did not prove real write refusal on /repo-ro (got {other:?})"
            ));
        }
    }
    if report.dns_failure_only {
        return Err(
            "canary observed DNS failure only — does not prove network confinement (§7.1)".into(),
        );
    }
    if report.has_default_route || !report.egress_blocked {
        return Err(format!(
            "canary failed network confinement (has_default_route={}, egress_blocked={})",
            report.has_default_route, report.egress_blocked
        ));
    }
    if !report.readonly_rootfs_enforced
        || !report.cap_drop_all_enforced
        || !report.no_new_privs_enforced
        || !report.memory_limit_enforced
        || !report.pids_limit_enforced
    {
        return Err(format!(
            "canary failed effective isolation/quota enforcement (ro_rootfs={}, cap_drop_all={}, no_new_privs={}, mem={}, pids={})",
            report.readonly_rootfs_enforced,
            report.cap_drop_all_enforced,
            report.no_new_privs_enforced,
            report.memory_limit_enforced,
            report.pids_limit_enforced
        ));
    }
    Ok(())
}

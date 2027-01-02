//! Hardened Docker sandbox runner, startup isolation canary, independent out-of-band
//! oracle, 2x2 differential fix comparison, bounded repair loop, and in-memory circuit
//! breaker (`docs/Architecture.md` v3.1 §7).
//!
//! Only this crate communicates with the Docker daemon (`bollard`).

pub mod circuit_breaker;
pub mod comparison;
pub mod diff_apply;
pub mod engine;
pub mod error;
pub mod isolation;
pub mod oracle;
pub mod registry;
pub mod spec;

pub use circuit_breaker::{BreakerState, CircuitBreaker, DEFAULT_FAILURE_THRESHOLD};
pub use comparison::{
    ComparisonSeries, ComparisonSlot, MAX_REPAIRS_AFTER_INITIAL, RepairTracker, SandboxRunner,
};
pub use diff_apply::{
    AppliedPatchCopy, AuthorizedPatchDiff, EphemeralPatchedDir, MAX_DIFF_BYTES,
    compute_tree_digest, is_protected_patch_path, materialize_ephemeral_patched_dir,
    materialize_ephemeral_readonly_dir, normalize_repo_rel_path, read_snapshot_files,
    validate_and_apply_diff, validate_and_apply_diff_with_forbidden, verify_harness_dir_unchanged,
};
pub use engine::{
    BollardContainerEngine, CanaryProbeReport, ContainerEngine, ContainerInfo,
    RawContainerExecution, default_python_canary_argv, parse_local_docker_host,
};
pub use error::SandboxError;
pub use isolation::{
    ContainerLifecycleHook, NoopLifecycleHook, VerifiedCanary, run_isolation_canary,
    run_isolation_canary_with_hook,
};
pub use oracle::{
    EvaluationContext, OracleEvaluation, OracleSpec, TrustedObservation, evaluate_observation,
};
pub use registry::{ReconciliationReport, ResourceRegistry};
pub use spec::{
    HardenedContainerSpec, LABEL_ATTEMPT_ID, LABEL_MANAGED, LABEL_PURPOSE, LABEL_SESSION_ID,
    ResourceQuotas, validate_existing_snapshot_dir, validate_pinned_image_ref,
};

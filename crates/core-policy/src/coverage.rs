//! Coverage contract evaluation across all seven obligations (`docs/Architecture.md` §4.4).

use crate::types::{
    ArtifactId, CheckResult, CoverageStatus, DependencyRecord, DependencyTreatment, GitCommitSha,
    NonEmptyString, ObligationKind, PolicyVersion, Relevance, Sha256Digest,
};

/// Individual obligation check recorded inside a [`CoverageReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageCheck {
    /// Which of the seven mandatory obligations this check evaluates.
    pub obligation: ObligationKind,
    /// Subject identifier (module, site, or scope).
    pub subject_id: NonEmptyString,
    /// Check outcome.
    pub result: CheckResult,
    /// Relevance of the checked subject (`Unknown` is treated as `Relevant`).
    pub relevance: Relevance,
    /// Supporting evidence references (required for `Satisfied` and `NotApplicable`).
    pub evidence_refs: Vec<ArtifactId>,
    /// Optional human-readable justification (required for `NotApplicable`).
    pub reason: Option<NonEmptyString>,
}

/// Coverage gap or uncertainty item recorded in a [`CoverageReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageIssue {
    /// Issue identifier.
    pub id: NonEmptyString,
    /// Site or module where the gap/uncertainty occurred.
    pub site_or_module: NonEmptyString,
    /// Whether this represents an established failure (`true`) or an uncertainty (`false`).
    pub is_failure: bool,
    /// Relevance to the candidate (`Unknown` is treated as `Relevant`).
    pub relevance: Relevance,
    /// Justification artifact reference proving `NotRelevant` (required to ignore an issue, C-D).
    pub justification_ref: Option<ArtifactId>,
}

/// Coverage report evaluated by `core-policy` (§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    /// Report identifier.
    pub report_id: NonEmptyString,
    /// Whether the entrypoint inventory itself was verified against the manifest (C-A).
    pub entry_inventory_verified: bool,
    /// All obligation checks produced by `core-intel`.
    pub checks: Vec<CoverageCheck>,
    /// All inventoried dependencies and their treatments (C-C).
    pub dependencies: Vec<DependencyRecord>,
    /// All gaps and uncertainties (an empty list alone NEVER yields `CompleteWithinScope`).
    pub issues: Vec<CoverageIssue>,
    /// Whether the report was produced during an early stop (partial report).
    pub partial: bool,
}

/// Recomputes [`CoverageStatus`] strictly following §4.4 precedence rules:
///
/// 1. `Incomplete` if any relevant check failed or any relevant failure issue exists.
/// 2. `Indeterminate` if the report is partial, entry inventory is unverified (C-A),
///    any of the 7 obligations is missing or lacks justification, any relevant check is
///    `Unknown`, any relevant dependency is `Unresolved` (C-C), or any relevant
///    uncertainty issue remains.
/// 3. `CompleteWithinScope` only if all seven obligations are satisfied (or justified
///    `NotApplicable`) and no relevant failure/uncertainty remains.
///
/// `Relevance::Unknown` is always treated as `Relevant`. An issue or dependency marked
/// `NotRelevant` is ignored only when backed by a justification reference (C-D).
pub fn recompute_coverage_status(report: &CoverageReport) -> CoverageStatus {
    let mut has_relevant_failure = false;
    let mut has_relevant_uncertainty = false;

    for check in &report.checks {
        let effective_relevant = check.relevance != Relevance::NotRelevant;
        if !effective_relevant {
            continue;
        }
        match check.result {
            CheckResult::Failed => has_relevant_failure = true,
            CheckResult::Unknown => has_relevant_uncertainty = true,
            CheckResult::Satisfied => {
                if check.evidence_refs.is_empty() {
                    has_relevant_uncertainty = true;
                }
            }
            CheckResult::NotApplicable => {
                if check.reason.is_none() || check.evidence_refs.is_empty() {
                    has_relevant_uncertainty = true;
                }
            }
        }
    }

    for issue in &report.issues {
        let proven_irrelevant =
            issue.relevance == Relevance::NotRelevant && issue.justification_ref.is_some();
        if proven_irrelevant {
            continue;
        }
        if issue.is_failure {
            has_relevant_failure = true;
        } else {
            has_relevant_uncertainty = true;
        }
    }

    if has_relevant_failure {
        return CoverageStatus::Incomplete;
    }

    if report.partial || !report.entry_inventory_verified {
        return CoverageStatus::Indeterminate;
    }

    for dep in &report.dependencies {
        let proven_irrelevant =
            dep.relevance == Relevance::NotRelevant && dep.evidence_ref.is_some();
        if proven_irrelevant {
            continue;
        }
        match dep.treatment {
            DependencyTreatment::Unresolved => {
                has_relevant_uncertainty = true;
            }
            DependencyTreatment::ExcludedWithProof => {
                if dep.evidence_ref.is_none() {
                    has_relevant_uncertainty = true;
                }
            }
            DependencyTreatment::Analyzed | DependencyTreatment::Modeled => {}
        }
    }

    // All seven mandatory obligations must have at least one relevant check.
    for obligation in ObligationKind::ALL {
        let covered = report
            .checks
            .iter()
            .any(|c| c.obligation == obligation && c.relevance != Relevance::NotRelevant);
        if !covered {
            has_relevant_uncertainty = true;
        }
    }

    if has_relevant_uncertainty {
        CoverageStatus::Indeterminate
    } else {
        CoverageStatus::CompleteWithinScope
    }
}

/// Cache key determining whether a previously issued static coverage certificate remains valid (C-F).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateKey {
    /// Pinned commit SHA.
    pub repo_revision: GitCommitSha,
    /// Scope digest (variants, configs, expected files).
    pub scope_digest: Sha256Digest,
    /// Target identifier digest.
    pub target_digest: Sha256Digest,
    /// Configuration digest.
    pub configuration_digest: Sha256Digest,
    /// Pinned policy version.
    pub policy_version: PolicyVersion,
    /// Policy content digest.
    pub policy_digest: Sha256Digest,
    /// Analyzer rules/versions digest.
    pub analyzers_digest: Sha256Digest,
    /// Dependency summaries digest.
    pub summaries_digest: Sha256Digest,
}

/// Returns `true` only when every certificate validity input matches exactly (§4.4, C-F).
pub fn can_reuse_certificate(previous: &CertificateKey, current: &CertificateKey) -> bool {
    previous == current
}

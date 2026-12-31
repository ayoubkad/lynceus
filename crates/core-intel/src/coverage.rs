//! Seven-obligation `CoverageReport` builder and Zero-Token Static Gate
//! (`docs/Architecture.md` v3.1 §4.4, A1, A3).
//!
//! Always delegates final status computation to `core_policy::recompute_coverage_status`.

use std::collections::BTreeMap;

use core_policy::{
    ArtifactId, CertificateKey, CheckResult, CoverageCheck, CoverageIssue, CoverageReport,
    CoverageStatus, DependencyRecord, DependencyTreatment, JcsValue, NonEmptyString,
    ObligationKind, OpaqueSymbolId, PolicyVersion, Relevance, Sha256Digest, TargetResolution,
    recompute_coverage_status, sha256_digest, to_jcs_bytes,
};

use crate::error::IntelError;
use crate::graph::{
    DataflowSoundness, GraphClosureReport, PathWitness, evaluate_dataflow_soundness,
};
use crate::index::IndexSnapshot;
use crate::profiles::AnalyzerProfile;
use crate::snapshot::{RepoSession, SnapshotGapKind};

/// Zero-token static unreachability certificate permitting direct `Analyzing -> Deciding`
/// with zero LLM tokens and zero sandbox executions (§4.4, A3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticUnreachabilityCertificate {
    /// Validity cache key invalidated on any revision/scope/config/policy/analyzer change (C-F).
    pub certificate_key: CertificateKey,
    /// Opaque target symbol ID proven unreachable from all admissible entrypoints.
    pub target_symbol: OpaqueSymbolId,
    /// Canonical SHA-256 of the closed call graph used in the proof.
    pub graph_digest: Sha256Digest,
    /// Verified coverage status (always `CoverageStatus::CompleteWithinScope`).
    pub coverage_status: CoverageStatus,
    /// Concise deterministic justification.
    pub proof_reason: String,
}

/// Complete coverage output combining `core-policy`'s report, recomputed status, analyzer
/// metadata, and optional [`StaticUnreachabilityCertificate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelCoverageBundle {
    /// Normative report passed to `core-policy`.
    pub report: CoverageReport,
    /// Status computed exclusively by `core_policy::recompute_coverage_status`.
    pub status: CoverageStatus,
    /// Versioned P0 analyzer profiles used during indexing.
    pub analyzers: Vec<AnalyzerProfile>,
    /// Graph digest linking this coverage report to its call graph snapshot.
    pub graph_digest: Sha256Digest,
    /// Emitted only when target is resolved, coverage is complete, entry inventory is
    /// verified, and exhaustive traversal proves zero paths to target.
    pub unreachability_certificate: Option<StaticUnreachabilityCertificate>,
}

/// Inputs required to assemble a complete 7-obligation [`IntelCoverageBundle`].
pub struct CoverageBuildInput<'a> {
    /// Report identifier.
    pub report_id: &'a str,
    /// Active immutable snapshot session.
    pub session: &'a RepoSession,
    /// Synchronized incremental index snapshot.
    pub index: &'a IndexSnapshot,
    /// Closed call graph report for the target.
    pub closure: &'a GraphClosureReport,
    /// All paths enumerated from entrypoints to target.
    pub paths: &'a [PathWitness],
    /// Outcome of deterministic target resolution (§4.2).
    pub target_resolution: TargetResolution,
    /// Opaque target symbol ID when `target_resolution == Resolved`.
    pub target_symbol: Option<&'a OpaqueSymbolId>,
    /// Whether dominance/mitigation soundness (Obligation 7) is being claimed.
    pub dominance_claim_scopes: Option<&'a [String]>,
    /// Pinned policy version and digest for certificate key construction.
    pub policy_version: PolicyVersion,
    /// Policy content digest.
    pub policy_digest: Sha256Digest,
    /// Versioned dependency summaries digest.
    pub summaries_digest: Sha256Digest,
    /// Justified N/A reason when a library intentionally has zero entrypoints.
    pub no_entrypoints_justification: Option<&'a str>,
    /// Whether analysis terminated early.
    pub partial: bool,
}

/// Builds a 7-obligation [`CoverageReport`], delegates status calculation to
/// `core_policy::recompute_coverage_status`, and issues a [`StaticUnreachabilityCertificate`]
/// strictly when every §4.4 Zero-Token Static Gate precondition holds.
pub fn build_coverage_report(
    input: CoverageBuildInput<'_>,
) -> Result<IntelCoverageBundle, IntelError> {
    let ev_manifest = ArtifactId::parse(format!(
        "ev-manifest-{}",
        &input.session.base_tree_digest().as_str()[..12]
    ))?;
    let ev_index = ArtifactId::parse(format!(
        "ev-index-{}",
        &input.index.index_digest.as_str()[..12]
    ))?;
    let ev_graph = ArtifactId::parse(format!(
        "ev-graph-{}",
        &input.closure.graph_digest.as_str()[..12]
    ))?;

    let mut checks = Vec::new();
    let mut issues = Vec::new();
    let mut dependencies = Vec::new();

    // Obligation 1: Files & configurations reconciled against manifest.
    let syntax_error_files: Vec<&str> = input
        .index
        .modules
        .values()
        .filter(|m| m.has_syntax_errors)
        .map(|m| m.logical_path.as_str())
        .collect();
    for gap in input.session.gaps() {
        let is_failure = !matches!(gap.kind, SnapshotGapKind::InternalSymlink);
        issues.push(CoverageIssue {
            id: NonEmptyString::parse(format!("snap-gap:{}", gap.path))?,
            site_or_module: NonEmptyString::parse(gap.path.clone())?,
            is_failure,
            relevance: Relevance::Unknown, // Treated as Relevant per §4.4.
            justification_ref: None,
        });
    }
    for mgap in &input.index.inventory.manifest_gaps {
        issues.push(CoverageIssue {
            id: NonEmptyString::parse(mgap.clone())?,
            site_or_module: NonEmptyString::parse(mgap.clone())?,
            is_failure: true,
            relevance: Relevance::Relevant,
            justification_ref: None,
        });
    }
    for js_path in &input.index.inventory.unindexed_js_files {
        issues.push(CoverageIssue {
            id: NonEmptyString::parse(format!("unindexed-js:{js_path}"))?,
            site_or_module: NonEmptyString::parse(js_path.clone())?,
            is_failure: true,
            relevance: Relevance::Relevant,
            justification_ref: None,
        });
    }
    let has_manifest_or_js_gap = !input.index.inventory.manifest_gaps.is_empty()
        || !input.index.inventory.unindexed_js_files.is_empty();
    if !syntax_error_files.is_empty() || has_manifest_or_js_gap {
        for path in &syntax_error_files {
            issues.push(CoverageIssue {
                id: NonEmptyString::parse(format!("syntax-error:{path}"))?,
                site_or_module: NonEmptyString::parse(*path)?,
                is_failure: true,
                relevance: Relevance::Relevant,
                justification_ref: None,
            });
        }
        checks.push(CoverageCheck {
            obligation: ObligationKind::FilesAndConfigurations,
            subject_id: NonEmptyString::parse("manifest")?,
            result: CheckResult::Failed,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_manifest.clone(), ev_index.clone()],
            reason: Some(NonEmptyString::parse(
                "syntax errors, unparseable manifests, or unindexed JS files encountered",
            )?),
        });
    } else if !input.session.gaps().is_empty() {
        checks.push(CoverageCheck {
            obligation: ObligationKind::FilesAndConfigurations,
            subject_id: NonEmptyString::parse("manifest")?,
            result: CheckResult::Unknown,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_manifest.clone(), ev_index.clone()],
            reason: Some(NonEmptyString::parse(
                "snapshot contains submodules, LFS pointers, symlinks, or missing generated files",
            )?),
        });
    } else {
        checks.push(CoverageCheck {
            obligation: ObligationKind::FilesAndConfigurations,
            subject_id: NonEmptyString::parse("manifest")?,
            result: CheckResult::Satisfied,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_manifest.clone(), ev_index.clone()],
            reason: None,
        });
    }

    // Obligation 2: Entry points verified against manifest and configs.
    let total_entrypoints: usize = input
        .index
        .modules
        .values()
        .map(|m| m.entrypoints.len())
        .sum::<usize>()
        + input.index.inventory.declared_cli_bins.len();
    let has_entry_surface_gap = !syntax_error_files.is_empty()
        || !input.session.gaps().is_empty()
        || !input.index.inventory.manifest_gaps.is_empty()
        || !input.index.inventory.unindexed_js_files.is_empty()
        || !input.index.inventory.unresolved_tsconfig_aliases.is_empty();
    let entry_inventory_verified = (total_entrypoints > 0
        || input.no_entrypoints_justification.is_some())
        && !has_entry_surface_gap;
    let entry_check = if total_entrypoints > 0 {
        CoverageCheck {
            obligation: ObligationKind::EntryPoints,
            subject_id: NonEmptyString::parse("entrypoints")?,
            result: CheckResult::Satisfied,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: None,
        }
    } else if let Some(just) = input.no_entrypoints_justification {
        CoverageCheck {
            obligation: ObligationKind::EntryPoints,
            subject_id: NonEmptyString::parse("entrypoints")?,
            result: CheckResult::NotApplicable,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: Some(NonEmptyString::parse(just)?),
        }
    } else {
        CoverageCheck {
            obligation: ObligationKind::EntryPoints,
            subject_id: NonEmptyString::parse("entrypoints")?,
            result: CheckResult::Unknown,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: Some(NonEmptyString::parse(
                "no entrypoints detected and no independent applicability justification supplied",
            )?),
        }
    };
    checks.push(entry_check);

    // Obligation 3: Dependencies inventoried (internal, declared, native extensions).
    let mut dep_gap = false;
    for native in &input.index.inventory.native_extensions {
        dep_gap = true;
        dependencies.push(DependencyRecord {
            id: NonEmptyString::parse(format!("native:{native}"))?,
            relevance: Relevance::Unknown,
            treatment: DependencyTreatment::Unresolved,
            evidence_ref: None,
        });
    }
    for mod_id in input.index.modules.keys() {
        dependencies.push(DependencyRecord {
            id: NonEmptyString::parse(format!("internal:{mod_id}"))?,
            relevance: Relevance::Relevant,
            treatment: DependencyTreatment::Analyzed,
            evidence_ref: Some(ev_index.clone()),
        });
    }
    for ext_dep in &input.index.inventory.declared_dependencies {
        dep_gap = true;
        dependencies.push(DependencyRecord {
            id: NonEmptyString::parse(format!("external:{ext_dep}"))?,
            relevance: Relevance::Unknown,
            treatment: DependencyTreatment::Unresolved,
            evidence_ref: None,
        });
    }
    checks.push(CoverageCheck {
        obligation: ObligationKind::Dependencies,
        subject_id: NonEmptyString::parse("dependencies")?,
        result: if dep_gap {
            CheckResult::Unknown
        } else {
            CheckResult::Satisfied
        },
        relevance: Relevance::Relevant,
        evidence_refs: vec![ev_manifest.clone(), ev_index.clone()],
        reason: if dep_gap {
            Some(NonEmptyString::parse(
                "unmodeled external or native dependencies remain unresolved",
            )?)
        } else {
            None
        },
    });

    // Obligation 4: Symbol/import resolution.
    let mut unresolved_imports = Vec::new();
    for entry in input.index.modules.values() {
        for imp in &entry.unresolved_imports {
            unresolved_imports.push((entry.logical_path.as_str(), imp.as_str()));
        }
    }
    let has_ts_aliases = !input.index.inventory.unresolved_tsconfig_aliases.is_empty();
    if !unresolved_imports.is_empty() || has_ts_aliases {
        for (path, imp) in &unresolved_imports {
            issues.push(CoverageIssue {
                id: NonEmptyString::parse(format!("unresolved-import:{path}:{imp}"))?,
                site_or_module: NonEmptyString::parse(*path)?,
                is_failure: false,
                relevance: Relevance::Unknown,
                justification_ref: None,
            });
        }
        checks.push(CoverageCheck {
            obligation: ObligationKind::Resolution,
            subject_id: NonEmptyString::parse("resolution")?,
            result: CheckResult::Unknown,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: Some(NonEmptyString::parse(
                "unresolved external imports or tsconfig path aliases present",
            )?),
        });
    } else {
        checks.push(CoverageCheck {
            obligation: ObligationKind::Resolution,
            subject_id: NonEmptyString::parse("resolution")?,
            result: CheckResult::Satisfied,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: None,
        });
    }

    // Obligation 5: Indirect calls & dynamic constructs (§4.4, C-B).
    if !input.closure.unresolved_sites.is_empty() {
        for gap in &input.closure.unresolved_sites {
            issues.push(CoverageIssue {
                id: NonEmptyString::parse(gap.site_id.clone())?,
                site_or_module: NonEmptyString::parse(gap.site_id.clone())?,
                is_failure: true, // Marks Incomplete -> UnknownCoverageGap prohibiting dismissal.
                relevance: Relevance::Relevant,
                justification_ref: None,
            });
        }
        checks.push(CoverageCheck {
            obligation: ObligationKind::IndirectCalls,
            subject_id: NonEmptyString::parse("indirect-calls")?,
            result: CheckResult::Failed,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_graph.clone()],
            reason: Some(NonEmptyString::parse(
                "unresolved dynamic or indirect call sites present",
            )?),
        });
    } else {
        checks.push(CoverageCheck {
            obligation: ObligationKind::IndirectCalls,
            subject_id: NonEmptyString::parse("indirect-calls")?,
            result: CheckResult::Satisfied,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_graph.clone()],
            reason: None,
        });
    }

    // Obligation 6: Forward/backward graph closure reconciliation.
    if !input.closure.reconciled {
        issues.push(CoverageIssue {
            id: NonEmptyString::parse("graph-closure-mismatch")?,
            site_or_module: NonEmptyString::parse("call-graph")?,
            is_failure: true,
            relevance: Relevance::Relevant,
            justification_ref: None,
        });
        checks.push(CoverageCheck {
            obligation: ObligationKind::GraphClosure,
            subject_id: NonEmptyString::parse("call-graph")?,
            result: CheckResult::Failed,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_graph.clone()],
            reason: Some(NonEmptyString::parse(
                "forward and backward closures disagreed",
            )?),
        });
    } else {
        checks.push(CoverageCheck {
            obligation: ObligationKind::GraphClosure,
            subject_id: NonEmptyString::parse("call-graph")?,
            result: CheckResult::Satisfied,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_graph.clone()],
            reason: None,
        });
    }

    // Obligation 7: Dataflow & aliasing soundness (required for dominance/mitigation claims).
    if let Some(scopes) = input.dominance_claim_scopes {
        match evaluate_dataflow_soundness(input.index, scopes, true) {
            DataflowSoundness::Sound => {
                checks.push(CoverageCheck {
                    obligation: ObligationKind::DataflowAndAliases,
                    subject_id: NonEmptyString::parse("dataflow")?,
                    result: CheckResult::Satisfied,
                    relevance: Relevance::Relevant,
                    evidence_refs: vec![ev_index.clone()],
                    reason: None,
                });
            }
            DataflowSoundness::Unsound { reason } => {
                issues.push(CoverageIssue {
                    id: NonEmptyString::parse("dataflow-unsound")?,
                    site_or_module: NonEmptyString::parse("dataflow")?,
                    is_failure: true,
                    relevance: Relevance::Relevant,
                    justification_ref: None,
                });
                checks.push(CoverageCheck {
                    obligation: ObligationKind::DataflowAndAliases,
                    subject_id: NonEmptyString::parse("dataflow")?,
                    result: CheckResult::Failed,
                    relevance: Relevance::Relevant,
                    evidence_refs: vec![ev_index.clone()],
                    reason: Some(NonEmptyString::parse(reason)?),
                });
            }
            DataflowSoundness::Unknown { reason } => {
                checks.push(CoverageCheck {
                    obligation: ObligationKind::DataflowAndAliases,
                    subject_id: NonEmptyString::parse("dataflow")?,
                    result: CheckResult::Unknown,
                    relevance: Relevance::Relevant,
                    evidence_refs: vec![ev_index.clone()],
                    reason: Some(NonEmptyString::parse(reason)?),
                });
            }
        }
    } else {
        // No dominance claim made: justified NotApplicable unless unresolved dynamic gaps exist.
        checks.push(CoverageCheck {
            obligation: ObligationKind::DataflowAndAliases,
            subject_id: NonEmptyString::parse("dataflow")?,
            result: CheckResult::NotApplicable,
            relevance: Relevance::Relevant,
            evidence_refs: vec![ev_index.clone()],
            reason: Some(NonEmptyString::parse(
                "no dominance or mitigation claim evaluated on this candidate",
            )?),
        });
    }

    let report = CoverageReport {
        report_id: NonEmptyString::parse(input.report_id)?,
        entry_inventory_verified,
        checks,
        dependencies,
        issues,
        partial: input.partial,
    };

    // Always delegate final coverage status calculation to `core-policy`.
    let status = recompute_coverage_status(&report);

    let analyzers_digest = compute_analyzers_digest(&input.index.analyzer_profiles);
    let configuration_digest = Sha256Digest::parse(input.index.inventory.config_digest.clone())?;
    let target_digest = sha256_digest(
        input
            .target_symbol
            .map(OpaqueSymbolId::as_str)
            .unwrap_or("unresolved")
            .as_bytes(),
    );

    let unreachability_certificate = if input.target_resolution == TargetResolution::Resolved
        && status == CoverageStatus::CompleteWithinScope
        && entry_inventory_verified
        && input.closure.reconciled
        && input.closure.unresolved_sites.is_empty()
        && input.paths.is_empty()
        && let Some(target_sym) = input.target_symbol
    {
        Some(StaticUnreachabilityCertificate {
            certificate_key: CertificateKey {
                repo_revision: input.session.repo_revision().clone(),
                scope_digest: input.session.base_tree_digest().clone(),
                target_digest,
                configuration_digest,
                policy_version: input.policy_version,
                policy_digest: input.policy_digest,
                analyzers_digest,
                summaries_digest: input.summaries_digest,
            },
            target_symbol: target_sym.clone(),
            graph_digest: input.closure.graph_digest.clone(),
            coverage_status: status,
            proof_reason: "exhaustive reconciled traversal connects zero admissible entrypoints to resolved target within complete scope".into(),
        })
    } else {
        None
    };

    Ok(IntelCoverageBundle {
        report,
        status,
        analyzers: input.index.analyzer_profiles.clone(),
        graph_digest: input.closure.graph_digest.clone(),
        unreachability_certificate,
    })
}

fn compute_analyzers_digest(profiles: &[AnalyzerProfile]) -> Sha256Digest {
    let mut arr = Vec::with_capacity(profiles.len());
    for p in profiles {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JcsValue::String(p.id.clone()));
        m.insert(
            "rules_digest".into(),
            JcsValue::String(p.rules_digest.as_str().into()),
        );
        m.insert("version".into(), JcsValue::String(p.version.clone()));
        arr.push(JcsValue::Object(m));
    }
    sha256_digest(&to_jcs_bytes(&JcsValue::Array(arr)))
}

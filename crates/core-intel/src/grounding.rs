//! Deterministic AST grounding validator for Investigator/Skeptic citations
//! (`docs/Architecture.md` v3.1 §5.1, S4, M-H, X-02).
//!
//! Rejects invented symbols, revision/line mismatches, real symbols outside the candidate
//! path, and mitigation claims disconnected from the tracked tainted value.

use core_policy::{GitCommitSha, OpaqueSymbolId};

use crate::graph::PathWitness;
use crate::index::IndexSnapshot;
use crate::snapshot::RepoSession;

/// Structured citation proposed by an Investigator or Skeptic role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CitationClaim {
    /// Pinned commit SHA claimed by the citation.
    pub revision: GitCommitSha,
    /// Opaque symbol identifier claimed by the citation.
    pub symbol_id: OpaqueSymbolId,
    /// Claimed 1-indexed start line.
    pub start_line: usize,
    /// Claimed 1-indexed end line (inclusive).
    pub end_line: usize,
    /// Optional claimed directed call edge `(caller_id, callee_id)`.
    pub edge: Option<(OpaqueSymbolId, OpaqueSymbolId)>,
    /// Whether this citation proposes a mitigation/guard claim (§5.1).
    pub is_mitigation_claim: bool,
    /// Optional tracked tainted variable name referenced by the mitigation claim.
    pub tracked_var: Option<String>,
}

/// Result returned by [`AstGroundingValidator::verify_citation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundingResult {
    /// Citation matches the exact revision, AST span, candidate path, and optional taint link.
    Verified {
        /// Verified opaque symbol handle.
        symbol_id: OpaqueSymbolId,
        /// Always `true` on `Verified`.
        on_candidate_path: bool,
        /// Whether a mitigation claim was verified to touch the tracked tainted value.
        connected_to_tainted_value: bool,
    },
    /// Citation failed grounding (M-H, X-02). NEVER opens a mitigation obligation or dismissal.
    UnverifiedClaim {
        /// Deterministic failure reason.
        reason: String,
    },
}

/// Deterministic AST citation grounding verifier.
pub struct AstGroundingValidator;

impl AstGroundingValidator {
    /// Verifies `claim` against `session`, `index`, and `candidate_path`.
    pub fn verify_citation(
        session: &RepoSession,
        index: &IndexSnapshot,
        candidate_path: &PathWitness,
        claim: &CitationClaim,
        tracked_tainted_vars: &[&str],
    ) -> GroundingResult {
        if claim.revision != *session.repo_revision() {
            return GroundingResult::UnverifiedClaim {
                reason: format!(
                    "revision mismatch: claimed '{}', active '{}'",
                    claim.revision.as_str(),
                    session.repo_revision().as_str()
                ),
            };
        }
        let Some(loc) = session.lookup_symbol(&claim.symbol_id) else {
            return GroundingResult::UnverifiedClaim {
                reason: format!("unknown or invented symbol '{}'", claim.symbol_id.as_str()),
            };
        };

        if claim.start_line == 0
            || claim.end_line < claim.start_line
            || claim.start_line < loc.start_line
            || claim.end_line > loc.end_line
        {
            return GroundingResult::UnverifiedClaim {
                reason: format!(
                    "claimed line range {}..={} falls outside symbol '{}' span {}..={}",
                    claim.start_line,
                    claim.end_line,
                    claim.symbol_id.as_str(),
                    loc.start_line,
                    loc.end_line
                ),
            };
        }

        // Real symbol off the candidate path MUST yield UnverifiedClaim (M-H).
        if !candidate_path.symbol_chain.contains(&claim.symbol_id) {
            return GroundingResult::UnverifiedClaim {
                reason: format!(
                    "symbol '{}' exists in revision but is NOT on the candidate path (M-H)",
                    claim.symbol_id.as_str()
                ),
            };
        }

        // Optional edge verification against candidate path.
        if let Some((from_id, to_id)) = &claim.edge {
            let edge_present = candidate_path
                .symbol_chain
                .windows(2)
                .any(|pair| pair[0] == *from_id && pair[1] == *to_id);
            if !edge_present {
                return GroundingResult::UnverifiedClaim {
                    reason: format!(
                        "claimed edge ({}, {}) does not exist on candidate path",
                        from_id.as_str(),
                        to_id.as_str()
                    ),
                };
            }
        }

        // For mitigation claims, verify the guard connects to a tracked tainted variable (§5.1).
        let mut connected_to_tainted = false;
        if claim.is_mitigation_claim {
            if tracked_tainted_vars.is_empty() {
                return GroundingResult::UnverifiedClaim {
                    reason: format!(
                        "mitigation claim at '{}' cannot be verified without tracked tainted variables",
                        claim.symbol_id.as_str()
                    ),
                };
            }
            let target_var = claim.tracked_var.as_deref();
            for entry in index.modules.values() {
                if entry.logical_path != loc.logical_path {
                    continue;
                }
                for cf in &entry.control_flow {
                    if cf.scope_symbol != loc.qualified_name {
                        continue;
                    }
                    for guard in &cf.guards {
                        let var_ok = match (guard.guarded_var.as_deref(), target_var) {
                            (Some(gv), Some(tv)) => gv == tv && tracked_tainted_vars.contains(&tv),
                            (Some(gv), None) => tracked_tainted_vars.contains(&gv),
                            (None, _) => false,
                        };
                        if var_ok {
                            connected_to_tainted = true;
                            break;
                        }
                    }
                }
            }
            if !connected_to_tainted {
                return GroundingResult::UnverifiedClaim {
                    reason: format!(
                        "mitigation claim at '{}' is not connected to any tracked tainted value",
                        claim.symbol_id.as_str()
                    ),
                };
            }
        }

        GroundingResult::Verified {
            symbol_id: claim.symbol_id.clone(),
            on_candidate_path: true,
            connected_to_tainted_value: connected_to_tainted,
        }
    }
}

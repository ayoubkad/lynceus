//! Deterministic 3-tier CVE target resolution (`docs/Architecture.md` v3.1 §4.2, A2, W-E).
//!
//! Zero LLM calls and zero network I/O. Remote fix diffs must be supplied by the caller
//! after explicit policy authorization; when a required remote fix reference is unavailable
//! or forbidden, Tier 3 emits `TargetResolution::Ambiguous` (W-E).

use std::collections::BTreeMap;

use core_policy::{
    CandidateId, GitCommitSha, OpaqueSymbolId, Sha256Digest, SourceType, TargetResolution,
    sha256_digest,
};

use crate::error::IntelError;
use crate::index::IndexSnapshot;
use crate::profiles::{Language, parse_file_syntax};
use crate::snapshot::RepoSession;

/// Which deterministic tier established a target symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionTier {
    /// Tier 1: structured SARIF location or OSV/GHSA `affected_functions`/`imports`.
    Tier1Metadata = 1,
    /// Tier 2: caller-supplied, policy-authorized fix commit syntax diff parsed by Tree-sitter.
    Tier2FixDiff = 2,
}

/// Optional caller-supplied fix commit source diff for Tier 2 syntactic matching (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixDiffInput {
    /// Language of the modified source file.
    pub language: Language,
    /// Repository-relative logical path corresponding to the modified file.
    pub logical_path: String,
    /// File bytes before the fix commit.
    pub before_source: Vec<u8>,
    /// File bytes after the fix commit.
    pub after_source: Vec<u8>,
    /// Expected dependency version matching this fix reference, if known.
    pub expected_version: Option<String>,
}

/// Normalized advisory/alert input consumed by [`resolve_cve_targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryTargetInput {
    /// Advisory or alert identifier (e.g. `CVE-2026-0001`, `GHSA-...`, SARIF rule ID).
    pub advisory_id: String,
    /// Origin ingestion pathway.
    pub source_type: SourceType,
    /// Optional affected package name.
    pub package_name: Option<String>,
    /// Installed version verified against the lockfile, if available.
    pub installed_version: Option<String>,
    /// Affected version string expected by the advisory, if specified.
    pub affected_version: Option<String>,
    /// Optional SARIF location `(logical_path, 1-indexed line)`.
    pub sarif_location: Option<(String, usize)>,
    /// Optional structured affected function names from OSV/GHSA metadata.
    pub affected_functions: Vec<String>,
    /// Optional structured affected import paths/symbols from OSV/GHSA metadata.
    pub affected_imports: Vec<String>,
    /// Optional caller-supplied fix diff (Tier 2).
    pub fix_diff: Option<FixDiffInput>,
    /// Whether resolving this advisory requires a remote fix commit reference.
    pub remote_fix_ref_required: bool,
    /// Whether policy permits fetching that remote fix commit reference.
    pub remote_fix_ref_allowed: bool,
}

/// Uniquely resolved target symbol established inside the pinned index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    /// Qualified symbol name inside the index.
    pub qualified_symbol: String,
    /// Opaque Rust-issued symbol handle bound to the pinned commit.
    pub opaque_symbol_id: OpaqueSymbolId,
    /// Repository-relative logical path.
    pub logical_path: String,
    /// Symbol start line (1-indexed).
    pub start_line: usize,
    /// Symbol end line (1-indexed).
    pub end_line: usize,
    /// Tier that established the target.
    pub tier: ResolutionTier,
    /// Concise deterministic evidence note.
    pub evidence: String,
}

/// Normalized candidate feeding both `verify` and `scan-ai` into the same admission pipeline (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingCandidate {
    /// Deterministic unique candidate ID bound to revision, source, and target.
    pub candidate_id: CandidateId,
    /// Pathway that produced this candidate.
    pub source_type: SourceType,
    /// Advisory ID or AI flow rule ID.
    pub source_id: String,
    /// Pinned immutable commit SHA.
    pub repo_revision: GitCommitSha,
    /// Canonical SHA-256 `base_tree_digest`.
    pub base_tree_digest: Sha256Digest,
    /// Target resolution state (`Resolved`, `Missing`, or `Ambiguous`).
    pub target_resolution: TargetResolution,
    /// Present strictly when `target_resolution == TargetResolution::Resolved`.
    pub target: Option<ResolvedTarget>,
    /// Human-readable rationale for resolution or uncertainty.
    pub reason: String,
}

/// Executes deterministic 3-tier target resolution against `session` and `index`.
///
/// When multiple targets are independently and unambiguously established, emits one
/// [`FindingCandidate`] per target (§4.2).
pub fn resolve_cve_targets(
    session: &mut RepoSession,
    index: &IndexSnapshot,
    input: &AdvisoryTargetInput,
) -> Result<Vec<FindingCandidate>, IntelError> {
    // Check version mismatch early only if both are provided and explicitly conflict.
    let version_mismatch = match (&input.installed_version, &input.affected_version) {
        (Some(inst), Some(aff)) => inst != aff,
        _ => false,
    };

    // --- Tier 1: Structured Metadata ---
    // Note (§4.2): a blocked remote reference does NOT invalidate a target already established in Tier 1.
    let tier1 = resolve_tier1(session, index, input, version_mismatch)?;
    if !tier1.is_empty() {
        let mut candidates = Vec::with_capacity(tier1.len());
        for target in tier1 {
            candidates.push(make_candidate(
                session,
                input.source_type,
                &input.advisory_id,
                TargetResolution::Resolved,
                Some(target),
                "target resolved deterministically via Tier 1 metadata".into(),
            )?);
        }
        return Ok(candidates);
    }

    if version_mismatch {
        return Ok(vec![make_candidate(
            session,
            input.source_type,
            &input.advisory_id,
            TargetResolution::Ambiguous,
            None,
            format!(
                "installed version '{}' disagrees with advisory affected version '{}'",
                input.installed_version.as_deref().unwrap_or(""),
                input.affected_version.as_deref().unwrap_or("")
            ),
        )?]);
    }

    // --- Tier 2: Optional Caller-Supplied Fix Commit Syntax Diff ---
    if let Some(diff) = &input.fix_diff {
        match resolve_tier2(session, index, diff, input.installed_version.as_deref())? {
            Tier2Outcome::Unique(target) => {
                return Ok(vec![make_candidate(
                    session,
                    input.source_type,
                    &input.advisory_id,
                    TargetResolution::Resolved,
                    Some(target),
                    "target resolved deterministically via Tier 2 fix diff syntax match".into(),
                )?]);
            }
            Tier2Outcome::Ambiguous(reason) => {
                return Ok(vec![make_candidate(
                    session,
                    input.source_type,
                    &input.advisory_id,
                    TargetResolution::Ambiguous,
                    None,
                    reason,
                )?]);
            }
            Tier2Outcome::NoneFound => {}
        }
    }

    // --- Tier 3: Fail-Closed Uncertainty (incl. W-E) ---
    if input.remote_fix_ref_required && !input.remote_fix_ref_allowed {
        return Ok(vec![make_candidate(
            session,
            input.source_type,
            &input.advisory_id,
            TargetResolution::Ambiguous,
            None,
            "required remote fix commit reference is unavailable or forbidden by policy (W-E)"
                .into(),
        )?]);
    }
    if input.remote_fix_ref_required && input.fix_diff.is_none() {
        return Ok(vec![make_candidate(
            session,
            input.source_type,
            &input.advisory_id,
            TargetResolution::Ambiguous,
            None,
            "required fix commit diff was not supplied".into(),
        )?]);
    }

    // Ambiguous if metadata named symbols that failed to resolve uniquely.
    if !input.affected_functions.is_empty()
        || !input.affected_imports.is_empty()
        || input.sarif_location.is_some()
    {
        return Ok(vec![make_candidate(
            session,
            input.source_type,
            &input.advisory_id,
            TargetResolution::Ambiguous,
            None,
            "structured metadata did not match a unique indexed symbol".into(),
        )?]);
    }

    Ok(vec![make_candidate(
        session,
        input.source_type,
        &input.advisory_id,
        TargetResolution::Missing,
        None,
        "no identifiable target symbol present in advisory metadata".into(),
    )?])
}

fn resolve_tier1(
    session: &mut RepoSession,
    index: &IndexSnapshot,
    input: &AdvisoryTargetInput,
    version_mismatch: bool,
) -> Result<Vec<ResolvedTarget>, IntelError> {
    if version_mismatch {
        return Ok(Vec::new());
    }
    let mut resolved: BTreeMap<String, ResolvedTarget> = BTreeMap::new();

    // 1a. Exact SARIF location `(logical_path, line)`.
    if let Some((path, line)) = &input.sarif_location {
        for entry in index.modules.values() {
            if entry.logical_path != *path {
                continue;
            }
            // Pick innermost enclosing symbol span at `line`.
            let mut best = None;
            for sym in &entry.symbols {
                if *line >= sym.start_line && *line <= sym.end_line {
                    let span = sym.end_line.saturating_sub(sym.start_line);
                    match best {
                        None => best = Some((span, sym)),
                        Some((best_span, _)) if span < best_span => best = Some((span, sym)),
                        _ => {}
                    }
                }
            }
            if let Some((_, sym)) = best {
                let handle = session.resolve_logical_path(&entry.logical_path)?;
                let sym_id = session.register_symbol(
                    &handle,
                    &sym.qualified_name,
                    sym.start_line,
                    sym.end_line,
                )?;
                resolved.insert(
                    sym.qualified_name.clone(),
                    ResolvedTarget {
                        qualified_symbol: sym.qualified_name.clone(),
                        opaque_symbol_id: sym_id,
                        logical_path: entry.logical_path.clone(),
                        start_line: sym.start_line,
                        end_line: sym.end_line,
                        tier: ResolutionTier::Tier1Metadata,
                        evidence: format!("sarif location {path}:{line}"),
                    },
                );
            }
        }
    }

    // 1b. Structured `affected_functions` matched against unique indexed symbols.
    for fn_name in &input.affected_functions {
        let mut matches = Vec::new();
        for entry in index.modules.values() {
            for sym in &entry.symbols {
                let import_ok = input.affected_imports.is_empty()
                    || input
                        .affected_imports
                        .iter()
                        .any(|imp| sym.qualified_name.starts_with(imp) || entry.module_id == *imp);
                if import_ok && (sym.qualified_name == *fn_name || sym.name == *fn_name) {
                    matches.push((entry.logical_path.clone(), sym));
                }
            }
        }
        if matches.len() == 1 {
            let (path, sym) = matches.remove(0);
            let handle = session.resolve_logical_path(&path)?;
            let sym_id = session.register_symbol(
                &handle,
                &sym.qualified_name,
                sym.start_line,
                sym.end_line,
            )?;
            resolved.insert(
                sym.qualified_name.clone(),
                ResolvedTarget {
                    qualified_symbol: sym.qualified_name.clone(),
                    opaque_symbol_id: sym_id,
                    logical_path: path,
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    tier: ResolutionTier::Tier1Metadata,
                    evidence: format!("advisory affected_function '{fn_name}'"),
                },
            );
        } else if matches.len() > 1 {
            // Ambiguous symbol name across multiple modules — refuse to guess.
            return Ok(Vec::new());
        }
    }

    Ok(resolved.into_values().collect())
}

enum Tier2Outcome {
    Unique(ResolvedTarget),
    Ambiguous(String),
    NoneFound,
}

fn resolve_tier2(
    session: &mut RepoSession,
    index: &IndexSnapshot,
    diff: &FixDiffInput,
    installed_version: Option<&str>,
) -> Result<Tier2Outcome, IntelError> {
    if let (Some(exp), Some(inst)) = (diff.expected_version.as_deref(), installed_version)
        && exp != inst
    {
        return Ok(Tier2Outcome::Ambiguous(format!(
            "fix diff version '{exp}' does not match installed version '{inst}'"
        )));
    }
    let before = parse_file_syntax(&diff.logical_path, diff.language, &diff.before_source)?;
    let after = parse_file_syntax(&diff.logical_path, diff.language, &diff.after_source)?;

    let before_map: BTreeMap<&str, &Sha256Digest> = before
        .symbols
        .iter()
        .map(|s| (s.qualified_name.as_str(), &s.body_digest))
        .collect();
    let after_map: BTreeMap<&str, &Sha256Digest> = after
        .symbols
        .iter()
        .map(|s| (s.qualified_name.as_str(), &s.body_digest))
        .collect();

    let mut changed_names = Vec::new();
    for (qname, b_digest) in &before_map {
        match after_map.get(qname) {
            Some(a_digest) if *a_digest != *b_digest => changed_names.push((*qname).to_owned()),
            None => changed_names.push((*qname).to_owned()),
            _ => {}
        }
    }

    if changed_names.is_empty() {
        return Ok(Tier2Outcome::NoneFound);
    }

    let mut matched = Vec::new();
    for qname in &changed_names {
        for entry in index.modules.values() {
            for sym in &entry.symbols {
                if sym.qualified_name == *qname {
                    matched.push((entry.logical_path.clone(), sym));
                }
            }
        }
    }

    if matched.len() == 1 {
        let (path, sym) = matched.remove(0);
        let handle = session.resolve_logical_path(&path)?;
        let sym_id =
            session.register_symbol(&handle, &sym.qualified_name, sym.start_line, sym.end_line)?;
        Ok(Tier2Outcome::Unique(ResolvedTarget {
            qualified_symbol: sym.qualified_name.clone(),
            opaque_symbol_id: sym_id,
            logical_path: path,
            start_line: sym.start_line,
            end_line: sym.end_line,
            tier: ResolutionTier::Tier2FixDiff,
            evidence: format!("fix diff modified '{}'", sym.qualified_name),
        }))
    } else if matched.len() > 1 {
        Ok(Tier2Outcome::Ambiguous(format!(
            "fix diff modified {} matching candidates",
            matched.len()
        )))
    } else {
        Ok(Tier2Outcome::Ambiguous(
            "modified functions in fix diff did not match installed index symbols".into(),
        ))
    }
}

pub(crate) fn make_candidate(
    session: &RepoSession,
    source_type: SourceType,
    source_id: &str,
    target_resolution: TargetResolution,
    target: Option<ResolvedTarget>,
    reason: String,
) -> Result<FindingCandidate, IntelError> {
    let target_key = target
        .as_ref()
        .map(|t| t.opaque_symbol_id.as_str())
        .unwrap_or("none");
    let raw = format!(
        "{}:{}:{}:{target_key}",
        session.repo_revision().as_str(),
        session.base_tree_digest().as_str(),
        source_id
    );
    let digest = sha256_digest(raw.as_bytes());
    let candidate_id = CandidateId::parse(format!("cand-{}", &digest.as_str()[..20]))?;
    Ok(FindingCandidate {
        candidate_id,
        source_type,
        source_id: source_id.to_owned(),
        repo_revision: session.repo_revision().clone(),
        base_tree_digest: session.base_tree_digest().clone(),
        target_resolution,
        target,
        reason,
    })
}

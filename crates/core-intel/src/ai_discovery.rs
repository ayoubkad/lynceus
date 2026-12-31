//! Static AI-native application flow discovery (`docs/Architecture.md` v3.1 §4.2, A2).
//!
//! Identifies candidate flows spanning `UNTRUSTED_SOURCE`, optional `RETRIEVER`, `LLM_CALL`,
//! and `TOOL_SINK` in arbitrary application ordering without executing target code.
//! Emits normalized [`FindingCandidate`] entries feeding the exact same admission and
//! `CoverageReport` pipeline as `verify`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use core_policy::{SourceType, TargetResolution};

use crate::cve_resolution::{FindingCandidate, ResolutionTier, ResolvedTarget, make_candidate};
use crate::error::IntelError;
use crate::graph::CallGraph;
use crate::index::IndexSnapshot;
use crate::profiles::{AiPrimitiveKind, AiPrimitiveSite};
use crate::snapshot::RepoSession;

/// Discovered AI-native dataflow candidate record (`scan-ai`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiFlowRecord {
    /// Normalized candidate feeding admission & `CoverageReport`.
    pub candidate: FindingCandidate,
    /// Ordered primitives observed along the flow.
    pub ordered_steps: Vec<AiPrimitiveSite>,
    /// Whether the flow passes through a `RETRIEVER` (RAG) stage.
    pub has_retriever: bool,
}

/// Static AI-native flow discovery engine.
pub struct AiNativeDiscovery;

impl AiNativeDiscovery {
    /// Discovers candidate AI-native flows from `index` and registers target sink symbols
    /// inside `session`. Supports arbitrary stage orderings (`SOURCE -> LLM -> SINK`,
    /// `SOURCE -> RETRIEVER -> LLM -> SINK`, `SOURCE -> LLM -> RETRIEVER -> SINK`, etc.).
    pub fn discover(
        session: &mut RepoSession,
        index: &IndexSnapshot,
    ) -> Result<Vec<AiFlowRecord>, IntelError> {
        let graph = CallGraph::from_index(index)?;
        let mut prims_by_scope: BTreeMap<String, Vec<AiPrimitiveSite>> = BTreeMap::new();
        for entry in index.modules.values() {
            for prim in &entry.ai_primitives {
                prims_by_scope
                    .entry(prim.scope_symbol.clone())
                    .or_default()
                    .push(prim.clone());
            }
        }
        for list in prims_by_scope.values_mut() {
            list.sort_by(|a, b| {
                a.line
                    .cmp(&b.line)
                    .then_with(|| a.col.cmp(&b.col))
                    .then_with(|| a.kind.cmp(&b.kind))
                    .then_with(|| a.expr.cmp(&b.expr))
            });
        }

        let source_scopes: Vec<String> = prims_by_scope
            .iter()
            .filter(|(_, ps)| {
                ps.iter()
                    .any(|p| p.kind == AiPrimitiveKind::UntrustedSource)
            })
            .map(|(k, _)| k.clone())
            .collect();

        let mut records = Vec::new();
        let mut seen_flows: BTreeSet<(String, String)> = BTreeSet::new();

        for src_scope in &source_scopes {
            // Find all scopes reachable from `src_scope` via call graph (including itself).
            let reachable_scopes = reachable_from(&graph, src_scope);
            let mut collected: Vec<AiPrimitiveSite> = Vec::new();
            for sc in &reachable_scopes {
                if let Some(ps) = prims_by_scope.get(sc) {
                    collected.extend(ps.iter().cloned());
                }
            }
            collected.sort_by(|a, b| {
                let pa = graph
                    .symbols
                    .get(&a.scope_symbol)
                    .map(|s| s.logical_path.as_str())
                    .unwrap_or("");
                let pb = graph
                    .symbols
                    .get(&b.scope_symbol)
                    .map(|s| s.logical_path.as_str())
                    .unwrap_or("");
                pa.cmp(pb)
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.col.cmp(&b.col))
                    .then_with(|| a.kind.cmp(&b.kind))
                    .then_with(|| a.scope_symbol.cmp(&b.scope_symbol))
                    .then_with(|| a.expr.cmp(&b.expr))
            });

            let has_llm = collected.iter().any(|p| p.kind == AiPrimitiveKind::LlmCall);
            let has_retriever = collected
                .iter()
                .any(|p| p.kind == AiPrimitiveKind::Retriever);
            if !has_llm {
                continue;
            }

            // Collect ALL reachable TOOL_SINK sites (never stop at the first `.find()`).
            let sink_sites: Vec<AiPrimitiveSite> = collected
                .iter()
                .filter(|p| p.kind == AiPrimitiveKind::ToolSink)
                .cloned()
                .collect();
            if sink_sites.is_empty() {
                continue;
            }

            for sink_site in sink_sites {
                if !seen_flows.insert((src_scope.clone(), sink_site.scope_symbol.clone())) {
                    continue;
                }

                let target = match graph.symbols.get(&sink_site.scope_symbol) {
                    Some(gsym) => {
                        let handle = session.resolve_logical_path(&gsym.logical_path)?;
                        let sym_id = session.register_symbol(
                            &handle,
                            &gsym.symbol.qualified_name,
                            gsym.symbol.start_line,
                            gsym.symbol.end_line,
                        )?;
                        Some(ResolvedTarget {
                            qualified_symbol: gsym.symbol.qualified_name.clone(),
                            opaque_symbol_id: sym_id,
                            logical_path: gsym.logical_path.clone(),
                            start_line: gsym.symbol.start_line,
                            end_line: gsym.symbol.end_line,
                            tier: ResolutionTier::Tier1Metadata,
                            evidence: format!(
                                "ai flow sink '{}' reachable from source in '{src_scope}'",
                                sink_site.expr
                            ),
                        })
                    }
                    None => None,
                };

                let resolution = if target.is_some() {
                    TargetResolution::Resolved
                } else {
                    TargetResolution::Missing
                };
                let source_id = format!("ai-flow:{src_scope}->{}", sink_site.scope_symbol);
                let candidate = make_candidate(
                    session,
                    SourceType::AiFlow,
                    &source_id,
                    resolution,
                    target,
                    format!(
                        "static AI-native flow detected (retriever={has_retriever}, {} primitives)",
                        collected.len()
                    ),
                )?;

                records.push(AiFlowRecord {
                    candidate,
                    ordered_steps: collected.clone(),
                    has_retriever,
                });
            }
        }

        records.sort_by(|a, b| a.candidate.source_id.cmp(&b.candidate.source_id));
        Ok(records)
    }
}

fn reachable_from(graph: &CallGraph, root: &str) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root.to_owned());
    queue.push_back(root.to_owned());
    while let Some(cur) = queue.pop_front() {
        if let Some(edges) = graph.forward.get(&cur) {
            for e in edges {
                if visited.insert(e.callee_qualified.clone()) {
                    queue.push_back(e.callee_qualified.clone());
                }
            }
        }
    }
    visited.into_iter().collect()
}

//! Forward/backward call graph closure, feasible witness distinction, and Obligation 7
//! dataflow/aliasing soundness checks (`docs/Architecture.md` v3.1 §4.3–§4.4).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use core_policy::{
    JcsValue, OpaqueSymbolId, SafeJsonInt, Sha256Digest, sha256_digest, to_jcs_bytes,
};

use crate::error::IntelError;
use crate::index::{IndexSnapshot, ResolvedCallEdge};
use crate::profiles::{DynamicConstructGap, ParsedSymbol};
use crate::snapshot::RepoSession;

const MAX_PATHS_RETURNED: usize = 64;
const MAX_PATH_DEPTH: usize = 64;
const MAX_CLOSURE_NODES: usize = 50_000;
const MAX_CLOSURE_DEPTH: usize = 256;

/// Registered AST symbol metadata stored inside [`CallGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphSymbol {
    /// Owning module ID.
    pub module_id: String,
    /// Repository-relative logical path.
    pub logical_path: String,
    /// Extracted AST symbol metadata.
    pub symbol: ParsedSymbol,
}

/// Reconciled forward and backward call graph built from an [`IndexSnapshot`].
#[derive(Debug, Clone)]
pub struct CallGraph {
    /// Forward adjacency list (`caller_qualified -> sorted outgoing edges`).
    pub forward: BTreeMap<String, Vec<ResolvedCallEdge>>,
    /// Backward adjacency list (`callee_qualified -> sorted incoming edges`).
    pub backward: BTreeMap<String, Vec<ResolvedCallEdge>>,
    /// Symbol lookup table keyed by qualified name.
    pub symbols: BTreeMap<String, GraphSymbol>,
    /// All entrypoint qualified names discovered across indexed modules.
    pub entrypoints: Vec<String>,
    /// All unresolved dynamic/indirect construct sites across the manifest.
    pub unresolved_sites: Vec<DynamicConstructGap>,
    /// Canonical SHA-256 digest of all graph edges.
    pub graph_digest: Sha256Digest,
}

impl CallGraph {
    /// Builds a deterministic [`CallGraph`] from `index`.
    pub fn from_index(index: &IndexSnapshot) -> Result<Self, IntelError> {
        let mut forward: BTreeMap<String, Vec<ResolvedCallEdge>> = BTreeMap::new();
        let mut backward: BTreeMap<String, Vec<ResolvedCallEdge>> = BTreeMap::new();
        let mut symbols: BTreeMap<String, GraphSymbol> = BTreeMap::new();
        let mut entrypoints = BTreeSet::new();
        let mut unresolved_sites = Vec::new();
        let mut all_edges = Vec::new();

        for (mod_id, entry) in &index.modules {
            for sym in &entry.symbols {
                symbols.insert(
                    sym.qualified_name.clone(),
                    GraphSymbol {
                        module_id: mod_id.clone(),
                        logical_path: entry.logical_path.clone(),
                        symbol: sym.clone(),
                    },
                );
                if sym.is_entrypoint {
                    entrypoints.insert(sym.qualified_name.clone());
                }
            }
            for edge in &entry.resolved_edges {
                forward
                    .entry(edge.caller_qualified.clone())
                    .or_default()
                    .push(edge.clone());
                backward
                    .entry(edge.callee_qualified.clone())
                    .or_default()
                    .push(edge.clone());
                all_edges.push(edge.clone());
            }
            unresolved_sites.extend(entry.unresolved_sites.iter().cloned());
        }

        for list in forward.values_mut() {
            list.sort();
            list.dedup();
        }
        for list in backward.values_mut() {
            list.sort();
            list.dedup();
        }
        all_edges.sort();
        all_edges.dedup();
        unresolved_sites.sort_by(|a, b| {
            a.site_id
                .cmp(&b.site_id)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.kind.cmp(&b.kind))
        });

        let edge_arr = all_edges
            .iter()
            .map(|e| {
                let mut m = BTreeMap::new();
                m.insert(
                    "callee".into(),
                    JcsValue::String(e.callee_qualified.clone()),
                );
                m.insert(
                    "caller".into(),
                    JcsValue::String(e.caller_qualified.clone()),
                );
                m.insert(
                    "conservative".into(),
                    JcsValue::Bool(e.is_conservative_indirect),
                );
                let line = i64::try_from(e.line)
                    .map_err(|_| IntelError::IndexError("edge line overflow".into()))?;
                m.insert("line".into(), JcsValue::Int(SafeJsonInt::parse(line)?));
                Ok(JcsValue::Object(m))
            })
            .collect::<Result<Vec<_>, IntelError>>()?;
        let graph_digest = sha256_digest(&to_jcs_bytes(&JcsValue::Array(edge_arr)));

        Ok(Self {
            forward,
            backward,
            symbols,
            entrypoints: entrypoints.into_iter().collect(),
            unresolved_sites,
            graph_digest,
        })
    }

    /// Computes forward closure from `roots` and backward closure from `target`, reconciling
    /// both fixed-point sets and detecting cycles.
    pub fn closure_for_target(&self, target_qualified: &str) -> GraphClosureReport {
        let (fwd, fwd_cycle, fwd_truncated) = bfs_forward(&self.forward, &self.entrypoints);
        let (bwd, bwd_cycle, bwd_truncated) = bfs_backward(&self.backward, target_qualified);

        // Independent edge-set transpose check catches divergent forward/backward adjacency maps
        // plus traversal bound truncation (instead of a tautological reachability check alone).
        let transpose_ok = verify_transpose_consistency(&self.forward, &self.backward);
        let target_in_fwd = fwd.contains(target_qualified);
        let entry_in_bwd = self.entrypoints.iter().any(|e| bwd.contains(e));
        let reconciled =
            transpose_ok && !fwd_truncated && !bwd_truncated && (target_in_fwd == entry_in_bwd);

        GraphClosureReport {
            forward_reachable_from_entries: fwd,
            backward_reachable_from_target: bwd,
            reconciled,
            unresolved_sites: self.unresolved_sites.clone(),
            graph_digest: self.graph_digest.clone(),
            cycle_detected: fwd_cycle || bwd_cycle,
        }
    }

    /// Enumerates bounded paths from any entrypoint to `target_qualified`, registering opaque
    /// symbol IDs in `session` and distinguishing feasible static witnesses from
    /// over-approximated possible paths (§4.3).
    pub fn find_paths_to_target(
        &self,
        session: &mut RepoSession,
        target_qualified: &str,
    ) -> Result<(Vec<PathWitness>, GraphClosureReport), IntelError> {
        let closure = self.closure_for_target(target_qualified);
        let intersection: BTreeSet<&String> = closure
            .forward_reachable_from_entries
            .intersection(&closure.backward_reachable_from_target)
            .collect();

        let mut witnesses = Vec::new();
        for entry in &self.entrypoints {
            if !intersection.contains(entry) {
                continue;
            }
            let mut visited = BTreeSet::new();
            visited.insert(entry.clone());
            let mut edge_stack = Vec::new();
            let mut node_stack = vec![entry.clone()];
            self.dfs_paths(
                entry,
                target_qualified,
                &intersection,
                &mut visited,
                &mut node_stack,
                &mut edge_stack,
                session,
                &mut witnesses,
            )?;
            if witnesses.len() >= MAX_PATHS_RETURNED {
                break;
            }
        }

        Ok((witnesses, closure))
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_paths(
        &self,
        entry: &str,
        target: &str,
        intersection: &BTreeSet<&String>,
        visited: &mut BTreeSet<String>,
        node_stack: &mut Vec<String>,
        edge_stack: &mut Vec<ResolvedCallEdge>,
        session: &mut RepoSession,
        out: &mut Vec<PathWitness>,
    ) -> Result<(), IntelError> {
        if out.len() >= MAX_PATHS_RETURNED || node_stack.len() > MAX_PATH_DEPTH {
            return Ok(());
        }
        let Some(current) = node_stack.last().cloned() else {
            return Ok(());
        };
        if current == target {
            let symbol_chain = self.register_chain(session, node_stack)?;
            let mut over_approx_reason = None;
            for edge in edge_stack.iter() {
                if edge.is_conservative_indirect {
                    over_approx_reason = Some(format!(
                        "edge {} -> {} uses conservative indirect resolution",
                        edge.caller_qualified, edge.callee_qualified
                    ));
                    break;
                }
            }
            if over_approx_reason.is_none() {
                let touched_modules: BTreeSet<&str> = node_stack
                    .iter()
                    .filter_map(|n| self.symbols.get(n).map(|s| s.logical_path.as_str()))
                    .collect();
                for gap in &self.unresolved_sites {
                    let gap_file = gap.site_id.split(':').next().unwrap_or("");
                    if touched_modules.contains(gap_file) {
                        over_approx_reason = Some(format!(
                            "module '{gap_file}' contains unresolved dynamic construct '{}'",
                            gap.kind
                        ));
                        break;
                    }
                }
            }
            out.push(PathWitness {
                entry_symbol: entry.to_owned(),
                target_symbol: target.to_owned(),
                edges: edge_stack.clone(),
                symbol_chain,
                is_feasible_static: over_approx_reason.is_none(),
                over_approximated_reason: over_approx_reason,
            });
            return Ok(());
        }

        if let Some(edges) = self.forward.get(&current) {
            for edge in edges {
                if !intersection.contains(&edge.callee_qualified) {
                    continue;
                }
                if visited.insert(edge.callee_qualified.clone()) {
                    node_stack.push(edge.callee_qualified.clone());
                    edge_stack.push(edge.clone());
                    self.dfs_paths(
                        entry,
                        target,
                        intersection,
                        visited,
                        node_stack,
                        edge_stack,
                        session,
                        out,
                    )?;
                    edge_stack.pop();
                    node_stack.pop();
                    visited.remove(&edge.callee_qualified);
                }
            }
        }
        Ok(())
    }

    fn register_chain(
        &self,
        session: &mut RepoSession,
        node_stack: &[String],
    ) -> Result<Vec<OpaqueSymbolId>, IntelError> {
        let mut chain = Vec::with_capacity(node_stack.len());
        for qualified in node_stack {
            let sym_info = self
                .symbols
                .get(qualified)
                .ok_or_else(|| IntelError::IndexError(format!("unknown symbol '{qualified}'")))?;
            let file_handle = session.resolve_logical_path(&sym_info.logical_path)?;
            let sym_id = session.register_symbol(
                &file_handle,
                qualified,
                sym_info.symbol.start_line,
                sym_info.symbol.end_line,
            )?;
            chain.push(sym_id);
        }
        Ok(chain)
    }
}

/// Reconciled forward/backward graph closure metrics (§4.4 Obligation 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphClosureReport {
    /// Symbols reachable forward from any inventoried entrypoint.
    pub forward_reachable_from_entries: BTreeSet<String>,
    /// Symbols reaching the target in the backward graph.
    pub backward_reachable_from_target: BTreeSet<String>,
    /// Whether forward and backward fixed-point sets agree on reachability.
    pub reconciled: bool,
    /// Unresolved dynamic/indirect sites across the full manifest.
    pub unresolved_sites: Vec<DynamicConstructGap>,
    /// Canonical SHA-256 of the call graph edges.
    pub graph_digest: Sha256Digest,
    /// Whether at least one cycle was encountered during closure.
    pub cycle_detected: bool,
}

/// Single path from an entrypoint to the target symbol (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathWitness {
    /// Entrypoint qualified name.
    pub entry_symbol: String,
    /// Target qualified name.
    pub target_symbol: String,
    /// Ordered sequence of call edges from entry to target.
    pub edges: Vec<ResolvedCallEdge>,
    /// Ordered sequence of opaque Rust-issued symbol IDs along the path.
    pub symbol_chain: Vec<OpaqueSymbolId>,
    /// `true` only when every edge is resolved & feasible without dynamic uncertainty.
    ///
    /// An over-approximated possible path MUST NOT be promoted to `ConfirmedReachable` (§4.3).
    pub is_feasible_static: bool,
    /// Reason when `is_feasible_static` is `false`.
    pub over_approximated_reason: Option<String>,
}

/// Obligation 7 dataflow/aliasing soundness result for dominance or mitigation claims (§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataflowSoundness {
    /// No unsupported reassignment, aliasing, shared mutable state, or bypass branch observed.
    Sound,
    /// Proven flaw invalidating dominance (e.g. reassignment after guard or bypass branch).
    Unsound {
        /// Human-readable reason invalidating the dominance claim.
        reason: String,
    },
    /// Ambiguous aliasing, shared mutable state, or exception path requiring review.
    Unknown {
        /// Human-readable uncertainty reason.
        reason: String,
    },
}

/// Evaluates Obligation 7 (dataflow and aliasing soundness) for a candidate scope list
/// (`scopes` = qualified names of functions along a path where dominance/mitigation is claimed).
pub fn evaluate_dataflow_soundness(
    index: &IndexSnapshot,
    scopes: &[String],
    require_guard_dominance: bool,
) -> DataflowSoundness {
    let scope_set: BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
    let mut saw_guard = false;

    for entry in index.modules.values() {
        for cf in &entry.control_flow {
            if !scope_set.contains(cf.scope_symbol.as_str()) {
                continue;
            }
            if cf.has_unconditional_bypass_branch && require_guard_dominance {
                return DataflowSoundness::Unsound {
                    reason: format!(
                        "scope '{}' has an early bypass branch before guard enforcement",
                        cf.scope_symbol
                    ),
                };
            }
            if !cf.guards.is_empty() {
                saw_guard = true;
            }
            if cf.has_early_return && cf.guards.is_empty() && require_guard_dominance {
                return DataflowSoundness::Unsound {
                    reason: format!(
                        "scope '{}' contains an early return without dominating guard",
                        cf.scope_symbol
                    ),
                };
            }
            if cf.has_exception_branch && require_guard_dominance && !cf.guards.is_empty() {
                return DataflowSoundness::Unknown {
                    reason: format!(
                        "scope '{}' combines guards with exception branches (dominance uncertain)",
                        cf.scope_symbol
                    ),
                };
            }

            let min_guard_line = cf.guards.iter().map(|g| g.line).min();
            for assign in &entry.assignments {
                if assign.scope_symbol != cf.scope_symbol {
                    continue;
                }
                if assign.is_reassignment && require_guard_dominance {
                    if let Some(g_line) = min_guard_line
                        && assign.line > g_line
                    {
                        return DataflowSoundness::Unsound {
                            reason: format!(
                                "variable '{}' reassigned at line {} after guard line {} in '{}'",
                                assign.target_var, assign.line, g_line, cf.scope_symbol
                            ),
                        };
                    }
                    return DataflowSoundness::Unsound {
                        reason: format!(
                            "unjustified reassignment of '{}' at line {} in '{}'",
                            assign.target_var, assign.line, cf.scope_symbol
                        ),
                    };
                }
                if assign.is_shared_mutable && require_guard_dominance {
                    return DataflowSoundness::Unknown {
                        reason: format!(
                            "shared mutable write to '{}' at line {} in '{}'",
                            assign.target_var, assign.line, cf.scope_symbol
                        ),
                    };
                }
                if assign.is_alias && require_guard_dominance {
                    return DataflowSoundness::Unknown {
                        reason: format!(
                            "unverified aliasing '{}' = '{}' at line {} in '{}'",
                            assign.target_var, assign.value_expr, assign.line, cf.scope_symbol
                        ),
                    };
                }
            }
        }
    }

    if require_guard_dominance && !saw_guard {
        return DataflowSoundness::Unknown {
            reason: "dominance claimed but no dominating guard was found in scoped functions"
                .into(),
        };
    }

    DataflowSoundness::Sound
}

fn verify_transpose_consistency(
    forward: &BTreeMap<String, Vec<ResolvedCallEdge>>,
    backward: &BTreeMap<String, Vec<ResolvedCallEdge>>,
) -> bool {
    let mut fwd_set: BTreeSet<&ResolvedCallEdge> = BTreeSet::new();
    for edges in forward.values() {
        for e in edges {
            fwd_set.insert(e);
        }
    }
    let mut bwd_set: BTreeSet<&ResolvedCallEdge> = BTreeSet::new();
    for edges in backward.values() {
        for e in edges {
            bwd_set.insert(e);
        }
    }
    fwd_set == bwd_set
}

fn bfs_forward(
    adj: &BTreeMap<String, Vec<ResolvedCallEdge>>,
    roots: &[String],
) -> (BTreeSet<String>, bool, bool) {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut cycle = false;
    let mut truncated = false;
    for r in roots {
        if visited.len() >= MAX_CLOSURE_NODES {
            truncated = true;
            break;
        }
        if visited.insert(r.clone()) {
            queue.push_back((r.clone(), 0usize));
        }
    }
    while let Some((node, depth)) = queue.pop_front() {
        if let Some(edges) = adj.get(&node) {
            for e in edges {
                if visited.contains(&e.callee_qualified) {
                    cycle = true;
                    continue;
                }
                if depth >= MAX_CLOSURE_DEPTH || visited.len() >= MAX_CLOSURE_NODES {
                    truncated = true;
                    continue;
                }
                visited.insert(e.callee_qualified.clone());
                queue.push_back((e.callee_qualified.clone(), depth + 1));
            }
        }
    }
    (visited, cycle, truncated)
}

fn bfs_backward(
    adj: &BTreeMap<String, Vec<ResolvedCallEdge>>,
    target: &str,
) -> (BTreeSet<String>, bool, bool) {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut cycle = false;
    let mut truncated = false;
    visited.insert(target.to_owned());
    queue.push_back((target.to_owned(), 0usize));
    while let Some((node, depth)) = queue.pop_front() {
        if let Some(edges) = adj.get(&node) {
            for e in edges {
                if visited.contains(&e.caller_qualified) {
                    cycle = true;
                    continue;
                }
                if depth >= MAX_CLOSURE_DEPTH || visited.len() >= MAX_CLOSURE_NODES {
                    truncated = true;
                    continue;
                }
                visited.insert(e.caller_qualified.clone());
                queue.push_back((e.caller_qualified.clone(), depth + 1));
            }
        }
    }
    (visited, cycle, truncated)
}

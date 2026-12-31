//! Safe Rust bridge implementation for `core-napi` (`#![deny(unsafe_code)]`).
//!
//! All hand-written state management, strict JSON parsing, policy gating, AST grounding
//! delegation, offline bundle verification, and Docker ping probing live here so
//! `unsafe_code = "deny"` holds strictly across every line of hand-written code (`F-18a`).

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use core_intel::{
    AdvisoryTargetInput, AiNativeDiscovery, AstGroundingValidator, AstSanitizer, CallGraph,
    CitationClaim, CoverageBuildInput, ExternalMcpPinStore, FixDiffInput, GroundingResult,
    IncrementalIndex, IndexSnapshot, Language, McpSchemaPinner, PathWitness, PinCheckStatus,
    RepoSession, resolve_cve_targets,
};
use core_policy::{
    ArtifactId, ArtifactKind, ArtifactRecord, ArtifactStore, AttemptId, Budgets, CapabilityGrant,
    CapabilityRequest, ComparisonId, DefaultPolicyGate, Ed25519SealProvider, EventId,
    FsArtifactStore, GitCommitSha, JcsValue, LedgerStore, NetworkMethod, NonEmptyString,
    OpaqueSymbolId, Operation, PolicyGate, PolicySpec, PolicyVersion, Provenance, RecoveryAction,
    Role, SafeJsonInt, SecretRedactor, SessionId, Sha256Digest, SingleUseAuth,
    SingleUseAuthRequest, SourceType, SqliteLedgerStore, TargetResolution, TokenReservation,
    TrustLevel, TrustPolicy, VerificationExpectations, VerificationResult, attempt_context_to_jcs,
    decode_coverage_report, decode_decision_input, decode_evidence_bundle,
    decode_transition_envelope, decode_transition_guards, encode_coverage_report,
    encode_decision_output, encode_seal, parse_artifact_kind_label, parse_strict_json,
    publish_bundle_atomic, sanitize_log, sanitize_markdown, sha256_digest, to_jcs_bytes,
    transition_effect_value, verify_bundle_offline,
};
use core_sandbox::{
    AuthorizedPatchDiff, BollardContainerEngine, BreakerState, CircuitBreaker, ContainerEngine,
    EvaluationContext, HardenedContainerSpec, OracleSpec, ResourceQuotas, SandboxRunner,
    TrustedObservation, run_isolation_canary, validate_and_apply_diff,
};
use napi::bindgen_prelude::{Error as NapiError, Result, Status};

pub(crate) const MAX_FFI_JSON_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_FFI_SLICE_BYTES: usize = 2 * 1024 * 1024;
const MAX_FFI_FULL_SOURCE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct RepoSessionState {
    inner: RepoSession,
    // Kept strictly private on Rust side for external MCP pin store validation; never exposed.
    repo_root: PathBuf,
    // Latest synchronized index snapshot enabling strict AstGroundingValidator delegation.
    last_index: Option<IndexSnapshot>,
}

impl RepoSessionState {
    pub(crate) fn open_trusted_repo(
        repo_root: String,
        revision: String,
        snapshot_root: String,
    ) -> Result<Self> {
        let root_path = PathBuf::from(&repo_root);
        let session =
            RepoSession::open_trusted_repo(&root_path, &revision, Path::new(&snapshot_root))
                .map_err(to_napi_err)?;
        Ok(Self {
            inner: session,
            repo_root: root_path,
            last_index: None,
        })
    }

    pub(crate) fn session_id(&self) -> String {
        self.inner.session_id().as_str().to_owned()
    }

    pub(crate) fn repo_id(&self) -> String {
        self.inner.repo_id().as_str().to_owned()
    }

    pub(crate) fn repo_revision(&self) -> String {
        self.inner.repo_revision().as_str().to_owned()
    }

    pub(crate) fn base_tree_digest(&self) -> String {
        self.inner.base_tree_digest().as_str().to_owned()
    }

    pub(crate) fn read_bounded_slice(
        &self,
        logical_path: String,
        start_line: u32,
        end_line: u32,
        max_bytes: u32,
    ) -> Result<String> {
        let bounded = (max_bytes as usize).min(MAX_FFI_SLICE_BYTES);
        let handle = self
            .inner
            .resolve_logical_path(&logical_path)
            .map_err(to_napi_err)?;
        let slice = self
            .inner
            .read_bounded_slice(&handle, start_line as usize, end_line as usize, bounded)
            .map_err(to_napi_err)?;
        let origins: Vec<JcsValue> = slice
            .provenance
            .origins()
            .iter()
            .map(|o| JcsValue::String(trust_label(*o).to_owned()))
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert(
            "content_utf8".into(),
            JcsValue::String(String::from_utf8_lossy(&slice.content).into_owned()),
        );
        obj.insert("end_line".into(), safe_int(slice.end_line as i64)?);
        obj.insert(
            "handle_id".into(),
            JcsValue::String(slice.file_handle.handle_id().to_owned()),
        );
        obj.insert("origins".into(), JcsValue::Array(origins));
        obj.insert(
            "revision".into(),
            JcsValue::String(slice.revision.as_str().to_owned()),
        );
        obj.insert(
            "sha256".into(),
            JcsValue::String(slice.sha256.as_str().to_owned()),
        );
        obj.insert("start_line".into(), safe_int(slice.start_line as i64)?);
        obj.insert("truncated".into(), JcsValue::Bool(slice.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn index_and_analyze(
        &mut self,
        state_root: String,
        summaries_digest_hex: String,
    ) -> Result<String> {
        let summaries = Sha256Digest::parse(summaries_digest_hex).map_err(to_napi_err)?;
        let mut idx = IncrementalIndex::open(Path::new(&state_root), self.inner.repo_id().as_str())
            .map_err(to_napi_err)?;
        let snap = idx
            .sync_session(&self.inner, &summaries)
            .map_err(to_napi_err)?;
        let graph = CallGraph::from_index(&snap).map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "entrypoints".into(),
            JcsValue::Array(
                graph
                    .entrypoints
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        obj.insert(
            "graph_digest".into(),
            JcsValue::String(graph.graph_digest.as_str().to_owned()),
        );
        obj.insert(
            "index_digest".into(),
            JcsValue::String(snap.index_digest.as_str().to_owned()),
        );
        obj.insert("module_count".into(), safe_int(snap.modules.len() as i64)?);
        obj.insert(
            "rebuilt_from_corruption".into(),
            JcsValue::Bool(snap.rebuilt_from_corruption),
        );
        obj.insert(
            "syntax_cache_hits".into(),
            safe_int(snap.syntax_cache_hits as i64)?,
        );
        obj.insert(
            "syntax_cache_misses".into(),
            safe_int(snap.syntax_cache_misses as i64)?,
        );
        obj.insert(
            "unresolved_site_count".into(),
            safe_int(graph.unresolved_sites.len() as i64)?,
        );
        self.last_index = Some(snap);
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn get_sanitized_view(
        &self,
        logical_path: String,
        start_line: u32,
        end_line: u32,
        max_bytes: u32,
    ) -> Result<String> {
        let language = Language::from_path(&logical_path).ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                format!("unsupported source language for '{logical_path}'"),
            )
        })?;
        let bounded = (max_bytes as usize).min(MAX_FFI_SLICE_BYTES);
        let handle = self
            .inner
            .resolve_logical_path(&logical_path)
            .map_err(to_napi_err)?;
        let full_bytes = self
            .inner
            .read_file_bytes(&handle, MAX_FFI_FULL_SOURCE_BYTES)
            .map_err(to_napi_err)?;
        let slice = self
            .inner
            .read_bounded_slice(&handle, start_line as usize, end_line as usize, bounded)
            .map_err(to_napi_err)?;
        // Parse full-file CST so multiline comment/docstring sub-ranges remain masked (F-09).
        let view = AstSanitizer::sanitize_slice_in_full_source(language, &slice, &full_bytes)
            .map_err(to_napi_err)?;
        let origins: Vec<JcsValue> = view
            .provenance
            .origins()
            .iter()
            .map(|o| JcsValue::String(trust_label(*o).to_owned()))
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert("line_count".into(), safe_int(view.line_count as i64)?);
        obj.insert("origins".into(), JcsValue::Array(origins));
        obj.insert(
            "sanitized_text".into(),
            JcsValue::String(view.sanitized_text),
        );
        obj.insert(
            "tampering_signal_count".into(),
            safe_int(view.tampering_signals.len() as i64)?,
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn pin_mcp_tool(
        &self,
        pin_store_path: String,
        raw_declaration_json: String,
    ) -> Result<String> {
        let store =
            ExternalMcpPinStore::load_outside_repo(Path::new(&pin_store_path), &self.repo_root)
                .map_err(to_napi_err)?;
        let result =
            McpSchemaPinner::verify_raw_declaration(&store, raw_declaration_json.as_bytes());
        let permitted = result.is_tool_use_permitted();
        let status_label = match &result.status {
            PinCheckStatus::PinMatch { .. } => "PinMatch",
            PinCheckStatus::PinMissing { .. } => "PinMissing",
            PinCheckStatus::SchemaUnreadable { .. } => "SchemaUnreadable",
            PinCheckStatus::PinMismatch { .. } => "PinMismatch",
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "grants_execution_capability".into(),
            JcsValue::Bool(result.grants_execution_capability),
        );
        obj.insert(
            "integrity_verified".into(),
            JcsValue::Bool(result.integrity_verified),
        );
        obj.insert(
            "review_signal".into(),
            result
                .review_signal
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        obj.insert("status".into(), JcsValue::String(status_label.to_owned()));
        obj.insert("tool_use_permitted".into(), JcsValue::Bool(permitted));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn close(&mut self) {
        self.last_index = None;
        self.inner.close();
    }

    pub(crate) fn list_manifest_entries(&self) -> Result<String> {
        let mut arr = Vec::with_capacity(self.inner.manifest().len());
        for entry in self.inner.manifest() {
            let mut m = BTreeMap::new();
            m.insert("kind".into(), JcsValue::String(entry.kind.as_str().into()));
            m.insert("mode".into(), JcsValue::String(entry.mode.clone()));
            m.insert("path".into(), JcsValue::String(entry.path.clone()));
            m.insert(
                "sha256".into(),
                JcsValue::String(entry.sha256.as_str().into()),
            );
            m.insert("size_bytes".into(), safe_int(entry.size_bytes as i64)?);
            arr.push(JcsValue::Object(m));
        }
        to_jcs_string(&JcsValue::Array(arr))
    }

    pub(crate) fn get_index_inventory(&self) -> Result<String> {
        let index = self.last_index.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "index_and_analyze has not run for this session",
            )
        })?;
        let inv = &index.inventory;
        let str_arr = |items: &[String]| {
            JcsValue::Array(items.iter().cloned().map(JcsValue::String).collect())
        };
        let mut entrypoints = BTreeSet::new();
        let mut mcp_tools = BTreeSet::new();
        for m in index.modules.values() {
            entrypoints.extend(m.entrypoints.iter().cloned());
            mcp_tools.extend(m.mcp_tools.iter().cloned());
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            "config_digest".into(),
            JcsValue::String(inv.config_digest.clone()),
        );
        obj.insert("declared_cli_bins".into(), str_arr(&inv.declared_cli_bins));
        obj.insert(
            "declared_dependencies".into(),
            str_arr(&inv.declared_dependencies),
        );
        obj.insert(
            "dependencies_digest".into(),
            JcsValue::String(inv.dependencies_digest.clone()),
        );
        obj.insert(
            "entrypoints".into(),
            JcsValue::Array(entrypoints.into_iter().map(JcsValue::String).collect()),
        );
        obj.insert("manifest_gaps".into(), str_arr(&inv.manifest_gaps));
        obj.insert(
            "mcp_tools".into(),
            JcsValue::Array(mcp_tools.into_iter().map(JcsValue::String).collect()),
        );
        obj.insert("native_extensions".into(), str_arr(&inv.native_extensions));
        obj.insert("python_manifests".into(), str_arr(&inv.python_manifests));
        obj.insert("ts_manifests".into(), str_arr(&inv.ts_manifests));
        obj.insert("tsconfig_files".into(), str_arr(&inv.tsconfig_files));
        obj.insert(
            "unindexed_js_files".into(),
            str_arr(&inv.unindexed_js_files),
        );
        obj.insert(
            "unresolved_tsconfig_aliases".into(),
            str_arr(&inv.unresolved_tsconfig_aliases),
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn resolve_cve_targets(&mut self, advisory_json: String) -> Result<String> {
        let index = self.last_index.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "index_and_analyze has not run for this session",
            )
        })?;
        let val =
            parse_strict_json(advisory_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "advisory_json must be a JSON object",
            ));
        };
        let advisory_id = req_json_str(&map, "advisory_id")?.to_owned();
        let source_type = parse_source_type_label(req_json_str(&map, "source_type")?)?;
        let package_name = opt_json_str(&map, "package_name")?.map(str::to_owned);
        let installed_version = opt_json_str(&map, "installed_version")?.map(str::to_owned);
        let affected_version = opt_json_str(&map, "affected_version")?.map(str::to_owned);
        let sarif_location = match map.get("sarif_location") {
            None | Some(JcsValue::Null) => None,
            Some(JcsValue::Object(lm)) => {
                let p = req_json_str(lm, "logical_path")?.to_owned();
                let line = usize::try_from(req_json_u64(lm, "line")?)
                    .map_err(|_| NapiError::new(Status::InvalidArg, "invalid line"))?;
                Some((p, line))
            }
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "sarif_location must be object or null",
                ));
            }
        };
        let affected_functions = opt_json_str_vec(&map, "affected_functions")?;
        let affected_imports = opt_json_str_vec(&map, "affected_imports")?;
        let fix_diff = match map.get("fix_diff") {
            None | Some(JcsValue::Null) => None,
            Some(JcsValue::Object(dm)) => {
                let lp = req_json_str(dm, "logical_path")?.to_owned();
                let language = Language::from_path(&lp).ok_or_else(|| {
                    NapiError::new(
                        Status::InvalidArg,
                        format!("unsupported fix_diff language for '{lp}'"),
                    )
                })?;
                Some(FixDiffInput {
                    language,
                    logical_path: lp,
                    before_source: req_json_str(dm, "before_source")?.as_bytes().to_vec(),
                    after_source: req_json_str(dm, "after_source")?.as_bytes().to_vec(),
                    expected_version: opt_json_str(dm, "expected_version")?.map(str::to_owned),
                })
            }
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "fix_diff must be object or null",
                ));
            }
        };
        let input = AdvisoryTargetInput {
            advisory_id,
            source_type,
            package_name,
            installed_version,
            affected_version,
            sarif_location,
            affected_functions,
            affected_imports,
            fix_diff,
            remote_fix_ref_required: req_json_bool(&map, "remote_fix_ref_required")?,
            remote_fix_ref_allowed: req_json_bool(&map, "remote_fix_ref_allowed")?,
        };
        let candidates =
            resolve_cve_targets(&mut self.inner, index, &input).map_err(to_napi_err)?;
        let arr: Result<Vec<JcsValue>> = candidates.iter().map(candidate_to_jcs).collect();
        to_jcs_string(&JcsValue::Array(arr?))
    }

    pub(crate) fn discover_ai_flows(&mut self) -> Result<String> {
        let index = self.last_index.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "index_and_analyze has not run for this session",
            )
        })?;
        let flows = AiNativeDiscovery::discover(&mut self.inner, index).map_err(to_napi_err)?;
        let mut arr = Vec::with_capacity(flows.len());
        for flow in &flows {
            let mut m = BTreeMap::new();
            m.insert("candidate".into(), candidate_to_jcs(&flow.candidate)?);
            m.insert("has_retriever".into(), JcsValue::Bool(flow.has_retriever));
            let steps: Result<Vec<JcsValue>> = flow
                .ordered_steps
                .iter()
                .map(|s| {
                    let mut sm = BTreeMap::new();
                    sm.insert("col".into(), safe_int(s.col as i64)?);
                    sm.insert("expr".into(), JcsValue::String(s.expr.clone()));
                    sm.insert("kind".into(), JcsValue::String(format!("{:?}", s.kind)));
                    sm.insert("line".into(), safe_int(s.line as i64)?);
                    sm.insert(
                        "scope_symbol".into(),
                        JcsValue::String(s.scope_symbol.clone()),
                    );
                    Ok(JcsValue::Object(sm))
                })
                .collect();
            m.insert("ordered_steps".into(), JcsValue::Array(steps?));
            arr.push(JcsValue::Object(m));
        }
        to_jcs_string(&JcsValue::Array(arr))
    }

    pub(crate) fn evaluate_static_coverage(&mut self, input_json: String) -> Result<String> {
        let index = self.last_index.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "index_and_analyze has not run for this session",
            )
        })?;
        let val =
            parse_strict_json(input_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "input_json must be a JSON object",
            ));
        };
        let report_id = req_json_str(&map, "report_id")?;
        let target_resolution =
            parse_target_resolution_label(req_json_str(&map, "target_resolution")?)?;
        let target_symbol = opt_json_str(&map, "target_symbol_id")?
            .map(OpaqueSymbolId::parse)
            .transpose()
            .map_err(to_napi_err)?;
        let target_qualified = opt_json_str(&map, "target_qualified_symbol")?;
        let policy_version =
            PolicyVersion::parse(req_json_str(&map, "policy_version")?).map_err(to_napi_err)?;
        let policy_digest =
            Sha256Digest::parse(req_json_str(&map, "policy_digest")?).map_err(to_napi_err)?;
        let summaries_digest =
            Sha256Digest::parse(req_json_str(&map, "summaries_digest")?).map_err(to_napi_err)?;
        let no_entrypoints_justification = opt_json_str(&map, "no_entrypoints_justification")?;
        let dominance_scopes = match map.get("dominance_claim_scopes") {
            None | Some(JcsValue::Null) => None,
            Some(_) => Some(opt_json_str_vec(&map, "dominance_claim_scopes")?),
        };
        let partial = req_json_bool(&map, "partial")?;

        let graph = CallGraph::from_index(index).map_err(to_napi_err)?;
        let (paths, closure) = if let Some(tq) = target_qualified {
            graph
                .find_paths_to_target(&mut self.inner, tq)
                .map_err(to_napi_err)?
        } else {
            (Vec::new(), graph.closure_for_target(""))
        };
        let bundle = core_intel::build_coverage_report(CoverageBuildInput {
            report_id,
            session: &self.inner,
            index,
            closure: &closure,
            paths: &paths,
            target_resolution,
            target_symbol: target_symbol.as_ref(),
            dominance_claim_scopes: dominance_scopes.as_deref(),
            policy_version,
            policy_digest,
            summaries_digest,
            no_entrypoints_justification,
            partial,
        })
        .map_err(to_napi_err)?;

        let cov_bytes = encode_coverage_report(&bundle.report).map_err(to_napi_err)?;
        let cov_jcs = parse_strict_json(&cov_bytes, MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let mut path_arr = Vec::with_capacity(paths.len());
        for p in &paths {
            let mut pm = BTreeMap::new();
            pm.insert(
                "entry_symbol".into(),
                JcsValue::String(p.entry_symbol.clone()),
            );
            pm.insert(
                "is_feasible_static".into(),
                JcsValue::Bool(p.is_feasible_static),
            );
            pm.insert(
                "over_approximated_reason".into(),
                p.over_approximated_reason
                    .clone()
                    .map(JcsValue::String)
                    .unwrap_or(JcsValue::Null),
            );
            pm.insert(
                "symbol_chain".into(),
                JcsValue::Array(
                    p.symbol_chain
                        .iter()
                        .map(|s| JcsValue::String(s.as_str().into()))
                        .collect(),
                ),
            );
            pm.insert(
                "target_symbol".into(),
                JcsValue::String(p.target_symbol.clone()),
            );
            path_arr.push(JcsValue::Object(pm));
        }
        let unres_arr: Result<Vec<JcsValue>> = closure
            .unresolved_sites
            .iter()
            .map(|u| {
                let mut um = BTreeMap::new();
                um.insert("kind".into(), JcsValue::String(u.kind.clone()));
                um.insert("line".into(), safe_int(u.line as i64)?);
                um.insert("site_id".into(), JcsValue::String(u.site_id.clone()));
                Ok(JcsValue::Object(um))
            })
            .collect();
        let cert_val = match &bundle.unreachability_certificate {
            Some(c) => {
                let mut cm = BTreeMap::new();
                cm.insert(
                    "coverage_status".into(),
                    JcsValue::String(format!("{:?}", c.coverage_status)),
                );
                cm.insert(
                    "graph_digest".into(),
                    JcsValue::String(c.graph_digest.as_str().into()),
                );
                cm.insert(
                    "proof_reason".into(),
                    JcsValue::String(c.proof_reason.clone()),
                );
                cm.insert(
                    "target_symbol".into(),
                    JcsValue::String(c.target_symbol.as_str().into()),
                );
                JcsValue::Object(cm)
            }
            None => JcsValue::Null,
        };
        let mut obj = BTreeMap::new();
        obj.insert("coverage_report".into(), cov_jcs);
        obj.insert(
            "graph_digest".into(),
            JcsValue::String(bundle.graph_digest.as_str().into()),
        );
        obj.insert("paths".into(), JcsValue::Array(path_arr));
        obj.insert("reconciled".into(), JcsValue::Bool(closure.reconciled));
        obj.insert(
            "status".into(),
            JcsValue::String(format!("{:?}", bundle.status)),
        );
        obj.insert("unreachability_certificate".into(), cert_val);
        obj.insert("unresolved_sites".into(), JcsValue::Array(unres_arr?));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Delegates strictly to `core_intel::AstGroundingValidator::verify_citation` (F-04a).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_symbol_grounding(
        &self,
        revision_hex: String,
        symbol_id: String,
        start_line: u32,
        end_line: u32,
        candidate_path_symbol_ids: Vec<String>,
        is_mitigation_claim: bool,
        tracked_var: Option<String>,
        tracked_tainted_vars: Vec<String>,
    ) -> Result<String> {
        let Some(index) = self.last_index.as_ref() else {
            let mut obj = BTreeMap::new();
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: index_and_analyze has not run".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        };
        let rev = GitCommitSha::parse(revision_hex).map_err(to_napi_err)?;
        let sym = OpaqueSymbolId::parse(symbol_id).map_err(to_napi_err)?;
        let chain: Vec<OpaqueSymbolId> = candidate_path_symbol_ids
            .into_iter()
            .map(OpaqueSymbolId::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(to_napi_err)?;
        let path_witness = PathWitness {
            entry_symbol: String::new(),
            target_symbol: String::new(),
            edges: Vec::new(),
            symbol_chain: chain,
            is_feasible_static: true,
            over_approximated_reason: None,
        };
        let claim = CitationClaim {
            revision: rev,
            symbol_id: sym,
            start_line: start_line as usize,
            end_line: end_line as usize,
            edge: None,
            is_mitigation_claim,
            tracked_var,
        };
        let tracked_refs: Vec<&str> = tracked_tainted_vars.iter().map(String::as_str).collect();
        let outcome = AstGroundingValidator::verify_citation(
            &self.inner,
            index,
            &path_witness,
            &claim,
            &tracked_refs,
        );
        let mut obj = BTreeMap::new();
        match outcome {
            GroundingResult::Verified {
                connected_to_tainted_value,
                ..
            } => {
                obj.insert(
                    "connected_to_tainted_value".into(),
                    JcsValue::Bool(connected_to_tainted_value),
                );
                obj.insert("reason".into(), JcsValue::Null);
                obj.insert("verified".into(), JcsValue::Bool(true));
            }
            GroundingResult::UnverifiedClaim { reason } => {
                obj.insert("reason".into(), JcsValue::String(reason));
                obj.insert("verified".into(), JcsValue::Bool(false));
            }
        }
        to_jcs_string(&JcsValue::Object(obj))
    }
}

#[derive(Default)]
struct MutablePolicyState {
    grants: BTreeMap<String, CapabilityGrant>,
    outbound_auths: BTreeMap<String, SingleUseAuth>,
    consumed_nonces: BTreeSet<String>,
    budgets: Option<Budgets>,
    token_tickets: BTreeMap<String, TokenReservation>,
    next_ticket_seq: u64,
}

/// Stateful host-side policy bridge holding issued grants, single-use auths, consumed nonces,
/// and cumulative budgets behind a `Mutex` so callers cannot self-issue or replay (F-04a).
#[derive(Default)]
pub(crate) struct PolicyEngineState {
    inner: Mutex<MutablePolicyState>,
}

impl PolicyEngineState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn redact_secrets(&self, raw_utf8: String, is_fix_diff: bool) -> Result<String> {
        let res = SecretRedactor::default().redact(raw_utf8.as_bytes(), is_fix_diff, &[]);
        let mut obj = BTreeMap::new();
        obj.insert(
            "raw_digest".into(),
            JcsValue::String(res.raw_digest.as_str().to_owned()),
        );
        obj.insert(
            "redacted_digest".into(),
            JcsValue::String(res.redacted_digest.as_str().to_owned()),
        );
        obj.insert(
            "redacted_text".into(),
            JcsValue::String(String::from_utf8_lossy(&res.redacted_bytes).into_owned()),
        );
        obj.insert(
            "redaction_count".into(),
            safe_int(res.redaction_count as i64)?,
        );
        obj.insert(
            "required_evidence_destroyed".into(),
            JcsValue::Bool(res.required_evidence_destroyed),
        );
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn sanitize_markdown_output(
        &self,
        input: String,
        allowed_hosts: Vec<String>,
        max_bytes: u32,
    ) -> Result<String> {
        let refs: Vec<&str> = allowed_hosts.iter().map(String::as_str).collect();
        let res = sanitize_markdown(&input, &refs, max_bytes as usize);
        let mut obj = BTreeMap::new();
        obj.insert("modified".into(), JcsValue::Bool(res.modified));
        obj.insert("text".into(), JcsValue::String(res.text));
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn sanitize_log_output(&self, input: String, max_bytes: u32) -> Result<String> {
        let res = sanitize_log(&input, max_bytes as usize);
        let mut obj = BTreeMap::new();
        obj.insert("modified".into(), JcsValue::Bool(res.modified));
        obj.insert("text".into(), JcsValue::String(res.text));
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn init_budget(
        &self,
        max_steps: u32,
        max_tokens: u32,
        deadline_ms: f64,
        closing_steps: u32,
    ) -> Result<bool> {
        let deadline = validate_safe_u64(deadline_ms)?;
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        st.budgets = Some(Budgets::new(
            u64::from(max_steps),
            u64::from(max_tokens),
            deadline,
            u64::from(closing_steps),
        ));
        Ok(true)
    }

    pub(crate) fn check_budget_step(&self, request_tokens: u32, now_ms: f64) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let budgets = st.budgets.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "budget not initialized; call initBudget first",
            )
        })?;
        // Clone so a rejected token reservation never leaves used_steps incremented.
        let mut candidate = budgets.clone();
        candidate.consume_step(now).map_err(to_napi_err)?;
        let _ = candidate
            .reserve_tokens(u64::from(request_tokens), now)
            .map_err(to_napi_err)?;
        let used_steps = candidate.used_steps();
        let accounted_tokens = candidate.accounted_tokens();
        st.budgets = Some(candidate);
        let mut obj = BTreeMap::new();
        obj.insert(
            "accounted_tokens".into(),
            safe_int(accounted_tokens as i64)?,
        );
        obj.insert("allowed".into(), JcsValue::Bool(true));
        obj.insert("used_steps".into(), safe_int(used_steps as i64)?);
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Consumes one step and creates a tracked `TokenReservation` ticket (X-04).
    pub(crate) fn reserve_budget_tokens(&self, bound: u32, now_ms: f64) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let budgets = st.budgets.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "budget not initialized; call initBudget first",
            )
        })?;
        let mut candidate = budgets.clone();
        candidate.consume_step(now).map_err(to_napi_err)?;
        let ticket = candidate
            .reserve_tokens(u64::from(bound), now)
            .map_err(to_napi_err)?;
        st.next_ticket_seq = st.next_ticket_seq.saturating_add(1);
        let ticket_id = format!("tk-{}", st.next_ticket_seq);
        let used_steps = candidate.used_steps();
        let accounted_tokens = candidate.accounted_tokens();
        st.budgets = Some(candidate);
        st.token_tickets.insert(ticket_id.clone(), ticket);
        let mut obj = BTreeMap::new();
        obj.insert(
            "accounted_tokens".into(),
            safe_int(accounted_tokens as i64)?,
        );
        obj.insert("reserved_tokens".into(), safe_int(i64::from(bound))?);
        obj.insert("ticket_id".into(), JcsValue::String(ticket_id));
        obj.insert("used_steps".into(), safe_int(used_steps as i64)?);
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Settles a prior token reservation; `None` retains the conservative reservation (§5.3, X-04).
    pub(crate) fn settle_budget_tokens(
        &self,
        ticket_id: String,
        attested_tokens: Option<u32>,
    ) -> Result<String> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let mut ticket = st.token_tickets.get(&ticket_id).copied().ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                format!("unknown ticket_id '{ticket_id}'"),
            )
        })?;
        let budgets = st.budgets.as_mut().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "budget not initialized; call initBudget first",
            )
        })?;
        let res = budgets.settle_tokens(&mut ticket, attested_tokens.map(u64::from));
        let accounted_tokens = budgets.accounted_tokens();
        let used_steps = budgets.used_steps();
        st.token_tickets.insert(ticket_id.clone(), ticket);
        res.map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "accounted_tokens".into(),
            safe_int(accounted_tokens as i64)?,
        );
        obj.insert("ticket_id".into(), JcsValue::String(ticket_id));
        obj.insert("used_steps".into(), safe_int(used_steps as i64)?);
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Consumes one step from the isolated closing envelope (arbitration, cleanup, sealing).
    pub(crate) fn consume_closing_step(&self) -> Result<String> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let budgets = st.budgets.as_mut().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "budget not initialized; call initBudget first",
            )
        })?;
        budgets.consume_closing_step().map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "accounted_tokens".into(),
            safe_int(budgets.accounted_tokens() as i64)?,
        );
        obj.insert(
            "used_closing_steps".into(),
            safe_int(budgets.used_closing_steps() as i64)?,
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn issue_capability_grant(&self, grant_json: String) -> Result<bool> {
        let val =
            parse_strict_json(grant_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "grant_json must be a JSON object",
            ));
        };
        expect_exact_keys(
            &map,
            &[
                "grant_id",
                "session_id",
                "role",
                "attempt_id",
                "revision_hex",
                "operation",
                "max_read_limit",
                "expires_at_ms",
            ],
        )?;
        let grant_id = req_json_str(&map, "grant_id")?.to_owned();
        let grant = CapabilityGrant {
            session_id: SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?,
            role: parse_role(req_json_str(&map, "role")?)?,
            attempt_id: AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?,
            revision: GitCommitSha::parse(req_json_str(&map, "revision_hex")?)
                .map_err(to_napi_err)?,
            operation: parse_operation(req_json_str(&map, "operation")?)?,
            max_read_limit: req_json_u64(&map, "max_read_limit")?,
            expires_at_ms: req_json_u64(&map, "expires_at_ms")?,
            revoked: false,
        };
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.grants.contains_key(&grant_id) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "grant_id already exists",
            ));
        }
        st.grants.insert(grant_id, grant);
        Ok(true)
    }

    pub(crate) fn revoke_capability_grant(&self, grant_id: String) -> Result<bool> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if let Some(grant) = st.grants.get_mut(&grant_id) {
            grant.revoked = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_tool_capability(
        &self,
        grant_id: String,
        role: String,
        session_id: String,
        attempt_id: String,
        revision_hex: String,
        operation: String,
        requested_limit: f64,
        now_ms: f64,
    ) -> Result<bool> {
        let st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let grant = st
            .grants
            .get(&grant_id)
            .ok_or_else(|| NapiError::new(Status::GenericFailure, "unknown capability grant_id"))?;
        let req = CapabilityRequest {
            session_id: SessionId::parse(session_id).map_err(to_napi_err)?,
            role: parse_role(&role)?,
            attempt_id: AttemptId::parse(attempt_id).map_err(to_napi_err)?,
            revision: GitCommitSha::parse(revision_hex).map_err(to_napi_err)?,
            operation: parse_operation(&operation)?,
            requested_read_limit: validate_safe_u64(requested_limit)?,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .authorize_capability(grant, &req)
            .map_err(to_napi_err)?;
        Ok(true)
    }

    pub(crate) fn issue_single_use_network_auth(&self, auth_json: String) -> Result<bool> {
        let val =
            parse_strict_json(auth_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "auth_json must be a JSON object",
            ));
        };
        expect_exact_keys(
            &map,
            &[
                "operation",
                "destination",
                "is_local_loopback",
                "method",
                "session_id",
                "payload_digest_hex",
                "nonce",
                "expires_at_ms",
            ],
        )?;
        let nonce_raw = req_json_str(&map, "nonce")?.to_owned();
        let auth = SingleUseAuth::issue(
            parse_operation(req_json_str(&map, "operation")?)?,
            NonEmptyString::parse(req_json_str(&map, "destination")?).map_err(to_napi_err)?,
            req_json_bool(&map, "is_local_loopback")?,
            parse_method(req_json_str(&map, "method")?)?,
            SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?,
            Sha256Digest::parse(req_json_str(&map, "payload_digest_hex")?).map_err(to_napi_err)?,
            NonEmptyString::parse(nonce_raw.clone()).map_err(to_napi_err)?,
            req_json_u64(&map, "expires_at_ms")?,
        );
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.outbound_auths.contains_key(&nonce_raw) || st.consumed_nonces.contains(&nonce_raw) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "single-use auth nonce already issued or consumed",
            ));
        }
        st.outbound_auths.insert(nonce_raw, auth);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_single_use_network(
        &self,
        operation: String,
        destination: String,
        method: String,
        session_id: String,
        payload_digest_hex: String,
        nonce: String,
        now_ms: f64,
        local_only: bool,
    ) -> Result<bool> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.consumed_nonces.contains(&nonce) {
            return Err(NapiError::new(
                Status::GenericFailure,
                "authorization denied: nonce already consumed",
            ));
        }
        let auth = st.outbound_auths.get_mut(&nonce).ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "authorization denied: unissued single-use network nonce",
            )
        })?;
        let req = SingleUseAuthRequest {
            operation: parse_operation(&operation)?,
            destination: NonEmptyString::parse(destination).map_err(to_napi_err)?,
            method: parse_method(&method)?,
            session_id: SessionId::parse(session_id).map_err(to_napi_err)?,
            payload_digest: Sha256Digest::parse(payload_digest_hex).map_err(to_napi_err)?,
            nonce: NonEmptyString::parse(nonce.clone()).map_err(to_napi_err)?,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .consume_outbound_auth(auth, &req, local_only)
            .map_err(to_napi_err)?;
        st.consumed_nonces.insert(nonce);
        Ok(true)
    }

    /// Verifies a sealed evidence bundle completely offline using a full caller-supplied
    /// `TrustPolicy` JSON (zero hardcoded `revocation_state_fresh` or `PolicySpec` defaults, F-04b).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_bundle_offline(
        &self,
        bundle_json: String,
        seal_json: String,
        trust_policy_json: String,
        artifacts_root: String,
        expected_attempt_id: String,
        expected_candidate_id: Option<String>,
        expected_revision: Option<String>,
        expected_bundle_digest_hex: Option<String>,
    ) -> Result<String> {
        let trust = parse_trust_policy_json(&trust_policy_json)?;
        let expectations = VerificationExpectations {
            expected_attempt_id: AttemptId::parse(expected_attempt_id).map_err(to_napi_err)?,
            expected_candidate_id: expected_candidate_id
                .map(core_policy::CandidateId::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_repo_revision: expected_revision
                .map(GitCommitSha::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_bundle_digest: expected_bundle_digest_hex
                .map(Sha256Digest::parse)
                .transpose()
                .map_err(to_napi_err)?,
        };
        let cas = FsArtifactStore::open(Path::new(&artifacts_root)).map_err(to_napi_err)?;
        let outcome = verify_bundle_offline(
            bundle_json.as_bytes(),
            seal_json.as_bytes(),
            &cas,
            &trust,
            &expectations,
        );
        let mut obj = BTreeMap::new();
        match outcome {
            VerificationResult::ValidEvidence(decision) => {
                obj.insert("advisory".into(), JcsValue::Bool(decision.advisory));
                obj.insert(
                    "review_required".into(),
                    JcsValue::Bool(decision.review_required),
                );
                obj.insert(
                    "rule_id".into(),
                    JcsValue::String(decision.decision_rule_id.as_str().to_owned()),
                );
                obj.insert("valid".into(), JcsValue::Bool(true));
                obj.insert(
                    "verdict".into(),
                    JcsValue::String(format!("{:?}", decision.verdict)),
                );
            }
            VerificationResult::InvalidEvidence(reason) => {
                obj.insert("reason".into(), JcsValue::String(format!("{reason:?}")));
                obj.insert("valid".into(), JcsValue::Bool(false));
            }
        }
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn canonical_jcs_sha256(&self, raw_json: String) -> Result<String> {
        let val =
            parse_strict_json(raw_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        Ok(sha256_digest(&to_jcs_bytes(&val)).as_str().to_owned())
    }

    pub(crate) fn verify_ledger_ready(&self, ledger_path: String) -> Result<bool> {
        let _ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        Ok(true)
    }

    pub(crate) fn verify_cas_artifact(
        &self,
        cas_root: String,
        digest_hex: String,
        expected_len: f64,
    ) -> Result<bool> {
        let store = FsArtifactStore::open(Path::new(&cas_root)).map_err(to_napi_err)?;
        let digest = Sha256Digest::parse(digest_hex).map_err(to_napi_err)?;
        let expected = validate_safe_u64(expected_len)?;
        let bytes = store.get_verified(&digest).map_err(to_napi_err)?;
        Ok(bytes.len() as u64 == expected)
    }

    pub(crate) fn init_operator_key(&self, key_path: String, key_id: String) -> Result<String> {
        let kid = NonEmptyString::parse(key_id).map_err(to_napi_err)?;
        let provider =
            Ed25519SealProvider::generate_and_save_key(Path::new(&key_path), kid.clone())
                .map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert("key_id".into(), JcsValue::String(kid.as_str().into()));
        obj.insert(
            "public_key_hex".into(),
            JcsValue::String(bytes_to_lower_hex(&provider.public_key_bytes())),
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn load_operator_public_key(
        &self,
        key_path: String,
        key_id: String,
    ) -> Result<String> {
        let kid = NonEmptyString::parse(key_id).map_err(to_napi_err)?;
        let provider = Ed25519SealProvider::load_key(Path::new(&key_path), kid.clone())
            .map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert("key_id".into(), JcsValue::String(kid.as_str().into()));
        obj.insert(
            "public_key_hex".into(),
            JcsValue::String(bytes_to_lower_hex(&provider.public_key_bytes())),
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn create_attempt(
        &self,
        ledger_path: String,
        attempt_id: String,
        max_seal_retries: u32,
    ) -> Result<String> {
        let mut ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let aid = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let ctx = core_policy::AttemptContext::new_queued(aid, max_seal_retries);
        ledger.create_attempt(ctx.clone()).map_err(to_napi_err)?;
        to_jcs_string(&attempt_context_to_jcs(&ctx).map_err(to_napi_err)?)
    }

    pub(crate) fn load_attempt_state(
        &self,
        ledger_path: String,
        attempt_id: String,
    ) -> Result<String> {
        let ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let aid = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let ctx = ledger
            .load_attempt(&aid)
            .map_err(to_napi_err)?
            .ok_or_else(|| NapiError::new(Status::GenericFailure, "attempt not found"))?;
        let has_sealed = ledger.load_verdict(&aid).map_err(to_napi_err)?.is_some();
        let JcsValue::Object(mut map) = attempt_context_to_jcs(&ctx).map_err(to_napi_err)? else {
            return Err(NapiError::new(
                Status::GenericFailure,
                "internal encoding error",
            ));
        };
        map.insert("has_sealed_verdict".into(), JcsValue::Bool(has_sealed));
        to_jcs_string(&JcsValue::Object(map))
    }

    pub(crate) fn submit_transition(
        &self,
        ledger_path: String,
        envelope_json: String,
        guards_json: String,
    ) -> Result<String> {
        let envelope = decode_transition_envelope(envelope_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let guards = decode_transition_guards(guards_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let mut ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let (ctx, eff) = ledger
            .append_event(&envelope, &guards)
            .map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "context".into(),
            attempt_context_to_jcs(&ctx).map_err(to_napi_err)?,
        );
        obj.insert("effect".into(), transition_effect_value(&eff));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn evaluate_decision(&self, input_json: String) -> Result<String> {
        let input = decode_decision_input(input_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let output =
            core_policy::DecisionEngine::evaluate(&core_policy::PureDecisionEngine, &input)
                .map_err(to_napi_err)?;
        let bytes = encode_decision_output(&output).map_err(to_napi_err)?;
        String::from_utf8(bytes)
            .map_err(|e| NapiError::new(Status::GenericFailure, format!("UTF-8 error: {e}")))
    }

    pub(crate) fn seal_and_publish(&self, request_json: String) -> Result<String> {
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "seal_and_publish request must be a JSON object",
            ));
        };
        let ledger_path = req_json_str(&map, "ledger_path")?;
        let cas_root = req_json_str(&map, "cas_root")?;
        let key_path = req_json_str(&map, "key_path")?;
        let key_id = NonEmptyString::parse(req_json_str(&map, "key_id")?).map_err(to_napi_err)?;
        let sealed_at =
            NonEmptyString::parse(req_json_str(&map, "sealed_at_rfc3339")?).map_err(to_napi_err)?;
        let seal_event_id =
            EventId::parse(req_json_str(&map, "seal_event_id")?).map_err(to_napi_err)?;
        let block_event_id =
            EventId::parse(req_json_str(&map, "block_event_id")?).map_err(to_napi_err)?;

        let bundle_val = map
            .get("bundle")
            .ok_or_else(|| NapiError::new(Status::InvalidArg, "missing required field 'bundle'"))?;
        let mut bundle = decode_evidence_bundle(&to_jcs_bytes(bundle_val), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;

        let cov_val = map.get("coverage_report").ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "missing required field 'coverage_report'",
            )
        })?;
        let cov_report = decode_coverage_report(&to_jcs_bytes(cov_val), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let cov_bytes = encode_coverage_report(&cov_report).map_err(to_napi_err)?;

        let budgets_val = map.get("budgets").ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "missing required field 'budgets'")
        })?;
        let budgets_bytes = to_jcs_bytes(budgets_val);

        let mut ledger = SqliteLedgerStore::open(Path::new(ledger_path)).map_err(to_napi_err)?;
        let mut cas = FsArtifactStore::open(Path::new(cas_root)).map_err(to_napi_err)?;
        let signer =
            Ed25519SealProvider::load_key(Path::new(key_path), key_id).map_err(to_napi_err)?;

        let mut artifacts: Vec<ArtifactRecord> = Vec::new();
        let store_and_link = |ledger: &mut SqliteLedgerStore,
                              cas: &mut FsArtifactStore,
                              attempt_id: &AttemptId,
                              id: ArtifactId,
                              kind: ArtifactKind,
                              bytes: &[u8],
                              origins: Vec<TrustLevel>,
                              transform_id: &str|
         -> Result<ArtifactRecord> {
            let digest = sha256_digest(bytes);
            let prov = Provenance::new(
                origins,
                Vec::<ArtifactId>::new(),
                NonEmptyString::parse(transform_id).map_err(to_napi_err)?,
                NonEmptyString::parse("1.0").map_err(to_napi_err)?,
            );
            let rec = cas
                .put_immutable(id, kind, bytes, &digest, prov)
                .map_err(to_napi_err)?;
            ledger
                .record_artifact_link(attempt_id, &rec)
                .map_err(to_napi_err)?;
            Ok(rec)
        };

        artifacts.push(store_and_link(
            &mut ledger,
            &mut cas,
            &bundle.attempt_id,
            bundle.coverage_report_ref.clone(),
            ArtifactKind::CoverageReport,
            &cov_bytes,
            vec![TrustLevel::UntrustedRepo],
            "coverage-builder",
        )?);
        artifacts.push(store_and_link(
            &mut ledger,
            &mut cas,
            &bundle.attempt_id,
            bundle.budgets_ref.clone(),
            ArtifactKind::StaticEvidence,
            &budgets_bytes,
            Vec::new(),
            "budget-tracker",
        )?);

        if let (Some(routing_id), Some(routing_val)) =
            (bundle.routing_ref.clone(), map.get("routing"))
            && !matches!(routing_val, JcsValue::Null)
        {
            artifacts.push(store_and_link(
                &mut ledger,
                &mut cas,
                &bundle.attempt_id,
                routing_id,
                ArtifactKind::StaticEvidence,
                &to_jcs_bytes(routing_val),
                Vec::new(),
                "model-router",
            )?);
        }
        if let (Some(cert_id), Some(cert_val)) = (
            bundle.static_certificate_ref.clone(),
            map.get("static_certificate"),
        ) && !matches!(cert_val, JcsValue::Null)
        {
            artifacts.push(store_and_link(
                &mut ledger,
                &mut cas,
                &bundle.attempt_id,
                cert_id,
                ArtifactKind::StaticEvidence,
                &to_jcs_bytes(cert_val),
                vec![TrustLevel::UntrustedRepo],
                "static-gate",
            )?);
        }
        if let Some(JcsValue::Array(extras)) = map.get("extra_artifacts") {
            for item in extras {
                let JcsValue::Object(em) = item else {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "extra_artifacts items must be objects",
                    ));
                };
                let id = ArtifactId::parse(req_json_str(em, "id")?).map_err(to_napi_err)?;
                let kind =
                    parse_artifact_kind_label(req_json_str(em, "kind")?).map_err(to_napi_err)?;
                let raw_content = req_json_str(em, "content_utf8")?;
                // Filter secrets before persisting evidence bytes (F-E, §3.3.4).
                let red = SecretRedactor::default().redact(raw_content.as_bytes(), false, &[]);
                let origins = opt_json_str_vec(em, "origins")?
                    .into_iter()
                    .map(|s| parse_trust_level_label(&s))
                    .collect::<Result<Vec<_>>>()?;
                artifacts.push(store_and_link(
                    &mut ledger,
                    &mut cas,
                    &bundle.attempt_id,
                    id,
                    kind,
                    &red.redacted_bytes,
                    origins,
                    "seal-artifact",
                )?);
            }
        }
        bundle.artifacts = artifacts;

        let (sealed_record, manifest_bytes, seal_bytes) = publish_bundle_atomic(
            &mut ledger,
            &mut cas,
            &signer,
            &bundle,
            sealed_at,
            seal_event_id,
            block_event_id,
        )
        .map_err(to_napi_err)?;

        let mut out = BTreeMap::new();
        out.insert(
            "attempt_id".into(),
            JcsValue::String(sealed_record.attempt_id.as_str().into()),
        );
        out.insert(
            "bundle_digest".into(),
            JcsValue::String(sealed_record.seal.bundle_digest.as_str().into()),
        );
        out.insert(
            "frozen_seq".into(),
            safe_int(sealed_record.frozen_seq as i64)?,
        );
        out.insert(
            "manifest_digest".into(),
            JcsValue::String(sealed_record.manifest_digest.as_str().into()),
        );
        out.insert(
            "manifest_json".into(),
            JcsValue::String(
                String::from_utf8(manifest_bytes)
                    .map_err(|e| NapiError::new(Status::GenericFailure, e.to_string()))?,
            ),
        );
        out.insert(
            "seal_json".into(),
            JcsValue::String(
                String::from_utf8(seal_bytes)
                    .map_err(|e| NapiError::new(Status::GenericFailure, e.to_string()))?,
            ),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    pub(crate) fn load_sealed_bundle(
        &self,
        ledger_path: String,
        cas_root: String,
        attempt_id: String,
    ) -> Result<String> {
        let ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let aid = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let ctx = ledger
            .load_attempt(&aid)
            .map_err(to_napi_err)?
            .ok_or_else(|| NapiError::new(Status::GenericFailure, "attempt not found"))?;
        if ctx.state != core_policy::PipelineState::Finalized {
            return Err(NapiError::new(
                Status::GenericFailure,
                format!(
                    "verdicts may only be read from Finalized attempts (state={:?})",
                    ctx.state
                ),
            ));
        }
        let verdict = ledger
            .load_verdict(&aid)
            .map_err(to_napi_err)?
            .ok_or_else(|| {
                NapiError::new(
                    Status::GenericFailure,
                    "Finalized attempt missing sealed verdict record",
                )
            })?;
        let cas = FsArtifactStore::open(Path::new(&cas_root)).map_err(to_napi_err)?;
        let manifest_bytes = cas
            .get_verified(&verdict.manifest_digest)
            .map_err(to_napi_err)?;
        let seal_bytes = encode_seal(&verdict.seal).map_err(to_napi_err)?;
        let mut out = BTreeMap::new();
        out.insert(
            "attempt_id".into(),
            JcsValue::String(verdict.attempt_id.as_str().into()),
        );
        out.insert(
            "bundle_digest".into(),
            JcsValue::String(verdict.seal.bundle_digest.as_str().into()),
        );
        out.insert("frozen_seq".into(), safe_int(verdict.frozen_seq as i64)?);
        out.insert(
            "manifest_digest".into(),
            JcsValue::String(verdict.manifest_digest.as_str().into()),
        );
        out.insert(
            "manifest_json".into(),
            JcsValue::String(
                String::from_utf8(manifest_bytes)
                    .map_err(|e| NapiError::new(Status::GenericFailure, e.to_string()))?,
            ),
        );
        out.insert(
            "seal_json".into(),
            JcsValue::String(
                String::from_utf8(seal_bytes)
                    .map_err(|e| NapiError::new(Status::GenericFailure, e.to_string()))?,
            ),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    pub(crate) fn recover_attempt(&self, request_json: String) -> Result<String> {
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "recover_attempt request must be a JSON object",
            ));
        };
        let ledger_path = req_json_str(&map, "ledger_path")?;
        let cas_root = req_json_str(&map, "cas_root")?;
        let trust_val = map.get("trust_policy").ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "missing required field 'trust_policy'")
        })?;
        let trust_raw = to_jcs_string(trust_val)?;
        let trust = parse_trust_policy_json(&trust_raw)?;
        let expected_attempt_id =
            AttemptId::parse(req_json_str(&map, "expected_attempt_id")?).map_err(to_napi_err)?;
        let expectations = VerificationExpectations {
            expected_attempt_id: expected_attempt_id.clone(),
            expected_candidate_id: opt_json_str(&map, "expected_candidate_id")?
                .map(core_policy::CandidateId::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_repo_revision: opt_json_str(&map, "expected_revision")?
                .map(GitCommitSha::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_bundle_digest: opt_json_str(&map, "expected_bundle_digest")?
                .map(Sha256Digest::parse)
                .transpose()
                .map_err(to_napi_err)?,
        };
        let interrupt_event_id =
            EventId::parse(req_json_str(&map, "interrupt_event_id")?).map_err(to_napi_err)?;
        let interrupt_payload_digest =
            Sha256Digest::parse(req_json_str(&map, "interrupt_payload_digest")?)
                .map_err(to_napi_err)?;
        let mut ledger = SqliteLedgerStore::open(Path::new(ledger_path)).map_err(to_napi_err)?;
        let cas = FsArtifactStore::open(Path::new(cas_root)).map_err(to_napi_err)?;
        let action = ledger
            .recover_attempt(
                &expected_attempt_id,
                &cas,
                &trust,
                &expectations,
                interrupt_event_id,
                interrupt_payload_digest,
            )
            .map_err(to_napi_err)?;
        let mut out = BTreeMap::new();
        match action {
            RecoveryAction::FinalizedVerified => {
                out.insert(
                    "action".into(),
                    JcsValue::String("FinalizedVerified".into()),
                );
            }
            RecoveryAction::CorruptedFinalized(reason) => {
                out.insert(
                    "action".into(),
                    JcsValue::String("CorruptedFinalized".into()),
                );
                out.insert("reason".into(), JcsValue::String(format!("{reason:?}")));
            }
            RecoveryAction::InterruptedToDeciding(ctx) => {
                out.insert(
                    "action".into(),
                    JcsValue::String("InterruptedToDeciding".into()),
                );
                out.insert(
                    "context".into(),
                    attempt_context_to_jcs(&ctx).map_err(to_napi_err)?,
                );
            }
            RecoveryAction::ResumeDeciding => {
                out.insert("action".into(), JcsValue::String("ResumeDeciding".into()));
            }
            RecoveryAction::AlreadyFinalized(rec) => {
                out.insert("action".into(), JcsValue::String("AlreadyFinalized".into()));
                out.insert(
                    "bundle_digest".into(),
                    JcsValue::String(rec.seal.bundle_digest.as_str().into()),
                );
                out.insert("frozen_seq".into(), safe_int(rec.frozen_seq as i64)?);
            }
            RecoveryAction::RetrySealingFromIntent(intent) => {
                out.insert(
                    "action".into(),
                    JcsValue::String("RetrySealingFromIntent".into()),
                );
                out.insert(
                    "bundle_digest".into(),
                    JcsValue::String(intent.bundle_digest.as_str().into()),
                );
                out.insert("frozen_seq".into(), safe_int(intent.frozen_seq as i64)?);
                out.insert(
                    "key_id".into(),
                    JcsValue::String(intent.key_id.as_str().into()),
                );
                out.insert(
                    "sealed_at_rfc3339".into(),
                    JcsValue::String(intent.sealed_at_rfc3339.as_str().into()),
                );
            }
            RecoveryAction::AbortPublication => {
                out.insert("action".into(), JcsValue::String("AbortPublication".into()));
            }
            RecoveryAction::Aborted => {
                out.insert("action".into(), JcsValue::String("Aborted".into()));
            }
            RecoveryAction::LedgerUnreadable(msg) => {
                out.insert("action".into(), JcsValue::String("LedgerUnreadable".into()));
                out.insert("reason".into(), JcsValue::String(msg));
            }
        }
        to_jcs_string(&JcsValue::Object(out))
    }

    pub(crate) fn register_sandbox_container(
        &self,
        ledger_path: String,
        attempt_id: String,
        container_id: String,
        purpose: String,
        created_at_ms: f64,
    ) -> Result<bool> {
        let mut ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let aid = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let created = validate_safe_u64(created_at_ms)?;
        ledger
            .register_sandbox_container(&aid, &container_id, &purpose, created)
            .map_err(to_napi_err)?;
        Ok(true)
    }

    pub(crate) fn list_active_sandbox_containers(&self, ledger_path: String) -> Result<String> {
        let ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let rows = ledger
            .list_active_sandbox_containers()
            .map_err(to_napi_err)?;
        let mut arr = Vec::with_capacity(rows.len());
        for (aid, cid, purpose, created) in rows {
            let mut m = BTreeMap::new();
            m.insert("attempt_id".into(), JcsValue::String(aid.as_str().into()));
            m.insert("container_id".into(), JcsValue::String(cid));
            m.insert("created_at_ms".into(), safe_int(created as i64)?);
            m.insert("purpose".into(), JcsValue::String(purpose));
            arr.push(JcsValue::Object(m));
        }
        to_jcs_string(&JcsValue::Array(arr))
    }
}

pub(crate) struct SandboxState {
    breaker: CircuitBreaker,
}

impl SandboxState {
    pub(crate) fn new(failure_threshold: u32, cooldown_ms: f64) -> Result<Self> {
        let cd = validate_safe_u64(cooldown_ms)?;
        let breaker = CircuitBreaker::new(failure_threshold, cd).map_err(to_napi_err)?;
        Ok(Self { breaker })
    }

    pub(crate) fn circuit_breaker_status(&self) -> Result<String> {
        let state = match self.breaker.state() {
            BreakerState::Closed => "Closed",
            BreakerState::Open { .. } => "Open",
            BreakerState::HalfOpen { .. } => "HalfOpen",
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "consecutive_failures".into(),
            safe_int(i64::from(self.breaker.consecutive_failures()))?,
        );
        obj.insert(
            "session_disabled".into(),
            JcsValue::Bool(self.breaker.is_session_disabled()),
        );
        obj.insert("state".into(), JcsValue::String(state.to_owned()));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn validate_container_spec_json(&self, spec_json: String) -> Result<bool> {
        let spec = parse_container_spec_str(&spec_json)?;
        let _ = BollardContainerEngine::build_create_body(&spec).map_err(to_napi_err)?;
        Ok(true)
    }

    /// Runs the hardened startup isolation canary against the local Docker socket (X-09).
    pub(crate) fn run_isolation_canary(&mut self, request_json: String) -> Result<String> {
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "run_isolation_canary request must be a JSON object",
            ));
        };
        let attempt_id =
            AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?;
        let canary_name = req_json_str(&map, "canary_name")?;
        let now_ms = req_json_u64(&map, "now_ms")?;
        let spec_val = map
            .get("spec")
            .ok_or_else(|| NapiError::new(Status::InvalidArg, "missing required field 'spec'"))?;
        let spec = parse_container_spec_value(spec_val)?;
        let ledger_path = opt_json_str(&map, "ledger_path")?;

        let engine = match BollardContainerEngine::connect_local() {
            Ok(e) => e,
            Err(err) => {
                self.breaker.disable_session_permanently(err.to_string());
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        let mut registry = core_sandbox::ResourceRegistry::new();
        let verified = run_isolation_canary(
            &engine,
            &mut registry,
            &mut self.breaker,
            &attempt_id,
            &spec,
            canary_name,
        )
        .map_err(to_napi_err)?;

        if let Some(lp) = ledger_path {
            // Reconcile any newly leftover container records if needed.
            let ledger = SqliteLedgerStore::open(Path::new(lp)).map_err(to_napi_err)?;
            let _ = ledger
                .list_active_sandbox_containers()
                .map_err(to_napi_err)?;
        }

        let mut report = BTreeMap::new();
        report.insert(
            "cap_drop_all_enforced".into(),
            JcsValue::Bool(verified.report.cap_drop_all_enforced),
        );
        report.insert(
            "dns_failure_only".into(),
            JcsValue::Bool(verified.report.dns_failure_only),
        );
        report.insert(
            "effective_gid".into(),
            safe_int(i64::from(verified.report.effective_gid))?,
        );
        report.insert(
            "effective_uid".into(),
            safe_int(i64::from(verified.report.effective_uid))?,
        );
        report.insert(
            "egress_blocked".into(),
            JcsValue::Bool(verified.report.egress_blocked),
        );
        report.insert(
            "has_default_route".into(),
            JcsValue::Bool(verified.report.has_default_route),
        );
        report.insert(
            "memory_limit_enforced".into(),
            JcsValue::Bool(verified.report.memory_limit_enforced),
        );
        report.insert(
            "no_new_privs_enforced".into(),
            JcsValue::Bool(verified.report.no_new_privs_enforced),
        );
        report.insert(
            "pids_limit_enforced".into(),
            JcsValue::Bool(verified.report.pids_limit_enforced),
        );
        report.insert(
            "readonly_rootfs_enforced".into(),
            JcsValue::Bool(verified.report.readonly_rootfs_enforced),
        );
        report.insert(
            "repo_ro_write_errno".into(),
            verified
                .report
                .repo_ro_write_errno
                .clone()
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        let mut out = BTreeMap::new();
        out.insert(
            "profile_digest".into(),
            JcsValue::String(verified.profile_digest.as_str().into()),
        );
        out.insert("report".into(), JcsValue::Object(report));
        out.insert("verified".into(), JcsValue::Bool(true));
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Executes a hardened mitigation, reachability, or fix-comparison sandbox check (§7.1–§7.3).
    pub(crate) fn run_sandbox_check(&mut self, request_json: String) -> Result<String> {
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "run_sandbox_check request must be a JSON object",
            ));
        };
        let purpose = req_json_str(&map, "purpose")?;
        if !matches!(purpose, "mitigation" | "reachability" | "fix") {
            return Err(NapiError::new(
                Status::InvalidArg,
                "purpose must be 'mitigation', 'reachability', or 'fix'",
            ));
        }
        let attempt_id =
            AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?;
        let container_name = req_json_str(&map, "container_name")?;
        let now_ms = req_json_u64(&map, "now_ms")?;
        let spec_val = map
            .get("spec")
            .ok_or_else(|| NapiError::new(Status::InvalidArg, "missing required field 'spec'"))?;
        let spec = parse_container_spec_value(spec_val)?;
        spec.validate().map_err(to_napi_err)?;

        // Check circuit breaker before attempting daemon connection (W-F, X-09).
        let _ = self.breaker.before_call(now_ms).map_err(to_napi_err)?;

        // Optional patch validation for `purpose == "fix"` before touching Docker.
        let mut applied_patch_digest: Option<String> = None;
        if purpose == "fix"
            && let Some(JcsValue::Object(pd)) = map.get("patch_diff")
        {
            let unified_diff = req_json_str(pd, "unified_diff")?.as_bytes().to_vec();
            let allowed_paths: BTreeSet<String> =
                opt_json_str_vec(pd, "allowed_paths")?.into_iter().collect();
            let base_files_obj = match pd.get("base_files") {
                Some(JcsValue::Object(bm)) => bm,
                _ => {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "patch_diff.base_files must be an object",
                    ));
                }
            };
            let mut base_files = BTreeMap::new();
            for (k, v) in base_files_obj {
                let JcsValue::String(s) = v else {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "patch_diff.base_files values must be strings",
                    ));
                };
                base_files.insert(k.clone(), s.as_bytes().to_vec());
            }
            let diff = AuthorizedPatchDiff {
                unified_diff,
                allowed_paths,
            };
            let applied = validate_and_apply_diff(&base_files, &diff, &SecretRedactor::default())
                .map_err(to_napi_err)?;
            applied_patch_digest = Some(applied.applied_tree_digest.as_str().to_owned());
        }

        let engine = match BollardContainerEngine::connect_local() {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        let eval_ctx_val = match map.get("eval_ctx") {
            Some(JcsValue::Object(m)) => m,
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "missing required object 'eval_ctx'",
                ));
            }
        };
        let run_id = req_json_str(eval_ctx_val, "run_id")?;
        let comparison_id = opt_json_str(eval_ctx_val, "comparison_id")?
            .map(ComparisonId::parse)
            .transpose()
            .map_err(to_napi_err)?;
        let subject = match req_json_str(eval_ctx_val, "subject")? {
            "Base" => core_policy::VerdictSubject::Base,
            "Patched" => core_policy::VerdictSubject::Patched,
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "eval_ctx.subject must be 'Base' or 'Patched'",
                ));
            }
        };
        let tree_digest =
            Sha256Digest::parse(req_json_str(eval_ctx_val, "tree_digest")?).map_err(to_napi_err)?;
        let patch_digest = opt_json_str(eval_ctx_val, "patch_digest")?
            .map(Sha256Digest::parse)
            .transpose()
            .map_err(to_napi_err)?;
        let test_digest =
            Sha256Digest::parse(req_json_str(eval_ctx_val, "test_digest")?).map_err(to_napi_err)?;
        let environment_digest =
            Sha256Digest::parse(req_json_str(eval_ctx_val, "environment_digest")?)
                .map_err(to_napi_err)?;
        let reproducible = req_json_bool(eval_ctx_val, "reproducible")?;

        let oracle_val = match map.get("oracle") {
            Some(JcsValue::Object(m)) => m,
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "missing required object 'oracle'",
                ));
            }
        };
        let oracle = OracleSpec {
            oracle_id: req_json_str(oracle_val, "oracle_id")?.to_owned(),
            property_name: req_json_str(oracle_val, "property_name")?.to_owned(),
            stimulus_digest: Sha256Digest::parse(req_json_str(oracle_val, "stimulus_digest")?)
                .map_err(to_napi_err)?,
            expected_pass_signal_digest: Sha256Digest::parse(req_json_str(
                oracle_val,
                "expected_pass_signal_digest",
            )?)
            .map_err(to_napi_err)?,
            expected_fail_signal_digest: Sha256Digest::parse(req_json_str(
                oracle_val,
                "expected_fail_signal_digest",
            )?)
            .map_err(to_napi_err)?,
            require_liveness: req_json_bool(oracle_val, "require_liveness")?,
            expected_ref: ArtifactId::parse(req_json_str(oracle_val, "expected_ref")?)
                .map_err(to_napi_err)?,
        };
        let observation = match map.get("observation") {
            None | Some(JcsValue::Null) => None,
            Some(JcsValue::Object(om)) => Some(TrustedObservation {
                run_id: req_json_str(om, "run_id")?.to_owned(),
                collector_id: req_json_str(om, "collector_id")?.to_owned(),
                property_name: req_json_str(om, "property_name")?.to_owned(),
                stimulus_digest: Sha256Digest::parse(req_json_str(om, "stimulus_digest")?)
                    .map_err(to_napi_err)?,
                observed_signal_digest: Sha256Digest::parse(req_json_str(
                    om,
                    "observed_signal_digest",
                )?)
                .map_err(to_napi_err)?,
                attribution_verified: req_json_bool(om, "attribution_verified")?,
                liveness_confirmed: req_json_bool(om, "liveness_confirmed")?,
                reproducible: req_json_bool(om, "reproducible")?,
                observed_ref: ArtifactId::parse(req_json_str(om, "observed_ref")?)
                    .map_err(to_napi_err)?,
            }),
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "observation must be object or null",
                ));
            }
        };

        let eval_ctx = EvaluationContext {
            run_id,
            comparison_id: comparison_id.as_ref(),
            subject,
            tree_digest: &tree_digest,
            patch_digest: patch_digest.as_ref(),
            test_digest: &test_digest,
            environment_digest: &environment_digest,
            reproducible,
        };

        // Delegate to `SandboxRunner`, which enforces verified startup canary (X-09).
        let mut runner = SandboxRunner::new(engine, self.breaker.clone());
        let eval_res = runner.execute_verified_run(
            now_ms,
            &attempt_id,
            container_name,
            &spec,
            &eval_ctx,
            &oracle,
            observation.as_ref(),
        );
        self.breaker = runner.circuit_breaker().clone();
        let eval = eval_res.map_err(to_napi_err)?;

        let mut out = BTreeMap::new();
        out.insert(
            "applied_tree_digest".into(),
            applied_patch_digest
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        out.insert(
            "inconclusive_reason".into(),
            eval.inconclusive_reason
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        out.insert("purpose".into(), JcsValue::String(purpose.to_owned()));
        out.insert(
            "run_record".into(),
            core_policy::run_record_to_jcs(&eval.run_record),
        );
        out.insert(
            "test_status".into(),
            JcsValue::String(format!("{:?}", eval.test_status)),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Reconciles abandoned containers combining daemon labels and durable `sandbox_containers`
    /// rows from `SqliteLedgerStore` so orphans survive process restarts (X-09).
    pub(crate) fn reconcile_abandoned_containers(
        &mut self,
        ledger_path: String,
        now_ms: f64,
    ) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let mut ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let persisted_rows = ledger
            .list_active_sandbox_containers()
            .map_err(to_napi_err)?;
        let persisted_pairs: Vec<(AttemptId, String)> = persisted_rows
            .into_iter()
            .map(|(aid, cid, _, _)| (aid, cid))
            .collect();
        let engine = match BollardContainerEngine::connect_local() {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now);
                return Err(to_napi_err(err));
            }
        };
        let mut registry = core_sandbox::ResourceRegistry::new();
        let report = registry
            .reconcile_abandoned_with_persisted(&engine, &persisted_pairs)
            .map_err(to_napi_err)?;
        for cid in &report.removed_containers {
            let _ = ledger
                .mark_sandbox_container_removed(cid, now)
                .map_err(to_napi_err)?;
        }
        let mut out = BTreeMap::new();
        out.insert(
            "discovered_orphans".into(),
            JcsValue::Array(
                report
                    .discovered_orphans
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        out.insert(
            "failed_removals".into(),
            JcsValue::Array(
                report
                    .failed_removals
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        out.insert(
            "removed_containers".into(),
            JcsValue::Array(
                report
                    .removed_containers
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Actively pings the local Docker daemon via `ContainerEngine::daemon_id` (F-04b).
    pub(crate) fn probe_docker_daemon(&mut self, now_ms: f64) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let engine = match BollardContainerEngine::connect_local() {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now);
                return Err(to_napi_err(err));
            }
        };
        self.ping_engine(&engine, now)
    }

    #[cfg(all(test, unix))]
    fn probe_docker_socket(&mut self, socket_path: &str, now_ms: u64) -> Result<String> {
        let engine = match BollardContainerEngine::connect_unix(socket_path) {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        self.ping_engine(&engine, now_ms)
    }

    fn ping_engine(&mut self, engine: &dyn ContainerEngine, now_ms: u64) -> Result<String> {
        match engine.daemon_id() {
            Ok(_id) => {
                self.breaker.record_success();
                self.circuit_breaker_status()
            }
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                Err(to_napi_err(err))
            }
        }
    }
}

fn parse_trust_policy_json(raw: &str) -> Result<TrustPolicy> {
    let val = parse_strict_json(raw.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
    let JcsValue::Object(map) = val else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "trust_policy_json must be a JSON object",
        ));
    };
    expect_exact_keys(
        &map,
        &[
            "allowed_keys",
            "revoked_key_ids",
            "trusted_policies",
            "max_manifest_bytes",
            "max_seal_bytes",
            "max_artifact_bytes",
            "revocation_state_fresh",
        ],
    )?;

    let JcsValue::Object(pk_map) = map.get("allowed_keys").ok_or_else(|| {
        NapiError::new(Status::InvalidArg, "missing required field 'allowed_keys'")
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "allowed_keys must be a JSON object",
        ));
    };
    let mut allowed_keys = BTreeMap::new();
    for (kid, hex_val) in pk_map {
        let JcsValue::String(hex_str) = hex_val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "public key value must be a hex string",
            ));
        };
        let key_id = NonEmptyString::parse(kid.clone()).map_err(to_napi_err)?;
        allowed_keys.insert(key_id, decode_32_byte_hex(hex_str)?);
    }

    let JcsValue::Array(rev_arr) = map.get("revoked_key_ids").ok_or_else(|| {
        NapiError::new(
            Status::InvalidArg,
            "missing required field 'revoked_key_ids'",
        )
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "revoked_key_ids must be an array",
        ));
    };
    let mut revoked_key_ids = BTreeSet::new();
    for item in rev_arr {
        let JcsValue::String(s) = item else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "revoked_key_ids entries must be strings",
            ));
        };
        revoked_key_ids.insert(NonEmptyString::parse(s.clone()).map_err(to_napi_err)?);
    }

    let JcsValue::Array(pol_arr) = map.get("trusted_policies").ok_or_else(|| {
        NapiError::new(
            Status::InvalidArg,
            "missing required field 'trusted_policies'",
        )
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "trusted_policies must be an array",
        ));
    };
    let mut trusted_policies = BTreeMap::new();
    for item in pol_arr {
        let JcsValue::Object(pm) = item else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "trusted_policies entries must be objects",
            ));
        };
        expect_exact_keys(
            pm,
            &[
                "version",
                "digest",
                "max_seal_retries",
                "allow_unverified_guidance_tier3",
                "is_watch_mode",
            ],
        )?;
        let version = PolicyVersion::parse(req_json_str(pm, "version")?).map_err(to_napi_err)?;
        let digest = Sha256Digest::parse(req_json_str(pm, "digest")?).map_err(to_napi_err)?;
        let max_seal_retries = u32::try_from(req_json_u64(pm, "max_seal_retries")?)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_seal_retries"))?;
        let spec = PolicySpec {
            version: version.clone(),
            digest: digest.clone(),
            max_seal_retries,
            allow_unverified_guidance_tier3: req_json_bool(pm, "allow_unverified_guidance_tier3")?,
            is_watch_mode: req_json_bool(pm, "is_watch_mode")?,
        };
        trusted_policies.insert((version, digest), spec);
    }

    let max_manifest_bytes = usize::try_from(req_json_u64(&map, "max_manifest_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_manifest_bytes"))?;
    let max_seal_bytes = usize::try_from(req_json_u64(&map, "max_seal_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_seal_bytes"))?;
    let max_artifact_bytes = usize::try_from(req_json_u64(&map, "max_artifact_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_artifact_bytes"))?;
    let revocation_state_fresh = req_json_bool(&map, "revocation_state_fresh")?;

    Ok(TrustPolicy {
        allowed_keys,
        revoked_key_ids,
        trusted_policies,
        max_manifest_bytes,
        max_seal_bytes,
        max_artifact_bytes,
        revocation_state_fresh,
    })
}

fn expect_exact_keys(map: &BTreeMap<String, JcsValue>, required: &[&str]) -> Result<()> {
    for &key in required {
        if !map.contains_key(key) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!("missing required field '{key}'"),
            ));
        }
    }
    for key in map.keys() {
        if !required.contains(&key.as_str()) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!("unknown field '{key}'"),
            ));
        }
    }
    Ok(())
}

fn to_napi_err(err: impl std::fmt::Display) -> NapiError {
    NapiError::new(Status::GenericFailure, err.to_string())
}

fn to_jcs_string(value: &JcsValue) -> Result<String> {
    String::from_utf8(to_jcs_bytes(value))
        .map_err(|e| NapiError::new(Status::GenericFailure, format!("UTF-8 encoding error: {e}")))
}

fn safe_int(v: i64) -> Result<JcsValue> {
    Ok(JcsValue::Int(SafeJsonInt::parse(v).map_err(to_napi_err)?))
}

fn validate_safe_u64(v: f64) -> Result<u64> {
    if !v.is_finite() || v < 0.0 || v.fract() != 0.0 || v > 9_007_199_254_740_991.0 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "numeric parameter must be a non-negative safe integer",
        ));
    }
    Ok(v as u64)
}

fn req_json_str<'a>(map: &'a BTreeMap<String, JcsValue>, key: &str) -> Result<&'a str> {
    match map.get(key) {
        Some(JcsValue::String(s)) => Ok(s.as_str()),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-string field '{key}'"),
        )),
    }
}

fn req_json_int(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<i64> {
    match map.get(key) {
        Some(JcsValue::Int(n)) => Ok(n.get()),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-integer field '{key}'"),
        )),
    }
}

fn req_json_u64(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<u64> {
    let n = req_json_int(map, key)?;
    u64::try_from(n)
        .map_err(|_| NapiError::new(Status::InvalidArg, format!("field '{key}' must be >= 0")))
}

fn req_json_bool(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<bool> {
    match map.get(key) {
        Some(JcsValue::Bool(b)) => Ok(*b),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-boolean field '{key}'"),
        )),
    }
}

fn opt_json_str<'a>(map: &'a BTreeMap<String, JcsValue>, key: &str) -> Result<Option<&'a str>> {
    match map.get(key) {
        None | Some(JcsValue::Null) => Ok(None),
        Some(JcsValue::String(s)) => Ok(Some(s.as_str())),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("field '{key}' must be a string or null"),
        )),
    }
}

fn opt_json_str_vec(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<Vec<String>> {
    match map.get(key) {
        None | Some(JcsValue::Null) => Ok(Vec::new()),
        Some(JcsValue::Array(items)) => items
            .iter()
            .map(|v| match v {
                JcsValue::String(s) => Ok(s.clone()),
                _ => Err(NapiError::new(
                    Status::InvalidArg,
                    format!("field '{key}' entries must be strings"),
                )),
            })
            .collect(),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("field '{key}' must be an array of strings"),
        )),
    }
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn parse_container_spec_str(spec_json: &str) -> Result<HardenedContainerSpec> {
    let val = parse_strict_json(spec_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
    parse_container_spec_value(&val)
}

fn parse_container_spec_value(val: &JcsValue) -> Result<HardenedContainerSpec> {
    let JcsValue::Object(map) = val else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "container spec must be a JSON object",
        ));
    };
    let image = req_json_str(map, "image_digest_ref")?;
    let argv_arr = opt_json_str_vec(map, "argv")?;
    if argv_arr.is_empty() {
        return Err(NapiError::new(
            Status::InvalidArg,
            "missing or empty argv array",
        ));
    }
    let uid = u32::try_from(req_json_int(map, "uid")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid uid"))?;
    let gid = u32::try_from(req_json_int(map, "gid")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid gid"))?;
    let repo_ro = req_json_str(map, "repo_ro_host_path")?;
    let sess_id = SessionId::parse(req_json_str(map, "session_id")?).map_err(to_napi_err)?;
    let att_id = AttemptId::parse(req_json_str(map, "attempt_id")?).map_err(to_napi_err)?;
    let purpose = req_json_str(map, "purpose")?;
    HardenedContainerSpec::build(
        image,
        argv_arr,
        uid,
        gid,
        Path::new(repo_ro),
        ResourceQuotas::default_p0(),
        BTreeMap::new(),
        &sess_id,
        &att_id,
        purpose,
    )
    .map_err(to_napi_err)
}

fn parse_source_type_label(raw: &str) -> Result<SourceType> {
    match raw {
        "Sarif" | "sarif" => Ok(SourceType::Sarif),
        "Osv" | "osv" => Ok(SourceType::Osv),
        "Ghsa" | "ghsa" => Ok(SourceType::Ghsa),
        "AiFlow" | "ai_flow" => Ok(SourceType::AiFlow),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown source_type '{raw}'"),
        )),
    }
}

fn parse_target_resolution_label(raw: &str) -> Result<TargetResolution> {
    match raw {
        "Resolved" => Ok(TargetResolution::Resolved),
        "Missing" => Ok(TargetResolution::Missing),
        "Ambiguous" => Ok(TargetResolution::Ambiguous),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown target_resolution '{raw}'"),
        )),
    }
}

fn parse_trust_level_label(raw: &str) -> Result<TrustLevel> {
    match raw {
        "UntrustedIntel" => Ok(TrustLevel::UntrustedIntel),
        "UntrustedRepo" => Ok(TrustLevel::UntrustedRepo),
        "UntrustedSandboxOutput" => Ok(TrustLevel::UntrustedSandboxOutput),
        "UntrustedModel" => Ok(TrustLevel::UntrustedModel),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown TrustLevel '{raw}'"),
        )),
    }
}

fn candidate_to_jcs(c: &core_intel::FindingCandidate) -> Result<JcsValue> {
    let mut m = BTreeMap::new();
    m.insert(
        "base_tree_digest".into(),
        JcsValue::String(c.base_tree_digest.as_str().into()),
    );
    m.insert(
        "candidate_id".into(),
        JcsValue::String(c.candidate_id.as_str().into()),
    );
    m.insert("reason".into(), JcsValue::String(c.reason.clone()));
    m.insert(
        "repo_revision".into(),
        JcsValue::String(c.repo_revision.as_str().into()),
    );
    m.insert("source_id".into(), JcsValue::String(c.source_id.clone()));
    m.insert(
        "source_type".into(),
        JcsValue::String(format!("{:?}", c.source_type)),
    );
    let target_val = match &c.target {
        Some(t) => {
            let mut tm = BTreeMap::new();
            tm.insert("end_line".into(), safe_int(t.end_line as i64)?);
            tm.insert("evidence".into(), JcsValue::String(t.evidence.clone()));
            tm.insert(
                "logical_path".into(),
                JcsValue::String(t.logical_path.clone()),
            );
            tm.insert(
                "opaque_symbol_id".into(),
                JcsValue::String(t.opaque_symbol_id.as_str().into()),
            );
            tm.insert(
                "qualified_symbol".into(),
                JcsValue::String(t.qualified_symbol.clone()),
            );
            tm.insert("start_line".into(), safe_int(t.start_line as i64)?);
            tm.insert("tier".into(), safe_int(t.tier as i64)?);
            JcsValue::Object(tm)
        }
        None => JcsValue::Null,
    };
    m.insert("target".into(), target_val);
    m.insert(
        "target_resolution".into(),
        JcsValue::String(format!("{:?}", c.target_resolution)),
    );
    Ok(JcsValue::Object(m))
}

fn decode_32_byte_hex(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "Ed25519 public key must be 64 hex characters",
        ));
    }
    let mut out = [0u8; 32];
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(NapiError::new(Status::InvalidArg, "invalid hex length"));
    }
    for (idx, chunk) in pairs.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid hex character"))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid hex byte"))?;
    }
    Ok(out)
}

fn parse_role(raw: &str) -> Result<Role> {
    match raw {
        "quarantined" | "Quarantined" => Ok(Role::Quarantined),
        "investigator" | "Investigator" => Ok(Role::Investigator),
        "skeptic" | "Skeptic" => Ok(Role::Skeptic),
        "patch_generator" | "PatchGenerator" => Ok(Role::PatchGenerator),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown role '{raw}'"),
        )),
    }
}

fn parse_operation(raw: &str) -> Result<Operation> {
    match raw {
        "ReadSymbolSlice" => Ok(Operation::ReadSymbolSlice),
        "ProposeHypothesis" => Ok(Operation::ProposeHypothesis),
        "ProposeObjection" => Ok(Operation::ProposeObjection),
        "ProposePatch" => Ok(Operation::ProposePatch),
        "ModelCall" => Ok(Operation::ModelCall),
        "IntelFetch" => Ok(Operation::IntelFetch),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown operation '{raw}'"),
        )),
    }
}

fn parse_method(raw: &str) -> Result<NetworkMethod> {
    match raw {
        "GET" => Ok(NetworkMethod::Get),
        "POST" => Ok(NetworkMethod::Post),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            "method must be 'GET' or 'POST'",
        )),
    }
}

const fn trust_label(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::UntrustedIntel => "UntrustedIntel",
        TrustLevel::UntrustedRepo => "UntrustedRepo",
        TrustLevel::UntrustedSandboxOutput => "UntrustedSandboxOutput",
        TrustLevel::UntrustedModel => "UntrustedModel",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn bridge_delegates_jcs_redaction_sanitization_stateful_policy_and_probe() {
        let policy = PolicyEngineState::new();
        let d1 = policy
            .canonical_jcs_sha256(r#"{"b":1,"a":2}"#.into())
            .unwrap();
        let d2 = policy
            .canonical_jcs_sha256(r#"{"a":2,"b":1}"#.into())
            .unwrap();
        assert_eq!(d1, d2);
        assert!(policy.canonical_jcs_sha256(r#"{"x":1.5}"#.into()).is_err());
        assert!(
            policy
                .canonical_jcs_sha256(r#"{"x":1,"x":2}"#.into())
                .is_err()
        );

        let redacted = policy
            .redact_secrets("token=ghp_1234567890abcdefghijklmnopqrstuvwx".into(), false)
            .unwrap();
        assert!(!redacted.contains("ghp_1234567890"));
        assert!(redacted.contains("[REDACTED]"));

        // Stateful budget accumulation prevents resetting used_steps.
        assert!(policy.check_budget_step(100, 100.0).is_err());
        assert!(policy.init_budget(2, 1000, 10_000.0, 2).unwrap());
        assert!(policy.check_budget_step(600, 100.0).is_ok());
        assert!(policy.check_budget_step(500, 100.0).is_err());
        assert!(policy.check_budget_step(100, 100.0).is_ok());
        assert!(policy.check_budget_step(10, 100.0).is_err());

        // Capability grants must be pre-issued and respect revocation and Quarantined denial.
        let rev = "a".repeat(40);
        assert!(
            policy
                .authorize_tool_capability(
                    "unissued".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );
        let q_grant = format!(
            r#"{{"grant_id":"g-q","session_id":"sess-1","role":"Quarantined","attempt_id":"att-1","revision_hex":"{rev}","operation":"ReadSymbolSlice","max_read_limit":1000,"expires_at_ms":10000}}"#
        );
        assert!(policy.issue_capability_grant(q_grant).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-q".into(),
                    "Quarantined".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );
        let ok_grant = format!(
            r#"{{"grant_id":"g-ok","session_id":"sess-1","role":"Investigator","attempt_id":"att-1","revision_hex":"{rev}","operation":"ReadSymbolSlice","max_read_limit":1000,"expires_at_ms":10000}}"#
        );
        assert!(policy.issue_capability_grant(ok_grant).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-ok".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .unwrap()
        );
        assert!(policy.revoke_capability_grant("g-ok".into()).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-ok".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev,
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );

        // Single-use outbound auth: unissued fails, remote in local-only fails, replay fails.
        let payload_dg = sha256_digest(b"payload").as_str().to_owned();
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-missing".into(),
                    100.0,
                    true,
                )
                .is_err()
        );
        let remote_auth = format!(
            r#"{{"operation":"ModelCall","destination":"https://api.example.com","is_local_loopback":false,"method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-rem","expires_at_ms":10000}}"#
        );
        assert!(policy.issue_single_use_network_auth(remote_auth).unwrap());
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "https://api.example.com".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-rem".into(),
                    100.0,
                    true,
                )
                .is_err()
        );
        let local_auth = format!(
            r#"{{"operation":"ModelCall","destination":"http://127.0.0.1:11434","is_local_loopback":true,"method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-loc","expires_at_ms":10000}}"#
        );
        assert!(policy.issue_single_use_network_auth(local_auth).unwrap());
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-loc".into(),
                    100.0,
                    true,
                )
                .unwrap()
        );
        // Replay MUST fail.
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg,
                    "n-loc".into(),
                    100.0,
                    true,
                )
                .is_err()
        );

        // Full TrustPolicy JSON rejects missing revocation_state_fresh.
        assert!(
            parse_trust_policy_json(
                r#"{"allowed_keys":{},"revoked_key_ids":[],"trusted_policies":[],"max_manifest_bytes":1024,"max_seal_bytes":1024,"max_artifact_bytes":1024}"#
            )
            .is_err()
        );

        // Sandbox validation & unreachable Docker socket ping failure.
        let mut sb = SandboxState::new(3, 5000.0).unwrap();
        let ok_spec = r#"{
            "image_digest_ref": "runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv": ["python3", "/repo-ro/test.py"],
            "uid": 65532,
            "gid": 65532,
            "repo_ro_host_path": "/tmp/snap",
            "session_id": "sess-1",
            "attempt_id": "att-1",
            "purpose": "reachability"
        }"#;
        assert!(sb.validate_container_spec_json(ok_spec.into()).unwrap());

        #[cfg(unix)]
        {
            assert!(
                sb.probe_docker_socket("/nonexistent/lynceus-missing-docker.sock", 100)
                    .is_err()
            );
            assert!(sb.breaker.consecutive_failures() >= 1);
        }
    }
}

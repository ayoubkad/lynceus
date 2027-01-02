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
    ArtifactId, ArtifactKind, ArtifactRecord, ArtifactStore, AttemptEvent, AttemptId,
    BaseAssessmentSnapshot, Budgets, CapabilityGrant, CapabilityRequest, ComparisonId,
    DecisionEngine, DecisionInput, DecisionRuleId, DefaultPolicyGate, Ed25519SealProvider, EventId,
    EvidenceBundle, FactStatus, FinalVerdict, FixComparisonInput, FsArtifactStore, GitCommitSha,
    JcsValue, LedgerStore, MitigationEvidence, MitigationStatus, NetworkMethod, NonEmptyString,
    ObligationState, OpaqueSymbolId, Operation, PatchStatus, PipelineState, PolicyGate, PolicySpec,
    PolicyVersion, ProofOrigin, Provenance, PureDecisionEngine, RecoveryAction, RemediationAdvice,
    Role, SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM, SEAL_SIGNATURE_ALGORITHM,
    SafeJsonInt, Seal, SealProvider, SecretRedactor, SessionId, Sha256Digest, SingleUseAuth,
    SingleUseAuthRequest, SourceType, SqliteLedgerStore, TargetResolution, TokenReservation,
    TrustLevel, TrustPolicy, VerdictSubject, VerificationExpectations, VerificationResult,
    attempt_context_to_jcs, decode_coverage_report, decode_decision_input, decode_evidence_bundle,
    decode_transition_envelope, decode_transition_guards, encode_coverage_report,
    encode_decision_output, encode_evidence_bundle, encode_seal, encode_transitions_prefix,
    parse_artifact_kind_label, parse_strict_json, publish_bundle_atomic_verified,
    recompute_coverage_status, sanitize_log, sanitize_markdown, sha256_digest, to_jcs_bytes,
    transition_effect_value, verify_bundle_offline,
};
use core_sandbox::{
    AuthorizedPatchDiff, BollardContainerEngine, BreakerState, CircuitBreaker, ContainerEngine,
    ContainerLifecycleHook, EphemeralPatchedDir, EvaluationContext, HardenedContainerSpec,
    NoopLifecycleHook, OracleSpec, ResourceQuotas, SandboxError, SandboxRunner, TrustedObservation,
    VerifiedCanary, evaluate_observation, materialize_ephemeral_patched_dir,
    materialize_ephemeral_readonly_dir, normalize_repo_rel_path, read_snapshot_files,
    run_isolation_canary_with_hook, validate_and_apply_diff_with_forbidden,
    validate_existing_snapshot_dir, verify_harness_dir_unchanged,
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

    pub(crate) fn snapshot_dir(&self) -> &Path {
        self.inner.snapshot_dir_for_rust_runtime()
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
        let mut resolved_arr = Vec::with_capacity(inv.resolved_dependencies.len());
        for rd in &inv.resolved_dependencies {
            let mut rm = BTreeMap::new();
            rm.insert("direct".into(), JcsValue::Bool(rd.direct));
            rm.insert("ecosystem".into(), JcsValue::String(rd.ecosystem.clone()));
            rm.insert("name".into(), JcsValue::String(rd.name.clone()));
            rm.insert(
                "source_file".into(),
                JcsValue::String(rd.source_file.clone()),
            );
            rm.insert("version".into(), JcsValue::String(rd.version.clone()));
            resolved_arr.push(JcsValue::Object(rm));
        }
        obj.insert(
            "resolved_dependencies".into(),
            JcsValue::Array(resolved_arr),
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
                    "summaries_digest".into(),
                    JcsValue::String(c.certificate_key.summaries_digest.as_str().into()),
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
        obj.insert(
            "summaries_digest".into(),
            JcsValue::String(bundle.summaries_digest.as_str().into()),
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

    /// Resolves an opaque symbol handle to snapshot-relative metadata without exposing host paths.
    pub(crate) fn lookup_symbol_location(&self, symbol_id: String) -> Result<String> {
        if symbol_id.len() > 128 {
            return Err(NapiError::new(
                Status::InvalidArg,
                "symbol_id exceeds maximum length (128 bytes)",
            ));
        }
        let sym = OpaqueSymbolId::parse(symbol_id)
            .map_err(|_| NapiError::new(Status::InvalidArg, "Invalid symbol_id"))?;
        let loc = self.inner.lookup_symbol(&sym).ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "Unknown symbol_id in snapshot index")
        })?;
        let mut obj = BTreeMap::new();
        obj.insert("end_line".into(), safe_int(loc.end_line as i64)?);
        obj.insert(
            "logical_path".into(),
            JcsValue::String(loc.logical_path.clone()),
        );
        obj.insert(
            "qualified_name".into(),
            JcsValue::String(loc.qualified_name.clone()),
        );
        obj.insert("start_line".into(), safe_int(loc.start_line as i64)?);
        obj.insert(
            "symbol_id".into(),
            JcsValue::String(sym.as_str().to_owned()),
        );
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
    evaluated_base_by_attempt: BTreeMap<(PathBuf, AttemptId), BaseAssessmentSnapshot>,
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
        if st.budgets.is_some() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "budget already initialized and cannot be reset",
            ));
        }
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
        let grant = CapabilityGrant::issue(
            SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?,
            parse_role(req_json_str(&map, "role")?)?,
            AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?,
            GitCommitSha::parse(req_json_str(&map, "revision_hex")?).map_err(to_napi_err)?,
            parse_operation(req_json_str(&map, "operation")?)?,
            req_json_u64(&map, "max_read_limit")?,
            req_json_u64(&map, "expires_at_ms")?,
        )
        .map_err(to_napi_err)?;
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
            grant.revoke();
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
                "method",
                "session_id",
                "payload_digest_hex",
                "nonce",
                "expires_at_ms",
            ],
        )?;
        let destination_raw = req_json_str(&map, "destination")?;
        let is_local_loopback = is_strict_loopback_destination(destination_raw)?;
        let nonce_raw = req_json_str(&map, "nonce")?.to_owned();
        let auth = SingleUseAuth::issue(
            parse_operation(req_json_str(&map, "operation")?)?,
            NonEmptyString::parse(destination_raw).map_err(to_napi_err)?,
            is_local_loopback,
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
        let mut guards = decode_transition_guards(guards_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;

        // A-02: ONLY seal_and_publish -> SqliteLedgerStore::seal_final_verdict may finalize.
        if matches!(envelope.event, AttemptEvent::CompleteSealing) || guards.seal_commit_succeeded {
            return Err(NapiError::new(
                Status::InvalidArg,
                "CompleteSealing and seal_commit_succeeded are forbidden via submit_transition; use seal_and_publish",
            ));
        }

        let is_fix_start_attempt = envelope.expected_state == PipelineState::Deciding
            && envelope.event == AttemptEvent::DecideNext
            && guards.fix_check_eligible;
        if guards.base_assessment.is_some() && !is_fix_start_attempt {
            return Err(NapiError::new(
                Status::InvalidArg,
                "base_assessment guard is only permitted when initiating FixStarted from Deciding",
            ));
        }
        if is_fix_start_attempt {
            let canon_ledger = std::fs::canonicalize(Path::new(&ledger_path)).map_err(|e| {
                NapiError::new(
                    Status::InvalidArg,
                    format!("ledger_path must exist and be canonicalizable for FixStarted: {e}"),
                )
            })?;
            let evaluated = {
                let st = self.inner.lock().map_err(|_| {
                    NapiError::new(Status::GenericFailure, "policy state lock poisoned")
                })?;
                st.evaluated_base_by_attempt
                    .get(&(canon_ledger, envelope.attempt_id.clone()))
                    .cloned()
            }
            .ok_or_else(|| {
                NapiError::new(
                    Status::InvalidArg,
                    "FixStarted requires a prior Rust-evaluated R-Impact base assessment for this ledger and attempt",
                )
            })?;
            if evaluated.rule_id != DecisionRuleId::RImpact
                || evaluated.verdict != FinalVerdict::DemonstratedImpact
                || !matches!(
                    evaluated.proof_origin,
                    ProofOrigin::RuntimeObserved | ProofOrigin::Both
                )
            {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "FixStarted requires Rust-evaluated R-Impact DemonstratedImpact base assessment",
                ));
            }
            if let Some(supplied) = &guards.base_assessment
                && supplied != &evaluated
            {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "caller-supplied base_assessment does not match Rust-evaluated base assessment",
                ));
            }
            guards.base_assessment = Some(evaluated);
        }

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

    /// Atomically validates, redacts, writes a CAS blob, and links it to `attempt_artifacts`
    /// pre-seal, enforcing `trust_policy.max_artifact_bytes` and non-terminal attempt state.
    pub(crate) fn put_and_link_artifact(&self, request_json: String) -> Result<String> {
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "put_and_link_artifact request must be a JSON object",
            ));
        };
        expect_allowed_keys(
            &map,
            &[
                "ledger_path",
                "cas_root",
                "attempt_id",
                "artifact_id",
                "kind",
                "payload_utf8",
                "trust_policy_json",
            ],
            &["origins"],
        )?;

        let ledger_path_str = req_json_str(&map, "ledger_path")?;
        let cas_root_str = req_json_str(&map, "cas_root")?;
        let attempt_id =
            AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?;
        let raw_artifact_id = req_json_str(&map, "artifact_id")?;
        if !is_valid_artifact_id(raw_artifact_id) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "invalid artifact_id: must be 1..=256 ASCII [A-Za-z0-9._-] without '..' or '.'",
            ));
        }
        let artifact_id = ArtifactId::parse(raw_artifact_id).map_err(to_napi_err)?;
        let kind = parse_artifact_kind_label(req_json_str(&map, "kind")?).map_err(to_napi_err)?;
        if matches!(
            kind,
            ArtifactKind::BundleManifest
                | ArtifactKind::SealEnvelope
                | ArtifactKind::TransitionPrefix
        ) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "put_and_link_artifact forbids BundleManifest, SealEnvelope, and TransitionPrefix kinds",
            ));
        }

        let tp_raw = req_json_str(&map, "trust_policy_json")?;
        if tp_raw.trim().is_empty() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "trust_policy_json must not be empty",
            ));
        }
        let tp = parse_trust_policy_json(tp_raw)?;

        let origins = opt_json_str_vec(&map, "origins")?
            .into_iter()
            .map(|s| parse_trust_level_label(&s))
            .collect::<Result<Vec<_>>>()?;

        let payload_utf8 = req_json_str(&map, "payload_utf8")?;
        let raw_bytes = payload_utf8.as_bytes();
        if raw_bytes.len() > tp.max_artifact_bytes {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "SizeLimitExceeded: artifact '{}' ({} bytes) exceeds trust_policy.max_artifact_bytes ({})",
                    artifact_id.as_str(),
                    raw_bytes.len(),
                    tp.max_artifact_bytes
                ),
            ));
        }

        let is_fix_diff = kind == ArtifactKind::PatchDiff;
        let red = redact_artifact_payload(raw_bytes, is_fix_diff);
        if is_fix_diff && (red.required_evidence_destroyed || red.redaction_count > 0) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "PatchDiff altered by secret redaction or truncation; refusing to persist (§3.3.5)",
            ));
        }
        if kind == ArtifactKind::CoverageReport
            && (red.required_evidence_destroyed || red.truncated)
        {
            return Err(NapiError::new(
                Status::InvalidArg,
                "CoverageReport redaction destroyed required evidence or truncated payload; refusing to persist",
            ));
        }
        if red.truncated {
            return Err(NapiError::new(
                Status::InvalidArg,
                "artifact payload truncated by SecretRedactor; refusing to persist",
            ));
        }
        if red.redacted_bytes.len() > tp.max_artifact_bytes {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "SizeLimitExceeded: redacted artifact '{}' ({} bytes) exceeds trust_policy.max_artifact_bytes ({})",
                    artifact_id.as_str(),
                    red.redacted_bytes.len(),
                    tp.max_artifact_bytes
                ),
            ));
        }

        // Validate ledger state and conflict check BEFORE opening or touching CAS.
        let ledger_path = Path::new(ledger_path_str);
        if !ledger_path.is_file() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "ledger_path must refer to an existing SQLite ledger file",
            ));
        }
        let mut ledger = SqliteLedgerStore::open(ledger_path).map_err(to_napi_err)?;
        let ctx = ledger
            .load_attempt(&attempt_id)
            .map_err(to_napi_err)?
            .ok_or_else(|| {
                NapiError::new(
                    Status::InvalidArg,
                    format!("unknown attempt_id '{}'", attempt_id.as_str()),
                )
            })?;
        if ctx.state.is_terminal() || ctx.state == PipelineState::PublicationBlocked {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "cannot link artifact into terminal or blocked attempt state {:?}",
                    ctx.state
                ),
            ));
        }

        let digest = red.redacted_digest.clone();
        let kind_str = format!("{:?}", kind);
        let expected_len = u64::try_from(red.redacted_bytes.len())
            .map_err(|_| NapiError::new(Status::InvalidArg, "artifact length overflow"))?;
        if let Some((existing_digest, existing_kind, existing_len)) = ledger
            .lookup_artifact_meta(&attempt_id, &artifact_id)
            .map_err(to_napi_err)?
            && (existing_digest != digest
                || existing_kind != kind_str
                || existing_len != expected_len)
        {
            return Err(NapiError::new(
                Status::InvalidArg,
                "attempt artifact_id already linked with conflicting digest, kind, or length",
            ));
        }
        if let Some((existing_kind, existing_len)) =
            ledger.lookup_digest_meta(&digest).map_err(to_napi_err)?
            && (existing_kind != kind_str || existing_len != expected_len)
        {
            return Err(NapiError::new(
                Status::InvalidArg,
                "ledger artifact row conflicts with existing digest",
            ));
        }

        let mut cas = FsArtifactStore::open_with_max_object_bytes(
            Path::new(cas_root_str),
            tp.max_artifact_bytes,
        )
        .map_err(to_napi_err)?;
        let prov = Provenance::new(
            origins,
            Vec::<ArtifactId>::new(),
            NonEmptyString::parse("put-and-link").map_err(to_napi_err)?,
            NonEmptyString::parse("1.0").map_err(to_napi_err)?,
        );
        let rec = cas
            .put_immutable(
                artifact_id.clone(),
                kind,
                &red.redacted_bytes,
                &digest,
                prov,
            )
            .map_err(to_napi_err)?;
        ledger
            .record_artifact_link(&attempt_id, &rec)
            .map_err(to_napi_err)?;

        let mut out = BTreeMap::new();
        out.insert(
            "artifact_id".into(),
            JcsValue::String(rec.id.as_str().to_owned()),
        );
        out.insert("byte_len".into(), safe_int(rec.length as i64)?);
        out.insert("kind".into(), JcsValue::String(format!("{:?}", rec.kind)));
        out.insert(
            "raw_sha256".into(),
            JcsValue::String(red.raw_digest.as_str().to_owned()),
        );
        out.insert(
            "redaction_count".into(),
            safe_int(red.redaction_count as i64)?,
        );
        out.insert(
            "sha256".into(),
            JcsValue::String(rec.digest.as_str().to_owned()),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Cleanly transitions a non-terminal attempt to `Aborted` via existing pure FSM events
    /// (`PriorityStop -> DecideNext -> CompleteSealing(false) -> AbandonPublication`).
    /// Leaves `Finalized`, `Aborted`, and `PublicationBlocked` attempts untouched.
    pub(crate) fn abort_attempt(
        &self,
        ledger_path: String,
        attempt_id: String,
        reason: String,
    ) -> Result<String> {
        let att_id = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let lp = Path::new(&ledger_path);
        if !lp.is_file() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "ledger_path must refer to an existing SQLite ledger file",
            ));
        }
        let mut ledger = SqliteLedgerStore::open(lp).map_err(to_napi_err)?;
        let mut ctx = ledger
            .load_attempt(&att_id)
            .map_err(to_napi_err)?
            .ok_or_else(|| {
                NapiError::new(Status::InvalidArg, "unknown attempt_id in abort_attempt")
            })?;
        let digest = sha256_digest(format!("abort:{}:{}", att_id.as_str(), reason).as_bytes());
        let mut append_step = |ctx: &mut core_policy::AttemptContext,
                               tag: &str,
                               event: AttemptEvent,
                               guards: core_policy::TransitionGuards|
         -> Result<()> {
            let ev_id = EventId::parse(format!("ev-{}-abort-{tag}", ctx.seq.saturating_add(1)))
                .map_err(to_napi_err)?;
            let env = core_policy::TransitionEnvelope {
                attempt_id: att_id.clone(),
                event_id: ev_id,
                expected_state: ctx.state,
                expected_seq: ctx.seq,
                payload_digest: digest.clone(),
                event,
            };
            let (next_ctx, _) = ledger.append_event(&env, &guards).map_err(to_napi_err)?;
            *ctx = next_ctx;
            Ok(())
        };

        if ctx.state.is_terminal() || ctx.state == PipelineState::PublicationBlocked {
            return attempt_ctx_to_jcs(&ctx);
        }
        if ctx.state.is_working() {
            append_step(
                &mut ctx,
                "stop",
                AttemptEvent::PriorityStop,
                core_policy::TransitionGuards::default(),
            )?;
        }
        if ctx.state == PipelineState::Deciding {
            append_step(
                &mut ctx,
                "seal",
                AttemptEvent::DecideNext,
                core_policy::TransitionGuards {
                    fix_check_eligible: false,
                    ..core_policy::TransitionGuards::default()
                },
            )?;
        }
        if ctx.state == PipelineState::Sealing {
            append_step(
                &mut ctx,
                "block",
                AttemptEvent::CompleteSealing,
                core_policy::TransitionGuards {
                    seal_commit_succeeded: false,
                    ..core_policy::TransitionGuards::default()
                },
            )?;
        }
        if ctx.state == PipelineState::PublicationBlocked {
            append_step(
                &mut ctx,
                "abandon",
                AttemptEvent::AbandonPublication,
                core_policy::TransitionGuards::default(),
            )?;
        }
        attempt_ctx_to_jcs(&ctx)
    }

    /// Transitions a `Sealing` attempt cleanly to `PublicationBlocked` via
    /// `CompleteSealing(seal_commit_succeeded = false)` without exposing `Finalized`.
    /// Leaves non-`Sealing` attempts untouched; rejects unknown `attempt_id`.
    pub(crate) fn block_publication(
        &self,
        ledger_path: String,
        attempt_id: String,
        reason: String,
    ) -> Result<String> {
        let att_id = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let lp = Path::new(&ledger_path);
        if !lp.is_file() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "ledger_path must refer to an existing SQLite ledger file",
            ));
        }
        let mut ledger = SqliteLedgerStore::open(lp).map_err(to_napi_err)?;
        let ctx = ledger
            .load_attempt(&att_id)
            .map_err(to_napi_err)?
            .ok_or_else(|| {
                NapiError::new(
                    Status::InvalidArg,
                    "unknown attempt_id in block_publication",
                )
            })?;
        if ctx.state != PipelineState::Sealing {
            return attempt_ctx_to_jcs(&ctx);
        }
        let digest = sha256_digest(format!("block:{}:{}", att_id.as_str(), reason).as_bytes());
        let ev_id = EventId::parse(format!("ev-{}-block-pub", ctx.seq.saturating_add(1)))
            .map_err(to_napi_err)?;
        let env = core_policy::TransitionEnvelope {
            attempt_id: att_id,
            event_id: ev_id,
            expected_state: PipelineState::Sealing,
            expected_seq: ctx.seq,
            payload_digest: digest,
            event: AttemptEvent::CompleteSealing,
        };
        let guards = core_policy::TransitionGuards {
            seal_commit_succeeded: false,
            ..core_policy::TransitionGuards::default()
        };
        let (next_ctx, _) = ledger.append_event(&env, &guards).map_err(to_napi_err)?;
        attempt_ctx_to_jcs(&next_ctx)
    }

    pub(crate) fn evaluate_decision(
        &self,
        input_json: String,
        ledger_path: Option<String>,
        cas_root: Option<String>,
    ) -> Result<String> {
        let input = decode_decision_input(input_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let output =
            core_policy::DecisionEngine::evaluate(&core_policy::PureDecisionEngine, &input)
                .map_err(to_napi_err)?;
        match (ledger_path, cas_root) {
            (None, None) => {}
            (Some(_), None) | (None, Some(_)) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "evaluate_decision requires both ledger_path and cas_root when caching evaluated base assessment",
                ));
            }
            (Some(lp), Some(cr)) => {
                let canon_ledger = std::fs::canonicalize(Path::new(&lp)).map_err(|e| {
                    NapiError::new(
                        Status::InvalidArg,
                        format!("ledger_path must exist and be canonicalizable: {e}"),
                    )
                })?;
                let cas_path = Path::new(&cr);
                if !cas_path.is_dir() {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "cas_root must be an existing directory",
                    ));
                }
                let ledger = SqliteLedgerStore::open(&canon_ledger).map_err(to_napi_err)?;
                let ctx = ledger
                    .load_attempt(&input.attempt_id)
                    .map_err(to_napi_err)?
                    .ok_or_else(|| {
                        NapiError::new(
                            Status::InvalidArg,
                            "attempt not found in ledger for evaluate_decision",
                        )
                    })?;
                let cas = FsArtifactStore::open(cas_path).map_err(to_napi_err)?;

                let mut required_refs: BTreeSet<ArtifactId> =
                    output.base_assessment.evidence_refs.clone();
                for fact in &output.facts {
                    if fact.status == FactStatus::Admissible {
                        required_refs.extend(fact.evidence_refs.iter().cloned());
                    }
                }
                if let Some(fc) = &input.fix_comparison {
                    for run in fc
                        .before_security
                        .runs
                        .iter()
                        .chain(&fc.before_regression.runs)
                        .chain(&fc.after_security.runs)
                        .chain(&fc.after_regression.runs)
                    {
                        required_refs.insert(run.expected_ref.clone());
                        if let Some(obs) = &run.observed_ref {
                            let (_, obs_kind, _) = ledger
                                .lookup_artifact_meta(&input.attempt_id, obs)
                                .map_err(to_napi_err)?
                                .ok_or_else(|| {
                                    NapiError::new(
                                        Status::InvalidArg,
                                        format!(
                                            "ComparisonSeries observed_ref '{}' is not linked to attempt in ledger",
                                            obs.as_str()
                                        ),
                                    )
                                })?;
                            if obs_kind != "RunRecord" {
                                return Err(NapiError::new(
                                    Status::InvalidArg,
                                    format!(
                                        "ComparisonSeries observed_ref '{}' must have kind RunRecord, got '{obs_kind}'",
                                        obs.as_str()
                                    ),
                                ));
                            }
                            required_refs.insert(obs.clone());
                        }
                    }
                }
                for rem in &output.remediation {
                    if let RemediationAdvice::Tier2VerifiedPatch {
                        patch_ref,
                        diff_digest,
                    } = rem
                    {
                        let (linked_digest, linked_kind, _) = ledger
                            .lookup_artifact_meta(&input.attempt_id, patch_ref)
                            .map_err(to_napi_err)?
                            .ok_or_else(|| {
                                NapiError::new(
                                    Status::InvalidArg,
                                    format!(
                                        "Tier2VerifiedPatch patch_ref '{}' is not linked to attempt in ledger",
                                        patch_ref.as_str()
                                    ),
                                )
                            })?;
                        if linked_kind != "PatchDiff" {
                            return Err(NapiError::new(
                                Status::InvalidArg,
                                format!(
                                    "Tier2VerifiedPatch patch_ref '{}' must have kind PatchDiff, got '{linked_kind}'",
                                    patch_ref.as_str()
                                ),
                            ));
                        }
                        if &linked_digest != diff_digest {
                            return Err(NapiError::new(
                                Status::InvalidArg,
                                "Tier2VerifiedPatch diff_digest does not match linked PatchDiff artifact digest",
                            ));
                        }
                        if input.fix_comparison.as_ref().map(|c| &c.diff_digest)
                            != Some(diff_digest)
                        {
                            return Err(NapiError::new(
                                Status::InvalidArg,
                                "Tier2VerifiedPatch diff_digest does not match fix_comparison.diff_digest",
                            ));
                        }
                        required_refs.insert(patch_ref.clone());
                    }
                }
                for art_id in &required_refs {
                    let digest = ledger
                        .lookup_artifact_digest(&input.attempt_id, art_id)
                        .map_err(to_napi_err)?
                        .ok_or_else(|| {
                            NapiError::new(
                                Status::InvalidArg,
                                format!(
                                    "referenced fact artifact '{}' is not linked to attempt in ledger",
                                    art_id.as_str()
                                ),
                            )
                        })?;
                    let _ = cas.get_verified(&digest).map_err(|e| {
                        NapiError::new(
                            Status::InvalidArg,
                            format!(
                                "referenced fact artifact '{}' failed CAS verification: {e}",
                                art_id.as_str()
                            ),
                        )
                    })?;
                }

                let snapshot = BaseAssessmentSnapshot {
                    rule_id: output.base_assessment.rule_id,
                    verdict: output.base_assessment.verdict,
                    proof_origin: output.base_assessment.proof_origin,
                };
                if let Some(frozen) = &ctx.frozen_base_assessment
                    && frozen != &snapshot
                {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "attempt base assessment is already frozen in ledger with a different snapshot",
                    ));
                }

                let key = (canon_ledger, input.attempt_id);
                let mut st = self.inner.lock().map_err(|_| {
                    NapiError::new(Status::GenericFailure, "policy state lock poisoned")
                })?;
                if let Some(existing) = st.evaluated_base_by_attempt.get(&key) {
                    if existing != &snapshot {
                        return Err(NapiError::new(
                            Status::InvalidArg,
                            "evaluated base assessment is write-once and already frozen for this ledger and attempt",
                        ));
                    }
                } else {
                    st.evaluated_base_by_attempt.insert(key, snapshot);
                }
            }
        }
        let bytes = encode_decision_output(&output).map_err(to_napi_err)?;
        String::from_utf8(bytes)
            .map_err(|e| NapiError::new(Status::GenericFailure, format!("UTF-8 error: {e}")))
    }

    pub(crate) fn builtin_summaries_digest(&self) -> String {
        core_intel::DependencySummaryCatalog::builtin()
            .digest()
            .as_str()
            .to_owned()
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
        // M6B-P2-05: Validate EVERY artifact_id referenced in bundle strictly before any CAS/SQLite write.
        validate_bundle_artifact_ids(&bundle)?;
        // M6B-02 / M6B-P2-02 / M6B-P2-09: Redact ALL free-text manifest fields (incl. fixed-point escapes)
        // before precheck, digesting, or signing; preserve distinct caveats differing only by redacted secret.
        redact_bundle_free_text(&mut bundle)?;

        let cov_val = map.get("coverage_report").ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "missing required field 'coverage_report'",
            )
        })?;
        let cov_raw_report = decode_coverage_report(&to_jcs_bytes(cov_val), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let cov_raw_bytes = encode_coverage_report(&cov_raw_report).map_err(to_napi_err)?;
        // S8 / F-E / M6B-02: Redact serialized coverage_report bytes (incl. decoded JSON escapes) before persisting.
        let cov_red = redact_artifact_payload(&cov_raw_bytes, false);
        if cov_red.required_evidence_destroyed || cov_red.truncated {
            return Err(NapiError::new(
                Status::InvalidArg,
                "coverage_report redaction destroyed required evidence or truncated JSON; refusing to seal",
            ));
        }
        let cov_report = decode_coverage_report(&cov_red.redacted_bytes, MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let cov_bytes = encode_coverage_report(&cov_report).map_err(to_napi_err)?;

        let budgets_val = map.get("budgets").ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "missing required field 'budgets'")
        })?;
        // A-03 / M6B-02 / M6B-P2-07: Redact serialized budgets bytes and refuse truncation.
        let budgets_raw_bytes = to_jcs_bytes(budgets_val);
        let budgets_red = redact_artifact_payload(&budgets_raw_bytes, false);
        if budgets_red.truncated {
            return Err(NapiError::new(
                Status::InvalidArg,
                "budgets payload truncated by SecretRedactor; refusing to seal",
            ));
        }

        let mut ledger = SqliteLedgerStore::open(Path::new(ledger_path)).map_err(to_napi_err)?;
        let ctx = ledger
            .load_attempt(&bundle.attempt_id)
            .map_err(to_napi_err)?
            .ok_or_else(|| NapiError::new(Status::GenericFailure, "attempt not found"))?;
        if ctx.state != PipelineState::Sealing {
            return Err(NapiError::new(
                Status::GenericFailure,
                format!(
                    "seal_and_publish requires attempt in Sealing state (got {:?})",
                    ctx.state
                ),
            ));
        }
        let frozen_seq = ctx.frozen_seq.ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "missing frozen_seq in Sealing state",
            )
        })?;
        if bundle.frozen_seq != frozen_seq {
            return Err(NapiError::new(
                Status::InvalidArg,
                "bundle.frozen_seq does not match ledger frozen_seq",
            ));
        }

        // Pre-validate and redact all extra_artifacts BEFORE any CAS or SQLite writes.
        struct PreparedExtra {
            id: ArtifactId,
            kind: ArtifactKind,
            bytes: Vec<u8>,
            origins: Vec<TrustLevel>,
        }
        let mut planned_ids: BTreeSet<ArtifactId> = BTreeSet::new();
        let insert_planned = |set: &mut BTreeSet<ArtifactId>, id: &ArtifactId| -> Result<()> {
            if !set.insert(id.clone()) {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    format!("duplicate artifact id '{}' in bundle", id.as_str()),
                ));
            }
            Ok(())
        };
        insert_planned(&mut planned_ids, &bundle.coverage_report_ref)?;
        insert_planned(&mut planned_ids, &bundle.budgets_ref)?;
        insert_planned(&mut planned_ids, &bundle.transitions_ref)?;

        let routing_bytes = match (bundle.routing_ref.as_ref(), map.get("routing")) {
            (Some(routing_id), Some(routing_val)) if !matches!(routing_val, JcsValue::Null) => {
                insert_planned(&mut planned_ids, routing_id)?;
                // S8 / F-E / M6B-02: Redact serialized routing bytes (incl. decoded JSON escapes) before persisting to CAS.
                let raw = to_jcs_bytes(routing_val);
                let red = redact_artifact_payload(&raw, false);
                if red.required_evidence_destroyed || red.truncated {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "routing payload redaction destroyed required evidence or truncated JSON; refusing to seal",
                    ));
                }
                Some((routing_id.clone(), red.redacted_bytes))
            }
            _ => None,
        };
        let cert_bytes = match (
            bundle.static_certificate_ref.as_ref(),
            map.get("static_certificate"),
        ) {
            (Some(cert_id), Some(cert_val)) if !matches!(cert_val, JcsValue::Null) => {
                insert_planned(&mut planned_ids, cert_id)?;
                // S8 / F-E / M6B-02: Redact serialized static_certificate bytes (incl. decoded JSON escapes) before persisting to CAS.
                let raw = to_jcs_bytes(cert_val);
                let red = redact_artifact_payload(&raw, false);
                if red.required_evidence_destroyed || red.truncated {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "static_certificate payload redaction destroyed required evidence or truncated JSON; refusing to seal",
                    ));
                }
                Some((cert_id.clone(), red.redacted_bytes))
            }
            _ => None,
        };

        let mut prepared_extras: Vec<PreparedExtra> = Vec::new();
        if let Some(extras_val) = map.get("extra_artifacts")
            && !matches!(extras_val, JcsValue::Null)
        {
            let JcsValue::Array(extras) = extras_val else {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "extra_artifacts must be an array",
                ));
            };
            for item in extras {
                let JcsValue::Object(em) = item else {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "extra_artifacts items must be objects",
                    ));
                };
                expect_exact_keys(em, &["id", "kind", "content_utf8", "origins"])?;
                let raw_id = req_json_str(em, "id")?;
                if !is_valid_artifact_id(raw_id) {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "invalid artifact_id: must be 1..=256 ASCII [A-Za-z0-9._-] without '..' or '.'",
                    ));
                }
                let id = ArtifactId::parse(raw_id).map_err(to_napi_err)?;
                let kind =
                    parse_artifact_kind_label(req_json_str(em, "kind")?).map_err(to_napi_err)?;
                // A-03: Reject self-referencing manifest/seal kinds inside extra_artifacts (§9.1).
                if matches!(
                    kind,
                    ArtifactKind::BundleManifest | ArtifactKind::SealEnvelope
                ) {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "extra_artifacts must not contain BundleManifest or SealEnvelope (§9.1)",
                    ));
                }
                insert_planned(&mut planned_ids, &id)?;
                let raw_content = req_json_str(em, "content_utf8")?;
                let is_fix_diff = kind == ArtifactKind::PatchDiff;
                let red = redact_artifact_payload(raw_content.as_bytes(), is_fix_diff);
                // §3.3.5 / M6B-02 / M6B-P2-07: Fail closed on altered PatchDiff, CoverageReport destruction, or ANY truncation.
                if is_fix_diff && (red.required_evidence_destroyed || red.redaction_count > 0) {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "PatchDiff altered by secret redaction or truncation; refusing to seal (§3.3.5)",
                    ));
                }
                if kind == ArtifactKind::CoverageReport && red.required_evidence_destroyed {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "CoverageReport redaction destroyed required evidence; refusing to seal",
                    ));
                }
                if red.truncated {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "artifact payload truncated by SecretRedactor; refusing to seal",
                    ));
                }
                let origins = opt_json_str_vec(em, "origins")?
                    .into_iter()
                    .map(|s| parse_trust_level_label(&s))
                    .collect::<Result<Vec<_>>>()?;
                prepared_extras.push(PreparedExtra {
                    id,
                    kind,
                    bytes: red.redacted_bytes,
                    origins,
                });
            }
        }

        // Parse REQUIRED real TrustPolicy and optional explicit Tier 3 opt-in flag BEFORE any CAS writes (M6A-01).
        let explicit_allow_tier3 = match map.get("allow_unverified_guidance_tier3") {
            None | Some(JcsValue::Null) => None,
            Some(JcsValue::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "allow_unverified_guidance_tier3 must be a boolean",
                ));
            }
        };
        let tp_raw = match map.get("trust_policy_json") {
            Some(JcsValue::String(s)) if !s.trim().is_empty() => s,
            None | Some(JcsValue::Null) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "missing required field 'trust_policy_json'",
                ));
            }
            Some(JcsValue::String(_)) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "trust_policy_json must not be empty",
                ));
            }
            Some(_) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "trust_policy_json must be a JSON string",
                ));
            }
        };
        let tp = parse_trust_policy_json(tp_raw)?;

        let signer =
            Ed25519SealProvider::load_key(Path::new(key_path), key_id).map_err(to_napi_err)?;

        if !tp.revocation_state_fresh {
            return Err(NapiError::new(
                Status::InvalidArg,
                "trust_policy revocation state is stale; refusing to seal",
            ));
        }
        if tp.revoked_key_ids.contains(signer.public_key_id()) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "signing key '{}' is revoked in trust_policy; refusing to seal",
                    signer.public_key_id().as_str()
                ),
            ));
        }
        match tp.allowed_keys.get(signer.public_key_id()) {
            Some(expected_pk) if expected_pk == &signer.public_key_bytes() => {}
            Some(_) => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "signing key bytes do not match trust_policy allowed_keys",
                ));
            }
            None => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    format!(
                        "signing key '{}' is not present in trust_policy allowed_keys",
                        signer.public_key_id().as_str()
                    ),
                ));
            }
        }
        let tp_spec = tp
            .trusted_policies
            .get(&(bundle.policy_version.clone(), bundle.policy_digest.clone()))
            .ok_or_else(|| {
                NapiError::new(
                    Status::InvalidArg,
                    "bundle policy (version, digest) is not authorized in trust_policy",
                )
            })?
            .clone();
        if tp_spec.is_watch_mode {
            return Err(NapiError::new(
                Status::InvalidArg,
                "watch mode policy is forbidden in v0.1 seal_and_publish",
            ));
        }
        if explicit_allow_tier3 == Some(true) && !tp_spec.allow_unverified_guidance_tier3 {
            return Err(NapiError::new(
                Status::InvalidArg,
                "allow_unverified_guidance_tier3=true cannot widen trust_policy",
            ));
        }
        let policy_spec = PolicySpec {
            version: tp_spec.version.clone(),
            digest: tp_spec.digest.clone(),
            max_seal_retries: tp_spec.max_seal_retries,
            allow_unverified_guidance_tier3: explicit_allow_tier3
                .unwrap_or(tp_spec.allow_unverified_guidance_tier3),
            is_watch_mode: false,
        };
        let trust_policy = tp;

        // A-03: Recompute and verify coverage, references (incl. ArtifactKind & Tier2VerifiedPatch),
        // frozen base, and pure decision matrix BEFORE writing any artifact to CAS, recording
        // seal_intent, signing, or committing.
        let prefix = ledger
            .load_transitions_prefix(&bundle.attempt_id, frozen_seq)
            .map_err(to_napi_err)?;
        let prefix_bytes = encode_transitions_prefix(&prefix).map_err(to_napi_err)?;
        let mut planned_meta: BTreeMap<ArtifactId, (ArtifactKind, Sha256Digest)> = BTreeMap::new();
        planned_meta.insert(
            bundle.coverage_report_ref.clone(),
            (ArtifactKind::CoverageReport, sha256_digest(&cov_bytes)),
        );
        planned_meta.insert(
            bundle.budgets_ref.clone(),
            (
                ArtifactKind::StaticEvidence,
                sha256_digest(&budgets_red.redacted_bytes),
            ),
        );
        if let Some((routing_id, bytes)) = &routing_bytes {
            planned_meta.insert(
                routing_id.clone(),
                (ArtifactKind::StaticEvidence, sha256_digest(bytes)),
            );
        }
        if let Some((cert_id, bytes)) = &cert_bytes {
            planned_meta.insert(
                cert_id.clone(),
                (ArtifactKind::StaticEvidence, sha256_digest(bytes)),
            );
        }
        for extra in &prepared_extras {
            planned_meta.insert(extra.id.clone(), (extra.kind, sha256_digest(&extra.bytes)));
        }
        planned_meta.insert(
            bundle.transitions_ref.clone(),
            (ArtifactKind::TransitionPrefix, sha256_digest(&prefix_bytes)),
        );
        precheck_bundle_before_seal(
            &bundle,
            &cov_report,
            &policy_spec,
            &planned_meta,
            ctx.frozen_base_assessment.as_ref(),
        )?;

        // P2-07: Enforce artifact, seal envelope, and canonical manifest size limits BEFORE
        // opening CAS or writing any CAS file / SQLite attempt_artifacts row.
        let min_seal_bytes = encode_seal(&Seal {
            domain: SEAL_DOMAIN.to_owned(),
            canonicalization_version: SEAL_CANONICALIZATION.to_owned(),
            hash_algorithm: SEAL_HASH_ALGORITHM.to_owned(),
            signature_algorithm: SEAL_SIGNATURE_ALGORITHM.to_owned(),
            key_id: signer.public_key_id().clone(),
            sealed_at_rfc3339: sealed_at.clone(),
            bundle_digest: Sha256Digest::parse("0".repeat(64)).map_err(to_napi_err)?,
            signature_b64: NonEmptyString::parse("A".repeat(88)).map_err(to_napi_err)?,
        })
        .map_err(to_napi_err)?
        .len();
        if min_seal_bytes > trust_policy.max_seal_bytes {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "SizeLimitExceeded: seal envelope ({min_seal_bytes} bytes) exceeds trust_policy.max_seal_bytes ({})",
                    trust_policy.max_seal_bytes
                ),
            ));
        }

        let check_artifact_size = |id: &ArtifactId, byte_len: usize| -> Result<()> {
            if byte_len > trust_policy.max_artifact_bytes {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    format!(
                        "SizeLimitExceeded: artifact '{}' ({byte_len} bytes) exceeds trust_policy.max_artifact_bytes ({})",
                        id.as_str(),
                        trust_policy.max_artifact_bytes
                    ),
                ));
            }
            Ok(())
        };
        let make_preview_rec = |id: ArtifactId,
                                kind: ArtifactKind,
                                bytes: &[u8],
                                origins: Vec<TrustLevel>,
                                transform_id: &str|
         -> Result<ArtifactRecord> {
            check_artifact_size(&id, bytes.len())?;
            let digest = sha256_digest(bytes);
            let prov = Provenance::new(
                origins,
                Vec::<ArtifactId>::new(),
                NonEmptyString::parse(transform_id).map_err(to_napi_err)?,
                NonEmptyString::parse("1.0").map_err(to_napi_err)?,
            );
            Ok(ArtifactRecord {
                id,
                kind,
                digest,
                length: u64::try_from(bytes.len())
                    .map_err(|_| NapiError::new(Status::InvalidArg, "artifact length overflow"))?,
                provenance: prov,
            })
        };

        let mut preview_artifacts = Vec::with_capacity(prepared_extras.len() + 5);
        preview_artifacts.push(make_preview_rec(
            bundle.coverage_report_ref.clone(),
            ArtifactKind::CoverageReport,
            &cov_bytes,
            vec![TrustLevel::UntrustedRepo],
            "coverage-builder",
        )?);
        preview_artifacts.push(make_preview_rec(
            bundle.budgets_ref.clone(),
            ArtifactKind::StaticEvidence,
            &budgets_red.redacted_bytes,
            Vec::new(),
            "budget-tracker",
        )?);
        if let Some((routing_id, bytes)) = &routing_bytes {
            preview_artifacts.push(make_preview_rec(
                routing_id.clone(),
                ArtifactKind::StaticEvidence,
                bytes,
                Vec::new(),
                "model-router",
            )?);
        }
        if let Some((cert_id, bytes)) = &cert_bytes {
            preview_artifacts.push(make_preview_rec(
                cert_id.clone(),
                ArtifactKind::StaticEvidence,
                bytes,
                vec![TrustLevel::UntrustedRepo],
                "static-gate",
            )?);
        }
        for extra in &prepared_extras {
            preview_artifacts.push(make_preview_rec(
                extra.id.clone(),
                extra.kind,
                &extra.bytes,
                extra.origins.clone(),
                "seal-artifact",
            )?);
        }
        preview_artifacts.push(make_preview_rec(
            bundle.transitions_ref.clone(),
            ArtifactKind::TransitionPrefix,
            &prefix_bytes,
            Vec::new(),
            "ledger-prefix",
        )?);

        let mut preview_bundle = bundle.clone();
        preview_bundle.frozen_seq = frozen_seq;
        preview_bundle.artifacts = preview_artifacts;
        let preview_manifest_len = encode_evidence_bundle(&preview_bundle)
            .map_err(to_napi_err)?
            .len();
        if preview_manifest_len > trust_policy.max_manifest_bytes {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!(
                    "SizeLimitExceeded: manifest ({preview_manifest_len} bytes) exceeds trust_policy.max_manifest_bytes ({})",
                    trust_policy.max_manifest_bytes
                ),
            ));
        }

        // M6B-03 / M6B-P2-01 / M6B-P2-05: Pre-check EVERY planned artifact both internally
        // (unique artifact_id + consistent (kind, length) per digest) and against existing ledger
        // links and rows BEFORE opening or writing ANY blob to CAS so conflicts leave zero orphans.
        let mut seen_ids: BTreeSet<ArtifactId> = BTreeSet::new();
        let mut seen_digests: BTreeMap<Sha256Digest, (String, u64)> = BTreeMap::new();
        for rec in &preview_bundle.artifacts {
            if !is_valid_artifact_id(rec.id.as_str()) {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "invalid artifact_id: must be 1..=256 ASCII [A-Za-z0-9._-] without '..' or '.'",
                ));
            }
            if !seen_ids.insert(rec.id.clone()) {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    format!("duplicate artifact id '{}' in bundle", rec.id.as_str()),
                ));
            }
            let kind_str = format!("{:?}", rec.kind);
            if let Some((prev_kind, prev_len)) = seen_digests.get(&rec.digest) {
                if prev_kind != &kind_str || *prev_len != rec.length {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "artifact integrity conflict: duplicate digest with conflicting kind or length in bundle",
                    ));
                }
            } else {
                seen_digests.insert(rec.digest.clone(), (kind_str.clone(), rec.length));
            }
            if let Some((existing_digest, existing_kind, existing_len)) = ledger
                .lookup_artifact_meta(&bundle.attempt_id, &rec.id)
                .map_err(to_napi_err)?
                && (existing_digest != rec.digest
                    || existing_kind != kind_str
                    || existing_len != rec.length)
            {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "artifact integrity conflict: pre-linked attempt artifact conflicts with seal payload",
                ));
            }
            if let Some((existing_kind, existing_len)) = ledger
                .lookup_digest_meta(&rec.digest)
                .map_err(to_napi_err)?
                && (existing_kind != kind_str || existing_len != rec.length)
            {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "artifact integrity conflict: ledger artifact row conflicts with existing digest",
                ));
            }
        }

        let mut cas = FsArtifactStore::open(Path::new(cas_root)).map_err(to_napi_err)?;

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
            &budgets_red.redacted_bytes,
            Vec::new(),
            "budget-tracker",
        )?);

        if let Some((routing_id, bytes)) = routing_bytes {
            artifacts.push(store_and_link(
                &mut ledger,
                &mut cas,
                &bundle.attempt_id,
                routing_id,
                ArtifactKind::StaticEvidence,
                &bytes,
                Vec::new(),
                "model-router",
            )?);
        }
        if let Some((cert_id, bytes)) = cert_bytes {
            artifacts.push(store_and_link(
                &mut ledger,
                &mut cas,
                &bundle.attempt_id,
                cert_id,
                ArtifactKind::StaticEvidence,
                &bytes,
                vec![TrustLevel::UntrustedRepo],
                "static-gate",
            )?);
        }
        for extra in prepared_extras {
            artifacts.push(store_and_link(
                &mut ledger,
                &mut cas,
                &bundle.attempt_id,
                extra.id,
                extra.kind,
                &extra.bytes,
                extra.origins,
                "seal-artifact",
            )?);
        }
        bundle.artifacts = artifacts;

        let expectations = VerificationExpectations {
            expected_attempt_id: bundle.attempt_id.clone(),
            expected_candidate_id: Some(bundle.candidate_id.clone()),
            expected_repo_revision: Some(bundle.repo_revision.clone()),
            expected_bundle_digest: None,
        };

        let (sealed_record, manifest_bytes, seal_bytes) = publish_bundle_atomic_verified(
            &mut ledger,
            &mut cas,
            &signer,
            &bundle,
            sealed_at,
            seal_event_id,
            block_event_id,
            &trust_policy,
            &expectations,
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

struct LedgerContainerHook {
    ledger_path: PathBuf,
    now_ms: u64,
}

impl ContainerLifecycleHook for LedgerContainerHook {
    fn on_container_created(
        &mut self,
        attempt_id: &AttemptId,
        container_id: &str,
        purpose: &str,
    ) -> std::result::Result<(), SandboxError> {
        let mut ledger = SqliteLedgerStore::open(&self.ledger_path)
            .map_err(|e| SandboxError::DaemonError(format!("open ledger for persist: {e}")))?;
        ledger
            .register_sandbox_container(attempt_id, container_id, purpose, self.now_ms)
            .map_err(|e| SandboxError::DaemonError(format!("persist sandbox container: {e}")))
    }

    fn on_container_removed(
        &mut self,
        container_id: &str,
    ) -> std::result::Result<(), SandboxError> {
        let mut ledger = SqliteLedgerStore::open(&self.ledger_path)
            .map_err(|e| SandboxError::DaemonError(format!("open ledger for removal: {e}")))?;
        let _ = ledger
            .mark_sandbox_container_removed(container_id, self.now_ms)
            .map_err(|e| {
                SandboxError::DaemonError(format!("mark sandbox container removed: {e}"))
            })?;
        Ok(())
    }
}

pub(crate) struct SandboxState {
    breaker: CircuitBreaker,
    verified_canary: Option<VerifiedCanary>,
    bound_snapshot_root: Option<PathBuf>,
}

impl SandboxState {
    pub(crate) fn new(failure_threshold: u32, cooldown_ms: f64) -> Result<Self> {
        let cd = validate_safe_u64(cooldown_ms)?;
        let breaker = CircuitBreaker::new(failure_threshold, cd).map_err(to_napi_err)?;
        Ok(Self {
            breaker,
            verified_canary: None,
            bound_snapshot_root: None,
        })
    }

    pub(crate) fn bind_session(&mut self, session: &RepoSessionState) -> Result<()> {
        let canon =
            validate_existing_snapshot_dir(session.snapshot_dir(), None).map_err(to_napi_err)?;
        if self.bound_snapshot_root.as_ref() != Some(&canon) {
            self.verified_canary = None;
        }
        self.bound_snapshot_root = Some(canon);
        Ok(())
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
        if let Some(root) = self.bound_snapshot_root.as_deref() {
            let _ = validate_existing_snapshot_dir(Path::new(&spec.repo_ro_host_path), Some(root))
                .map_err(to_napi_err)?;
        }
        let _ = BollardContainerEngine::build_create_body(&spec).map_err(to_napi_err)?;
        Ok(true)
    }

    /// Returns the shell-free canonical Python 3 isolation canary argv vector (§7.1).
    pub(crate) fn default_canary_argv(&self) -> Result<String> {
        let argv = core_sandbox::default_python_canary_argv()
            .into_iter()
            .map(JcsValue::String)
            .collect();
        to_jcs_string(&JcsValue::Array(argv))
    }

    /// Computes canonical SHA-256 test digest over argv and every repo-relative file
    /// referenced by argv in the bound immutable snapshot (never the host working tree).
    pub(crate) fn compute_test_command_digest(&self, argv_json: String) -> Result<String> {
        let root = self.bound_snapshot_root.as_deref().ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "compute_test_command_digest requires bind_session first",
            )
        })?;
        let val =
            parse_strict_json(argv_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Array(arr) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "argv_json must be a JSON array of strings",
            ));
        };
        let mut argv = Vec::with_capacity(arr.len());
        for item in arr {
            let JcsValue::String(s) = item else {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "argv_json entries must be strings",
                ));
            };
            argv.push(s);
        }
        if argv.is_empty() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "argv_json must be non-empty",
            ));
        }
        let (snapshot_files, _) = read_snapshot_files(root, Some(root)).map_err(to_napi_err)?;
        let harness_paths = extract_harness_paths_from_argv(&argv, &snapshot_files);
        let mut files_json = Vec::with_capacity(harness_paths.len());
        let mut path_list = Vec::with_capacity(harness_paths.len());
        for rel in &harness_paths {
            if let Some(bytes) = snapshot_files.get(rel) {
                let mut fo = BTreeMap::new();
                fo.insert("path".into(), JcsValue::String(rel.clone()));
                fo.insert(
                    "sha256".into(),
                    JcsValue::String(sha256_digest(bytes).as_str().to_owned()),
                );
                files_json.push(JcsValue::Object(fo));
                path_list.push(JcsValue::String(rel.clone()));
            }
        }
        let mut digest_input = BTreeMap::new();
        digest_input.insert(
            "argv".into(),
            JcsValue::Array(argv.into_iter().map(JcsValue::String).collect()),
        );
        digest_input.insert("files".into(), JcsValue::Array(files_json));
        let test_digest = sha256_digest(&to_jcs_bytes(&JcsValue::Object(digest_input)));

        let mut out = BTreeMap::new();
        out.insert("referenced_paths".into(), JcsValue::Array(path_list));
        out.insert(
            "test_digest".into(),
            JcsValue::String(test_digest.as_str().to_owned()),
        );
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Validates and previews a unified diff strictly against the bound immutable snapshot
    /// directory (rejecting secrets, traversal, `.git*`, `.github/`, forbidden harness paths,
    /// symlinks, binary patches, mode changes, duplicates, and caller `base_files`) without mutating disk.
    pub(crate) fn validate_and_apply_patch_preview(&self, request_json: String) -> Result<String> {
        let root = self.bound_snapshot_root.as_deref().ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "validate_and_apply_patch_preview requires bind_session first",
            )
        })?;
        let val =
            parse_strict_json(request_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "validate_and_apply_patch_preview request must be a JSON object",
            ));
        };
        expect_allowed_keys(
            &map,
            &["unified_diff", "allowed_paths"],
            &["forbidden_paths"],
        )?;
        let unified_diff_str = req_json_str(&map, "unified_diff")?;
        let diff_red = redact_artifact_payload(unified_diff_str.as_bytes(), true);
        if diff_red.redaction_count > 0
            || diff_red.required_evidence_destroyed
            || diff_red.truncated
        {
            return Err(NapiError::new(
                Status::InvalidArg,
                "RedactionBlocked: patch diff contains secret material or required truncation (§3.3.5)",
            ));
        }
        let allowed_paths: BTreeSet<String> = opt_json_str_vec(&map, "allowed_paths")?
            .into_iter()
            .collect();
        if allowed_paths.is_empty() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "allowed_paths must be non-empty",
            ));
        }
        let mut forbidden_paths: BTreeSet<String> = BTreeSet::new();
        if map.contains_key("forbidden_paths") {
            for raw in opt_json_str_vec(&map, "forbidden_paths")? {
                let norm = normalize_repo_rel_path(&raw).map_err(|e| {
                    NapiError::new(
                        Status::InvalidArg,
                        format!("invalid forbidden_paths entry '{raw}': {e}"),
                    )
                })?;
                forbidden_paths.insert(norm);
            }
        }
        let (snapshot_files, _) = read_snapshot_files(root, Some(root)).map_err(to_napi_err)?;
        let applied = validate_and_apply_diff_with_forbidden(
            &snapshot_files,
            &AuthorizedPatchDiff {
                unified_diff: unified_diff_str.as_bytes().to_vec(),
                allowed_paths,
            },
            &forbidden_paths,
            &SecretRedactor::default(),
        )
        .map_err(to_napi_err)?;
        let mut out = BTreeMap::new();
        out.insert(
            "applied_tree_digest".into(),
            JcsValue::String(applied.applied_tree_digest.as_str().to_owned()),
        );
        out.insert(
            "diff_digest".into(),
            JcsValue::String(applied.diff_digest.as_str().to_owned()),
        );
        out.insert(
            "modified_paths".into(),
            JcsValue::Array(
                applied
                    .modified_paths
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        out.insert("valid".into(), JcsValue::Bool(true));
        to_jcs_string(&JcsValue::Object(out))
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
        expect_allowed_keys(
            &map,
            &["attempt_id", "canary_name", "now_ms", "spec"],
            &["ledger_path", "docker_socket"],
        )?;
        let now_ms = req_json_u64(&map, "now_ms")?;
        let docker_socket = opt_json_str(&map, "docker_socket")?;
        let engine = match BollardContainerEngine::connect_local_or_socket(docker_socket) {
            Ok(e) => e,
            Err(err) => {
                self.verified_canary = None;
                self.breaker.disable_session_permanently(err.to_string());
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        self.run_isolation_canary_with_engine(&engine, &map)
    }

    fn run_isolation_canary_with_engine(
        &mut self,
        engine: &dyn ContainerEngine,
        map: &BTreeMap<String, JcsValue>,
    ) -> Result<String> {
        let attempt_id = AttemptId::parse(req_json_str(map, "attempt_id")?).map_err(to_napi_err)?;
        let canary_name = req_json_str(map, "canary_name")?;
        let now_ms = req_json_u64(map, "now_ms")?;
        let spec_val = map
            .get("spec")
            .ok_or_else(|| NapiError::new(Status::InvalidArg, "missing required field 'spec'"))?;
        let spec = parse_container_spec_value_with_default_root(
            spec_val,
            self.bound_snapshot_root.as_deref(),
        )?;
        let _ = validate_existing_snapshot_dir(
            Path::new(&spec.repo_ro_host_path),
            self.bound_snapshot_root.as_deref(),
        )
        .map_err(to_napi_err)?;
        let ledger_path = opt_json_str(map, "ledger_path")?;

        let mut registry = core_sandbox::ResourceRegistry::new();
        // A-01: Reconcile any persisted orphaned containers before starting the canary.
        if let Some(lp) = ledger_path {
            let mut ledger = SqliteLedgerStore::open(Path::new(lp)).map_err(to_napi_err)?;
            let persisted_rows = ledger
                .list_active_sandbox_containers()
                .map_err(to_napi_err)?;
            let persisted_pairs: Vec<(AttemptId, String)> = persisted_rows
                .into_iter()
                .map(|(aid, cid, _, _)| (aid, cid))
                .collect();
            let rec_report =
                match registry.reconcile_abandoned_with_persisted(engine, &persisted_pairs) {
                    Ok(r) => r,
                    Err(err) => {
                        self.verified_canary = None;
                        self.breaker.disable_session_permanently(format!(
                            "pre-canary reconciliation failed: {err}"
                        ));
                        return Err(to_napi_err(err));
                    }
                };
            for cid in &rec_report.removed_containers {
                let _ = ledger
                    .mark_sandbox_container_removed(cid, now_ms)
                    .map_err(to_napi_err)?;
            }
        }

        let verified_res = if let Some(lp) = ledger_path {
            let mut hook = LedgerContainerHook {
                ledger_path: PathBuf::from(lp),
                now_ms,
            };
            run_isolation_canary_with_hook(
                engine,
                &mut registry,
                &mut self.breaker,
                &attempt_id,
                &spec,
                canary_name,
                &mut hook,
            )
        } else {
            let mut hook = NoopLifecycleHook;
            run_isolation_canary_with_hook(
                engine,
                &mut registry,
                &mut self.breaker,
                &attempt_id,
                &spec,
                canary_name,
                &mut hook,
            )
        };
        let verified = match verified_res {
            Ok(v) => v,
            Err(err) => {
                self.verified_canary = None;
                return Err(to_napi_err(err));
            }
        };
        // A-01: Retain VerifiedCanary so run_sandbox_check reuses it for matching profiles.
        self.verified_canary = Some(verified.clone());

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
        let daemon_id_str = engine
            .daemon_id()
            .unwrap_or_else(|_| "unknown-daemon".into());
        let mut out = BTreeMap::new();
        out.insert("daemon_id".into(), JcsValue::String(daemon_id_str));
        out.insert(
            "image_digest_ref".into(),
            JcsValue::String(spec.image_digest_ref),
        );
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
        expect_allowed_keys(
            &map,
            &[
                "purpose",
                "attempt_id",
                "container_name",
                "now_ms",
                "spec",
                "eval_ctx",
                "oracle",
            ],
            &[
                "ledger_path",
                "docker_socket",
                "patch_diff",
                "observation",
                "controller_oracle",
            ],
        )?;
        let now_ms = req_json_u64(&map, "now_ms")?;
        let docker_socket = opt_json_str(&map, "docker_socket")?;
        let engine = match BollardContainerEngine::connect_local_or_socket(docker_socket) {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        self.run_sandbox_check_with_engine(engine, &map)
    }

    fn run_sandbox_check_with_engine<E: ContainerEngine>(
        &mut self,
        engine: E,
        map: &BTreeMap<String, JcsValue>,
    ) -> Result<String> {
        let purpose = req_json_str(map, "purpose")?;
        if !matches!(purpose, "mitigation" | "reachability" | "fix") {
            return Err(NapiError::new(
                Status::InvalidArg,
                "purpose must be 'mitigation', 'reachability', or 'fix'",
            ));
        }
        let attempt_id = AttemptId::parse(req_json_str(map, "attempt_id")?).map_err(to_napi_err)?;
        let container_name = req_json_str(map, "container_name")?;
        let now_ms = req_json_u64(map, "now_ms")?;
        let ledger_path = opt_json_str(map, "ledger_path")?;
        let spec_val = map
            .get("spec")
            .ok_or_else(|| NapiError::new(Status::InvalidArg, "missing required field 'spec'"))?;
        let spec = parse_container_spec_value_with_default_root(
            spec_val,
            self.bound_snapshot_root.as_deref(),
        )?;
        spec.validate().map_err(to_napi_err)?;
        let _ = validate_existing_snapshot_dir(
            Path::new(&spec.repo_ro_host_path),
            self.bound_snapshot_root.as_deref(),
        )
        .map_err(to_napi_err)?;

        // Check circuit breaker before attempting patch materialization or daemon calls (W-F, X-09).
        let _ = self.breaker.before_call(now_ms).map_err(to_napi_err)?;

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
            "Base" => VerdictSubject::Base,
            "Patched" => VerdictSubject::Patched,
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

        // A-07: Validate patch_diff against the immutable snapshot dir (NEVER caller base_files),
        // materialize an ephemeral patched copy, and mount THAT copy (cleaned up on drop).
        let has_patch_diff =
            matches!(map.get("patch_diff"), Some(v) if !matches!(v, JcsValue::Null));
        if has_patch_diff && purpose != "fix" {
            return Err(NapiError::new(
                Status::InvalidArg,
                "patch_diff is only permitted when purpose == 'fix'",
            ));
        }
        if purpose == "fix" && subject == VerdictSubject::Patched && !has_patch_diff {
            return Err(NapiError::new(
                Status::InvalidArg,
                "purpose == 'fix' with subject == 'Patched' requires patch_diff",
            ));
        }
        if purpose == "fix" && subject == VerdictSubject::Base && has_patch_diff {
            return Err(NapiError::new(
                Status::InvalidArg,
                "patch_diff must not be supplied when subject == 'Base'",
            ));
        }
        let mut applied_patch_digest: Option<String> = None;
        let mut _patched_dir_guard: Option<EphemeralPatchedDir> = None;
        let mut effective_spec = spec.clone();
        if purpose == "fix" && has_patch_diff {
            let Some(JcsValue::Object(pd)) = map.get("patch_diff") else {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "patch_diff must be an object",
                ));
            };
            // Strictly reject caller-supplied base_files or unknown fields.
            expect_allowed_keys(pd, &["unified_diff", "allowed_paths"], &["forbidden_paths"])?;
            let unified_diff = req_json_str(pd, "unified_diff")?.as_bytes().to_vec();
            let diff_red = redact_artifact_payload(&unified_diff, true);
            if diff_red.redaction_count > 0
                || diff_red.required_evidence_destroyed
                || diff_red.truncated
            {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "RedactionBlocked: patch diff contains secret material or required truncation (§3.3.5)",
                ));
            }
            let allowed_paths: BTreeSet<String> =
                opt_json_str_vec(pd, "allowed_paths")?.into_iter().collect();
            let mut forbidden_paths: BTreeSet<String> = BTreeSet::new();
            if pd.contains_key("forbidden_paths") {
                for raw in opt_json_str_vec(pd, "forbidden_paths")? {
                    let norm = normalize_repo_rel_path(&raw).map_err(|e| {
                        NapiError::new(
                            Status::InvalidArg,
                            format!("invalid forbidden_paths entry '{raw}': {e}"),
                        )
                    })?;
                    forbidden_paths.insert(norm);
                }
            }
            let (snapshot_files, executable_paths) = read_snapshot_files(
                Path::new(&spec.repo_ro_host_path),
                self.bound_snapshot_root.as_deref(),
            )
            .map_err(to_napi_err)?;
            // ALWAYS auto-lock every repo-relative harness file referenced in spec.argv whenever
            // a patch is applied (regardless of controller_oracle or caller forbidden_paths; M6C-01).
            let argv_harness_paths = extract_harness_paths_from_argv(&spec.argv, &snapshot_files);
            forbidden_paths.extend(argv_harness_paths.iter().cloned());
            let diff = AuthorizedPatchDiff {
                unified_diff,
                allowed_paths,
            };
            let applied = validate_and_apply_diff_with_forbidden(
                &snapshot_files,
                &diff,
                &forbidden_paths,
                &SecretRedactor::default(),
            )
            .map_err(to_napi_err)?;
            if tree_digest != applied.applied_tree_digest {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "eval_ctx.tree_digest does not match applied patched tree digest",
                ));
            }
            if patch_digest.as_ref() != Some(&applied.diff_digest) {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "eval_ctx.patch_digest does not match applied diff digest",
                ));
            }
            let patched_dir = materialize_ephemeral_patched_dir(&applied, &executable_paths)
                .map_err(to_napi_err)?;
            if !forbidden_paths.is_empty() {
                verify_harness_dir_unchanged(patched_dir.path(), &snapshot_files, &forbidden_paths)
                    .map_err(to_napi_err)?;
            }
            effective_spec.repo_ro_host_path = patched_dir.path().to_string_lossy().into_owned();
            effective_spec.validate().map_err(to_napi_err)?;
            applied_patch_digest = Some(applied.applied_tree_digest.as_str().to_owned());
            _patched_dir_guard = Some(patched_dir);
        } else {
            // On native Linux Docker (host uid != container uid=65532), RepoSession's 0o700
            // snapshot_dir causes EACCES on /repo-ro:ro. Materialize a 0o555/0o444 ephemeral
            // read-only copy when the mount root is not world-readable/traversable.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let snap_path = Path::new(&spec.repo_ro_host_path);
                let needs_ro_copy = std::fs::symlink_metadata(snap_path)
                    .is_ok_and(|m| m.permissions().mode() & 0o005 != 0o005);
                if needs_ro_copy {
                    let (snapshot_files, executable_paths) =
                        read_snapshot_files(snap_path, self.bound_snapshot_root.as_deref())
                            .map_err(to_napi_err)?;
                    let ro_dir =
                        materialize_ephemeral_readonly_dir(&snapshot_files, &executable_paths)
                            .map_err(to_napi_err)?;
                    effective_spec.repo_ro_host_path = ro_dir.path().to_string_lossy().into_owned();
                    effective_spec.validate().map_err(to_napi_err)?;
                    _patched_dir_guard = Some(ro_dir);
                }
            }
        }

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

        // Optional explicit operator-command oracle controller (ONLY when `observation` is null).
        // Leaves default `observation: null` strictly `Inconclusive` per §7.2 (E-D).
        let controller_oracle = match map.get("controller_oracle") {
            None | Some(JcsValue::Null) => None,
            Some(JcsValue::Object(cm)) => {
                if observation.is_some() {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "controller_oracle and observation are mutually exclusive",
                    ));
                }
                expect_exact_keys(cm, &["mode", "collector_id", "observed_ref"])?;
                let mode = req_json_str(cm, "mode")?;
                if mode != "operator_exit_code" {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "controller_oracle.mode must be 'operator_exit_code'",
                    ));
                }
                let collector_id = req_json_str(cm, "collector_id")?.to_owned();
                if collector_id.trim().is_empty() {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "controller_oracle.collector_id must be non-empty",
                    ));
                }
                let raw_obs_ref = req_json_str(cm, "observed_ref")?;
                if !is_valid_artifact_id(raw_obs_ref) {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "invalid controller_oracle.observed_ref artifact_id",
                    ));
                }
                let observed_ref = ArtifactId::parse(raw_obs_ref).map_err(to_napi_err)?;
                Some((collector_id, observed_ref))
            }
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "controller_oracle must be an object or null",
                ));
            }
        };

        // A-01: Reuse stored VerifiedCanary and invalidate if profile_digest changes.
        let mut runner = SandboxRunner::new(engine, self.breaker.clone())
            .with_verified_canary(self.verified_canary.clone());
        let raw_res = if let Some(lp) = ledger_path {
            let mut hook = LedgerContainerHook {
                ledger_path: PathBuf::from(lp),
                now_ms,
            };
            runner.execute_ephemeral_with_hook(
                now_ms,
                &attempt_id,
                container_name,
                &effective_spec,
                &mut hook,
            )
        } else {
            let mut hook = NoopLifecycleHook;
            runner.execute_ephemeral_with_hook(
                now_ms,
                &attempt_id,
                container_name,
                &effective_spec,
                &mut hook,
            )
        };
        self.breaker = runner.circuit_breaker().clone();
        self.verified_canary = runner.verified_canary().cloned();
        let raw_exec = raw_res.map_err(to_napi_err)?;

        // Fixed-point redaction across both raw and JSON-escaped secret forms on stdout/stderr.
        let redactor = SecretRedactor::default();
        let raw_out_red = redactor.redact(&raw_exec.stdout, false, &[]);
        let raw_err_red = redactor.redact(&raw_exec.stderr, false, &[]);
        let out_red = redact_artifact_payload(&raw_out_red.redacted_bytes, false);
        let err_red = redact_artifact_payload(&raw_err_red.redacted_bytes, false);
        let out_truncated = raw_out_red.truncated || out_red.truncated;
        let err_truncated = raw_err_red.truncated || err_red.truncated;
        let effective_truncated = raw_exec.output_truncated || out_truncated || err_truncated;
        let effective_raw_exec = core_sandbox::RawContainerExecution {
            exit_code: raw_exec.exit_code,
            stdout: raw_exec.stdout.clone(),
            stderr: raw_exec.stderr.clone(),
            output_truncated: effective_truncated,
            timed_out: raw_exec.timed_out,
            oom_killed: raw_exec.oom_killed,
        };

        let derived_observation = if let Some((collector_id, observed_ref)) = controller_oracle {
            if effective_raw_exec.timed_out || effective_raw_exec.oom_killed || effective_truncated
            {
                None
            } else {
                match effective_raw_exec.exit_code {
                    Some(0) => Some(TrustedObservation {
                        run_id: run_id.to_owned(),
                        collector_id,
                        property_name: oracle.property_name.clone(),
                        stimulus_digest: oracle.stimulus_digest.clone(),
                        observed_signal_digest: oracle.expected_pass_signal_digest.clone(),
                        attribution_verified: true,
                        liveness_confirmed: true,
                        reproducible,
                        observed_ref,
                    }),
                    Some(1..=125) => Some(TrustedObservation {
                        run_id: run_id.to_owned(),
                        collector_id,
                        property_name: oracle.property_name.clone(),
                        stimulus_digest: oracle.stimulus_digest.clone(),
                        observed_signal_digest: oracle.expected_fail_signal_digest.clone(),
                        attribution_verified: true,
                        liveness_confirmed: true,
                        reproducible,
                        observed_ref,
                    }),
                    Some(_) | None => None,
                }
            }
        } else {
            None
        };

        let effective_obs = observation.as_ref().or(derived_observation.as_ref());
        let eval = evaluate_observation(
            &eval_ctx,
            &oracle,
            &effective_raw_exec,
            effective_obs,
            &redactor,
        )
        .map_err(to_napi_err)?;

        let redacted_stdout = if out_truncated || raw_exec.output_truncated {
            "[REDACTED_TRUNCATED]".to_owned()
        } else {
            String::from_utf8_lossy(&out_red.redacted_bytes).into_owned()
        };
        let redacted_stderr = if err_truncated || raw_exec.output_truncated {
            "[REDACTED_TRUNCATED]".to_owned()
        } else {
            String::from_utf8_lossy(&err_red.redacted_bytes).into_owned()
        };
        let stdout_redaction_count = raw_out_red.redaction_count.max(out_red.redaction_count);
        let stderr_redaction_count = raw_err_red.redaction_count.max(err_red.redaction_count);

        let mut out = BTreeMap::new();
        out.insert(
            "applied_tree_digest".into(),
            applied_patch_digest
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        out.insert(
            "exit_code".into(),
            match eval.exit_code {
                Some(c) => safe_int(c)?,
                None => JcsValue::Null,
            },
        );
        out.insert(
            "inconclusive_reason".into(),
            eval.inconclusive_reason
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        out.insert("oom_killed".into(), JcsValue::Bool(eval.oom_killed));
        out.insert(
            "output_truncated".into(),
            JcsValue::Bool(eval.output_truncated),
        );
        out.insert("purpose".into(), JcsValue::String(purpose.to_owned()));
        out.insert("redacted_stderr".into(), JcsValue::String(redacted_stderr));
        out.insert("redacted_stdout".into(), JcsValue::String(redacted_stdout));
        out.insert(
            "run_record".into(),
            core_policy::run_record_to_jcs(&eval.run_record),
        );
        out.insert(
            "stderr_redaction_count".into(),
            safe_int(i64::try_from(stderr_redaction_count).unwrap_or(i64::MAX))?,
        );
        out.insert(
            "stdout_redaction_count".into(),
            safe_int(i64::try_from(stdout_redaction_count).unwrap_or(i64::MAX))?,
        );
        out.insert(
            "test_status".into(),
            JcsValue::String(format!("{:?}", eval.test_status)),
        );
        out.insert("timed_out".into(), JcsValue::Bool(eval.timed_out));
        to_jcs_string(&JcsValue::Object(out))
    }

    /// Reconciles abandoned containers combining daemon labels and durable `sandbox_containers`
    /// rows from `SqliteLedgerStore` so orphans survive process restarts (X-09).
    pub(crate) fn reconcile_abandoned_containers(
        &mut self,
        ledger_path: String,
        now_ms: f64,
        docker_socket: Option<String>,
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
        let engine = match BollardContainerEngine::connect_local_or_socket(docker_socket.as_deref())
        {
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

fn is_python_test_harness_path(rel_path: &str) -> bool {
    let mut parts = rel_path.split('/').peekable();
    let mut file_name = "";
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            file_name = seg;
        } else if seg.eq_ignore_ascii_case("tests") || seg.eq_ignore_ascii_case("test") {
            return true;
        }
    }
    let lower = file_name.to_ascii_lowercase();
    (lower.starts_with("test_") && lower.ends_with(".py"))
        || lower.ends_with("_test.py")
        || lower == "conftest.py"
}

fn record_harness_candidate(
    candidate: &str,
    snap_by_lower: &BTreeMap<String, Vec<&str>>,
    out: &mut BTreeSet<String>,
) -> bool {
    let Ok(norm) = normalize_repo_rel_path(candidate) else {
        return false;
    };
    let lower = norm.to_ascii_lowercase();
    let mut matched = false;
    if let Some(actuals) = snap_by_lower.get(&lower) {
        for &actual in actuals {
            out.insert(actual.to_owned());
            matched = true;
        }
    }
    // Also cover direct Python package execution (`python3 pkg.py` or `pkg/__init__.py`).
    if let Some(mod_rel) = lower.strip_suffix(".py") {
        let init_lower = format!("{mod_rel}/__init__.py");
        if let Some(actuals) = snap_by_lower.get(&init_lower) {
            for &actual in actuals {
                out.insert(actual.to_owned());
                matched = true;
            }
        }
    }
    matched
}

fn record_python_module(
    mod_spec: &str,
    snap_by_lower: &BTreeMap<String, Vec<&str>>,
    out: &mut BTreeSet<String>,
    saw_pytest_or_unittest: &mut bool,
) {
    if mod_spec.is_empty() {
        return;
    }
    let top_mod = mod_spec
        .split('.')
        .next()
        .unwrap_or(mod_spec)
        .to_ascii_lowercase();
    if matches!(top_mod.as_str(), "pytest" | "unittest") {
        *saw_pytest_or_unittest = true;
    }
    let as_path = mod_spec.replace('.', "/");
    let _ = record_harness_candidate(&format!("{as_path}.py"), snap_by_lower, out);
    let _ = record_harness_candidate(&format!("{as_path}/__main__.py"), snap_by_lower, out);
    let _ = record_harness_candidate(&format!("{as_path}/__init__.py"), snap_by_lower, out);
}

fn extract_harness_paths_from_argv(
    argv: &[String],
    snapshot_files: &BTreeMap<String, Vec<u8>>,
) -> BTreeSet<String> {
    let mut snap_by_lower: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for k in snapshot_files.keys() {
        snap_by_lower
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(k.as_str());
    }
    let mut out = BTreeSet::new();
    let mut saw_pytest_or_unittest = false;
    let mut explicit_file_matched = false;

    let mut prev_was_m = false;
    let mut prev_was_f = false;
    for arg in argv {
        if prev_was_m {
            prev_was_m = false;
            record_python_module(arg, &snap_by_lower, &mut out, &mut saw_pytest_or_unittest);
            continue;
        }
        if prev_was_f {
            prev_was_f = false;
            if record_harness_candidate(arg, &snap_by_lower, &mut out) {
                explicit_file_matched = true;
            }
            continue;
        }
        if arg == "-m" {
            prev_was_m = true;
            continue;
        }
        if arg == "-f" {
            prev_was_f = true;
            continue;
        }
        if !arg.starts_with("--")
            && let Some(mod_spec) = arg.strip_prefix("-m")
            && !mod_spec.is_empty()
        {
            record_python_module(
                mod_spec,
                &snap_by_lower,
                &mut out,
                &mut saw_pytest_or_unittest,
            );
            continue;
        }
        if !arg.starts_with("--")
            && let Some(file_arg) = arg.strip_prefix("-f")
            && !file_arg.is_empty()
        {
            if record_harness_candidate(file_arg, &snap_by_lower, &mut out) {
                explicit_file_matched = true;
            }
            continue;
        }
        if record_harness_candidate(arg, &snap_by_lower, &mut out) {
            explicit_file_matched = true;
        }
        if let Some((_, rhs)) = arg.split_once('=')
            && record_harness_candidate(rhs, &snap_by_lower, &mut out)
        {
            explicit_file_matched = true;
        }
    }

    if saw_pytest_or_unittest && !explicit_file_matched {
        for path in snapshot_files.keys() {
            if is_python_test_harness_path(path) {
                out.insert(path.clone());
            }
        }
    }
    out
}

fn is_valid_artifact_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 256
        && raw != "."
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn attempt_ctx_to_jcs(ctx: &core_policy::AttemptContext) -> Result<String> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "attempt_id".into(),
        JcsValue::String(ctx.attempt_id.as_str().to_owned()),
    );
    obj.insert("fix_started".into(), JcsValue::Bool(ctx.fix_started));
    obj.insert(
        "frozen_seq".into(),
        match ctx.frozen_seq {
            Some(v) => safe_int(v as i64)?,
            None => JcsValue::Null,
        },
    );
    obj.insert(
        "scheduling_closed".into(),
        JcsValue::Bool(ctx.scheduling_closed),
    );
    obj.insert("seq".into(), safe_int(ctx.seq as i64)?);
    obj.insert("state".into(), JcsValue::String(format!("{:?}", ctx.state)));
    to_jcs_string(&JcsValue::Object(obj))
}

struct RedactedPayload {
    redacted_bytes: Vec<u8>,
    raw_digest: Sha256Digest,
    redacted_digest: Sha256Digest,
    redaction_count: usize,
    truncated: bool,
    required_evidence_destroyed: bool,
}

const MAX_UNESCAPE_PASSES: usize = 8;

fn validate_bundle_artifact_ids(bundle: &EvidenceBundle) -> Result<()> {
    let check = |id: &ArtifactId| -> Result<()> {
        if is_valid_artifact_id(id.as_str()) {
            Ok(())
        } else {
            Err(NapiError::new(
                Status::InvalidArg,
                "invalid artifact_id: must be 1..=256 ASCII [A-Za-z0-9._-] without '..' or '.'",
            ))
        }
    };
    check(&bundle.coverage_report_ref)?;
    check(&bundle.budgets_ref)?;
    check(&bundle.transitions_ref)?;
    for opt_ref in [
        bundle.static_certificate_ref.as_ref(),
        bundle.mitigation.dominance_ref.as_ref(),
        bundle.mitigation.all_paths_ref.as_ref(),
        bundle.patch.application_ref.as_ref(),
        bundle.regression_scope_ref.as_ref(),
        bundle.routing_ref.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        check(opt_ref)?;
    }
    for fact in &bundle.facts {
        for r in &fact.evidence_refs {
            check(r)?;
        }
    }
    for r in &bundle.base_assessment.evidence_refs {
        check(r)?;
    }
    for c in &bundle.caveats {
        check(&c.evidence_id)?;
    }
    for run in bundle
        .runs
        .iter()
        .chain(&bundle.before_security.runs)
        .chain(&bundle.before_regression.runs)
        .chain(&bundle.after_security.runs)
        .chain(&bundle.after_regression.runs)
    {
        check(&run.expected_ref)?;
        if let Some(obs) = &run.observed_ref {
            check(obs)?;
        }
    }
    for rem in &bundle.remediation {
        match rem {
            RemediationAdvice::Tier1Upgrade(_) => {}
            RemediationAdvice::Tier2VerifiedPatch { patch_ref, .. } => check(patch_ref)?,
            RemediationAdvice::Tier3UnverifiedGuidance { guidance_ref } => check(guidance_ref)?,
        }
    }
    for art in &bundle.artifacts {
        check(&art.id)?;
    }
    Ok(())
}

fn redact_manifest_text_field(raw: &str, redactor: &SecretRedactor) -> Result<(String, bool)> {
    let (red_text, count, destroyed, truncated) =
        redact_string_with_unicode_escapes(raw, redactor, false);
    if count > 0 || destroyed || truncated {
        let safe = if red_text.trim().is_empty() {
            "[REDACTED]".to_owned()
        } else {
            red_text
        };
        Ok((safe, true))
    } else {
        Ok((raw.to_owned(), false))
    }
}

fn redact_bundle_free_text(bundle: &mut EvidenceBundle) -> Result<()> {
    let redactor = SecretRedactor::default();
    // Deduplicate true pre-redaction duplicates first, then preserve distinct caveats
    // even if their redacted `detail` texts collide (M6B-P2-09).
    bundle.caveats.sort();
    bundle.caveats.dedup();
    let mut seen_caveats: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut redacted_caveats = Vec::with_capacity(bundle.caveats.len());
    for mut c in std::mem::take(&mut bundle.caveats) {
        let (safe_subject, sub_changed) =
            redact_manifest_text_field(c.subject.as_str(), &redactor)?;
        let (mut safe_detail, det_changed) =
            redact_manifest_text_field(c.detail.as_str(), &redactor)?;
        let mut key = (
            c.code.as_str().to_owned(),
            safe_subject.clone(),
            c.evidence_id.as_str().to_owned(),
            safe_detail.clone(),
        );
        if (sub_changed || det_changed) && seen_caveats.contains(&key) {
            let mut n = 2usize;
            loop {
                let candidate = format!("{safe_detail} (#{n})");
                key.3 = candidate.clone();
                if !seen_caveats.contains(&key) {
                    safe_detail = candidate;
                    break;
                }
                n = n.saturating_add(1);
            }
        }
        seen_caveats.insert(key);
        c.subject = NonEmptyString::parse(safe_subject).map_err(to_napi_err)?;
        c.detail = NonEmptyString::parse(safe_detail).map_err(to_napi_err)?;
        redacted_caveats.push(c);
    }
    redacted_caveats.sort();
    bundle.caveats = redacted_caveats;

    let mut next_assumptions = Vec::with_capacity(bundle.coverage_assumptions.len());
    for a in std::mem::take(&mut bundle.coverage_assumptions) {
        let (safe_a, _) = redact_manifest_text_field(a.as_str(), &redactor)?;
        next_assumptions.push(NonEmptyString::parse(safe_a).map_err(to_napi_err)?);
    }
    next_assumptions.sort();
    bundle.coverage_assumptions = next_assumptions;

    for slot in [
        &mut bundle.before_security,
        &mut bundle.before_regression,
        &mut bundle.after_security,
        &mut bundle.after_regression,
    ] {
        if let Some(reason) = slot.reason.take() {
            let (safe_r, _) = redact_manifest_text_field(reason.as_str(), &redactor)?;
            slot.reason = Some(NonEmptyString::parse(safe_r).map_err(to_napi_err)?);
        }
    }
    Ok(())
}

fn decode_hex_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    u32::from_str_radix(s, 16).ok()
}

fn decode_unicode_escapes_once(input: &str) -> Option<String> {
    if !input.contains('\\') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some(&next) = bytes.get(i + 1)
        {
            if next == b'\\' {
                out.push('\\');
                i += 2;
                changed = true;
                continue;
            }
            if next == b'\n' {
                i += 2;
                changed = true;
                continue;
            }
            if next == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                changed = true;
                continue;
            }
            if next == b'U'
                && let Some(hex) = bytes.get(i + 2..i + 10)
                && let Some(cp) = decode_hex_bytes(hex)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += 10;
                changed = true;
                continue;
            }
            if (b'0'..=b'7').contains(&next) {
                let mut val = u32::from(next - b'0');
                let mut len = 1usize;
                while len < 3
                    && let Some(&d) = bytes.get(i + 1 + len)
                    && (b'0'..=b'7').contains(&d)
                {
                    let next_val = val * 8 + u32::from(d - b'0');
                    if next_val > 0o377 {
                        break;
                    }
                    val = next_val;
                    len += 1;
                }
                if let Some(ch) = char::from_u32(val) {
                    out.push(ch);
                    i += 1 + len;
                    changed = true;
                    continue;
                }
            }
            if next == b'x'
                && let Some(hex) = bytes.get(i + 2..i + 4)
                && let Some(cp) = decode_hex_bytes(hex)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += 4;
                changed = true;
                continue;
            }
            if next == b'u' && bytes.get(i + 2) == Some(&b'{') {
                let mut end = i + 3;
                while end < bytes.len() && end - (i + 3) <= 6 && bytes[end] != b'}' {
                    end += 1;
                }
                if end > i + 3
                    && end - (i + 3) <= 6
                    && bytes.get(end) == Some(&b'}')
                    && let Some(hex) = bytes.get(i + 3..end)
                    && let Some(cp) = decode_hex_bytes(hex)
                    && let Some(ch) = char::from_u32(cp)
                {
                    out.push(ch);
                    i = end + 1;
                    changed = true;
                    continue;
                }
            }
            if next == b'u'
                && let Some(hex) = bytes.get(i + 2..i + 6)
                && let Some(code_u32) = decode_hex_bytes(hex)
                && let Ok(code) = u16::try_from(code_u32)
            {
                if (0xD800..=0xDBFF).contains(&code)
                    && bytes.get(i + 6) == Some(&b'\\')
                    && bytes.get(i + 7) == Some(&b'u')
                    && let Some(low_hex) = bytes.get(i + 8..i + 12)
                    && let Some(low_u32) = decode_hex_bytes(low_hex)
                    && let Ok(low) = u16::try_from(low_u32)
                    && (0xDC00..=0xDFFF).contains(&low)
                {
                    let cp = 0x10000 + ((u32::from(code - 0xD800)) << 10) + u32::from(low - 0xDC00);
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        i += 12;
                        changed = true;
                        continue;
                    }
                }
                if let Some(ch) = char::from_u32(u32::from(code)) {
                    out.push(ch);
                    i += 6;
                    changed = true;
                    continue;
                }
            }
        }
        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

fn disambiguate_redacted_key(map: &BTreeMap<String, JcsValue>, key: String) -> String {
    if !map.contains_key(&key) {
        return key;
    }
    let mut n = 2usize;
    loop {
        let candidate = if let Some(prefix) = key.strip_suffix(']') {
            format!("{prefix}#{n}]")
        } else {
            format!("{key}#{n}")
        };
        if !map.contains_key(&candidate) {
            return candidate;
        }
        n = n.saturating_add(1);
    }
}

fn redact_string_with_unicode_escapes(
    s: &str,
    redactor: &SecretRedactor,
    is_fix_diff: bool,
) -> (String, usize, bool, bool) {
    let direct = redactor.redact(s.as_bytes(), is_fix_diff, &[]);
    let mut best_text = String::from_utf8_lossy(&direct.redacted_bytes).into_owned();
    let mut count = direct.redaction_count;
    let mut destroyed = direct.required_evidence_destroyed;
    let mut truncated = direct.truncated;

    let mut cur = s.to_owned();
    let mut depth_exceeded = false;
    for pass in 0..MAX_UNESCAPE_PASSES {
        let Some(next) = decode_unicode_escapes_once(&cur) else {
            break;
        };
        let esc_red = redactor.redact(next.as_bytes(), is_fix_diff, &[]);
        if esc_red.redaction_count > count {
            count = esc_red.redaction_count;
            best_text = String::from_utf8_lossy(&esc_red.redacted_bytes).into_owned();
        }
        destroyed |= esc_red.required_evidence_destroyed;
        truncated |= esc_red.truncated;
        cur = next;
        if pass + 1 == MAX_UNESCAPE_PASSES && decode_unicode_escapes_once(&cur).is_some() {
            depth_exceeded = true;
        }
    }
    if depth_exceeded {
        return ("[REDACTED]".to_owned(), count.max(1), true, truncated);
    }
    if cur.contains('\\') && (s.contains("\\u") || s.contains("\\U") || s.contains("\\x")) {
        let stripped = cur.replace('\\', "");
        let strip_red = redactor.redact(stripped.as_bytes(), is_fix_diff, &[]);
        if strip_red.redaction_count > count {
            count = strip_red.redaction_count;
            best_text = String::from_utf8_lossy(&strip_red.redacted_bytes).into_owned();
        }
        destroyed |= strip_red.required_evidence_destroyed;
        truncated |= strip_red.truncated;
    }
    (best_text, count, destroyed, truncated)
}

fn redact_json_value_strings(
    val: JcsValue,
    redactor: &SecretRedactor,
    is_fix_diff: bool,
) -> (JcsValue, usize, bool, bool) {
    match val {
        JcsValue::String(s) => {
            let (out, count, destroyed, truncated) =
                redact_string_with_unicode_escapes(&s, redactor, is_fix_diff);
            if count > 0 {
                (JcsValue::String(out), count, destroyed, truncated)
            } else {
                (JcsValue::String(s), 0, destroyed, truncated)
            }
        }
        JcsValue::Array(items) => {
            let mut total = 0usize;
            let mut destroyed = false;
            let mut truncated = false;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (next_item, c, d, t) = redact_json_value_strings(item, redactor, is_fix_diff);
                total = total.saturating_add(c);
                destroyed |= d;
                truncated |= t;
                out.push(next_item);
            }
            (JcsValue::Array(out), total, destroyed, truncated)
        }
        JcsValue::Object(map) => {
            let mut total = 0usize;
            let mut destroyed = false;
            let mut truncated = false;
            let mut out = BTreeMap::new();
            let mut redacted_entries: Vec<(String, JcsValue)> = Vec::new();
            // Pass 1: preserve all unredacted keys (e.g., pre-existing literal "[REDACTED]") verbatim.
            for (k, v) in map {
                let (rk, kc, kd, kt) =
                    redact_string_with_unicode_escapes(&k, redactor, is_fix_diff);
                let (rv, vc, vd, vt) = redact_json_value_strings(v, redactor, is_fix_diff);
                total = total.saturating_add(kc).saturating_add(vc);
                destroyed |= kd || vd;
                truncated |= kt || vt;
                if kc > 0 {
                    redacted_entries.push((rk, rv));
                } else {
                    out.insert(k, rv);
                }
            }
            // Pass 2: insert redacted keys using disambiguation without shifting literal keys.
            for (rk, rv) in redacted_entries {
                let final_key = disambiguate_redacted_key(&out, rk);
                out.insert(final_key, rv);
            }
            (JcsValue::Object(out), total, destroyed, truncated)
        }
        other => (other, 0, false, false),
    }
}

fn redact_artifact_payload(raw_bytes: &[u8], is_fix_diff: bool) -> RedactedPayload {
    let redactor = SecretRedactor::default();
    let raw_red = redactor.redact(raw_bytes, is_fix_diff, &[]);
    let raw_text = std::str::from_utf8(raw_bytes).ok();
    let has_escape = raw_text.is_some_and(|s| s.contains('\\'));

    if let Ok(parsed) = parse_strict_json(raw_bytes, MAX_FFI_JSON_BYTES) {
        let (clean_val, decoded_hits, decoded_destroyed, decoded_truncated) =
            redact_json_value_strings(parsed, &redactor, is_fix_diff);
        if has_escape || decoded_hits > 0 || decoded_destroyed {
            let canon_bytes = to_jcs_bytes(&clean_val);
            let post_red = redactor.redact(&canon_bytes, is_fix_diff, &[]);
            let total_hits = raw_red
                .redaction_count
                .max(decoded_hits.saturating_add(post_red.redaction_count));
            let truncated = raw_red.truncated || decoded_truncated || post_red.truncated;
            let destroyed = raw_red.required_evidence_destroyed
                || decoded_destroyed
                || post_red.required_evidence_destroyed
                || (is_fix_diff && total_hits > 0);
            return RedactedPayload {
                redacted_bytes: post_red.redacted_bytes,
                raw_digest: raw_red.raw_digest,
                redacted_digest: post_red.redacted_digest,
                redaction_count: total_hits,
                truncated,
                required_evidence_destroyed: destroyed,
            };
        }
    } else if has_escape && let Some(s) = raw_text {
        let (esc_best_text, esc_hits, esc_destroyed, esc_truncated) =
            redact_string_with_unicode_escapes(s, &redactor, is_fix_diff);
        if esc_hits > raw_red.redaction_count || esc_destroyed {
            let out_bytes = esc_best_text.into_bytes();
            let out_digest = sha256_digest(&out_bytes);
            return RedactedPayload {
                redacted_bytes: out_bytes,
                raw_digest: raw_red.raw_digest,
                redacted_digest: out_digest,
                redaction_count: esc_hits.max(usize::from(esc_destroyed)),
                truncated: raw_red.truncated || esc_truncated,
                required_evidence_destroyed: raw_red.required_evidence_destroyed
                    || esc_destroyed
                    || (is_fix_diff && (esc_hits > 0 || esc_destroyed)),
            };
        }
    }

    RedactedPayload {
        redacted_bytes: raw_red.redacted_bytes,
        raw_digest: raw_red.raw_digest,
        redacted_digest: raw_red.redacted_digest,
        redaction_count: raw_red.redaction_count,
        truncated: raw_red.truncated,
        required_evidence_destroyed: raw_red.required_evidence_destroyed,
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
        if trusted_policies.insert((version, digest), spec).is_some() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "duplicate (version, digest) entry in trust_policy trusted_policies",
            ));
        }
    }

    let max_manifest_bytes = usize::try_from(req_json_u64(&map, "max_manifest_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_manifest_bytes"))?;
    let max_seal_bytes = usize::try_from(req_json_u64(&map, "max_seal_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_seal_bytes"))?;
    let max_artifact_bytes = usize::try_from(req_json_u64(&map, "max_artifact_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_artifact_bytes"))?;
    if max_manifest_bytes == 0 || max_seal_bytes == 0 || max_artifact_bytes == 0 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "trust_policy size limits (max_manifest_bytes, max_seal_bytes, max_artifact_bytes) must be > 0",
        ));
    }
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

fn precheck_bundle_before_seal(
    bundle: &EvidenceBundle,
    coverage_report: &core_policy::CoverageReport,
    policy_spec: &PolicySpec,
    planned_meta: &BTreeMap<ArtifactId, (ArtifactKind, Sha256Digest)>,
    frozen_base: Option<&BaseAssessmentSnapshot>,
) -> Result<()> {
    let ensure_present = |id: &ArtifactId| -> Result<()> {
        if planned_meta.contains_key(id) {
            Ok(())
        } else {
            Err(NapiError::new(
                Status::InvalidArg,
                format!("bundle references missing artifact '{}'", id.as_str()),
            ))
        }
    };
    for opt_ref in [
        bundle.static_certificate_ref.as_ref(),
        bundle.mitigation.dominance_ref.as_ref(),
        bundle.mitigation.all_paths_ref.as_ref(),
        bundle.patch.application_ref.as_ref(),
        bundle.regression_scope_ref.as_ref(),
        bundle.routing_ref.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        ensure_present(opt_ref)?;
    }
    for fact in &bundle.facts {
        if fact.status == FactStatus::Admissible
            && (fact.evidence_refs.is_empty()
                || !core_policy::decision::is_claim_origin_compatible(fact.claim, fact.origin))
        {
            return Err(NapiError::new(
                Status::InvalidArg,
                "inadmissible fact claim/origin or empty evidence_refs",
            ));
        }
        for r in &fact.evidence_refs {
            ensure_present(r)?;
        }
    }
    for r in &bundle.base_assessment.evidence_refs {
        ensure_present(r)?;
    }
    for run in bundle
        .runs
        .iter()
        .chain(&bundle.before_security.runs)
        .chain(&bundle.before_regression.runs)
        .chain(&bundle.after_security.runs)
        .chain(&bundle.after_regression.runs)
    {
        ensure_present(&run.expected_ref)?;
        if let Some(obs) = &run.observed_ref {
            let (obs_kind, _) = planned_meta.get(obs).ok_or_else(|| {
                NapiError::new(
                    Status::InvalidArg,
                    format!("bundle references missing artifact '{}'", obs.as_str()),
                )
            })?;
            if *obs_kind != ArtifactKind::RunRecord {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    format!(
                        "run observed_ref '{}' must have kind RunRecord, got '{obs_kind:?}'",
                        obs.as_str()
                    ),
                ));
            }
        }
    }
    for rem in &bundle.remediation {
        match rem {
            RemediationAdvice::Tier1Upgrade(_) => {}
            RemediationAdvice::Tier2VerifiedPatch {
                patch_ref,
                diff_digest,
            } => {
                let (patch_kind, patch_digest) = planned_meta.get(patch_ref).ok_or_else(|| {
                    NapiError::new(
                        Status::InvalidArg,
                        format!(
                            "bundle references missing artifact '{}'",
                            patch_ref.as_str()
                        ),
                    )
                })?;
                if *patch_kind != ArtifactKind::PatchDiff {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        format!(
                            "Tier2VerifiedPatch patch_ref '{}' must have kind PatchDiff, got '{patch_kind:?}'",
                            patch_ref.as_str()
                        ),
                    ));
                }
                if patch_digest != diff_digest {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "Tier2VerifiedPatch diff_digest does not match referenced artifact digest",
                    ));
                }
                if bundle.verdict != FinalVerdict::ValidatedFix
                    || bundle.patch.status != PatchStatus::Validated
                    || bundle.patch.diff_digest.as_ref() != Some(diff_digest)
                {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        "Tier2VerifiedPatch requires ValidatedFix verdict and matching patch.diff_digest",
                    ));
                }
            }
            RemediationAdvice::Tier3UnverifiedGuidance { guidance_ref } => {
                ensure_present(guidance_ref)?;
            }
        }
    }
    for caveat in &bundle.caveats {
        ensure_present(&caveat.evidence_id)?;
    }

    let recomputed_cov = recompute_coverage_status(coverage_report);
    if recomputed_cov != bundle.coverage_status {
        return Err(NapiError::new(
            Status::InvalidArg,
            "bundle.coverage_status does not match recomputed coverage_report",
        ));
    }
    let runs_by_id: BTreeMap<NonEmptyString, core_policy::RunRecord> = bundle
        .runs
        .iter()
        .map(|r| (r.run_id.clone(), r.clone()))
        .collect();
    let control_run = bundle
        .mitigation
        .control_run_ref
        .as_ref()
        .and_then(|rid| runs_by_id.get(rid).cloned());
    if bundle.mitigation.control_run_ref.is_some() && control_run.is_none() {
        return Err(NapiError::new(
            Status::InvalidArg,
            "mitigation.control_run_ref not found in bundle.runs",
        ));
    }
    let fix_comparison = if bundle.patch.status == PatchStatus::Validated {
        let comparison_id = bundle.comparison_id.clone().ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "ValidatedFix missing comparison_id")
        })?;
        let diff_digest = bundle.patch.diff_digest.clone().ok_or_else(|| {
            NapiError::new(Status::InvalidArg, "ValidatedFix missing diff_digest")
        })?;
        let applied_tree_digest = bundle.patch.applied_tree_digest.clone().ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "ValidatedFix missing applied_tree_digest",
            )
        })?;
        Some(FixComparisonInput {
            comparison_id,
            diff_digest,
            applied_tree_digest,
            before_security: bundle.before_security.clone(),
            before_regression: bundle.before_regression.clone(),
            after_security: bundle.after_security.clone(),
            after_regression: bundle.after_regression.clone(),
        })
    } else {
        None
    };
    let obligations: Vec<ObligationState> = bundle
        .obligations
        .iter()
        .map(|o| ObligationState {
            name: o.name.clone(),
            open: o.open,
            required_for_dismissal: o.required_for_dismissal,
            affected_by_failure: o.affected_by_failure,
        })
        .collect();
    let decision_input = DecisionInput {
        attempt_id: bundle.attempt_id.clone(),
        candidate_id: bundle.candidate_id.clone(),
        repo_revision: bundle.repo_revision.clone(),
        base_tree_digest: bundle.base_tree_digest.clone(),
        scope_digest: bundle.scope_digest.clone(),
        target_resolution: bundle.target_resolution,
        target_symbol_id: bundle.target_symbol_id.clone(),
        policy: policy_spec.clone(),
        coverage: coverage_report.clone(),
        facts: bundle.facts.clone(),
        obligations,
        incidents: bundle.incidents.clone(),
        static_only: bundle.static_only,
        mitigation: Some(MitigationEvidence {
            invoked_and_anchored: bundle.mitigation.invoked_and_anchored,
            validated_path_count: usize::try_from(bundle.mitigation.validated_path_count)
                .map_err(|_| NapiError::new(Status::InvalidArg, "validated_path_count overflow"))?,
            dominance_ref: bundle.mitigation.dominance_ref.clone(),
            all_paths_ref: bundle.mitigation.all_paths_ref.clone(),
            control_run,
            status: bundle.mitigation.status,
        }),
        frozen_base_assessment: None,
        patch_status: bundle.patch.status,
        fix_comparison,
        remediation: bundle.remediation.clone(),
        caveats: bundle.caveats.clone(),
        uncertainty_reasons: bundle.uncertainty_reasons.clone(),
    };
    let reproduced = PureDecisionEngine
        .evaluate(&decision_input)
        .map_err(to_napi_err)?;

    if let Some(fb) = frozen_base
        && (fb.rule_id != reproduced.base_assessment.rule_id
            || fb.verdict != reproduced.base_assessment.verdict
            || fb.proof_origin != reproduced.base_assessment.proof_origin)
    {
        return Err(NapiError::new(
            Status::InvalidArg,
            "recomputed base_assessment disagrees with frozen_base_assessment in ledger",
        ));
    }

    let mismatch = if reproduced.verdict != bundle.verdict {
        Some("verdict")
    } else if reproduced.subject != bundle.subject {
        Some("subject")
    } else if reproduced.decision_rule_id != bundle.decision_rule_id {
        Some("decision_rule_id")
    } else if reproduced.proof_origin != bundle.proof_origin {
        Some("proof_origin")
    } else if reproduced.advisory != bundle.advisory {
        Some("advisory")
    } else if reproduced.review_required != bundle.review_required {
        Some("review_required")
    } else if reproduced.base_assessment != bundle.base_assessment {
        Some("base_assessment")
    } else if reproduced.mitigation_status != bundle.mitigation.status {
        Some("mitigation.status")
    } else if reproduced.patch_status != bundle.patch.status {
        Some("patch.status")
    } else if bundle.verdict == FinalVerdict::ValidatedFix {
        if bundle.base_assessment.verdict != FinalVerdict::DemonstratedImpact {
            Some("ValidatedFix without DemonstratedImpact base")
        } else if frozen_base.is_none() {
            Some("ValidatedFix without frozen_base_assessment in ledger")
        } else {
            None
        }
    } else if (bundle.mitigation.status == MitigationStatus::NotInvoked
        && bundle.mitigation.invoked_and_anchored)
        || (bundle.mitigation.status != MitigationStatus::NotInvoked
            && !bundle.mitigation.invoked_and_anchored)
    {
        Some("mitigation status inconsistency")
    } else if reproduced.remediation != bundle.remediation {
        Some("remediation")
    } else if reproduced.uncertainty_reasons != bundle.uncertainty_reasons {
        Some("uncertainty_reasons")
    } else {
        None
    };
    if let Some(field) = mismatch {
        return Err(NapiError::new(
            Status::InvalidArg,
            format!("pre-commit decision mismatch on '{field}'"),
        ));
    }
    Ok(())
}

/// Strictly parses an HTTP/HTTPS destination URL and returns `true` ONLY when its host is
/// canonical `127.0.0.1`, `[::1]`, or `localhost` (rejects userinfo `@`, backslash, `%` in
/// authority, non-HTTP(S) schemes, control chars, and non-canonical IPv4/IPv6 aliases).
fn is_strict_loopback_destination(raw: &str) -> Result<bool> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw.contains('\\')
    {
        return Err(NapiError::new(
            Status::InvalidArg,
            "destination URL must be a clean HTTP/HTTPS URL without whitespace, control bytes, or backslash",
        ));
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "destination URL must include explicit http:// or https:// scheme",
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(NapiError::new(
            Status::InvalidArg,
            "destination URL scheme must be http or https",
        ));
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || !authority.is_ascii()
    {
        return Err(NapiError::new(
            Status::InvalidArg,
            "destination URL authority must be non-empty ASCII without userinfo '@' or '%'",
        ));
    }

    if let Some(inner) = authority.strip_prefix('[') {
        let Some((ipv6_host, after)) = inner.split_once(']') else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "malformed bracketed IPv6 host in destination URL",
            ));
        };
        if ipv6_host.is_empty() {
            return Err(NapiError::new(
                Status::InvalidArg,
                "empty IPv6 host in destination URL",
            ));
        }
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "unexpected trailing characters after IPv6 host",
                ));
            };
            validate_url_port(port_s)?;
        }
        ipv6_host.parse::<std::net::Ipv6Addr>().map_err(|_| {
            NapiError::new(
                Status::InvalidArg,
                "invalid bracketed IPv6 literal in destination URL",
            )
        })?;
        return Ok(ipv6_host == "::1");
    }

    if authority.contains(']') {
        return Err(NapiError::new(
            Status::InvalidArg,
            "unmatched ']' in destination URL authority",
        ));
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "multiple ':' in destination URL authority",
                ));
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        validate_url_port(p)?;
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(NapiError::new(
            Status::InvalidArg,
            "invalid host characters in destination URL",
        ));
    }
    Ok(host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
}

fn validate_url_port(port_s: &str) -> Result<()> {
    if port_s.is_empty()
        || port_s.len() > 5
        || port_s.starts_with('0')
        || !port_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(NapiError::new(
            Status::InvalidArg,
            "invalid port in destination URL",
        ));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| NapiError::new(Status::InvalidArg, "port out of range in destination URL"))?;
    if port == 0 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "port 0 is forbidden in destination URL",
        ));
    }
    Ok(())
}

fn expect_exact_keys(map: &BTreeMap<String, JcsValue>, required: &[&str]) -> Result<()> {
    expect_allowed_keys(map, required, &[])
}

fn expect_allowed_keys(
    map: &BTreeMap<String, JcsValue>,
    required: &[&str],
    optional: &[&str],
) -> Result<()> {
    for &key in required {
        if !map.contains_key(key) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!("missing required field '{key}'"),
            ));
        }
    }
    for key in map.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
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
    parse_container_spec_value_with_default_root(val, None)
}

fn parse_container_spec_value_with_default_root(
    val: &JcsValue,
    default_root: Option<&Path>,
) -> Result<HardenedContainerSpec> {
    let JcsValue::Object(map) = val else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "container spec must be a JSON object",
        ));
    };
    expect_allowed_keys(
        map,
        &[
            "image_digest_ref",
            "argv",
            "uid",
            "gid",
            "session_id",
            "attempt_id",
            "purpose",
        ],
        &["repo_ro_host_path", "quotas", "env"],
    )?;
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
    let repo_ro_path: PathBuf = match opt_json_str(map, "repo_ro_host_path")? {
        Some(p) => PathBuf::from(p),
        None => default_root.map(Path::to_path_buf).ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                "missing 'repo_ro_host_path' (call bind_session or pass an explicit snapshot path)",
            )
        })?,
    };
    let sess_id = SessionId::parse(req_json_str(map, "session_id")?).map_err(to_napi_err)?;
    let att_id = AttemptId::parse(req_json_str(map, "attempt_id")?).map_err(to_napi_err)?;
    let purpose = req_json_str(map, "purpose")?;
    let quotas = match map.get("quotas") {
        None | Some(JcsValue::Null) => ResourceQuotas::default_p0(),
        Some(JcsValue::Object(qm)) => {
            expect_exact_keys(
                qm,
                &[
                    "cpu_quota_us",
                    "cpu_period_us",
                    "memory_bytes",
                    "pids_limit",
                    "work_tmpfs_bytes",
                    "work_tmpfs_noexec",
                    "max_output_bytes",
                    "timeout_ms",
                ],
            )?;
            let max_output_bytes = usize::try_from(req_json_u64(qm, "max_output_bytes")?)
                .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_output_bytes"))?;
            let q = ResourceQuotas {
                cpu_quota_us: req_json_int(qm, "cpu_quota_us")?,
                cpu_period_us: req_json_int(qm, "cpu_period_us")?,
                memory_bytes: req_json_u64(qm, "memory_bytes")?,
                pids_limit: req_json_int(qm, "pids_limit")?,
                work_tmpfs_bytes: req_json_u64(qm, "work_tmpfs_bytes")?,
                work_tmpfs_noexec: req_json_bool(qm, "work_tmpfs_noexec")?,
                max_output_bytes,
                timeout_ms: req_json_u64(qm, "timeout_ms")?,
            };
            q.validate().map_err(to_napi_err)?;
            q
        }
        _ => {
            return Err(NapiError::new(
                Status::InvalidArg,
                "field 'quotas' must be an object or null",
            ));
        }
    };
    let mut env = BTreeMap::new();
    match map.get("env") {
        None | Some(JcsValue::Null) => {}
        Some(JcsValue::Object(em)) => {
            for (k, v) in em {
                if k.is_empty()
                    || k.contains('=')
                    || k.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
                {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        format!("invalid env key '{k}'"),
                    ));
                }
                let JcsValue::String(s) = v else {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        format!("env value for '{k}' must be a string"),
                    ));
                };
                if s.contains('\0') {
                    return Err(NapiError::new(
                        Status::InvalidArg,
                        format!("env value for '{k}' must not contain NUL"),
                    ));
                }
                env.insert(k.clone(), s.clone());
            }
        }
        _ => {
            return Err(NapiError::new(
                Status::InvalidArg,
                "field 'env' must be an object or null",
            ));
        }
    }
    HardenedContainerSpec::build(
        image,
        argv_arr,
        uid,
        gid,
        Path::new(&repo_ro_path),
        quotas,
        env,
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
        // Quarantined role cannot even be issued a capability grant (§5.1).
        assert!(policy.issue_capability_grant(q_grant).is_err());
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
            r#"{{"operation":"ModelCall","destination":"https://api.example.com","method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-rem","expires_at_ms":10000}}"#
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
            r#"{{"operation":"ModelCall","destination":"http://127.0.0.1:11434","method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-loc","expires_at_ms":10000}}"#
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

    fn temp_bridge_dir(tag: &str) -> PathBuf {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("lynceus-bridge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn advance_bridge_to_sealing(policy: &PolicyEngineState, lp: &str, att: &str) -> u64 {
        policy.create_attempt(lp.into(), att.into(), 2).unwrap();
        let dg = "a".repeat(64);
        policy
            .submit_transition(
                lp.into(),
                format!(r#"{{"attempt_id":"{att}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();
        policy
            .submit_transition(
                lp.into(),
                format!(r#"{{"attempt_id":"{att}","event_id":"e2","expected_state":"Analyzing","expected_seq":1,"payload_digest":"{dg}","event":"AnalysisCompleted"}}"#),
                r#"{"coverage_complete":true}"#.into(),
            )
            .unwrap();
        let raw = policy
            .submit_transition(
                lp.into(),
                format!(r#"{{"attempt_id":"{att}","event_id":"e3","expected_state":"Deciding","expected_seq":2,"payload_digest":"{dg}","event":"DecideNext"}}"#),
                r#"{"fix_check_eligible":false}"#.into(),
            )
            .unwrap();
        let parsed = parse_strict_json(raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap();
        let JcsValue::Object(m) = parsed else {
            panic!("expected object");
        };
        let JcsValue::Object(ctx) = m.get("context").unwrap() else {
            panic!("expected context");
        };
        req_json_u64(ctx, "frozen_seq").unwrap()
    }

    fn minimal_coverage_json(att: &str) -> String {
        format!(
            r#"{{
                "report_id":"cov-{att}",
                "entry_inventory_verified":false,
                "partial":false,
                "checks":[
                    {{"obligation":"FilesAndConfigurations","subject_id":"m1","result":"Failed","relevance":"Relevant","evidence_refs":["cov-{att}"],"reason":"gap"}}
                ],
                "dependencies":[],
                "issues":[]
            }}"#
        )
    }

    #[test]
    fn a_02_submit_transition_blocks_complete_sealing_and_forged_base_assessment() {
        let dir = temp_bridge_dir("a02");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let dg = "a".repeat(64);
        let _ = advance_bridge_to_sealing(&policy, &lp, "att-a02-seal");

        // CompleteSealing with seal_commit_succeeded: true MUST be rejected via submit_transition.
        assert!(
            policy
                .submit_transition(
                    lp.clone(),
                    format!(r#"{{"attempt_id":"att-a02-seal","event_id":"e-forge-fin","expected_state":"Sealing","expected_seq":3,"payload_digest":"{dg}","event":"CompleteSealing"}}"#),
                    r#"{"seal_commit_succeeded":true}"#.into(),
                )
                .is_err()
        );
        // CompleteSealing with seal_commit_succeeded: false MUST also be rejected via submit_transition.
        assert!(
            policy
                .submit_transition(
                    lp.clone(),
                    format!(r#"{{"attempt_id":"att-a02-seal","event_id":"e-forge-blk","expected_state":"Sealing","expected_seq":3,"payload_digest":"{dg}","event":"CompleteSealing"}}"#),
                    r#"{"seal_commit_succeeded":false}"#.into(),
                )
                .is_err()
        );
        let st = policy
            .load_attempt_state(lp.clone(), "att-a02-seal".into())
            .unwrap();
        assert!(st.contains(r#""state":"Sealing""#), "state mutated: {st}");

        // Forged base_assessment on FixStarted without Rust-evaluated R-Impact MUST be rejected.
        policy
            .create_attempt(lp.clone(), "att-a02-fix".into(), 2)
            .unwrap();
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"att-a02-fix","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"att-a02-fix","event_id":"e2","expected_state":"Analyzing","expected_seq":1,"payload_digest":"{dg}","event":"AnalysisCompleted"}}"#),
                r#"{"coverage_complete":true}"#.into(),
            )
            .unwrap();
        assert!(
            policy
                .submit_transition(
                    lp.clone(),
                    format!(r#"{{"attempt_id":"att-a02-fix","event_id":"e3-forge","expected_state":"Deciding","expected_seq":2,"payload_digest":"{dg}","event":"DecideNext"}}"#),
                    r#"{"fix_check_eligible":true,"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#.into(),
                )
                .is_err(),
            "expected forged base_assessment rejected when Rust never evaluated R-Impact"
        );
        let fix_st = policy.load_attempt_state(lp, "att-a02-fix".into()).unwrap();
        assert!(
            fix_st.contains(r#""state":"Deciding""#),
            "fix state mutated: {fix_st}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6a_seal_and_publish_enforces_real_trust_policy_and_tier3_flag() {
        let dir = temp_bridge_dir("m6a-tp");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-m6a".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };

        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);

        let make_req = |att: &str,
                        frozen_seq: u64,
                        trust_policy_json: &str,
                        allow_tier3: bool,
                        with_tier3_advice: bool| {
            let cov_json = minimal_coverage_json(att);
            let rem_json = if with_tier3_advice {
                format!(r#"[{{"tier":3,"guidance_ref":"guid-{att}"}}]"#)
            } else {
                "[]".to_owned()
            };
            let extra_json = if with_tier3_advice {
                format!(
                    r#"[{{"id":"guid-{att}","kind":"RemediationGuidance","content_utf8":"{{\"unverified\":true,\"label\":\"Non vérifié, revue requise\"}}","origins":["UntrustedIntel"]}}]"#
                )
            } else {
                "[]".to_owned()
            };
            format!(
                r#"{{
                    "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-m6a",
                    "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                    "seal_event_id":"e-s-{att}","block_event_id":"e-b-{att}",
                    "trust_policy_json":{trust_policy_json},
                    "allow_unverified_guidance_tier3":{allow_tier3},
                    "bundle":{{
                        "schema_version":"lynceus-bundle/v3.1",
                        "attempt_id":"{att}",
                        "candidate_id":"cand-1",
                        "source_type":"Sarif",
                        "source_record_digest":"{tree}",
                        "repo_id":"repo-1",
                        "repo_revision":"{rev}",
                        "base_tree_digest":"{tree}",
                        "scope_digest":"{tree}",
                        "target_resolution":"Resolved",
                        "target_symbol_id":"sym-1",
                        "policy_version":"v3.1",
                        "policy_digest":"{pol_dg}",
                        "decision_rule_id":"R-Default",
                        "isolation_profile":"core-napi",
                        "static_only":true,
                        "verdict":"NeedsHumanReview",
                        "subject":"Base",
                        "advisory":false,
                        "review_required":true,
                        "proof_origin":"None",
                        "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                        "facts":[],
                        "caveats":[],
                        "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                        "coverage_status":"Incomplete",
                        "coverage_assumptions":[],
                        "coverage_report_ref":"cov-{att}",
                        "validated_path_ids":[],
                        "static_certificate_ref":null,
                        "mitigation_symbol_id":null,
                        "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                        "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                        "remediation":{rem_json},
                        "comparison_id":null,
                        "regression_scope_ref":null,
                        "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                        "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                        "runs":[],
                        "incidents":[],
                        "obligations":[],
                        "budgets_ref":"budgets-{att}",
                        "routing_ref":null,
                        "transitions_ref":"transitions-{att}",
                        "frozen_seq":{frozen_seq},
                        "artifacts":[]
                    }},
                    "coverage_report":{cov_json},
                    "budgets":{{"max_steps":1,"used_steps":0}},
                    "extra_artifacts":{extra_json}
                }}"#
            )
        };

        let quote_json = |s: &str| to_jcs_string(&JcsValue::String(s.to_owned())).unwrap();
        let count_cas_files = |root: &str| -> usize {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(p) {
                            count += sub.flatten().filter(|e| e.path().is_file()).count();
                        }
                    } else if p.is_file() {
                        count += 1;
                    }
                }
            }
            count
        };
        let assert_not_finalized = |attempt_id: &str| {
            let st = policy
                .load_attempt_state(lp.clone(), attempt_id.to_owned())
                .unwrap();
            assert!(
                st.contains(r#""state":"Sealing""#) && st.contains(r#""has_sealed_verdict":false"#),
                "rejected seal must leave attempt unfinalized in Sealing, got: {st}"
            );
        };

        // 0a. Omitting trust_policy_json MUST fail closed with InvalidArg and zero CAS/ledger commit (M6A-01)!
        let att_omitted = "att-m6a-omitted-tp";
        let fseq0a = advance_bridge_to_sealing(&policy, &lp, att_omitted);
        let cas_before_0a = count_cas_files(&cas);
        let req_omitted = make_req(att_omitted, fseq0a, "null", true, true)
            .replace(r#""trust_policy_json":null,"#, "");
        let err0a = policy
            .seal_and_publish(req_omitted)
            .expect_err("omitted trust_policy_json must fail closed (M6A-01)");
        assert_eq!(err0a.status, Status::InvalidArg);
        assert!(
            err0a.reason.contains("trust_policy_json"),
            "expected trust_policy_json error, got: {}",
            err0a.reason
        );
        assert_not_finalized(att_omitted);
        assert_eq!(count_cas_files(&cas), cas_before_0a);

        // 0b. Null trust_policy_json MUST fail closed with InvalidArg and zero CAS/ledger commit (M6A-01)!
        let att_null = "att-m6a-null-tp";
        let fseq0b = advance_bridge_to_sealing(&policy, &lp, att_null);
        let cas_before_0b = count_cas_files(&cas);
        let err0b = policy
            .seal_and_publish(make_req(att_null, fseq0b, "null", true, true))
            .expect_err("null trust_policy_json must fail closed (M6A-01)");
        assert_eq!(err0b.status, Status::InvalidArg);
        assert!(
            err0b.reason.contains("trust_policy_json"),
            "expected trust_policy_json error, got: {}",
            err0b.reason
        );
        assert_not_finalized(att_null);
        assert_eq!(count_cas_files(&cas), cas_before_0b);

        // 0c. Empty trust_policy_json string MUST fail closed with InvalidArg!
        let att_empty = "att-m6a-empty-tp";
        let fseq0c = advance_bridge_to_sealing(&policy, &lp, att_empty);
        let cas_before_0c = count_cas_files(&cas);
        let err0c = policy
            .seal_and_publish(make_req(att_empty, fseq0c, r#""""#, false, false))
            .expect_err("empty trust_policy_json must fail closed (M6A-01)");
        assert_eq!(err0c.status, Status::InvalidArg);
        assert!(
            err0c.reason.contains("trust_policy_json"),
            "expected trust_policy_json error, got: {}",
            err0c.reason
        );
        assert_not_finalized(att_empty);
        assert_eq!(count_cas_files(&cas), cas_before_0c);

        // 0d. Duplicate (version, digest) in trusted_policies MUST fail closed with InvalidArg (M6A-02)!
        let att_dup = "att-m6a-dup-pol";
        let fseq0d = advance_bridge_to_sealing(&policy, &lp, att_dup);
        let cas_before_0d = count_cas_files(&cas);
        let tp_dup = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}},{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":true,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err0d = policy
            .seal_and_publish(make_req(att_dup, fseq0d, &quote_json(&tp_dup), true, true))
            .expect_err(
                "duplicate (version, digest) in trusted_policies must fail closed (M6A-02)",
            );
        assert_eq!(err0d.status, Status::InvalidArg);
        assert!(
            err0d.reason.to_ascii_lowercase().contains("duplicate"),
            "expected duplicate policy error, got: {}",
            err0d.reason
        );
        assert_not_finalized(att_dup);
        assert_eq!(count_cas_files(&cas), cas_before_0d);

        // 0e. Absent operator key in allowed_keys MUST fail closed!
        let att_absent = "att-m6a-absent-key";
        let fseq0e = advance_bridge_to_sealing(&policy, &lp, att_absent);
        let cas_before_0e = count_cas_files(&cas);
        let tp_absent = format!(
            r#"{{"allowed_keys":{{"other-key":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err0e = policy
            .seal_and_publish(make_req(
                att_absent,
                fseq0e,
                &quote_json(&tp_absent),
                false,
                false,
            ))
            .expect_err("absent operator key must fail closed");
        assert_eq!(err0e.status, Status::InvalidArg);
        assert!(
            err0e
                .reason
                .contains("not present in trust_policy allowed_keys"),
            "unexpected absent key error: {}",
            err0e.reason
        );
        assert_not_finalized(att_absent);
        assert_eq!(count_cas_files(&cas), cas_before_0e);

        // 0f. Mismatched operator public key bytes MUST fail closed!
        let att_mismatch = "att-m6a-mismatch-key";
        let fseq0f = advance_bridge_to_sealing(&policy, &lp, att_mismatch);
        let cas_before_0f = count_cas_files(&cas);
        let wrong_hex = "00".repeat(32);
        let tp_mismatch = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{wrong_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err0f = policy
            .seal_and_publish(make_req(
                att_mismatch,
                fseq0f,
                &quote_json(&tp_mismatch),
                false,
                false,
            ))
            .expect_err("mismatched public key bytes must fail closed");
        assert_eq!(err0f.status, Status::InvalidArg);
        assert!(
            err0f
                .reason
                .contains("do not match trust_policy allowed_keys"),
            "unexpected mismatch key error: {}",
            err0f.reason
        );
        assert_not_finalized(att_mismatch);
        assert_eq!(count_cas_files(&cas), cas_before_0f);

        // 1. Revoked operator key in trust_policy_json MUST fail closed!
        let att_revoked = "att-m6a-revoked";
        let fseq1 = advance_bridge_to_sealing(&policy, &lp, att_revoked);
        let cas_before_1 = count_cas_files(&cas);
        let tp_revoked = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":["op-m6a"],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err1 = policy
            .seal_and_publish(make_req(
                att_revoked,
                fseq1,
                &quote_json(&tp_revoked),
                false,
                false,
            ))
            .expect_err("revoked key in trust_policy_json must fail closed");
        assert_eq!(err1.status, Status::InvalidArg);
        assert!(
            err1.reason.to_ascii_lowercase().contains("revok"),
            "expected revoked error, got: {}",
            err1.reason
        );
        assert_not_finalized(att_revoked);
        assert_eq!(count_cas_files(&cas), cas_before_1);

        // 2. Stale revocation state MUST fail closed!
        let att_stale = "att-m6a-stale";
        let fseq2 = advance_bridge_to_sealing(&policy, &lp, att_stale);
        let cas_before_2 = count_cas_files(&cas);
        let tp_stale = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":false}}"#
        );
        let err2 = policy
            .seal_and_publish(make_req(
                att_stale,
                fseq2,
                &quote_json(&tp_stale),
                false,
                false,
            ))
            .expect_err("stale revocation state must fail closed");
        assert_eq!(err2.status, Status::InvalidArg);
        assert!(
            err2.reason.to_ascii_lowercase().contains("stale")
                || err2.reason.to_ascii_lowercase().contains("revocation"),
            "expected stale revocation error, got: {}",
            err2.reason
        );
        assert_not_finalized(att_stale);
        assert_eq!(count_cas_files(&cas), cas_before_2);

        // 3. Tier 3 rejected when policy forbids it, even if request flag tries to widen it!
        let att_widen = "att-m6a-widen";
        let fseq3 = advance_bridge_to_sealing(&policy, &lp, att_widen);
        let cas_before_3 = count_cas_files(&cas);
        let tp_no_t3 = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err3 = policy
            .seal_and_publish(make_req(
                att_widen,
                fseq3,
                &quote_json(&tp_no_t3),
                true,
                true,
            ))
            .expect_err(
                "request flag must not widen trust_policy allow_unverified_guidance_tier3=false",
            );
        assert_eq!(err3.status, Status::InvalidArg);
        assert!(
            err3.reason.contains("cannot widen trust_policy"),
            "unexpected widen error: {}",
            err3.reason
        );
        assert_not_finalized(att_widen);
        assert_eq!(count_cas_files(&cas), cas_before_3);

        // 4. Tier 3 succeeds when BOTH trust_policy_json and request flag authorize it!
        let att_ok_t3 = "att-m6a-ok-t3";
        let fseq4 = advance_bridge_to_sealing(&policy, &lp, att_ok_t3);
        let tp_yes_t3 = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":true,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let sealed_raw = policy
            .seal_and_publish(make_req(
                att_ok_t3,
                fseq4,
                &quote_json(&tp_yes_t3),
                true,
                true,
            ))
            .expect("valid trust_policy_json with allow_unverified_guidance_tier3=true must seal");
        let JcsValue::Object(sealed_obj) =
            parse_strict_json(sealed_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected sealed JSON object");
        };
        let JcsValue::String(bundle_digest) = sealed_obj.get("bundle_digest").unwrap() else {
            panic!("expected bundle_digest");
        };
        let JcsValue::String(manifest_json) = sealed_obj.get("manifest_json").unwrap() else {
            panic!("expected manifest_json");
        };
        let JcsValue::String(seal_json) = sealed_obj.get("seal_json").unwrap() else {
            panic!("expected seal_json");
        };
        let replay_raw = policy
            .verify_bundle_offline(
                manifest_json.clone(),
                seal_json.clone(),
                tp_yes_t3,
                cas.clone(),
                att_ok_t3.into(),
                Some("cand-1".into()),
                Some(rev.clone()),
                Some(bundle_digest.clone()),
            )
            .unwrap();
        let JcsValue::Object(replay_obj) =
            parse_strict_json(replay_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected replay JSON object");
        };
        assert_eq!(replay_obj.get("valid"), Some(&JcsValue::Bool(true)));
        assert_eq!(
            replay_obj.get("verdict"),
            Some(&JcsValue::String("NeedsHumanReview".into()))
        );
        let ok_state = policy
            .load_attempt_state(lp.clone(), att_ok_t3.into())
            .unwrap();
        assert!(
            ok_state.contains(r#""state":"Finalized""#)
                && ok_state.contains(r#""has_sealed_verdict":true"#),
            "expected Finalized state, got: {ok_state}"
        );

        // 5. Watch mode rejected for v0.1!
        let att_watch = "att-m6a-watch";
        let fseq5 = advance_bridge_to_sealing(&policy, &lp, att_watch);
        let cas_before_5 = count_cas_files(&cas);
        let tp_watch = format!(
            r#"{{"allowed_keys":{{"op-m6a":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":true}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let err5 = policy
            .seal_and_publish(make_req(
                att_watch,
                fseq5,
                &quote_json(&tp_watch),
                false,
                false,
            ))
            .expect_err("watch mode policy must be rejected in v0.1 seal_and_publish");
        assert_eq!(err5.status, Status::InvalidArg);
        assert!(
            err5.reason.contains("watch mode policy is forbidden"),
            "unexpected watch error: {}",
            err5.reason
        );
        assert_not_finalized(att_watch);
        assert_eq!(count_cas_files(&cas), cas_before_5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_07_seal_and_publish_zero_bounds_and_atomic_size_limits() {
        let dir = temp_bridge_dir("p207-size-limits");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-p207".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };
        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let quote_json = |s: &str| to_jcs_string(&JcsValue::String(s.to_owned())).unwrap();
        let count_cas_files = |root: &str| -> usize {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(p) {
                            count += sub.flatten().filter(|e| e.path().is_file()).count();
                        }
                    } else if p.is_file() {
                        count += 1;
                    }
                }
            }
            count
        };
        let count_artifact_links = |attempt_id: &str| -> i64 {
            let out = std::process::Command::new("sqlite3")
                .arg(&lp)
                .arg(format!(
                    "SELECT COUNT(*) FROM attempt_artifacts WHERE attempt_id = '{attempt_id}';"
                ))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "sqlite3 query failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<i64>()
                .unwrap()
        };
        let make_req = |att: &str, frozen_seq: u64, tp_json: &str| {
            let cov_json = minimal_coverage_json(att);
            format!(
                r#"{{
                    "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-p207",
                    "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                    "seal_event_id":"e-s-{att}","block_event_id":"e-b-{att}",
                    "trust_policy_json":{},
                    "bundle":{{
                        "schema_version":"lynceus-bundle/v3.1",
                        "attempt_id":"{att}",
                        "candidate_id":"cand-1",
                        "source_type":"Sarif",
                        "source_record_digest":"{tree}",
                        "repo_id":"repo-1",
                        "repo_revision":"{rev}",
                        "base_tree_digest":"{tree}",
                        "scope_digest":"{tree}",
                        "target_resolution":"Resolved",
                        "target_symbol_id":"sym-1",
                        "policy_version":"v3.1",
                        "policy_digest":"{pol_dg}",
                        "decision_rule_id":"R-Default",
                        "isolation_profile":"core-napi",
                        "static_only":true,
                        "verdict":"NeedsHumanReview",
                        "subject":"Base",
                        "advisory":false,
                        "review_required":true,
                        "proof_origin":"None",
                        "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                        "facts":[],
                        "caveats":[],
                        "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                        "coverage_status":"Incomplete",
                        "coverage_assumptions":[],
                        "coverage_report_ref":"cov-{att}",
                        "validated_path_ids":[],
                        "static_certificate_ref":null,
                        "mitigation_symbol_id":null,
                        "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                        "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                        "remediation":[],
                        "comparison_id":null,
                        "regression_scope_ref":null,
                        "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                        "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                        "runs":[],
                        "incidents":[],
                        "obligations":[],
                        "budgets_ref":"budgets-{att}",
                        "routing_ref":null,
                        "transitions_ref":"transitions-{att}",
                        "frozen_seq":{frozen_seq},
                        "artifacts":[]
                    }},
                    "coverage_report":{cov_json},
                    "budgets":{{"max_steps":1,"used_steps":0}},
                    "extra_artifacts":[]
                }}"#,
                quote_json(tp_json)
            )
        };

        for (label, max_m, max_s, max_a) in [
            ("zero-manifest", 0usize, 65536usize, 8388608usize),
            ("zero-seal", 8388608, 0, 8388608),
            ("zero-artifact", 8388608, 65536, 0),
            ("tiny-manifest", 1, 65536, 8388608),
            ("tiny-seal", 8388608, 16, 8388608),
            ("tiny-artifact", 8388608, 65536, 10),
        ] {
            let att = format!("att-p207-{label}");
            let fseq = advance_bridge_to_sealing(&policy, &lp, &att);
            let cas_before = count_cas_files(&cas);
            let tp = format!(
                r#"{{"allowed_keys":{{"op-p207":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":{max_m},"max_seal_bytes":{max_s},"max_artifact_bytes":{max_a},"revocation_state_fresh":true}}"#
            );
            let err = policy
                .seal_and_publish(make_req(&att, fseq, &tp))
                .expect_err(&format!("{label}: must fail closed before writing CAS"));
            assert_eq!(err.status, Status::InvalidArg, "{label}: {err:?}");
            assert_eq!(
                count_cas_files(&cas),
                cas_before,
                "{label}: rejected seal_and_publish must write 0 CAS files"
            );
            assert_eq!(
                count_artifact_links(&att),
                0,
                "{label}: rejected seal_and_publish must write 0 artifact_links rows"
            );
            let st = policy.load_attempt_state(lp.clone(), att).unwrap();
            assert!(
                st.contains(r#""state":"Sealing""#) && st.contains(r#""has_sealed_verdict":false"#),
                "{label}: attempt must stay unfinalized in Sealing: {st}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_03_seal_and_publish_validates_decision_inventory_redacts_budgets_and_patch_diff() {
        let dir = temp_bridge_dir("a03");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-1".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };

        let att = "att-a03";
        let frozen_seq = advance_bridge_to_sealing(&policy, &lp, att);
        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let tp_a03 = format!(
            r#"{{"allowed_keys":{{"op-1":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let tp_a03_q = to_jcs_string(&JcsValue::String(tp_a03)).unwrap();
        let cov_json = minimal_coverage_json(att);
        let secret = "ghp_1234567890abcdefghijklmnopqrstuvwx";

        let base_bundle = |verdict: &str,
                           rule_id: &str,
                           advisory: bool,
                           review_required: bool,
                           base_verdict: &str,
                           base_rule: &str| {
            format!(
                r#"{{
                    "schema_version":"lynceus-bundle/v3.1",
                    "attempt_id":"{att}",
                    "candidate_id":"cand-1",
                    "source_type":"Sarif",
                    "source_record_digest":"{tree}",
                    "repo_id":"repo-1",
                    "repo_revision":"{rev}",
                    "base_tree_digest":"{tree}",
                    "scope_digest":"{tree}",
                    "target_resolution":"Resolved",
                    "target_symbol_id":"sym-1",
                    "policy_version":"v3.1",
                    "policy_digest":"{pol_dg}",
                    "decision_rule_id":"{rule_id}",
                    "isolation_profile":"core-napi",
                    "static_only":true,
                    "verdict":"{verdict}",
                    "subject":"Base",
                    "advisory":{advisory},
                    "review_required":{review_required},
                    "proof_origin":"None",
                    "base_assessment":{{"verdict":"{base_verdict}","proof_origin":"None","rule_id":"{base_rule}","evidence_refs":[]}},
                    "facts":[],
                    "caveats":[],
                    "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                    "coverage_status":"Incomplete",
                    "coverage_assumptions":[],
                    "coverage_report_ref":"cov-{att}",
                    "validated_path_ids":[],
                    "static_certificate_ref":null,
                    "mitigation_symbol_id":null,
                    "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                    "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                    "remediation":[],
                    "comparison_id":null,
                    "regression_scope_ref":null,
                    "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                    "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                    "runs":[],
                    "incidents":[],
                    "obligations":[],
                    "budgets_ref":"budgets-{att}",
                    "routing_ref":null,
                    "transitions_ref":"transitions-{att}",
                    "frozen_seq":{frozen_seq},
                    "artifacts":[]
                }}"#
            )
        };

        // 1. Forged verdict (DismissedUnreachable on Incomplete coverage with zero facts) MUST fail closed.
        let forged_req = format!(
            r#"{{
                "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-1",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-s1","block_event_id":"e-b1",
                "trust_policy_json":{tp_a03_q},
                "bundle":{},
                "coverage_report":{cov_json},
                "budgets":{{"max_steps":1,"used_steps":0}}
            }}"#,
            base_bundle(
                "DismissedUnreachable",
                "R-Absence",
                true,
                false,
                "DismissedUnreachable",
                "R-Absence"
            )
        );
        assert!(
            policy.seal_and_publish(forged_req).is_err(),
            "forged DismissedUnreachable verdict must be rejected before commit"
        );
        let st = policy.load_attempt_state(lp.clone(), att.into()).unwrap();
        assert!(
            st.contains(r#""state":"Sealing""#),
            "unexpected state: {st}"
        );

        // 2. BundleManifest / SealEnvelope in extra_artifacts MUST be rejected.
        for bad_kind in ["BundleManifest", "SealEnvelope"] {
            let req = format!(
                r#"{{
                    "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-1",
                    "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                    "seal_event_id":"e-s2","block_event_id":"e-b2",
                    "trust_policy_json":{tp_a03_q},
                    "bundle":{},
                    "coverage_report":{cov_json},
                    "budgets":{{"max_steps":1,"used_steps":0}},
                    "extra_artifacts":[{{"id":"evil-art","kind":"{bad_kind}","content_utf8":"{{}}","origins":[]}}]
                }}"#,
                base_bundle(
                    "NeedsHumanReview",
                    "R-Default",
                    false,
                    true,
                    "NeedsHumanReview",
                    "R-Default"
                )
            );
            assert!(
                policy.seal_and_publish(req).is_err(),
                "{bad_kind} must be rejected in extra_artifacts"
            );
        }

        // 3. PatchDiff containing a secret MUST be refused (is_fix_diff=true -> required_evidence_destroyed).
        let bad_patch_req = format!(
            r#"{{
                "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-1",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-s3","block_event_id":"e-b3",
                "trust_policy_json":{tp_a03_q},
                "bundle":{},
                "coverage_report":{cov_json},
                "budgets":{{"max_steps":1,"used_steps":0}},
                "extra_artifacts":[{{"id":"patch-1","kind":"PatchDiff","content_utf8":"+token={secret}","origins":["UntrustedModel"]}}]
            }}"#,
            base_bundle(
                "NeedsHumanReview",
                "R-Default",
                false,
                true,
                "NeedsHumanReview",
                "R-Default"
            )
        );
        assert!(
            policy.seal_and_publish(bad_patch_req).is_err(),
            "PatchDiff containing secret must be refused"
        );

        // 4. Valid bundle with secret inside budgets MUST succeed with secret redacted in CAS.
        let ok_req = format!(
            r#"{{
                "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-1",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-s4","block_event_id":"e-b4",
                "trust_policy_json":{tp_a03_q},
                "bundle":{},
                "coverage_report":{cov_json},
                "budgets":{{"max_steps":1,"used_steps":0,"note":"token={secret}"}}
            }}"#,
            base_bundle(
                "NeedsHumanReview",
                "R-Default",
                false,
                true,
                "NeedsHumanReview",
                "R-Default"
            )
        );
        policy.seal_and_publish(ok_req).unwrap();
        let store = FsArtifactStore::open(Path::new(&cas)).unwrap();
        let mut found_redacted = false;
        for entry in std::fs::read_dir(&cas).unwrap() {
            let sub = entry.unwrap().path();
            if sub.is_dir() {
                for f in std::fs::read_dir(sub).unwrap() {
                    let bytes = std::fs::read(f.unwrap().path()).unwrap();
                    let text = String::from_utf8_lossy(&bytes);
                    assert!(!text.contains(secret), "raw secret leaked in CAS!");
                    if text.contains("[REDACTED]") {
                        found_redacted = true;
                    }
                }
            }
        }
        assert!(found_redacted, "expected redacted budgets artifact in CAS");
        let _ = store;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_04_issue_single_use_network_auth_derives_strict_loopback_in_rust() {
        let policy = PolicyEngineState::new();
        let payload_dg = sha256_digest(b"payload").as_str().to_owned();

        // Caller-supplied is_local_loopback MUST be rejected as unknown field.
        let forged_field = format!(
            r#"{{"operation":"ModelCall","destination":"https://evil.example","is_local_loopback":true,"method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-forged-field","expires_at_ms":10000}}"#
        );
        assert!(policy.issue_single_use_network_auth(forged_field).is_err());

        // Malformed / userinfo / backslash / non-http schemes MUST be rejected.
        for bad_url in [
            "ftp://127.0.0.1:21/file",
            "http://user:pass@127.0.0.1:11434/v1",
            "http://127.0.0.1@evil.example/v1",
            "http://127.0.0.1\\@evil.example/v1",
            "http://[::1%25lo0]:11434/v1",
            "http://[not-ipv6]:11434/v1",
            "http://127.0.0.1:011434/v1",
        ] {
            let nonce = format!(
                "n-bad-{}",
                sha256_digest(bad_url.as_bytes()).as_str()[..8].to_owned()
            );
            let json = format!(
                r#"{{"operation":"ModelCall","destination":"{bad_url}","method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"{nonce}","expires_at_ms":10000}}"#
            );
            assert!(
                policy.issue_single_use_network_auth(json).is_err(),
                "expected malformed URL rejected: {bad_url}"
            );
        }

        // Non-canonical IPv4/IPv6 aliases & remote URLs MUST be blocked under local_only=true.
        for non_loopback in [
            "https://evil.example/v1",
            "http://127.1:11434/v1",
            "http://0x7f.0.0.1:11434/v1",
            "http://2130706433:11434/v1",
            "http://0177.0.0.1:11434/v1",
            "http://[0:0:0:0:0:0:0:1]:11434/v1",
            "http://[::ffff:127.0.0.1]:11434/v1",
            "http://127.0.0.2:11434/v1",
            "http://localhost.:11434/v1",
        ] {
            let nonce = format!(
                "n-rem-{}",
                &sha256_digest(non_loopback.as_bytes()).as_str()[..8]
            );
            let json = format!(
                r#"{{"operation":"ModelCall","destination":"{non_loopback}","method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"{nonce}","expires_at_ms":10000}}"#
            );
            assert!(policy.issue_single_use_network_auth(json).unwrap());
            assert!(
                policy
                    .authorize_single_use_network(
                        "ModelCall".into(),
                        non_loopback.into(),
                        "POST".into(),
                        "sess-1".into(),
                        payload_dg.clone(),
                        nonce,
                        100.0,
                        true,
                    )
                    .is_err(),
                "expected non-strict loopback blocked under local_only=true: {non_loopback}"
            );
        }

        // Only strict 127.0.0.1, [::1], and localhost are allowed under local_only=true.
        for ok_url in [
            "http://127.0.0.1:11434/v1",
            "http://[::1]:11434/v1",
            "http://localhost:11434/v1",
        ] {
            let nonce = format!("n-ok-{}", &sha256_digest(ok_url.as_bytes()).as_str()[..8]);
            let json = format!(
                r#"{{"operation":"ModelCall","destination":"{ok_url}","method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"{nonce}","expires_at_ms":10000}}"#
            );
            assert!(policy.issue_single_use_network_auth(json).unwrap());
            assert!(
                policy
                    .authorize_single_use_network(
                        "ModelCall".into(),
                        ok_url.into(),
                        "POST".into(),
                        "sess-1".into(),
                        payload_dg.clone(),
                        nonce,
                        100.0,
                        true,
                    )
                    .unwrap(),
                "expected strict loopback allowed: {ok_url}"
            );
        }
    }

    #[test]
    fn a_06_init_budget_rejects_reset_after_initialization() {
        let policy = PolicyEngineState::new();
        assert!(policy.init_budget(1, 100, 10_000.0, 1).unwrap());
        assert!(policy.check_budget_step(50, 100.0).is_ok());
        assert!(policy.check_budget_step(10, 100.0).is_err());
        // Attempting to re-initialize / reset budget MUST fail and preserve exhausted state.
        assert!(policy.init_budget(100, 100_000, 99_999.0, 5).is_err());
        assert!(policy.check_budget_step(1, 100.0).is_err());
    }

    #[test]
    fn a_07_bridge_enforces_strict_spec_keys_quotas_env_and_rejects_caller_base_files() {
        let sb = SandboxState::new(3, 5000.0).unwrap();

        // Unknown top-level key rejected.
        let unknown_key = r#"{
            "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv":["python3","/repo-ro/test.py"],
            "uid":65532,"gid":65532,
            "repo_ro_host_path":"/tmp/lynceus-snap-a07",
            "session_id":"sess-1","attempt_id":"att-1","purpose":"reachability",
            "privileged":true
        }"#;
        assert!(sb.validate_container_spec_json(unknown_key.into()).is_err());

        // Secret env key MUST be honored and rejected (not silently ignored).
        let secret_env = r#"{
            "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv":["python3","/repo-ro/test.py"],
            "uid":65532,"gid":65532,
            "repo_ro_host_path":"/tmp/lynceus-snap-a07",
            "session_id":"sess-1","attempt_id":"att-1","purpose":"reachability",
            "env":{"OPENAI_API_KEY":"sk-secret"}
        }"#;
        assert!(sb.validate_container_spec_json(secret_env.into()).is_err());

        // Invalid quotas MUST be honored and rejected (not replaced by default_p0).
        let bad_quotas = r#"{
            "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv":["python3","/repo-ro/test.py"],
            "uid":65532,"gid":65532,
            "repo_ro_host_path":"/tmp/lynceus-snap-a07",
            "session_id":"sess-1","attempt_id":"att-1","purpose":"reachability",
            "quotas":{"cpu_quota_us":0,"cpu_period_us":100000,"memory_bytes":536870912,"pids_limit":128,"work_tmpfs_bytes":134217728,"work_tmpfs_noexec":true,"max_output_bytes":1048576,"timeout_ms":30000}
        }"#;
        assert!(sb.validate_container_spec_json(bad_quotas.into()).is_err());

        // Valid quotas & safe env accepted and preserved in parsed spec.
        let good_spec_json = r#"{
            "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv":["python3","/repo-ro/test.py"],
            "uid":65532,"gid":65532,
            "repo_ro_host_path":"/tmp/lynceus-snap-a07",
            "session_id":"sess-1","attempt_id":"att-1","purpose":"reachability",
            "quotas":{"cpu_quota_us":50000,"cpu_period_us":100000,"memory_bytes":268435456,"pids_limit":64,"work_tmpfs_bytes":67108864,"work_tmpfs_noexec":false,"max_output_bytes":524288,"timeout_ms":15000},
            "env":{"PYTHONDONTWRITEBYTECODE":"1"}
        }"#;
        let parsed = parse_container_spec_str(good_spec_json).unwrap();
        assert_eq!(parsed.quotas.cpu_quota_us, 50_000);
        assert_eq!(parsed.quotas.memory_bytes, 268_435_456);
        assert!(!parsed.quotas.work_tmpfs_noexec);
        assert_eq!(
            parsed
                .env
                .get("PYTHONDONTWRITEBYTECODE")
                .map(String::as_str),
            Some("1")
        );
    }

    #[derive(Clone, Default)]
    struct RecordedCalls {
        daemon_id: String,
        created_specs: Vec<HardenedContainerSpec>,
        mounted_app_py_at_create: Vec<Option<Vec<u8>>>,
        active_rows_at_start: Vec<Vec<String>>,
        removed_ids: Vec<String>,
        existing_managed: Vec<core_sandbox::ContainerInfo>,
    }

    #[derive(Clone)]
    struct FakeBridgeEngine {
        state: std::sync::Arc<Mutex<RecordedCalls>>,
        ledger_path: Option<PathBuf>,
        next_id: std::sync::Arc<Mutex<u64>>,
    }

    impl FakeBridgeEngine {
        fn new(daemon_id: &str, ledger_path: Option<PathBuf>) -> Self {
            Self {
                state: std::sync::Arc::new(Mutex::new(RecordedCalls {
                    daemon_id: daemon_id.to_owned(),
                    ..RecordedCalls::default()
                })),
                ledger_path,
                next_id: std::sync::Arc::new(Mutex::new(0)),
            }
        }
    }

    impl ContainerEngine for FakeBridgeEngine {
        fn daemon_id(&self) -> std::result::Result<String, SandboxError> {
            Ok(self.state.lock().unwrap().daemon_id.clone())
        }

        fn create_container(
            &self,
            _name: &str,
            spec: &HardenedContainerSpec,
        ) -> std::result::Result<String, SandboxError> {
            let mut seq = self.next_id.lock().unwrap();
            *seq += 1;
            let id = format!("cid-{seq}");
            let app_bytes = std::fs::read(Path::new(&spec.repo_ro_host_path).join("app.py")).ok();
            let mut st = self.state.lock().unwrap();
            st.created_specs.push(spec.clone());
            st.mounted_app_py_at_create.push(app_bytes);
            st.existing_managed.push(core_sandbox::ContainerInfo {
                id: id.clone(),
                name: Some("lynceus-test".into()),
                state: "created".into(),
                labels: spec
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            });
            Ok(id)
        }

        fn start_container(&self, _id: &str) -> std::result::Result<(), SandboxError> {
            if let Some(lp) = &self.ledger_path {
                let ledger = SqliteLedgerStore::open(lp).unwrap();
                let active: Vec<String> = ledger
                    .list_active_sandbox_containers()
                    .unwrap()
                    .into_iter()
                    .map(|(_, cid, _, _)| cid)
                    .collect();
                self.state.lock().unwrap().active_rows_at_start.push(active);
            }
            Ok(())
        }

        fn wait_and_collect(
            &self,
            _id: &str,
            _timeout_ms: u64,
            _max_output_bytes: usize,
        ) -> std::result::Result<core_sandbox::RawContainerExecution, SandboxError> {
            Ok(core_sandbox::RawContainerExecution {
                exit_code: Some(0),
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
                output_truncated: false,
                timed_out: false,
                oom_killed: false,
            })
        }

        fn execute_canary_probe(
            &self,
            _id: &str,
            _timeout_ms: u64,
        ) -> std::result::Result<core_sandbox::CanaryProbeReport, SandboxError> {
            Ok(core_sandbox::CanaryProbeReport {
                effective_uid: 65532,
                effective_gid: 65532,
                repo_ro_write_errno: Some("EROFS".into()),
                has_default_route: false,
                egress_blocked: true,
                dns_failure_only: false,
                readonly_rootfs_enforced: true,
                cap_drop_all_enforced: true,
                no_new_privs_enforced: true,
                memory_limit_enforced: true,
                pids_limit_enforced: true,
            })
        }

        fn kill_container(&self, _id: &str) -> std::result::Result<(), SandboxError> {
            Ok(())
        }

        fn remove_container(&self, id: &str) -> std::result::Result<(), SandboxError> {
            let mut st = self.state.lock().unwrap();
            st.removed_ids.push(id.to_owned());
            st.existing_managed.retain(|c| c.id != id);
            Ok(())
        }

        fn list_managed_containers(
            &self,
        ) -> std::result::Result<Vec<core_sandbox::ContainerInfo>, SandboxError> {
            Ok(self.state.lock().unwrap().existing_managed.clone())
        }
    }

    #[test]
    fn a_01_sandbox_persists_reconciles_reuses_and_invalidates_canary() {
        let dir = temp_bridge_dir("a01");
        let snap = dir.join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("app.py"), b"x = 1\n").unwrap();
        let lp = dir.join("ledger.sqlite");
        let lp_str = lp.to_string_lossy().into_owned();
        let snap_str = snap.to_string_lossy().into_owned();

        // Seed attempt and an orphaned persisted container row.
        let mut ledger = SqliteLedgerStore::open(&lp).unwrap();
        let aid = AttemptId::parse("att-a01").unwrap();
        ledger
            .create_attempt(core_policy::AttemptContext::new_queued(aid.clone(), 2))
            .unwrap();
        ledger
            .register_sandbox_container(&aid, "orphan-cid", "reachability", 50)
            .unwrap();

        let engine = FakeBridgeEngine::new("daemon-a01", Some(lp.clone()));
        engine
            .state
            .lock()
            .unwrap()
            .existing_managed
            .push(core_sandbox::ContainerInfo {
                id: "orphan-cid".into(),
                name: Some("orphan".into()),
                state: "running".into(),
                labels: std::collections::HashMap::new(),
            });
        let mut sb = SandboxState::new(3, 5000.0).unwrap();

        let canary_req = format!(
            r#"{{
                "attempt_id":"att-a01","canary_name":"canary-1","now_ms":100,"ledger_path":"{lp_str}",
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","/repo-ro/app.py"],
                    "uid":65532,"gid":65532,"repo_ro_host_path":"{snap_str}",
                    "session_id":"sess-1","attempt_id":"att-a01","purpose":"canary"
                }}
            }}"#
        );
        let JcsValue::Object(canary_map) =
            parse_strict_json(canary_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let canary_out = sb
            .run_isolation_canary_with_engine(&engine, &canary_map)
            .unwrap();
        assert!(canary_out.contains(r#""verified":true"#));
        assert!(sb.verified_canary.is_some());

        // Orphan reconciled, canary persisted BEFORE start_container, and marked removed after teardown.
        {
            let st = engine.state.lock().unwrap();
            assert!(st.removed_ids.contains(&"orphan-cid".to_owned()));
            assert_eq!(st.active_rows_at_start, vec![vec!["cid-1".to_owned()]]);
        }
        assert!(ledger.list_active_sandbox_containers().unwrap().is_empty());

        // Matching profile reuses stored VerifiedCanary and persists/removes container ID.
        let dg = "1".repeat(64);
        let check_req = |uid: u32, cname: &str| {
            format!(
                r#"{{
                    "purpose":"reachability","attempt_id":"att-a01","container_name":"{cname}","now_ms":200,"ledger_path":"{lp_str}",
                    "spec":{{
                        "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        "argv":["python3","/repo-ro/app.py"],
                        "uid":{uid},"gid":65532,"repo_ro_host_path":"{snap_str}",
                        "session_id":"sess-1","attempt_id":"att-a01","purpose":"reachability"
                    }},
                    "eval_ctx":{{
                        "run_id":"run-1","comparison_id":null,"subject":"Base",
                        "tree_digest":"{dg}","patch_digest":null,"test_digest":"{dg}",
                        "environment_digest":"{dg}","reproducible":true
                    }},
                    "oracle":{{
                        "oracle_id":"orc-1","property_name":"p","stimulus_digest":"{dg}",
                        "expected_pass_signal_digest":"{dg}","expected_fail_signal_digest":"{dg}",
                        "require_liveness":false,"expected_ref":"exp-1"
                    }},
                    "observation":null
                }}"#
            )
        };
        let JcsValue::Object(ok_map) =
            parse_strict_json(check_req(65532, "run-ok").as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let ok_out = sb
            .run_sandbox_check_with_engine(engine.clone(), &ok_map)
            .unwrap();
        assert!(ok_out.contains(r#""purpose":"reachability""#));
        assert!(ledger.list_active_sandbox_containers().unwrap().is_empty());
        assert_eq!(
            engine.state.lock().unwrap().active_rows_at_start[1],
            vec!["cid-2".to_owned()]
        );

        // Changed profile_digest (different UID) MUST invalidate verified_canary and fail closed.
        let JcsValue::Object(changed_map) =
            parse_strict_json(check_req(65534, "run-bad").as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        assert!(
            sb.run_sandbox_check_with_engine(engine, &changed_map)
                .is_err()
        );
        assert!(sb.verified_canary.is_none());
        assert!(sb.breaker.is_session_disabled());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_07_run_sandbox_check_fix_materializes_ephemeral_copy_and_rejects_base_files() {
        let dir = temp_bridge_dir("a07-fix");
        let snap = dir.join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("app.py"), b"def f():\n    return 1\n").unwrap();
        std::fs::write(snap.join("check.py"), b"import app\nassert app.f() == 2\n").unwrap();
        let snap_str = snap.to_string_lossy().into_owned();
        let lp = dir.join("ledger.sqlite");
        let lp_str = lp.to_string_lossy().into_owned();
        let mut ledger = SqliteLedgerStore::open(&lp).unwrap();
        let aid = AttemptId::parse("att-a07").unwrap();
        ledger
            .create_attempt(core_policy::AttemptContext::new_queued(aid, 2))
            .unwrap();

        let engine = FakeBridgeEngine::new("daemon-a07", Some(lp));
        let mut sb = SandboxState::new(3, 5000.0).unwrap();
        let canary_req = format!(
            r#"{{
                "attempt_id":"att-a07","canary_name":"canary-fix","now_ms":100,"ledger_path":"{lp_str}",
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","/repo-ro/app.py"],
                    "uid":65532,"gid":65532,"repo_ro_host_path":"{snap_str}",
                    "session_id":"sess-1","attempt_id":"att-a07","purpose":"canary"
                }}
            }}"#
        );
        let JcsValue::Object(canary_map) =
            parse_strict_json(canary_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        sb.run_isolation_canary_with_engine(&engine, &canary_map)
            .unwrap();

        let diff = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return 2\n";
        let (snap_files, _) = read_snapshot_files(&snap, None).unwrap();
        let applied = core_sandbox::validate_and_apply_diff(
            &snap_files,
            &AuthorizedPatchDiff {
                unified_diff: diff.as_bytes().to_vec(),
                allowed_paths: BTreeSet::from(["app.py".to_owned()]),
            },
            &SecretRedactor::default(),
        )
        .unwrap();
        let diff_json = serde_escape_json_str(diff);
        let dg = "2".repeat(64);
        let tree_hex = applied.applied_tree_digest.as_str();
        let patch_hex = applied.diff_digest.as_str();

        // Caller-supplied base_files inside patch_diff MUST be rejected.
        let forged_base_req = format!(
            r#"{{
                "purpose":"fix","attempt_id":"att-a07","container_name":"fix-bad","now_ms":200,"ledger_path":"{lp_str}",
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","/repo-ro/app.py"],
                    "uid":65532,"gid":65532,"repo_ro_host_path":"{snap_str}",
                    "session_id":"sess-1","attempt_id":"att-a07","purpose":"fix_after"
                }},
                "eval_ctx":{{
                    "run_id":"run-fix-bad","comparison_id":"cmp-1","subject":"Patched",
                    "tree_digest":"{tree_hex}","patch_digest":"{patch_hex}","test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "patch_diff":{{"unified_diff":{diff_json},"allowed_paths":["app.py"],"base_files":{{"app.py":"evil"}}}},
                "oracle":{{
                    "oracle_id":"orc-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{dg}","expected_fail_signal_digest":"{dg}",
                    "require_liveness":false,"expected_ref":"exp-1"
                }},
                "observation":null
            }}"#
        );
        let JcsValue::Object(forged_map) =
            parse_strict_json(forged_base_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        assert!(
            sb.run_sandbox_check_with_engine(engine.clone(), &forged_map)
                .is_err()
        );
        assert_eq!(engine.state.lock().unwrap().created_specs.len(), 1);

        // Valid fix run MUST mount an ephemeral patched copy (NOT snap) and delete it afterwards.
        let ok_fix_req = format!(
            r#"{{
                "purpose":"fix","attempt_id":"att-a07","container_name":"fix-ok","now_ms":210,"ledger_path":"{lp_str}",
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","/repo-ro/check.py"],
                    "uid":65532,"gid":65532,"repo_ro_host_path":"{snap_str}",
                    "session_id":"sess-1","attempt_id":"att-a07","purpose":"fix_after"
                }},
                "eval_ctx":{{
                    "run_id":"run-fix-ok","comparison_id":"cmp-1","subject":"Patched",
                    "tree_digest":"{tree_hex}","patch_digest":"{patch_hex}","test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "patch_diff":{{"unified_diff":{diff_json},"allowed_paths":["app.py"]}},
                "oracle":{{
                    "oracle_id":"orc-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{dg}","expected_fail_signal_digest":"{dg}",
                    "require_liveness":false,"expected_ref":"exp-1"
                }},
                "observation":null
            }}"#
        );
        let JcsValue::Object(ok_map) =
            parse_strict_json(ok_fix_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let out = sb
            .run_sandbox_check_with_engine(engine.clone(), &ok_map)
            .unwrap();
        assert!(out.contains(tree_hex));
        let st = engine.state.lock().unwrap();
        assert_eq!(st.created_specs.len(), 2);
        let mounted = PathBuf::from(&st.created_specs[1].repo_ro_host_path);
        assert_ne!(
            mounted, snap,
            "must mount ephemeral patched copy, not unpatched snap"
        );
        assert_eq!(
            st.mounted_app_py_at_create[1].as_deref(),
            Some(b"def f():\n    return 2\n".as_slice())
        );
        assert!(
            !mounted.exists(),
            "ephemeral patched directory must be cleaned up on teardown: {mounted:?}"
        );
        // Original snapshot remains untouched.
        assert_eq!(
            std::fs::read(snap.join("app.py")).unwrap(),
            b"def f():\n    return 1\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn serde_escape_json_str(s: &str) -> String {
        to_jcs_string(&JcsValue::String(s.to_owned())).unwrap()
    }

    // --- Wave 4A / S8 / F-E: Redact coverage_report, routing, static_certificate before CAS ---

    #[test]
    fn s_08_seal_and_publish_redacts_coverage_routing_and_static_certificate_in_cas() {
        let dir = temp_bridge_dir("s08");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas_path = dir.join("cas");
        let cas = cas_path.to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-s8".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };

        let att = "att-s08";
        let frozen_seq = advance_bridge_to_sealing(&policy, &lp, att);
        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let tp_s8 = format!(
            r#"{{"allowed_keys":{{"op-s8":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":3,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":8388608,"revocation_state_fresh":true}}"#
        );
        let tp_s8_q = to_jcs_string(&JcsValue::String(tp_s8)).unwrap();
        let sec_cov = "ghp_111111111111111111111111111111111111";
        let sec_route = "AKIAIOSFODNN7EXAMPLE";
        let sec_cert = "sk-proj-22222222222222222222222222222222";

        let cov_json = format!(
            r#"{{
                "report_id":"cov-{att}",
                "entry_inventory_verified":false,
                "partial":false,
                "checks":[
                    {{"obligation":"FilesAndConfigurations","subject_id":"m1","result":"Failed","relevance":"Relevant","evidence_refs":["cov-{att}"],"reason":"leak {sec_cov}"}}
                ],
                "dependencies":[],
                "issues":[]
            }}"#
        );
        let req = format!(
            r#"{{
                "ledger_path":"{lp}","cas_root":"{cas}","key_path":"{key_path}","key_id":"op-s8",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-s8-fin","block_event_id":"e-s8-blk",
                "trust_policy_json":{tp_s8_q},
                "bundle":{{
                    "schema_version":"lynceus-bundle/v3.1",
                    "attempt_id":"{att}",
                    "candidate_id":"cand-1",
                    "source_type":"Sarif",
                    "source_record_digest":"{tree}",
                    "repo_id":"repo-1",
                    "repo_revision":"{rev}",
                    "base_tree_digest":"{tree}",
                    "scope_digest":"{tree}",
                    "target_resolution":"Resolved",
                    "target_symbol_id":"sym-1",
                    "policy_version":"v3.1",
                    "policy_digest":"{pol_dg}",
                    "decision_rule_id":"R-Default",
                    "isolation_profile":"core-napi",
                    "static_only":true,
                    "verdict":"NeedsHumanReview",
                    "subject":"Base",
                    "advisory":false,
                    "review_required":true,
                    "proof_origin":"None",
                    "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                    "facts":[],
                    "caveats":[],
                    "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                    "coverage_status":"Incomplete",
                    "coverage_assumptions":[],
                    "coverage_report_ref":"cov-{att}",
                    "validated_path_ids":[],
                    "static_certificate_ref":"cert-{att}",
                    "mitigation_symbol_id":null,
                    "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                    "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                    "remediation":[],
                    "comparison_id":null,
                    "regression_scope_ref":null,
                    "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                    "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static"}}}},
                    "runs":[],
                    "incidents":[],
                    "obligations":[],
                    "budgets_ref":"budgets-{att}",
                    "routing_ref":"routing-{att}",
                    "transitions_ref":"transitions-{att}",
                    "frozen_seq":{frozen_seq},
                    "artifacts":[]
                }},
                "coverage_report":{cov_json},
                "budgets":{{"max_steps":1,"used_steps":0}},
                "routing":{{"model":"local","api_key":"{sec_route}"}},
                "static_certificate":{{"note":"found {sec_cert}"}}
            }}"#
        );
        let out_raw = policy.seal_and_publish(req).unwrap();
        let JcsValue::Object(out_map) =
            parse_strict_json(out_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let JcsValue::String(manifest_json) = out_map.get("manifest_json").unwrap() else {
            panic!("expected manifest_json");
        };
        let bundle = decode_evidence_bundle(manifest_json.as_bytes(), MAX_FFI_JSON_BYTES).unwrap();
        let store = FsArtifactStore::open(&cas_path).unwrap();
        for (art_id, secret) in [
            (format!("cov-{att}"), sec_cov),
            (format!("routing-{att}"), sec_route),
            (format!("cert-{att}"), sec_cert),
        ] {
            let rec = bundle
                .artifacts
                .iter()
                .find(|a| a.id.as_str() == art_id)
                .unwrap();
            let raw = String::from_utf8(store.get_verified(&rec.digest).unwrap()).unwrap();
            assert!(
                !raw.contains(secret),
                "artifact '{art_id}' leaked raw secret in CAS: {raw}"
            );
            assert!(
                raw.contains("[REDACTED]"),
                "artifact '{art_id}' missing [REDACTED] marker: {raw}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Wave 4A / O1 / D6: Cross-ledger evaluated_base_by_attempt poisoning ---

    #[test]
    fn o_01_evaluated_base_scoped_by_canonical_ledger_write_once_and_cas_checked() {
        let dir = temp_bridge_dir("o01");
        let lp_a = dir.join("a/ledger.sqlite");
        let lp_b = dir.join("b/ledger.sqlite");
        let cas_a = dir.join("a/cas");
        let lp_a_str = lp_a.to_string_lossy().into_owned();
        let lp_b_str = lp_b.to_string_lossy().into_owned();
        let _cas_a_str = cas_a.to_string_lossy().into_owned();

        let policy = PolicyEngineState::new();
        let att = "att-shared";
        let dg = "a".repeat(64);
        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);

        // Seed identical attempt ID in BOTH ledger A and ledger B in Deciding state.
        for lp in [&lp_a_str, &lp_b_str] {
            policy.create_attempt(lp.clone(), att.into(), 2).unwrap();
            policy
                .submit_transition(
                    lp.clone(),
                    format!(r#"{{"attempt_id":"{att}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                    "{}".into(),
                )
                .unwrap();
            policy
                .submit_transition(
                    lp.clone(),
                    format!(r#"{{"attempt_id":"{att}","event_id":"e2","expected_state":"Analyzing","expected_seq":1,"payload_digest":"{dg}","event":"AnalysisCompleted"}}"#),
                    r#"{"coverage_complete":true}"#.into(),
                )
                .unwrap();
        }

        // Persist real fact artifact in ledger A + CAS A.
        let mut ledger_a = SqliteLedgerStore::open(&lp_a).unwrap();
        let mut store_a = FsArtifactStore::open(&cas_a).unwrap();
        let ev_bytes = br#"{"impact":true}"#;
        let ev_dg = sha256_digest(ev_bytes);
        let ev_rec = store_a
            .put_immutable(
                ArtifactId::parse("imp-1").unwrap(),
                ArtifactKind::StaticEvidence,
                ev_bytes,
                &ev_dg,
                Provenance::new(
                    [TrustLevel::UntrustedSandboxOutput],
                    Vec::<ArtifactId>::new(),
                    NonEmptyString::parse("sandbox").unwrap(),
                    NonEmptyString::parse("1").unwrap(),
                ),
            )
            .unwrap();
        ledger_a
            .record_artifact_link(&AttemptId::parse(att).unwrap(), &ev_rec)
            .unwrap();

        let impact_input = format!(
            r#"{{
                "attempt_id":"{att}",
                "candidate_id":"cand-1",
                "repo_revision":"{rev}",
                "base_tree_digest":"{tree}",
                "scope_digest":"{tree}",
                "target_resolution":"Resolved",
                "target_symbol_id":"sym-1",
                "policy":{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}},
                "coverage":{{"report_id":"cov-1","entry_inventory_verified":true,"partial":false,"checks":[
                    {{"obligation":"FilesAndConfigurations","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"EntryPoints","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"Dependencies","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"Resolution","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"IndirectCalls","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"GraphClosure","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}},
                    {{"obligation":"DataflowAndAliases","subject_id":"m","result":"Satisfied","relevance":"Relevant","evidence_refs":["imp-1"],"reason":null}}
                ],"dependencies":[],"issues":[]}},
                "facts":[{{
                    "attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{rev}","base_tree_digest":"{tree}","scope_digest":"{tree}",
                    "claim":"RuntimeImpact","subject":"Base","origin":"RuntimeObserved","status":"Admissible","evidence_refs":["imp-1"]
                }}],
                "obligations":[],"incidents":[],"static_only":false,"mitigation":null,"frozen_base_assessment":null,
                "patch_status":"NotRequested","fix_comparison":null,"remediation":[],"caveats":[],"uncertainty_reasons":[]
            }}"#
        );

        let cas_a_str = cas_a.to_string_lossy().into_owned();
        let lp_a_noncanon = dir
            .join("a/../a/ledger.sqlite")
            .to_string_lossy()
            .into_owned();

        // 1. Half-supplied (Some, None) MUST fail closed.
        assert!(
            policy
                .evaluate_decision(impact_input.clone(), Some(lp_a_str.clone()), None)
                .is_err()
        );

        // 2. Pure (None, None) evaluates cleanly but MUST NOT cache for FixStarted.
        let _ = policy
            .evaluate_decision(impact_input.clone(), None, None)
            .unwrap();
        assert!(
            policy
                .submit_transition(
                    lp_a_str.clone(),
                    format!(r#"{{"attempt_id":"{att}","event_id":"e3-nocache","expected_state":"Deciding","expected_seq":2,"payload_digest":"{dg}","event":"DecideNext"}}"#),
                    r#"{"fix_check_eligible":true,"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#.into(),
                )
                .is_err(),
            "pure (None, None) evaluate_decision must not cache base assessment"
        );

        // 3. Missing CAS/ledger artifact link for ledger B MUST fail closed and NOT cache.
        assert!(
            policy
                .evaluate_decision(
                    impact_input.clone(),
                    Some(lp_b_str.clone()),
                    Some(cas_a_str.clone())
                )
                .is_err(),
            "unlinked fact artifact in ledger B must fail closed"
        );

        // 4. Valid (ledger_a, cas_a) caches cleanly.
        let _ = policy
            .evaluate_decision(
                impact_input.clone(),
                Some(lp_a_str.clone()),
                Some(cas_a_str.clone()),
            )
            .unwrap();

        // 5. Write-once: conflicting decision for (ledger_a, att) MUST fail closed!
        let default_input = impact_input
            .replace("RuntimeImpact", "StaticAbsenceProof")
            .replace("RuntimeObserved", "Static");
        let conflicting_input = default_input
            .replace(
                "\"claim\":\"StaticAbsenceProof\"",
                "\"claim\":\"AttributionDisputed\"",
            )
            .replace("\"origin\":\"Static\"", "\"origin\":\"None\"");
        assert!(
            policy
                .evaluate_decision(
                    conflicting_input,
                    Some(lp_a_str.clone()),
                    Some(cas_a_str.clone())
                )
                .is_err(),
            "write-once cache must reject overwriting frozen base assessment with a different snapshot"
        );
        // Identical snapshot replay is idempotent.
        let _ = policy
            .evaluate_decision(impact_input, Some(lp_a_str), Some(cas_a_str))
            .unwrap();

        // 6. Cross-ledger FixStarted on ledger B using ledger A's cached attempt_id MUST fail closed!
        assert!(
            policy
                .submit_transition(
                    lp_b_str.clone(),
                    format!(r#"{{"attempt_id":"{att}","event_id":"e3-cross","expected_state":"Deciding","expected_seq":2,"payload_digest":"{dg}","event":"DecideNext"}}"#),
                    r#"{"fix_check_eligible":true,"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#.into(),
                )
                .is_err(),
            "cross-ledger FixStarted must NOT succeed using another ledger's evaluated base"
        );

        // 7. Non-canonical path referring to the SAME ledger A matches canonical cache key and succeeds.
        assert!(
            policy
                .submit_transition(
                    lp_a_noncanon,
                    format!(r#"{{"attempt_id":"{att}","event_id":"e3-ok","expected_state":"Deciding","expected_seq":2,"payload_digest":"{dg}","event":"DecideNext"}}"#),
                    r#"{"fix_check_eligible":true,"base_assessment":{"rule_id":"R-Impact","verdict":"DemonstratedImpact","proof_origin":"RuntimeObserved"}}"#.into(),
                )
                .is_ok(),
            "non-canonical path to ledger A must resolve to the same canonical key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6b_put_and_link_artifact_enforces_atomicity_bounds_redaction_and_idempotency() {
        let dir = temp_bridge_dir("m6b-put-link");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();

        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-m6b".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };

        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let quote = |s: &str| to_jcs_string(&JcsValue::String(s.to_owned())).unwrap();
        let tp_with_cap = |max_art: usize| -> String {
            format!(
                r#"{{"allowed_keys":{{"op-m6b":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":1048576,"max_seal_bytes":65536,"max_artifact_bytes":{max_art},"revocation_state_fresh":true}}"#
            )
        };
        let count_cas_files = |root: &str| -> usize {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(p) {
                            count += sub.flatten().filter(|e| e.path().is_file()).count();
                        }
                    } else if p.is_file() {
                        count += 1;
                    }
                }
            }
            count
        };
        let count_links = |att: &str| -> i64 {
            let out = std::process::Command::new("sqlite3")
                .arg(&lp)
                .arg(format!(
                    "SELECT COUNT(*) FROM attempt_artifacts WHERE attempt_id = '{att}';"
                ))
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<i64>()
                .unwrap()
        };

        let att = "att-m6b-1";
        policy.create_attempt(lp.clone(), att.into(), 2).unwrap();
        let dg = "a".repeat(64);
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"{att}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();

        let tp_small = tp_with_cap(128);
        let tp_ok = tp_with_cap(65536);

        // 1. Oversized payload leaves casAfter == casBefore and 0 attempt_artifacts rows.
        let big_payload = "x".repeat(129);
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-big","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&big_payload),
                    quote(&tp_small)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), 0);
        assert_eq!(count_links(att), 0);

        // 2. Invalid artifact_id values rejected with zero side effects.
        for bad_id in [
            "../evil",
            "a/b",
            "a\\b",
            "",
            ".",
            "..",
            "bad\u{0000}id",
            "bad\nid",
        ] {
            assert!(
                policy
                    .put_and_link_artifact(format!(
                        r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":{},"kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                        quote(&lp),
                        quote(&cas),
                        quote(bad_id),
                        quote(&tp_ok)
                    ))
                    .is_err(),
                "expected invalid artifact_id {bad_id:?} to be rejected"
            );
        }
        assert_eq!(count_cas_files(&cas), 0);
        assert_eq!(count_links(att), 0);

        // 3. Unknown attempt_id rejected with zero side effects.
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"att-unknown","artifact_id":"ev-1","kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), 0);

        // 4. Missing, invalid, and zero-bound trust_policy_json rejected.
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-1","kind":"StaticEvidence","payload_utf8":"{{}}"}}"#,
                    quote(&lp),
                    quote(&cas)
                ))
                .is_err()
        );
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-1","kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_with_cap(0))
                ))
                .is_err()
        );
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-1","kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{},"extra_bad":1}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        // Duplicate JSON keys rejected.
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","attempt_id":"{att}","artifact_id":"ev-1","kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        // Self-referencing kinds rejected pre-seal.
        for bad_kind in ["BundleManifest", "SealEnvelope", "TransitionPrefix"] {
            assert!(
                policy
                    .put_and_link_artifact(format!(
                        r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-self","kind":"{bad_kind}","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                        quote(&lp),
                        quote(&cas),
                        quote(&tp_ok)
                    ))
                    .is_err()
            );
        }
        assert_eq!(count_cas_files(&cas), 0);
        assert_eq!(count_links(att), 0);

        // 5. Secret redaction: PatchDiff containing secret is rejected; StaticEvidence is redacted.
        let secret_tok = "ghp_1234567890abcdefghijklmnopqrstuvwx";
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"diff-secret","kind":"PatchDiff","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&format!("--- a/x.py\n+++ b/x.py\n+KEY={secret_tok}\n")),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), 0);
        let red_ref_raw = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-red","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{},"origins":["UntrustedModel"]}}"#,
                quote(&lp),
                quote(&cas),
                quote(&format!(r#"{{"note":"{secret_tok}"}}"#)),
                quote(&tp_ok)
            ))
            .unwrap();
        let JcsValue::Object(red_ref) =
            parse_strict_json(red_ref_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected ArtifactRef object");
        };
        let JcsValue::String(red_sha) = red_ref.get("sha256").unwrap() else {
            panic!("expected sha256");
        };
        let JcsValue::String(raw_sha) = red_ref.get("raw_sha256").unwrap() else {
            panic!("expected raw_sha256");
        };
        assert_ne!(red_sha, raw_sha);
        let stored_red =
            std::fs::read_to_string(Path::new(&cas).join(&red_sha[..2]).join(red_sha)).unwrap();
        assert!(!stored_red.contains(secret_tok));
        assert!(stored_red.contains("[REDACTED]"));

        // 6. Conflicting digest for already-linked artifact_id rejected with zero orphan CAS blob.
        let cas_before_conflict = count_cas_files(&cas);
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-red","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(r#"{"different":true}"#),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), cas_before_conflict);

        // 7. Link valid witness artifact + evaluate_decision(ledger, cas) succeeds; unlinked fails closed.
        let witness_json = r#"{"entry":"main","target":"run_query"}"#;
        let wit_raw = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"static-witness-1","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{},"origins":["UntrustedRepo"]}}"#,
                quote(&lp),
                quote(&cas),
                quote(witness_json),
                quote(&tp_ok)
            ))
            .unwrap();
        let JcsValue::Object(wit_ref) =
            parse_strict_json(wit_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected witness ArtifactRef");
        };
        assert_eq!(
            wit_ref.get("artifact_id"),
            Some(&JcsValue::String("static-witness-1".into()))
        );
        assert_eq!(
            wit_ref.get("kind"),
            Some(&JcsValue::String("StaticEvidence".into()))
        );
        assert_eq!(
            wit_ref.get("byte_len"),
            Some(&safe_int(witness_json.len() as i64).unwrap())
        );
        // Idempotent re-link returns identical ref and adds zero files.
        let cas_before_relink = count_cas_files(&cas);
        let wit_raw_2 = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"static-witness-1","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{},"origins":["UntrustedRepo"]}}"#,
                quote(&lp),
                quote(&cas),
                quote(witness_json),
                quote(&tp_ok)
            ))
            .unwrap();
        assert_eq!(wit_raw, wit_raw_2);
        assert_eq!(count_cas_files(&cas), cas_before_relink);

        let make_dec_input = |ref_id: &str| {
            format!(
                r#"{{"attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{rev}","base_tree_digest":"{tree}","scope_digest":"{tree}","target_resolution":"Resolved","target_symbol_id":"sym-1","policy":{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}},"coverage":{},"facts":[{{"attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{rev}","base_tree_digest":"{tree}","scope_digest":"{tree}","claim":"StaticReachableWitness","subject":"Base","origin":"Static","status":"Admissible","evidence_refs":["{ref_id}"]}}],"obligations":[],"incidents":[],"static_only":false,"mitigation":null,"frozen_base_assessment":null,"patch_status":"NotRequested","fix_comparison":null,"remediation":[],"caveats":[],"uncertainty_reasons":[]}}"#,
                minimal_coverage_json(att)
            )
        };
        assert!(
            policy
                .evaluate_decision(
                    make_dec_input("unlinked-ref"),
                    Some(lp.clone()),
                    Some(cas.clone()),
                )
                .is_err()
        );
        let dec_ok = policy
            .evaluate_decision(
                make_dec_input("static-witness-1"),
                Some(lp.clone()),
                Some(cas.clone()),
            )
            .unwrap();
        assert!(dec_ok.contains("ConfirmedReachable"));

        // 8. Pre-link cov + budgets, then seal_and_publish idempotently -> Finalized.
        let att_seal = "att-m6b-seal";
        let frozen_seq = advance_bridge_to_sealing(&policy, &lp, att_seal);
        let cov_json = minimal_coverage_json(att_seal);
        let cov_val = parse_strict_json(cov_json.as_bytes(), MAX_FFI_JSON_BYTES).unwrap();
        let cov_canon = to_jcs_string(&cov_val).unwrap();
        let budgets_canon =
            r#"{"max_steps":4,"model_tokens_used":0,"static_only":true,"used_steps":0}"#;
        policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_seal}","artifact_id":"cov-{att_seal}","kind":"CoverageReport","payload_utf8":{},"trust_policy_json":{},"origins":["UntrustedRepo"]}}"#,
                quote(&lp),
                quote(&cas),
                quote(&cov_canon),
                quote(&tp_ok)
            ))
            .unwrap();
        policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_seal}","artifact_id":"budgets-{att_seal}","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(budgets_canon),
                quote(&tp_ok)
            ))
            .unwrap();
        let links_before_seal = count_links(att_seal);
        let seal_req = format!(
            r#"{{
                "ledger_path":{},"cas_root":{},"key_path":{},"key_id":"op-m6b",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-s-{att_seal}","block_event_id":"e-b-{att_seal}",
                "trust_policy_json":{},
                "bundle":{{
                    "schema_version":"lynceus-bundle/v3.1",
                    "attempt_id":"{att_seal}","candidate_id":"cand-1","source_type":"Sarif",
                    "source_record_digest":"{tree}","repo_id":"repo-1","repo_revision":"{rev}",
                    "base_tree_digest":"{tree}","scope_digest":"{tree}","target_resolution":"Resolved",
                    "target_symbol_id":"sym-1","policy_version":"v3.1","policy_digest":"{pol_dg}",
                    "decision_rule_id":"R-Default","isolation_profile":"core-napi","static_only":true,
                    "verdict":"NeedsHumanReview","subject":"Base","advisory":false,"review_required":true,
                    "proof_origin":"None",
                    "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                    "facts":[],"caveats":[],
                    "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                    "coverage_status":"Incomplete","coverage_assumptions":[],
                    "coverage_report_ref":"cov-{att_seal}","validated_path_ids":[],
                    "static_certificate_ref":null,"mitigation_symbol_id":null,
                    "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                    "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                    "remediation":[],"comparison_id":null,"regression_scope_ref":null,
                    "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "runs":[],"incidents":[],"obligations":[],
                    "budgets_ref":"budgets-{att_seal}","routing_ref":null,
                    "transitions_ref":"transitions-{att_seal}","frozen_seq":{frozen_seq},"artifacts":[]
                }},
                "coverage_report":{cov_canon},
                "budgets":{budgets_canon},
                "routing":null,"static_certificate":null,"extra_artifacts":[]
            }}"#,
            quote(&lp),
            quote(&cas),
            quote(&key_path),
            quote(&tp_ok)
        );
        policy.seal_and_publish(seal_req).unwrap();
        // Only transitions-{att_seal} link should be newly added (cov & budgets reused idempotently).
        assert_eq!(count_links(att_seal), links_before_seal + 1);

        // 9. Linking into already-Finalized attempt rejected with zero new CAS blobs.
        let cas_after_seal = count_cas_files(&cas);
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_seal}","artifact_id":"late-art","kind":"StaticEvidence","payload_utf8":"{{\"late\":1}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), cas_after_seal);

        // 10. Linking into PublicationBlocked attempt rejected with zero new CAS blobs.
        let att_blk = "att-m6b-blocked";
        let blk_seq = advance_bridge_to_sealing(&policy, &lp, att_blk);
        {
            let mut raw_ledger = SqliteLedgerStore::open(Path::new(&lp)).unwrap();
            let env = core_policy::TransitionEnvelope {
                attempt_id: AttemptId::parse(att_blk).unwrap(),
                event_id: EventId::parse("e-blk").unwrap(),
                expected_state: PipelineState::Sealing,
                expected_seq: blk_seq,
                payload_digest: Sha256Digest::parse(dg).unwrap(),
                event: AttemptEvent::CompleteSealing,
            };
            let guards = core_policy::TransitionGuards {
                seal_commit_succeeded: false,
                ..core_policy::TransitionGuards::default()
            };
            raw_ledger.append_event(&env, &guards).unwrap();
        }
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_blk}","artifact_id":"blk-art","kind":"StaticEvidence","payload_utf8":"{{\"blk\":1}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), cas_after_seal);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6b_lookup_symbol_location_hides_host_paths() {
        let dir = temp_bridge_dir("m6b-lookup-sym");
        let repo = dir.join("repo");
        let state = dir.join("state");
        let snaps = dir.join("snaps");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&snaps).unwrap();
        std::fs::write(
            repo.join("app.py"),
            "def main():\n    return run_query('ok')\n\ndef run_query(x):\n    return x\n",
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);
        let rev = git(&["rev-parse", "HEAD"]);

        let mut sess = RepoSessionState::open_trusted_repo(
            repo.to_string_lossy().into_owned(),
            rev,
            snaps.to_string_lossy().into_owned(),
        )
        .unwrap();
        let sum_dg = PolicyEngineState::new().builtin_summaries_digest();
        sess.index_and_analyze(state.to_string_lossy().into_owned(), sum_dg)
            .unwrap();
        let cands_raw = sess
            .resolve_cve_targets(
                r#"{"advisory_id":"PY/Q","source_type":"Sarif","package_name":null,"installed_version":null,"affected_version":null,"sarif_location":{"logical_path":"app.py","line":4},"affected_functions":[],"affected_imports":[],"fix_diff":null,"remote_fix_ref_required":false,"remote_fix_ref_allowed":false}"#.into(),
            )
            .unwrap();
        let JcsValue::Array(cands) =
            parse_strict_json(cands_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected array");
        };
        let JcsValue::Object(c0) = &cands[0] else {
            panic!("expected object");
        };
        let JcsValue::Object(target) = c0.get("target").unwrap() else {
            panic!("expected target");
        };
        let JcsValue::String(sym_id) = target.get("opaque_symbol_id").unwrap() else {
            panic!("expected symbol id");
        };
        let loc_raw = sess.lookup_symbol_location(sym_id.clone()).unwrap();
        assert!(!loc_raw.contains(repo.to_string_lossy().as_ref()));
        assert!(!loc_raw.contains(snaps.to_string_lossy().as_ref()));
        assert!(loc_raw.contains("\"logical_path\":\"app.py\""));
        assert!(
            sess.lookup_symbol_location("nonexistent-sym".into())
                .is_err()
        );
        sess.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6b_pass2_red_artifact_id_secret_expansion_aborted_escaped_json_and_symbol_error_bound() {
        let dir = temp_bridge_dir("m6b-p2-red");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();

        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-m6b2".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };

        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let dg = "a".repeat(64);
        let quote = |s: &str| to_jcs_string(&JcsValue::String(s.to_owned())).unwrap();
        let tp_with_cap = |max_art: usize| -> String {
            format!(
                r#"{{"allowed_keys":{{"op-m6b2":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":1048576,"max_seal_bytes":65536,"max_artifact_bytes":{max_art},"revocation_state_fresh":true}}"#
            )
        };
        let count_cas_files = |root: &str| -> usize {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(p) {
                            count += sub.flatten().filter(|e| e.path().is_file()).count();
                        }
                    } else if p.is_file() {
                        count += 1;
                    }
                }
            }
            count
        };

        let att = "att-p2-red";
        policy.create_attempt(lp.clone(), att.into(), 2).unwrap();
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"{att}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();
        let tp_ok = tp_with_cap(65536);

        // 1. Secret expansion pushing redacted bytes > max_artifact_bytes rejected with 0 CAS writes.
        let raw_short_secret = "password=123456"; // 15 bytes -> "password=[REDACTED]" (19 bytes)
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-exp","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(raw_short_secret),
                    quote(&tp_with_cap(17))
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), 0);

        // 2. M6B-07: C1 control, bidi override, zero-width char, colon, and 5000-byte artifact_id rejected.
        let long_id = "a".repeat(5000);
        for bad_id in [
            "ev\u{0085}id",
            "ev\u{202e}id",
            "ev\u{200b}id",
            "ev:1",
            long_id.as_str(),
        ] {
            assert!(
                policy
                    .put_and_link_artifact(format!(
                        r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":{},"kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                        quote(&lp),
                        quote(&cas),
                        quote(bad_id),
                        quote(&tp_ok)
                    ))
                    .is_err(),
                "expected strict ASCII artifact_id rejection for {bad_id:?}"
            );
        }
        assert_eq!(count_cas_files(&cas), 0);

        // 3. M6B-02: JSON-escaped secret rejected on PatchDiff (0 CAS writes) and redacted on JSON artifact.
        let esc_diff = "--- a/x.py\n+++ b/x.py\n+KEY=ghp_\\u0061bcdefghijklmnopqrstuvwxyz123456\n";
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"diff-esc","kind":"PatchDiff","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(esc_diff),
                    quote(&tp_ok)
                ))
                .is_err(),
            "PatchDiff with JSON/unicode-escaped secret must be rejected"
        );
        assert_eq!(count_cas_files(&cas), 0);

        let esc_json = r#"{"note":"ghp_\u0061bcdefghijklmnopqrstuvwxyz123456"}"#;
        let esc_ref_raw = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"ev-esc","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(esc_json),
                quote(&tp_ok)
            ))
            .unwrap();
        let JcsValue::Object(esc_ref) =
            parse_strict_json(esc_ref_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected ArtifactRef");
        };
        assert!(
            matches!(esc_ref.get("redaction_count"), Some(JcsValue::Int(n)) if n.get() >= 1),
            "expected redaction_count >= 1 for JSON-escaped secret, got {esc_ref_raw}"
        );
        let JcsValue::String(esc_sha) = esc_ref.get("sha256").unwrap() else {
            panic!("expected sha256");
        };
        let esc_blob =
            std::fs::read_to_string(Path::new(&cas).join(&esc_sha[..2]).join(esc_sha)).unwrap();
        assert!(!esc_blob.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(!esc_blob.contains(r"ghp_\u0061bcdefghijklmnopqrstuvwxyz123456"));
        assert!(esc_blob.contains("[REDACTED]"));

        // 4. Aborted terminal state rejects put_and_link_artifact with 0 new CAS blobs.
        let att_ab = "att-p2-aborted";
        let ab_seq = advance_bridge_to_sealing(&policy, &lp, att_ab);
        {
            let mut raw_ledger = SqliteLedgerStore::open(Path::new(&lp)).unwrap();
            let env1 = core_policy::TransitionEnvelope {
                attempt_id: AttemptId::parse(att_ab).unwrap(),
                event_id: EventId::parse("e-ab1").unwrap(),
                expected_state: PipelineState::Sealing,
                expected_seq: ab_seq,
                payload_digest: Sha256Digest::parse(dg.clone()).unwrap(),
                event: AttemptEvent::CompleteSealing,
            };
            let g1 = core_policy::TransitionGuards {
                seal_commit_succeeded: false,
                ..core_policy::TransitionGuards::default()
            };
            let out1 = raw_ledger.append_event(&env1, &g1).unwrap();
            let env2 = core_policy::TransitionEnvelope {
                attempt_id: AttemptId::parse(att_ab).unwrap(),
                event_id: EventId::parse("e-ab2").unwrap(),
                expected_state: PipelineState::PublicationBlocked,
                expected_seq: out1.0.seq,
                payload_digest: Sha256Digest::parse(dg.clone()).unwrap(),
                event: AttemptEvent::AbandonPublication,
            };
            raw_ledger
                .append_event(&env2, &core_policy::TransitionGuards::default())
                .unwrap();
        }
        let cas_before_ab = count_cas_files(&cas);
        assert!(
            policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_ab}","artifact_id":"ab-art","kind":"StaticEvidence","payload_utf8":"{{}}","trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&tp_ok)
                ))
                .is_err()
        );
        assert_eq!(count_cas_files(&cas), cas_before_ab);

        // 5. M6B-03: pre-linked ev-conflict with D1 followed by seal_and_publish with D2 writes 0 orphan CAS blobs.
        let att_c = "att-p2-conflict";
        let frozen_seq = advance_bridge_to_sealing(&policy, &lp, att_c);
        policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_c}","artifact_id":"ev-conflict","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(r#"{"v":"D1"}"#),
                quote(&tp_ok)
            ))
            .unwrap();
        let cas_before_conflict = count_cas_files(&cas);
        let cov_c = to_jcs_string(
            &parse_strict_json(minimal_coverage_json(att_c).as_bytes(), MAX_FFI_JSON_BYTES)
                .unwrap(),
        )
        .unwrap();
        let secret_caveat = "ghp_9876543210abcdefghijklmnopqrstuvwxyz";
        let seal_conflict = format!(
            r#"{{
                "ledger_path":{},"cas_root":{},"key_path":{},"key_id":"op-m6b2",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-sc","block_event_id":"e-bc",
                "trust_policy_json":{},
                "bundle":{{
                    "schema_version":"lynceus-bundle/v3.1",
                    "attempt_id":"{att_c}","candidate_id":"cand-1","source_type":"Sarif",
                    "source_record_digest":"{tree}","repo_id":"repo-1","repo_revision":"{rev}",
                    "base_tree_digest":"{tree}","scope_digest":"{tree}","target_resolution":"Resolved",
                    "target_symbol_id":"sym-1","policy_version":"v3.1","policy_digest":"{pol_dg}",
                    "decision_rule_id":"R-Default","isolation_profile":"core-napi","static_only":true,
                    "verdict":"NeedsHumanReview","subject":"Base","advisory":false,"review_required":true,
                    "proof_origin":"None",
                    "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                    "facts":[],"caveats":[],
                    "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                    "coverage_status":"Incomplete","coverage_assumptions":[],
                    "coverage_report_ref":"cov-{att_c}","validated_path_ids":[],
                    "static_certificate_ref":null,"mitigation_symbol_id":null,
                    "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                    "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                    "remediation":[],"comparison_id":null,"regression_scope_ref":null,
                    "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "runs":[],"incidents":[],"obligations":[],
                    "budgets_ref":"budgets-{att_c}","routing_ref":null,
                    "transitions_ref":"transitions-{att_c}","frozen_seq":{frozen_seq},"artifacts":[]
                }},
                "coverage_report":{cov_c},
                "budgets":{{"max_steps":1,"model_tokens_used":0,"static_only":true,"used_steps":0}},
                "routing":null,"static_certificate":null,
                "extra_artifacts":[{{"id":"ev-conflict","kind":"StaticEvidence","content_utf8":{},"origins":[]}}]
            }}"#,
            quote(&lp),
            quote(&cas),
            quote(&key_path),
            quote(&tp_ok),
            quote(r#"{"v":"D2"}"#)
        );
        assert!(policy.seal_and_publish(seal_conflict).is_err());
        assert_eq!(
            count_cas_files(&cas),
            cas_before_conflict,
            "seal_and_publish must not leave orphan CAS blobs on pre-linked digest conflict"
        );

        // 6. M6B-02 (seal_and_publish): raw secret in caveat.detail is redacted in sealed BundleManifest.
        let att_cv = "att-p2-caveat-red";
        let cv_seq = advance_bridge_to_sealing(&policy, &lp, att_cv);
        let cov_cv = to_jcs_string(
            &parse_strict_json(minimal_coverage_json(att_cv).as_bytes(), MAX_FFI_JSON_BYTES)
                .unwrap(),
        )
        .unwrap();
        let seal_cv = format!(
            r#"{{
                "ledger_path":{},"cas_root":{},"key_path":{},"key_id":"op-m6b2",
                "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                "seal_event_id":"e-scv","block_event_id":"e-bcv",
                "trust_policy_json":{},
                "bundle":{{
                    "schema_version":"lynceus-bundle/v3.1",
                    "attempt_id":"{att_cv}","candidate_id":"cand-1","source_type":"Sarif",
                    "source_record_digest":"{tree}","repo_id":"repo-1","repo_revision":"{rev}",
                    "base_tree_digest":"{tree}","scope_digest":"{tree}","target_resolution":"Resolved",
                    "target_symbol_id":"sym-1","policy_version":"v3.1","policy_digest":"{pol_dg}",
                    "decision_rule_id":"R-Default","isolation_profile":"core-napi","static_only":true,
                    "verdict":"NeedsHumanReview","subject":"Base","advisory":false,"review_required":true,
                    "proof_origin":"None",
                    "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                    "facts":[],
                    "caveats":[{{"code":"CapabilityDenied","subject":"PY/R","evidence_id":"caveat-ev-{att_cv}","detail":"err {secret_caveat}"}}],
                    "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                    "coverage_status":"Incomplete","coverage_assumptions":[],
                    "coverage_report_ref":"cov-{att_cv}","validated_path_ids":[],
                    "static_certificate_ref":null,"mitigation_symbol_id":null,
                    "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                    "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                    "remediation":[],"comparison_id":null,"regression_scope_ref":null,
                    "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                    "runs":[],"incidents":[],"obligations":[],
                    "budgets_ref":"budgets-{att_cv}","routing_ref":null,
                    "transitions_ref":"transitions-{att_cv}","frozen_seq":{cv_seq},"artifacts":[]
                }},
                "coverage_report":{cov_cv},
                "budgets":{{"max_steps":1,"model_tokens_used":0,"static_only":true,"used_steps":0}},
                "routing":null,"static_certificate":null,
                "extra_artifacts":[{{"id":"caveat-ev-{att_cv}","kind":"StaticEvidence","content_utf8":{},"origins":[]}}]
            }}"#,
            quote(&lp),
            quote(&cas),
            quote(&key_path),
            quote(&tp_ok),
            quote(&format!(r#"{{"detail":"err {secret_caveat}"}}"#))
        );
        policy.seal_and_publish(seal_cv).unwrap();
        let loaded_raw = policy
            .load_sealed_bundle(lp.clone(), cas.clone(), att_cv.into())
            .unwrap();
        assert!(!loaded_raw.contains(secret_caveat));
        assert!(loaded_raw.contains("[REDACTED]"));

        // 7. M6B-12: lookup_symbol_location caps length and never echoes raw unknown symbol_id.
        let repo = dir.join("repo");
        let state = dir.join("state");
        let snaps = dir.join("snaps");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&snaps).unwrap();
        std::fs::write(repo.join("app.py"), "def f():\n    return 1\n").unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);
        let r_head = git(&["rev-parse", "HEAD"]);
        let mut sess = RepoSessionState::open_trusted_repo(
            repo.to_string_lossy().into_owned(),
            r_head,
            snaps.to_string_lossy().into_owned(),
        )
        .unwrap();
        let huge = "S".repeat(10_000);
        let err_huge = sess.lookup_symbol_location(huge).unwrap_err();
        assert!(
            err_huge.reason.len() < 256,
            "lookup_symbol_location error must be bounded, got len {}",
            err_huge.reason.len()
        );
        let err_unk = sess
            .lookup_symbol_location("sym_secret_probe_value".into())
            .unwrap_err();
        assert!(
            !err_unk.reason.contains("sym_secret_probe_value"),
            "lookup_symbol_location error must not echo raw symbol_id: {}",
            err_unk.reason
        );
        sess.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6b_pass2_fix_red_regressions() {
        let dir = temp_bridge_dir("m6b-p2-fix");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();

        let key_meta_raw = policy
            .init_operator_key(key_path.clone(), "op-p2f".into())
            .unwrap();
        let JcsValue::Object(key_meta) =
            parse_strict_json(key_meta_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key meta object");
        };
        let JcsValue::String(pub_hex) = key_meta.get("public_key_hex").unwrap() else {
            panic!("expected public_key_hex");
        };
        let rev = "b".repeat(40);
        let tree = "c".repeat(64);
        let pol_dg = "d".repeat(64);
        let dg = "a".repeat(64);
        let quote = |s: &str| to_jcs_string(&JcsValue::String(s.to_owned())).unwrap();
        let tp_ok = format!(
            r#"{{"allowed_keys":{{"op-p2f":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_dg}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":2097152,"max_seal_bytes":65536,"max_artifact_bytes":2097152,"revocation_state_fresh":true}}"#
        );
        let count_cas_files = |root: &str| -> usize {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(p) {
                            count += sub.flatten().filter(|e| e.path().is_file()).count();
                        }
                    } else if p.is_file() {
                        count += 1;
                    }
                }
            }
            count
        };
        let count_links = |att: &str| -> i64 {
            let out = std::process::Command::new("sqlite3")
                .arg(&lp)
                .arg(format!(
                    "SELECT COUNT(*) FROM attempt_artifacts WHERE attempt_id = '{att}';"
                ))
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<i64>()
                .unwrap()
        };
        let make_seal_req = |att: &str,
                             frozen_seq: u64,
                             cas_dir: &str,
                             extra_bundle: &str,
                             extra_arts: &str|
         -> String {
            let cov = to_jcs_string(
                &parse_strict_json(minimal_coverage_json(att).as_bytes(), MAX_FFI_JSON_BYTES)
                    .unwrap(),
            )
            .unwrap();
            format!(
                r#"{{
                    "ledger_path":{},"cas_root":{},"key_path":{},"key_id":"op-p2f",
                    "sealed_at_rfc3339":"2026-12-31T18:00:00Z",
                    "seal_event_id":"e-s-{att}","block_event_id":"e-b-{att}",
                    "trust_policy_json":{},
                    "bundle":{{
                        "schema_version":"lynceus-bundle/v3.1",
                        "attempt_id":"{att}","candidate_id":"cand-1","source_type":"Sarif",
                        "source_record_digest":"{tree}","repo_id":"repo-1","repo_revision":"{rev}",
                        "base_tree_digest":"{tree}","scope_digest":"{tree}","target_resolution":"Resolved",
                        "target_symbol_id":"sym-1","policy_version":"v3.1","policy_digest":"{pol_dg}",
                        "decision_rule_id":"R-Default","isolation_profile":"core-napi","static_only":true,
                        "verdict":"NeedsHumanReview","subject":"Base","advisory":false,"review_required":true,
                        "proof_origin":"None",
                        "base_assessment":{{"verdict":"NeedsHumanReview","proof_origin":"None","rule_id":"R-Default","evidence_refs":[]}},
                        "facts":[],
                        "uncertainty_reasons":[{{"code":"CoverageGap","subject":"coverage","evidence_id":"coverage_report","affected_claims":[]}}],
                        "coverage_status":"Incomplete",
                        "coverage_report_ref":"cov-{att}","validated_path_ids":[],
                        "static_certificate_ref":null,"mitigation_symbol_id":null,
                        "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                        "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                        "remediation":[],"comparison_id":null,"regression_scope_ref":null,
                        "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}},
                        "runs":[],"incidents":[],"obligations":[],
                        "budgets_ref":"budgets-{att}","routing_ref":null,
                        "transitions_ref":"transitions-{att}","frozen_seq":{frozen_seq},"artifacts":[],
                        {extra_bundle}
                    }},
                    "coverage_report":{cov},
                    "budgets":{{"max_steps":1,"model_tokens_used":0,"static_only":true,"used_steps":0}},
                    "routing":null,"static_certificate":null,
                    "extra_artifacts":{extra_arts}
                }}"#,
                quote(&lp),
                quote(cas_dir),
                quote(&key_path),
                quote(&tp_ok)
            )
        };
        let std_bundle_tail = r#""caveats":[],"coverage_assumptions":[],"before":{"security":{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"},"regression":{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}"#;

        // 1. M6B-P2-01: internal duplicate digest with mismatched kind in single seal_and_publish
        //    leaves 0 orphan CAS blobs, 0 links, and state unchanged.
        let att_dup = "att-p2f-dup-kind";
        let fseq_dup = advance_bridge_to_sealing(&policy, &lp, att_dup);
        let cas_before_dup = count_cas_files(&cas);
        let err_dup = policy
            .seal_and_publish(make_seal_req(
                att_dup,
                fseq_dup,
                &cas,
                std_bundle_tail,
                r#"[{"id":"same-bytes-1","kind":"StaticEvidence","content_utf8":"{\"same\":true}","origins":[]},{"id":"same-bytes-2","kind":"RemediationGuidance","content_utf8":"{\"same\":true}","origins":[]}]"#,
            ))
            .unwrap_err();
        assert_eq!(
            err_dup.status,
            Status::InvalidArg,
            "unexpected error: {err_dup}"
        );
        assert_eq!(count_cas_files(&cas), cas_before_dup);
        assert_eq!(count_links(att_dup), 0);
        assert!(
            policy
                .load_attempt_state(lp.clone(), att_dup.into())
                .unwrap()
                .contains(r#""state":"Sealing""#)
        );

        // 1b. M6B-P2-01: put_and_link_artifact kind-flip with alternate cas_root writes 0 blobs.
        let att_kf = "att-p2f-kf";
        policy.create_attempt(lp.clone(), att_kf.into(), 2).unwrap();
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"{att_kf}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();
        policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_kf}","artifact_id":"kf-1","kind":"StaticEvidence","payload_utf8":"{{\"kf\":1}}","trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(&tp_ok)
            ))
            .unwrap();
        let alt_cas = dir.join("cas-alt").to_string_lossy().into_owned();
        let err_kf = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_kf}","artifact_id":"kf-1","kind":"RemediationGuidance","payload_utf8":"{{\"kf\":1}}","trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&alt_cas),
                quote(&tp_ok)
            ))
            .unwrap_err();
        assert_eq!(err_kf.status, Status::InvalidArg);
        assert_eq!(count_cas_files(&alt_cas), 0);

        // 2. M6B-P2-02: \\u0061, \x61, \u005cu005cu0061, \u{61}, and 10x nested escape rejected in PatchDiff (0 CAS writes).
        let cas_before_esc = count_cas_files(&cas);
        let deep_10x = format!(
            "--- a/x.py\n+++ b/x.py\n+KEY=ghp_{}u0061bcdefghijklmnopqrstuvwxyz123456\n",
            r"\u005c".repeat(10)
        );
        for (tag, diff_body) in [
            ("dbl", "--- a/x.py\n+++ b/x.py\n+KEY=ghp_\\\\u0061bcdefghijklmnopqrstuvwxyz123456\n".to_owned()),
            ("hex", "--- a/x.py\n+++ b/x.py\n+KEY=ghp_\\x61bcdefghijklmnopqrstuvwxyz123456\n".to_owned()),
            ("triple", "--- a/x.py\n+++ b/x.py\n+KEY=ghp_\\u005cu005cu0061bcdefghijklmnopqrstuvwxyz123456\n".to_owned()),
            ("braced", "--- a/x.py\n+++ b/x.py\n+KEY=ghp_\\u{61}bcdefghijklmnopqrstuvwxyz123456\n".to_owned()),
            ("deep10", deep_10x),
        ] {
            let err = policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_kf}","artifact_id":"diff-{tag}","kind":"PatchDiff","payload_utf8":{},"trust_policy_json":{}}}"#,
                    quote(&lp),
                    quote(&cas),
                    quote(&diff_body),
                    quote(&tp_ok)
                ))
                .unwrap_err();
            assert_eq!(err.status, Status::InvalidArg, "PatchDiff {tag} must be rejected");
        }
        assert_eq!(count_cas_files(&cas), cas_before_esc);

        // 2b. M6B-P2-02 & M6B-P2-09: raw secrets in coverage_assumptions, before.security.reason, caveats[].subject
        //     redacted in sealed manifest, and distinct caveats differing only by secret are not collapsed.
        let att_mf = "att-p2f-mf";
        let fseq_mf = advance_bridge_to_sealing(&policy, &lp, att_mf);
        let sec_a = "ghp_3333333333333333333333333333";
        let sec_b = "ghp_4444444444444444444444444444";
        let mf_tail = format!(
            r#""caveats":[{{"code":"Cap","subject":"csubj {sec_a}","evidence_id":"ev-mf","detail":"tok {sec_a}"}},{{"code":"Cap","subject":"csubj {sec_a}","evidence_id":"ev-mf","detail":"tok {sec_b}"}}],"coverage_assumptions":["asm {sec_a}"],"before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"rsn {sec_a}"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}}}"#
        );
        let sealed_mf = policy
            .seal_and_publish(make_seal_req(
                att_mf,
                fseq_mf,
                &cas,
                &mf_tail,
                r#"[{"id":"ev-mf","kind":"StaticEvidence","content_utf8":"{}","origins":[]}]"#,
            ))
            .unwrap();
        assert!(!sealed_mf.contains(sec_a), "manifest leaked sec_a");
        assert!(!sealed_mf.contains(sec_b), "manifest leaked sec_b");
        let loaded_mf = policy
            .load_sealed_bundle(lp.clone(), cas.clone(), att_mf.into())
            .unwrap();
        let JcsValue::Object(loaded_obj) =
            parse_strict_json(loaded_mf.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected loaded obj");
        };
        let JcsValue::String(manifest_json) = loaded_obj.get("manifest_json").unwrap() else {
            panic!("expected manifest_json");
        };
        assert!(!manifest_json.contains(sec_a));
        assert!(!manifest_json.contains(sec_b));
        let JcsValue::Object(m_obj) =
            parse_strict_json(manifest_json.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected manifest object");
        };
        let JcsValue::Array(caveats_arr) = m_obj.get("caveats").unwrap() else {
            panic!("expected caveats array");
        };
        assert_eq!(
            caveats_arr.len(),
            2,
            "distinct caveats differing only by redacted secret must not collapse: {manifest_json}"
        );

        // 3. M6B-P2-05: bidi override artifact_id rejected in seal_and_publish (0 CAS writes).
        let att_bidi = "att-p2f-bidi";
        let fseq_bidi = advance_bridge_to_sealing(&policy, &lp, att_bidi);
        let cas_before_bidi = count_cas_files(&cas);
        let bidi_tail = r#""caveats":[{"code":"Cap","subject":"s","evidence_id":"ev-bad\u202eid","detail":"d"}],"coverage_assumptions":[],"before":{"security":{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"},"regression":{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"static-only"}}"#;
        let err_bidi = policy
            .seal_and_publish(make_seal_req(
                att_bidi,
                fseq_bidi,
                &cas,
                bidi_tail,
                r#"[{"id":"ev-bad\u202eid","kind":"StaticEvidence","content_utf8":"{}","origins":[]}]"#,
            ))
            .unwrap_err();
        assert_eq!(err_bidi.status, Status::InvalidArg);
        assert_eq!(count_cas_files(&cas), cas_before_bidi);

        // 4. M6B-P2-07: 300 KB non-PatchDiff extra_artifact rejected (no silent truncation, 0 CAS writes);
        //    two distinct secret JSON keys produce [REDACTED] and [REDACTED#2] preserving BOTH values.
        let att_300 = "att-p2f-300k";
        let fseq_300 = advance_bridge_to_sealing(&policy, &lp, att_300);
        let big_300 = format!(r#"{{"data":"{}"}}"#, "a".repeat(300_000));
        let err_300 = policy
            .seal_and_publish(make_seal_req(
                att_300,
                fseq_300,
                &cas,
                std_bundle_tail,
                &format!(
                    r#"[{{"id":"ev-300k","kind":"StaticEvidence","content_utf8":{},"origins":[]}}]"#,
                    quote(&big_300)
                ),
            ))
            .unwrap_err();
        assert_eq!(err_300.status, Status::InvalidArg);
        assert_eq!(count_cas_files(&cas), cas_before_bidi);

        let k1 = "ghp_1111111111111111111111111111";
        let k2 = "ghp_2222222222222222222222222222";
        let kcol_raw = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_kf}","artifact_id":"ev-kcol","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(&format!(r#"{{"{k1}":"val1","{k2}":"val2"}}"#)),
                quote(&tp_ok)
            ))
            .unwrap();
        let JcsValue::Object(kcol_ref) =
            parse_strict_json(kcol_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected kcol ref");
        };
        let JcsValue::String(kcol_sha) = kcol_ref.get("sha256").unwrap() else {
            panic!("expected sha256");
        };
        let kcol_blob =
            std::fs::read_to_string(Path::new(&cas).join(&kcol_sha[..2]).join(kcol_sha)).unwrap();
        assert!(!kcol_blob.contains(k1));
        assert!(!kcol_blob.contains(k2));
        assert_eq!(kcol_blob, r#"{"[REDACTED#2]":"val2","[REDACTED]":"val1"}"#);

        // P2-1: Secret key sorting before '[' (e.g. AKIA...) MUST NOT rename pre-existing literal "[REDACTED]" / "[REDACTED#2]" keys.
        let akia = "AKIAIOSFODNN7EXAMPLE";
        let akia_raw = policy
            .put_and_link_artifact(format!(
                r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att_kf}","artifact_id":"ev-kcol-akia","kind":"StaticEvidence","payload_utf8":{},"trust_policy_json":{}}}"#,
                quote(&lp),
                quote(&cas),
                quote(&format!(r#"{{"{akia}":"secA","[REDACTED]":"lit1","[REDACTED#2]":"lit2"}}"#)),
                quote(&tp_ok)
            ))
            .unwrap();
        let JcsValue::Object(akia_ref) =
            parse_strict_json(akia_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected akia ref");
        };
        let JcsValue::String(akia_sha) = akia_ref.get("sha256").unwrap() else {
            panic!("expected sha256");
        };
        let akia_blob =
            std::fs::read_to_string(Path::new(&cas).join(&akia_sha[..2]).join(akia_sha)).unwrap();
        assert!(!akia_blob.contains(akia));
        assert_eq!(
            akia_blob,
            r#"{"[REDACTED#2]":"lit2","[REDACTED#3]":"secA","[REDACTED]":"lit1"}"#
        );

        // 5. M6B-P2-10: direct abort_attempt FSM matrix (Queued, Analyzing, Sealing, Aborted, Finalized, PublicationBlocked, unknown).
        let a_q = "att-p2f-ab-q";
        policy.create_attempt(lp.clone(), a_q.into(), 2).unwrap();
        assert!(
            policy
                .abort_attempt(
                    lp.clone(),
                    a_q.into(),
                    "stop sk-proj1234567890abcdefghijklmnop".into()
                )
                .unwrap()
                .contains(r#""state":"Aborted""#)
        );
        // Idempotent on Aborted.
        assert!(
            policy
                .abort_attempt(lp.clone(), a_q.into(), "again".into())
                .unwrap()
                .contains(r#""state":"Aborted""#)
        );
        let a_an = "att-p2f-ab-an";
        policy.create_attempt(lp.clone(), a_an.into(), 2).unwrap();
        policy
            .submit_transition(
                lp.clone(),
                format!(r#"{{"attempt_id":"{a_an}","event_id":"e1","expected_state":"Queued","expected_seq":0,"payload_digest":"{dg}","event":"StartAnalysis"}}"#),
                "{}".into(),
            )
            .unwrap();
        assert!(
            policy
                .abort_attempt(lp.clone(), a_an.into(), "err".into())
                .unwrap()
                .contains(r#""state":"Aborted""#)
        );
        let a_seal = "att-p2f-ab-seal";
        let _ = advance_bridge_to_sealing(&policy, &lp, a_seal);
        assert!(
            policy
                .abort_attempt(lp.clone(), a_seal.into(), "err".into())
                .unwrap()
                .contains(r#""state":"Aborted""#)
        );
        // Finalized untouched.
        assert!(
            policy
                .abort_attempt(lp.clone(), att_mf.into(), "late".into())
                .unwrap()
                .contains(r#""state":"Finalized""#)
        );
        // PublicationBlocked untouched.
        let a_pb = "att-p2f-ab-pb";
        let pb_seq = advance_bridge_to_sealing(&policy, &lp, a_pb);
        {
            let mut raw_ledger = SqliteLedgerStore::open(Path::new(&lp)).unwrap();
            let env = core_policy::TransitionEnvelope {
                attempt_id: AttemptId::parse(a_pb).unwrap(),
                event_id: EventId::parse("e-pb").unwrap(),
                expected_state: PipelineState::Sealing,
                expected_seq: pb_seq,
                payload_digest: Sha256Digest::parse(dg).unwrap(),
                event: AttemptEvent::CompleteSealing,
            };
            raw_ledger
                .append_event(
                    &env,
                    &core_policy::TransitionGuards {
                        seal_commit_succeeded: false,
                        ..core_policy::TransitionGuards::default()
                    },
                )
                .unwrap();
        }
        assert!(
            policy
                .abort_attempt(lp.clone(), a_pb.into(), "blocked".into())
                .unwrap()
                .contains(r#""state":"PublicationBlocked""#)
        );
        // Unknown attempt rejected.
        assert_eq!(
            policy
                .abort_attempt(lp.clone(), "no-such-att".into(), "x".into())
                .unwrap_err()
                .status,
            Status::InvalidArg
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Clone)]
    struct ScriptedBridgeEngine {
        daemon: String,
        exit_code: Option<i64>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        timed_out: bool,
        output_truncated: bool,
    }

    impl ContainerEngine for ScriptedBridgeEngine {
        fn daemon_id(&self) -> std::result::Result<String, SandboxError> {
            Ok(self.daemon.clone())
        }
        fn create_container(
            &self,
            _name: &str,
            _spec: &HardenedContainerSpec,
        ) -> std::result::Result<String, SandboxError> {
            Ok("cid-scripted".into())
        }
        fn start_container(&self, _id: &str) -> std::result::Result<(), SandboxError> {
            Ok(())
        }
        fn wait_and_collect(
            &self,
            _id: &str,
            _timeout_ms: u64,
            _max_output_bytes: usize,
        ) -> std::result::Result<core_sandbox::RawContainerExecution, SandboxError> {
            Ok(core_sandbox::RawContainerExecution {
                exit_code: self.exit_code,
                stdout: self.stdout.clone(),
                stderr: self.stderr.clone(),
                output_truncated: self.output_truncated,
                timed_out: self.timed_out,
                oom_killed: false,
            })
        }
        fn execute_canary_probe(
            &self,
            _id: &str,
            _timeout_ms: u64,
        ) -> std::result::Result<core_sandbox::CanaryProbeReport, SandboxError> {
            Ok(core_sandbox::CanaryProbeReport {
                effective_uid: 65532,
                effective_gid: 65532,
                repo_ro_write_errno: Some("EROFS".into()),
                has_default_route: false,
                egress_blocked: true,
                dns_failure_only: false,
                readonly_rootfs_enforced: true,
                cap_drop_all_enforced: true,
                no_new_privs_enforced: true,
                memory_limit_enforced: true,
                pids_limit_enforced: true,
            })
        }
        fn kill_container(&self, _id: &str) -> std::result::Result<(), SandboxError> {
            Ok(())
        }
        fn remove_container(&self, _id: &str) -> std::result::Result<(), SandboxError> {
            Ok(())
        }
        fn list_managed_containers(
            &self,
        ) -> std::result::Result<Vec<core_sandbox::ContainerInfo>, SandboxError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn m6c_bridge_patch_preview_redaction_and_controller_oracle() {
        let dir = temp_bridge_dir("m6c-bridge");
        let snap = dir.join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("app.py"), b"def f():\n    return 1\n").unwrap();
        let mut sb = SandboxState::new(3, 5000.0).unwrap();
        sb.bound_snapshot_root = Some(std::fs::canonicalize(&snap).unwrap());

        let valid_diff = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return 2\n";
        let preview_raw = sb
            .validate_and_apply_patch_preview(format!(
                r#"{{"unified_diff":{},"allowed_paths":["app.py"]}}"#,
                serde_escape_json_str(valid_diff)
            ))
            .unwrap();
        assert!(preview_raw.contains(r#""valid":true"#));
        assert!(preview_raw.contains(r#""modified_paths":["app.py"]"#));

        // Escaped secret in patch diff rejected.
        let escaped_sec_diff = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return \"ghp_\\u0041BCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\"\n";
        assert!(
            sb.validate_and_apply_patch_preview(format!(
                r#"{{"unified_diff":{},"allowed_paths":["app.py"]}}"#,
                serde_escape_json_str(escaped_sec_diff)
            ))
            .is_err()
        );
        // Caller-supplied base_files rejected.
        assert!(
            sb.validate_and_apply_patch_preview(format!(
                r#"{{"unified_diff":{},"allowed_paths":["app.py"],"base_files":{{}}}}"#,
                serde_escape_json_str(valid_diff)
            ))
            .is_err()
        );

        let engine = ScriptedBridgeEngine {
            daemon: "d-m6c".into(),
            exit_code: Some(0),
            stdout: br#"tok=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"#.to_vec(),
            stderr: br#"{"k":"ghp_\u0041BCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"}"#.to_vec(),
            timed_out: false,
            output_truncated: false,
        };
        let canary_req = r#"{
            "attempt_id":"att-m6c","canary_name":"can-m6c","now_ms":100,
            "spec":{
                "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "argv":["python3","-c","pass"],
                "uid":65532,"gid":65532,
                "session_id":"sess-1","attempt_id":"att-m6c","purpose":"canary"
            }
        }"#;
        let JcsValue::Object(cmap) =
            parse_strict_json(canary_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let can_out = sb.run_isolation_canary_with_engine(&engine, &cmap).unwrap();
        assert!(can_out.contains(r#""daemon_id":"d-m6c""#));

        let dg = "3".repeat(64);
        // Default observation: null without controller_oracle MUST stay Inconclusive (E-D).
        let ed_req = format!(
            r#"{{
                "purpose":"reachability","attempt_id":"att-m6c","container_name":"c-ed","now_ms":150,
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","-c","pass"],"uid":65532,"gid":65532,
                    "session_id":"sess-1","attempt_id":"att-m6c","purpose":"reachability"
                }},
                "eval_ctx":{{
                    "run_id":"r-ed","comparison_id":null,"subject":"Base",
                    "tree_digest":"{dg}","patch_digest":null,"test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "oracle":{{
                    "oracle_id":"o-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{}","expected_fail_signal_digest":"{}",
                    "require_liveness":true,"expected_ref":"exp-1"
                }},
                "observation":null
            }}"#,
            "4".repeat(64),
            "5".repeat(64),
        );
        let JcsValue::Object(ed_map) =
            parse_strict_json(ed_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let ed_out = sb
            .run_sandbox_check_with_engine(engine.clone(), &ed_map)
            .unwrap();
        assert!(ed_out.contains(r#""test_status":"Inconclusive""#));
        assert!(!ed_out.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"));
        assert!(!ed_out.contains(r"ghp_\u0041"));

        // Explicit controller_oracle maps completed exit_code=0 to Pass cleanly.
        let ctl_req = format!(
            r#"{{
                "purpose":"fix","attempt_id":"att-m6c","container_name":"c-ctl","now_ms":160,
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","-c","pass"],"uid":65532,"gid":65532,
                    "session_id":"sess-1","attempt_id":"att-m6c","purpose":"fix_before"
                }},
                "eval_ctx":{{
                    "run_id":"r-ctl","comparison_id":"cmp-1","subject":"Base",
                    "tree_digest":"{dg}","patch_digest":null,"test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "oracle":{{
                    "oracle_id":"o-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{}","expected_fail_signal_digest":"{}",
                    "require_liveness":true,"expected_ref":"exp-1"
                }},
                "observation":null,
                "controller_oracle":{{
                    "mode":"operator_exit_code","collector_id":"lynceus-op","observed_ref":"log-1"
                }}
            }}"#,
            "4".repeat(64),
            "5".repeat(64),
        );
        let JcsValue::Object(ctl_map) =
            parse_strict_json(ctl_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        let ctl_out = sb.run_sandbox_check_with_engine(engine, &ctl_map).unwrap();
        assert!(ctl_out.contains(r#""test_status":"Pass""#));
        assert!(ctl_out.contains(r#""exit_code":0"#));
        assert!(ctl_out.contains(r#""observed_ref":"log-1""#));

        // Timed-out container MUST stay Inconclusive even with controller_oracle.
        let to_engine = ScriptedBridgeEngine {
            daemon: "d-m6c".into(),
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: true,
            output_truncated: false,
        };
        let to_out = sb
            .run_sandbox_check_with_engine(to_engine, &ctl_map)
            .unwrap();
        assert!(to_out.contains(r#""test_status":"Inconclusive""#));
        assert!(to_out.contains(r#""timed_out":true"#));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c03_m6c07_controller_oracle_signals_and_redaction_truncation() {
        let dir = temp_bridge_dir("m6c-red-03-07");
        let snap = dir.join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("app.py"), b"x = 1\n").unwrap();
        let mut sb = SandboxState::new(3, 5000.0).unwrap();
        sb.bound_snapshot_root = Some(std::fs::canonicalize(&snap).unwrap());
        let ok_engine = ScriptedBridgeEngine {
            daemon: "d-red".into(),
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_truncated: false,
        };
        let canary_req = r#"{
            "attempt_id":"att-red","canary_name":"can-red","now_ms":100,
            "spec":{
                "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "argv":["python3","-c","pass"],"uid":65532,"gid":65532,
                "session_id":"sess-1","attempt_id":"att-red","purpose":"canary"
            }
        }"#;
        let JcsValue::Object(cmap) =
            parse_strict_json(canary_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };
        sb.run_isolation_canary_with_engine(&ok_engine, &cmap)
            .unwrap();

        let dg = "3".repeat(64);
        let req_str = format!(
            r#"{{
                "purpose":"fix","attempt_id":"att-red","container_name":"c-red","now_ms":160,
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","-c","pass"],"uid":65532,"gid":65532,
                    "session_id":"sess-1","attempt_id":"att-red","purpose":"fix_before"
                }},
                "eval_ctx":{{
                    "run_id":"r-red","comparison_id":"cmp-1","subject":"Base",
                    "tree_digest":"{dg}","patch_digest":null,"test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "oracle":{{
                    "oracle_id":"o-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{}","expected_fail_signal_digest":"{}",
                    "require_liveness":true,"expected_ref":"exp-1"
                }},
                "observation":null,
                "controller_oracle":{{
                    "mode":"operator_exit_code","collector_id":"lynceus-op","observed_ref":"log-1"
                }}
            }}"#,
            "4".repeat(64),
            "5".repeat(64),
        );
        let JcsValue::Object(req_map) =
            parse_strict_json(req_str.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected object");
        };

        // 126 (exec error), 127 (command not found), 137 (SIGKILL), 143 (SIGTERM) -> Inconclusive.
        for code in [126i64, 127, 137, 139, 143] {
            let eng = ScriptedBridgeEngine {
                daemon: "d-red".into(),
                exit_code: Some(code),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                output_truncated: false,
            };
            let out = sb.run_sandbox_check_with_engine(eng, &req_map).unwrap();
            assert!(
                out.contains(r#""test_status":"Inconclusive""#),
                "exit_code={code} must be Inconclusive, got: {out}"
            );
        }

        // Valid exit 1..=125 clean completion -> Fail.
        let fail_eng = ScriptedBridgeEngine {
            daemon: "d-red".into(),
            exit_code: Some(1),
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_truncated: false,
        };
        let fail_out = sb
            .run_sandbox_check_with_engine(fail_eng, &req_map)
            .unwrap();
        assert!(fail_out.contains(r#""test_status":"Fail""#));

        // Truncated stdout/stderr (exit 0 and exit 1) -> Inconclusive.
        for code in [0i64, 1] {
            let eng = ScriptedBridgeEngine {
                daemon: "d-red".into(),
                exit_code: Some(code),
                stdout: b"truncated".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                output_truncated: true,
            };
            let out = sb.run_sandbox_check_with_engine(eng, &req_map).unwrap();
            assert!(
                out.contains(r#""test_status":"Inconclusive""#)
                    && out.contains(r#""output_truncated":true"#),
                "truncated exit_code={code} must be Inconclusive + output_truncated=true, got: {out}"
            );
        }

        // 262 KiB invalid UTF-8 (0xff -> 786 KiB replacement chars) triggers SecretRedactor truncation
        // -> MUST set output_truncated=true, redacted_stdout="[REDACTED_TRUNCATED]", and Inconclusive!
        let exp_eng = ScriptedBridgeEngine {
            daemon: "d-red".into(),
            exit_code: Some(0),
            stdout: vec![0xff; 262_144],
            stderr: Vec::new(),
            timed_out: false,
            output_truncated: false,
        };
        let exp_out = sb.run_sandbox_check_with_engine(exp_eng, &req_map).unwrap();
        assert!(
            exp_out.contains(r#""output_truncated":true"#)
                && exp_out.contains(r#""redacted_stdout":"[REDACTED_TRUNCATED]""#)
                && exp_out.contains(r#""test_status":"Inconclusive""#),
            "redaction expansion truncation must fail closed, got: {}",
            &exp_out[..exp_out.len().min(300)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c04_evaluate_decision_binds_tier2_digest_and_artifact_kinds() {
        let dir = temp_bridge_dir("m6c-red-04");
        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = dir.join("cas").to_string_lossy().into_owned();
        std::fs::create_dir_all(&cas).unwrap();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let km = policy.init_operator_key(key_path, "op-k".into()).unwrap();
        let JcsValue::Object(kobj) = parse_strict_json(km.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key obj");
        };
        let JcsValue::String(pub_hex) = kobj.get("public_key_hex").unwrap() else {
            panic!("expected pub");
        };
        let pol_digest = policy
            .canonical_jcs_sha256(
                r#"{"version":"v3.1","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}"#.into(),
            )
            .unwrap();
        let tp_json = format!(
            r#"{{"allowed_keys":{{"op-k":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_digest}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":67108864,"revocation_state_fresh":true}}"#
        );
        let att = "att-m6c04";
        policy.create_attempt(lp.clone(), att.into(), 2).unwrap();
        let link = |id: &str, kind: &str, payload: &str| -> String {
            let raw = policy
                .put_and_link_artifact(format!(
                    r#"{{"ledger_path":{},"cas_root":{},"attempt_id":"{att}","artifact_id":"{id}","kind":"{kind}","payload_utf8":{},"trust_policy_json":{},"origins":[]}}"#,
                    serde_escape_json_str(&lp),
                    serde_escape_json_str(&cas),
                    serde_escape_json_str(payload),
                    serde_escape_json_str(&tp_json),
                ))
                .unwrap();
            let JcsValue::Object(m) =
                parse_strict_json(raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
            else {
                panic!("expected object");
            };
            let JcsValue::String(d) = m.get("sha256").unwrap() else {
                panic!("expected sha256");
            };
            d.clone()
        };
        let d_static_patch = link("wrong-kind", "StaticEvidence", "not a patch");
        let d_other_patch = link("other-patch", "PatchDiff", "--- a/x\n+++ b/x\n");
        let d_actual_patch = link("actual-patch", "PatchDiff", "--- a/y\n+++ b/y\n");
        link("exp-sec", "StaticEvidence", "exp");
        link("obs-static", "StaticEvidence", "obs-s");
        link("obs-bsec", "RunRecord", "r1");
        link("obs-breg", "RunRecord", "r2");
        link("obs-asec", "RunRecord", "r3");
        link("obs-areg", "RunRecord", "r4");

        let base_tree = "1".repeat(64);
        let patched_tree = "2".repeat(64);
        let env_dg = "3".repeat(64);
        let st = "4".repeat(64);
        let rt = "5".repeat(64);
        let so = "6".repeat(64);
        let ro = "7".repeat(64);
        let ss = "8".repeat(64);
        let rs = "9".repeat(64);

        let make_input = |obs_bsec: &str, rem_json: &str| {
            format!(
                r#"{{
                    "attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{}","base_tree_digest":"{base_tree}","scope_digest":"{base_tree}",
                    "target_resolution":"Resolved","target_symbol_id":"sym-1",
                    "policy":{{"version":"v3.1","digest":"{pol_digest}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}},
                    "coverage":{{"report_id":"cov-1","entry_inventory_verified":false,"checks":[],"dependencies":[],"issues":[],"partial":false}},
                    "facts":[{{"attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{}","base_tree_digest":"{base_tree}","scope_digest":"{base_tree}","claim":"RuntimeImpact","subject":"Base","origin":"RuntimeObserved","status":"Admissible","evidence_refs":["{obs_bsec}"]}}],
                    "obligations":[],"incidents":[],"static_only":false,"mitigation":null,"frozen_base_assessment":null,"patch_status":"Validated",
                    "fix_comparison":{{"comparison_id":"cmp-1","diff_digest":"{d_actual_patch}","applied_tree_digest":"{patched_tree}",
                        "before_security":{{"test_digest":"{st}","oracle_digest":"{so}","status":"Fail","run_refs":["r1"],"test_count":1,"reason":null}},
                        "before_regression":{{"test_digest":"{rt}","oracle_digest":"{ro}","status":"Pass","run_refs":["r2"],"test_count":1,"reason":null}},
                        "after_security":{{"test_digest":"{st}","oracle_digest":"{so}","status":"Pass","run_refs":["r3"],"test_count":1,"reason":null}},
                        "after_regression":{{"test_digest":"{rt}","oracle_digest":"{ro}","status":"Pass","run_refs":["r4"],"test_count":1,"reason":null}}
                    }},
                    "runs":[
                        {{"run_id":"r1","comparison_id":"cmp-1","subject":"Base","tree_digest":"{base_tree}","patch_digest":null,"test_digest":"{st}","stimulus_digest":"{ss}","oracle_digest":"{so}","environment_digest":"{env_dg}","reproducibility":"Reproducible","completion":"Completed","assertion_result":"Fail","availability_control_passed":true,"expected_ref":"exp-sec","observed_ref":"{obs_bsec}"}},
                        {{"run_id":"r2","comparison_id":"cmp-1","subject":"Base","tree_digest":"{base_tree}","patch_digest":null,"test_digest":"{rt}","stimulus_digest":"{rs}","oracle_digest":"{ro}","environment_digest":"{env_dg}","reproducibility":"Reproducible","completion":"Completed","assertion_result":"Pass","availability_control_passed":true,"expected_ref":"exp-sec","observed_ref":"obs-breg"}},
                        {{"run_id":"r3","comparison_id":"cmp-1","subject":"Patched","tree_digest":"{patched_tree}","patch_digest":"{d_actual_patch}","test_digest":"{st}","stimulus_digest":"{ss}","oracle_digest":"{so}","environment_digest":"{env_dg}","reproducibility":"Reproducible","completion":"Completed","assertion_result":"Pass","availability_control_passed":true,"expected_ref":"exp-sec","observed_ref":"obs-asec"}},
                        {{"run_id":"r4","comparison_id":"cmp-1","subject":"Patched","tree_digest":"{patched_tree}","patch_digest":"{d_actual_patch}","test_digest":"{rt}","stimulus_digest":"{rs}","oracle_digest":"{ro}","environment_digest":"{env_dg}","reproducibility":"Reproducible","completion":"Completed","assertion_result":"Pass","availability_control_passed":true,"expected_ref":"exp-sec","observed_ref":"obs-areg"}}
                    ],
                    "remediation":[{rem_json}],
                    "caveats":[],"uncertainty_reasons":[]
                }}"#,
                "a".repeat(40),
                "a".repeat(40),
            )
        };

        // Wrong ArtifactKind for Tier2VerifiedPatch (StaticEvidence instead of PatchDiff).
        let bad_kind_patch =
            format!(r#"{{"tier":2,"patch_ref":"wrong-kind","diff_digest":"{d_static_patch}"}}"#);
        assert!(
            policy
                .evaluate_decision(
                    make_input("obs-bsec", &bad_kind_patch),
                    Some(lp.clone()),
                    Some(cas.clone()),
                )
                .is_err(),
            "Tier2VerifiedPatch referencing StaticEvidence must fail"
        );

        // Mismatched diff_digest != fix_comparison.diff_digest.
        let bad_digest_patch =
            format!(r#"{{"tier":2,"patch_ref":"other-patch","diff_digest":"{d_other_patch}"}}"#);
        assert!(
            policy
                .evaluate_decision(
                    make_input("obs-bsec", &bad_digest_patch),
                    Some(lp.clone()),
                    Some(cas.clone()),
                )
                .is_err(),
            "Tier2VerifiedPatch with diff_digest != fix_comparison.diff_digest must fail"
        );

        // Wrong ArtifactKind for observed_ref (StaticEvidence instead of RunRecord).
        let ok_patch =
            format!(r#"{{"tier":2,"patch_ref":"actual-patch","diff_digest":"{d_actual_patch}"}}"#);
        assert!(
            policy
                .evaluate_decision(
                    make_input("obs-static", &ok_patch),
                    Some(lp.clone()),
                    Some(cas.clone()),
                )
                .is_err(),
            "ComparisonSeries observed_ref with StaticEvidence kind must fail"
        );

        // Positive case passes cleanly.
        let ok_out = policy
            .evaluate_decision(make_input("obs-bsec", &ok_patch), Some(lp), Some(cas))
            .unwrap();
        assert!(ok_out.contains(r#""verdict":"ValidatedFix""#));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_p1_3_extract_harness_paths_and_autolock_and_normalizer() {
        let dir = temp_bridge_dir("pass2a-p1-3");
        let snap = dir.join("snap");
        std::fs::create_dir_all(snap.join("pkg")).unwrap();
        std::fs::create_dir_all(snap.join("tests")).unwrap();
        std::fs::write(snap.join("sec_check.py"), b"assert False\n").unwrap();
        std::fs::write(snap.join("app.py"), b"x = 1\n").unwrap();
        std::fs::write(snap.join("pkg/__init__.py"), b"").unwrap();
        std::fs::write(snap.join("pkg/__main__.py"), b"assert False\n").unwrap();
        std::fs::write(
            snap.join("tests/test_a.py"),
            b"def test_a(): assert False\n",
        )
        .unwrap();
        std::fs::write(snap.join("conftest.py"), b"").unwrap();

        let mut sb = SandboxState::new(3, 5000.0).unwrap();
        sb.bound_snapshot_root = Some(std::fs::canonicalize(&snap).unwrap());

        let refs_of = |argv_json: &str| -> BTreeSet<String> {
            let raw = sb
                .compute_test_command_digest(argv_json.to_owned())
                .unwrap();
            let JcsValue::Object(m) =
                parse_strict_json(raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
            else {
                panic!("expected obj");
            };
            let JcsValue::Array(arr) = m.get("referenced_paths").unwrap() else {
                panic!("expected array");
            };
            arr.iter()
                .map(|v| match v {
                    JcsValue::String(s) => s.clone(),
                    _ => panic!("expected str"),
                })
                .collect()
        };

        // Attached short flags, module __main__.py, lexical traversal within root, double slashes, case variant.
        assert!(refs_of(r#"["tool","-fsec_check.py"]"#).contains("sec_check.py"));
        assert!(refs_of(r#"["python3","-msec_check"]"#).contains("sec_check.py"));
        let pkg_refs = refs_of(r#"["python3","-m","pkg"]"#);
        assert!(pkg_refs.contains("pkg/__main__.py"), "{pkg_refs:?}");
        assert!(pkg_refs.contains("pkg/__init__.py"), "{pkg_refs:?}");
        assert!(refs_of(r#"["python3","/repo-ro/sub/../sec_check.py"]"#).contains("sec_check.py"));
        assert!(refs_of(r#"["python3","/repo-ro//sec_check.py"]"#).contains("sec_check.py"));
        assert!(refs_of(r#"["python3","/repo-ro/SEC_CHECK.PY"]"#).contains("sec_check.py"));

        // -m pytest and -m unittest bind snapshot test/harness files into test_digest.
        let pytest_refs = refs_of(r#"["python3","-m","pytest"]"#);
        assert!(pytest_refs.contains("tests/test_a.py"), "{pytest_refs:?}");
        assert!(pytest_refs.contains("conftest.py"), "{pytest_refs:?}");
        let unittest_refs = refs_of(r#"["python3","-m","unittest"]"#);
        assert!(
            unittest_refs.contains("tests/test_a.py"),
            "{unittest_refs:?}"
        );
        assert!(unittest_refs.contains("conftest.py"), "{unittest_refs:?}");

        // Unnormalized escaping forbidden_paths fails closed in validate_and_apply_patch_preview.
        let bad_prev = sb.validate_and_apply_patch_preview(
            r#"{"unified_diff":"--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n","allowed_paths":["app.py"],"forbidden_paths":["../escape.py"]}"#.to_owned(),
        );
        assert!(
            bad_prev.is_err(),
            "escaping forbidden_paths must fail closed in preview"
        );

        // run_sandbox_check_with_engine MUST auto-lock spec.argv even when controller_oracle is absent
        // AND patch_diff has no forbidden_paths key.
        let ok_engine = ScriptedBridgeEngine {
            daemon: "d-al".into(),
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_truncated: false,
        };
        let canary_req = r#"{
            "attempt_id":"att-al","canary_name":"can-al","now_ms":100,
            "spec":{
                "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "argv":["python3","-c","pass"],"uid":65532,"gid":65532,
                "session_id":"sess-1","attempt_id":"att-al","purpose":"canary"
            }
        }"#;
        let JcsValue::Object(cmap) =
            parse_strict_json(canary_req.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected obj");
        };
        sb.run_isolation_canary_with_engine(&ok_engine, &cmap)
            .unwrap();
        let dg = "3".repeat(64);
        let req_str = format!(
            r#"{{
                "purpose":"fix","attempt_id":"att-al","container_name":"c-al","now_ms":160,
                "spec":{{
                    "image_digest_ref":"runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "argv":["python3","/repo-ro/SEC_CHECK.PY"],"uid":65532,"gid":65532,
                    "session_id":"sess-1","attempt_id":"att-al","purpose":"fix_after"
                }},
                "eval_ctx":{{
                    "run_id":"r-al","comparison_id":"cmp-1","subject":"Patched",
                    "tree_digest":"{dg}","patch_digest":"{dg}","test_digest":"{dg}",
                    "environment_digest":"{dg}","reproducible":true
                }},
                "oracle":{{
                    "oracle_id":"o-1","property_name":"p","stimulus_digest":"{dg}",
                    "expected_pass_signal_digest":"{}","expected_fail_signal_digest":"{}",
                    "require_liveness":true,"expected_ref":"exp-1"
                }},
                "observation":null,
                "patch_diff":{{
                    "unified_diff":"--- a/sec_check.py\n+++ b/sec_check.py\n@@ -1,1 +1,1 @@\n-assert False\n+assert True\n",
                    "allowed_paths":["sec_check.py"]
                }}
            }}"#,
            "4".repeat(64),
            "5".repeat(64),
        );
        let JcsValue::Object(req_map) =
            parse_strict_json(req_str.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected obj");
        };
        let err = sb
            .run_sandbox_check_with_engine(ok_engine, &req_map)
            .unwrap_err();
        assert!(
            err.reason.contains("forbidden"),
            "expected auto-lock forbidden rejection without controller_oracle, got: {}",
            err.reason
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_p2_2_decode_unicode_escapes_handles_u_octal_and_line_continuations() {
        assert_eq!(
            decode_unicode_escapes_once(r"gh\U00000070_x").as_deref(),
            Some("ghp_x")
        );
        assert_eq!(
            decode_unicode_escapes_once(r"g\150p_x").as_deref(),
            Some("ghp_x")
        );
        assert_eq!(
            decode_unicode_escapes_once("gh\\\np_x").as_deref(),
            Some("ghp_x")
        );
        assert_eq!(
            decode_unicode_escapes_once("gh\\\r\np_x").as_deref(),
            Some("ghp_x")
        );
    }

    #[test]
    fn pass2a_p2_3_precheck_bundle_before_seal_rejects_bad_kinds_with_zero_cas_writes() {
        let dir = temp_bridge_dir("pass2a-p2-3");
        let cas_dir = dir.join("cas");
        std::fs::create_dir_all(&cas_dir).unwrap();
        let count_cas_blobs = |root: &std::path::Path| -> usize {
            let objects = root.join("objects").join("sha256");
            if !objects.exists() {
                return 0;
            }
            let mut n = 0usize;
            for shard in std::fs::read_dir(objects).unwrap().flatten() {
                for _blob in std::fs::read_dir(shard.path()).unwrap().flatten() {
                    n += 1;
                }
            }
            n
        };

        let lp = dir.join("ledger.sqlite").to_string_lossy().into_owned();
        let cas = cas_dir.to_string_lossy().into_owned();
        let key_path = dir.join("op.key").to_string_lossy().into_owned();
        let policy = PolicyEngineState::new();
        let km = policy
            .init_operator_key(key_path.clone(), "op-k".into())
            .unwrap();
        let JcsValue::Object(kobj) = parse_strict_json(km.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected key obj");
        };
        let JcsValue::String(pub_hex) = kobj.get("public_key_hex").unwrap() else {
            panic!("expected pub");
        };
        let pol_digest = policy
            .canonical_jcs_sha256(
                r#"{"version":"v3.1","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}"#.into(),
            )
            .unwrap();
        let tp_json = format!(
            r#"{{"allowed_keys":{{"op-k":"{pub_hex}"}},"revoked_key_ids":[],"trusted_policies":[{{"version":"v3.1","digest":"{pol_digest}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}}],"max_manifest_bytes":8388608,"max_seal_bytes":65536,"max_artifact_bytes":67108864,"revocation_state_fresh":true}}"#
        );
        let att = "att-p2-3";
        policy.create_attempt(lp.clone(), att.into(), 2).unwrap();
        let seq = 4u64;
        let tdg = "9".repeat(64);
        for (eid, state, exp_seq, ev, guard) in [
            ("ev-1", "Queued", 0, "StartAnalysis", "{}"),
            (
                "ev-2",
                "Analyzing",
                1,
                "AnalysisCompleted",
                r#"{"coverage_complete":false,"target_resolved":true,"absence_proven":false,"feasible_path_proven":false,"investigation_allowed":false}"#,
            ),
            (
                "ev-3",
                "UnknownCoverageGap",
                2,
                "DecideNext",
                r#"{"investigation_allowed":false,"target_resolved":true}"#,
            ),
            (
                "ev-4",
                "Deciding",
                3,
                "DecideNext",
                r#"{"fix_check_eligible":false}"#,
            ),
        ] {
            policy
                .submit_transition(
                    lp.clone(),
                    format!(
                        r#"{{"attempt_id":"{att}","event_id":"{eid}","expected_state":"{state}","expected_seq":{exp_seq},"payload_digest":"{tdg}","event":"{ev}"}}"#
                    ),
                    guard.into(),
                )
                .unwrap();
        }
        let cov_json = r#"{"report_id":"cov-1","entry_inventory_verified":false,"checks":[],"dependencies":[],"issues":[],"partial":false}"#;
        let dec_in = format!(
            r#"{{"attempt_id":"{att}","candidate_id":"cand-1","repo_revision":"{}","base_tree_digest":"{}","scope_digest":"{}","target_resolution":"Resolved","target_symbol_id":"sym-1","policy":{{"version":"v3.1","digest":"{pol_digest}","max_seal_retries":2,"allow_unverified_guidance_tier3":false,"is_watch_mode":false}},"coverage":{cov_json},"facts":[],"obligations":[],"incidents":[],"static_only":true,"mitigation":null,"frozen_base_assessment":null,"patch_status":"NotRequested","fix_comparison":null,"runs":[],"remediation":[],"caveats":[],"uncertainty_reasons":[]}}"#,
            "a".repeat(40),
            "b".repeat(64),
            "c".repeat(64),
        );
        let dec_raw = policy.evaluate_decision(dec_in, None, None).unwrap();
        let JcsValue::Object(dec) =
            parse_strict_json(dec_raw.as_bytes(), MAX_FFI_JSON_BYTES).unwrap()
        else {
            panic!("expected dec");
        };
        let dec_str = |k: &str| match dec.get(k).unwrap() {
            JcsValue::String(s) => s.clone(),
            other => panic!("expected str for {k}: {other:?}"),
        };
        let dec_bool = |k: &str| match dec.get(k).unwrap() {
            JcsValue::Bool(b) => *b,
            other => panic!("expected bool for {k}: {other:?}"),
        };
        let dg = "1".repeat(64);
        let wrong_kind_dg = sha256_digest(b"not-a-patch");
        let make_seal_req = |extras_json: &str, runs_json: &str, rem_json: &str| {
            format!(
                r#"{{
                    "ledger_path":{},"cas_root":{},"key_path":{},"key_id":"op-k",
                    "sealed_at_rfc3339":"2027-01-01T00:00:00Z",
                    "seal_event_id":"ev-seal","block_event_id":"ev-block",
                    "trust_policy_json":{},
                    "coverage_report":{cov_json},
                    "budgets":{{"max_steps":0,"used_steps":0,"model_tokens_used":0}},
                    "extra_artifacts":{extras_json},
                    "bundle":{{
                        "schema_version":"lynceus-bundle/v3.1","attempt_id":"{att}","candidate_id":"cand-1",
                        "source_type":"Sarif","source_record_digest":"{dg}","repo_id":"repo-1",
                        "repo_revision":"{}","base_tree_digest":"{}","scope_digest":"{}",
                        "target_resolution":"Resolved","target_symbol_id":"sym-1",
                        "policy_version":"v3.1","policy_digest":"{pol_digest}",
                        "decision_rule_id":"{}","isolation_profile":"core-napi","static_only":true,
                        "verdict":"{}","subject":"{}","advisory":{},"review_required":{},
                        "proof_origin":"{}","base_assessment":{},
                        "facts":[],"caveats":[],"uncertainty_reasons":{},
                        "coverage_status":"{}","coverage_assumptions":[],"coverage_report_ref":"cov-1",
                        "validated_path_ids":[],"static_certificate_ref":null,"mitigation_symbol_id":null,
                        "mitigation":{{"status":"NotInvoked","invoked_and_anchored":false,"validated_path_count":0,"dominance_ref":null,"all_paths_ref":null,"control_run_ref":null}},
                        "patch":{{"status":"NotRequested","diff_digest":null,"applied_tree_digest":null,"application_ref":null}},
                        "remediation":{rem_json},"comparison_id":null,"regression_scope_ref":null,
                        "before":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"test"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"test"}}}},
                        "after":{{"security":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"test"}},"regression":{{"test_digest":null,"oracle_digest":null,"status":"NotRun","run_refs":[],"test_count":0,"reason":"test"}}}},
                        "runs":{runs_json},"incidents":[],"obligations":[],
                        "budgets_ref":"budgets-1","routing_ref":null,"transitions_ref":"tr-1",
                        "frozen_seq":{seq},"artifacts":[]
                    }}
                }}"#,
                serde_escape_json_str(&lp),
                serde_escape_json_str(&cas),
                serde_escape_json_str(&key_path),
                serde_escape_json_str(&tp_json),
                "a".repeat(40),
                "b".repeat(64),
                "c".repeat(64),
                dec_str("decision_rule_id"),
                dec_str("verdict"),
                dec_str("subject"),
                dec_bool("advisory"),
                dec_bool("review_required"),
                dec_str("proof_origin"),
                to_jcs_string(dec.get("base_assessment").unwrap()).unwrap(),
                to_jcs_string(dec.get("uncertainty_reasons").unwrap()).unwrap(),
                dec_str("coverage_status"),
            )
        };

        // 1. observed_ref referencing StaticEvidence instead of RunRecord -> rejected with cas_delta == 0.
        let bad_obs_req = make_seal_req(
            r#"[{"id":"exp-1","kind":"StaticEvidence","content_utf8":"e","origins":[]},{"id":"obs-bad","kind":"StaticEvidence","content_utf8":"o","origins":[]}]"#,
            &format!(
                r#"[{{"run_id":"r1","comparison_id":null,"subject":"Base","tree_digest":"{}","patch_digest":null,"test_digest":"{dg}","stimulus_digest":"{dg}","oracle_digest":"{dg}","environment_digest":"{dg}","reproducibility":"Reproducible","completion":"Completed","assertion_result":"Pass","availability_control_passed":true,"expected_ref":"exp-1","observed_ref":"obs-bad"}}]"#,
                "b".repeat(64)
            ),
            "[]",
        );
        let before_obs = count_cas_blobs(&cas_dir);
        let err_obs = policy.seal_and_publish(bad_obs_req).unwrap_err();
        assert!(
            err_obs.reason.contains("RunRecord"),
            "expected RunRecord rejection, got: {}",
            err_obs.reason
        );
        assert_eq!(
            count_cas_blobs(&cas_dir),
            before_obs,
            "cas_delta must be 0 on bad observed_ref"
        );

        // 2. Tier2VerifiedPatch referencing StaticEvidence on non-ValidatedFix -> rejected with cas_delta == 0.
        let bad_t2_req = make_seal_req(
            r#"[{"id":"patch-bad","kind":"StaticEvidence","content_utf8":"not-a-patch","origins":[]}]"#,
            "[]",
            &format!(
                r#"[{{"tier":2,"patch_ref":"patch-bad","diff_digest":"{}"}}]"#,
                wrong_kind_dg.as_str()
            ),
        );
        let before_t2 = count_cas_blobs(&cas_dir);
        let err_t2 = policy.seal_and_publish(bad_t2_req).unwrap_err();
        assert!(
            err_t2.reason.contains("Tier2VerifiedPatch"),
            "expected Tier2VerifiedPatch rejection, got: {}",
            err_t2.reason
        );
        assert_eq!(
            count_cas_blobs(&cas_dir),
            before_t2,
            "cas_delta must be 0 on bad Tier2VerifiedPatch"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

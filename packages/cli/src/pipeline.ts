// Unified deterministic verification pipeline for `verify`, `scan-ai`, and offline
// `verify-bundle` (docs/Architecture.md v3.1 §2.2, §4.2, §4.4, §6, §8, §9.3, §10.3, §11.1).
//
// SOLE package authorized to invoke `RepoSessionBridge.openTrustedRepo(...)` (§3.2).

import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  loadLocalAdvisoryFile,
  loadSarifFile,
  type NormalizedSarifDocument,
} from "@lynceus/intake";
import { loadOperatorConfig, TrustPolicyFileSchema, type TrustPolicyFile } from "./config.js";
import { loadCoreNapiAddon, type PolicyEngineBridgeHandle } from "./native.js";
import {
  exportVerifiedBundleDirectory,
  renderAdvisorySarif,
  renderSanitizedMarkdown,
  type ExportedCandidateResult,
} from "./projections.js";

function sha256Hex(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

function nowRfc3339Utc(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

interface ResolvedCandidateJson {
  readonly base_tree_digest: string;
  readonly candidate_id: string;
  readonly reason: string;
  readonly repo_revision: string;
  readonly source_id: string;
  readonly source_type: string;
  readonly target: {
    readonly end_line: number;
    readonly evidence: string;
    readonly logical_path: string;
    readonly opaque_symbol_id: string;
    readonly qualified_symbol: string;
    readonly start_line: number;
    readonly tier: number;
  } | null;
  readonly target_resolution: "Resolved" | "Missing" | "Ambiguous";
}

interface CoverageEvalJson {
  readonly coverage_report: Record<string, unknown>;
  readonly graph_digest: string;
  readonly paths: ReadonlyArray<{
    readonly entry_symbol: string;
    readonly is_feasible_static: boolean;
    readonly over_approximated_reason: string | null;
    readonly symbol_chain: readonly string[];
    readonly target_symbol: string;
  }>;
  readonly reconciled: boolean;
  readonly status: "Incomplete" | "Indeterminate" | "CompleteWithinScope";
  readonly unreachability_certificate: Record<string, unknown> | null;
  readonly unresolved_sites: ReadonlyArray<Record<string, unknown>>;
}

interface DecisionOutputJson {
  readonly coverage_status: string;
  readonly verdict: string;
  readonly subject: string;
  readonly decision_rule_id: string;
  readonly proof_origin: string;
  readonly advisory: boolean;
  readonly review_required: boolean;
  readonly base_assessment: Record<string, unknown>;
  readonly mitigation_status: string;
  readonly patch_status: string;
  readonly facts: readonly Record<string, unknown>[];
  readonly caveats: readonly Record<string, unknown>[];
  readonly uncertainty_reasons: readonly Record<string, unknown>[];
  readonly remediation: readonly Record<string, unknown>[];
}

export interface PipelineVerifyOptions {
  readonly repoPath: string;
  readonly rev: string;
  readonly configDir?: string;
  readonly sarifPath?: string;
  readonly cveId?: string;
  readonly advisoryFile?: string;
  readonly source?: "osv" | "ghsa";
  readonly staticOnly: boolean;
  readonly localOnly: boolean;
  readonly outDir?: string;
  readonly format: "json" | "markdown" | "sarif";
  readonly summariesDigestHex?: string;
  readonly mcpPinsPath?: string;
  readonly mcpDeclarationsPath?: string;
  readonly nativeAddonPath?: string;
}

export interface PipelineReport {
  readonly command: "verify" | "scan-ai";
  readonly repo_id: string;
  readonly repo_revision: string;
  readonly base_tree_digest: string;
  readonly static_only: boolean;
  readonly local_only: boolean;
  readonly model_calls_made: number;
  readonly docker_calls_made: number;
  readonly mcp_pin_checks: readonly Record<string, unknown>[];
  readonly results: readonly ExportedCandidateResult[];
  readonly rendered_output: string;
}

interface CandidateWorkItem {
  readonly candidate: ResolvedCandidateJson;
  readonly source_record_digest: string;
  readonly sarif_key?: string;
  readonly extra_caveats: readonly {
    readonly code: string;
    readonly subject: string;
    readonly evidence_id: string;
    readonly detail: string;
  }[];
  readonly force_blocked_reason?: string;
}

function submitFsm(
  policy: PolicyEngineBridgeHandle,
  ledgerPath: string,
  attemptId: string,
  seq: number,
  expectedState: string,
  event: string,
  guards: Record<string, unknown>,
): { readonly state: string; readonly seq: number; readonly frozen_seq: number | null } {
  const eventId = `ev-${seq + 1}-${event.toLowerCase()}`;
  const envelope = JSON.stringify({
    attempt_id: attemptId,
    event_id: eventId,
    expected_state: expectedState,
    expected_seq: seq,
    payload_digest: sha256Hex(`${attemptId}:${seq}:${event}`),
    event,
  });
  const raw = policy.submitTransition(ledgerPath, envelope, JSON.stringify(guards));
  const parsed = JSON.parse(raw) as {
    context: { state: string; seq: number; frozen_seq: number | null };
  };
  return parsed.context;
}

function executeCandidatePipeline(params: {
  readonly policy: PolicyEngineBridgeHandle;
  readonly session: ReturnType<ReturnType<typeof loadCoreNapiAddon>["RepoSessionBridge"]["openTrustedRepo"]>;
  readonly item: CandidateWorkItem;
  readonly config: ReturnType<typeof loadOperatorConfig>["config"];
  readonly trustPolicy: TrustPolicyFile;
  readonly ledgerPath: string;
  readonly casRoot: string;
  readonly outDir: string | undefined;
  readonly staticOnly: boolean;
  readonly summariesDigest: string;
  readonly mcpIncidents: readonly string[];
}): ExportedCandidateResult {
  const {
    policy,
    session,
    item,
    config,
    trustPolicy,
    ledgerPath,
    casRoot,
    outDir,
    staticOnly,
    summariesDigest,
    mcpIncidents,
  } = params;
  const cand = item.candidate;
  const attemptId = `att-${cand.candidate_id}-${randomUUID().slice(0, 8)}`;

  // 1. Create admitted attempt in `Queued` inside SQLite WAL ledger.
  policy.createAttempt(ledgerPath, attemptId, config.policy.max_seal_retries);

  // 2. Queued -> Analyzing
  let ctx = submitFsm(policy, ledgerPath, attemptId, 0, "Queued", "StartAnalysis", {});

  // 3. Evaluate 7-obligation coverage and Zero-Token Static Gate via Rust `core-intel`.
  const covInput = JSON.stringify({
    report_id: `cov-${cand.candidate_id}`,
    target_resolution: cand.target_resolution,
    target_symbol_id: cand.target?.opaque_symbol_id ?? null,
    target_qualified_symbol: cand.target?.qualified_symbol ?? null,
    policy_version: config.policy.version,
    policy_digest: config.policy.digest,
    summaries_digest: summariesDigest,
    no_entrypoints_justification: null,
    dominance_claim_scopes: null,
    partial: false,
  });
  const covEval = JSON.parse(session.evaluateStaticCoverage(covInput)) as CoverageEvalJson;

  const hasFeasibleStaticPath = covEval.paths.some((p) => p.is_feasible_static);
  const absenceProven =
    cand.target_resolution === "Resolved" &&
    covEval.status === "CompleteWithinScope" &&
    covEval.unreachability_certificate !== null;
  const coverageComplete = covEval.status === "CompleteWithinScope";

  // 4. Advance Analyzing -> Deciding / StaticReachable / UnknownCoverageGap (§6.1).
  // Under `--static-only`, investigation is strictly disabled -> zero model/Docker calls (X-05).
  ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "AnalysisCompleted", {
    coverage_complete: coverageComplete,
    target_resolved: cand.target_resolution === "Resolved",
    absence_proven: absenceProven,
    feasible_path_proven: hasFeasibleStaticPath,
    investigation_allowed: false,
  });
  if (ctx.state === "StaticReachable" || ctx.state === "UnknownCoverageGap") {
    ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "DecideNext", {
      investigation_allowed: false,
      target_resolved: cand.target_resolution === "Resolved",
    });
  }

  // 5. Build admissible static facts strictly anchored to real CAS evidence artifacts.
  const extraArtifacts: Array<{
    id: string;
    kind: string;
    content_utf8: string;
    origins: string[];
  }> = [];
  const facts: Array<Record<string, unknown>> = [];
  const validatedPathIds: string[][] = covEval.paths.map((p) => [...p.symbol_chain]);

  let staticCertRef: string | null = null;
  let staticCertJson: Record<string, unknown> | null = null;
  if (absenceProven && covEval.unreachability_certificate !== null) {
    staticCertRef = `static-cert-${cand.candidate_id}`;
    staticCertJson = covEval.unreachability_certificate;
    facts.push({
      attempt_id: attemptId,
      candidate_id: cand.candidate_id,
      repo_revision: cand.repo_revision,
      base_tree_digest: cand.base_tree_digest,
      scope_digest: cand.base_tree_digest,
      claim: "StaticAbsenceProof",
      subject: "Base",
      origin: "Static",
      status: "Admissible",
      evidence_refs: [staticCertRef],
    });
  } else if (hasFeasibleStaticPath) {
    const witnessId = `static-witness-${cand.candidate_id}`;
    const firstFeasible = covEval.paths.find((p) => p.is_feasible_static);
    extraArtifacts.push({
      id: witnessId,
      kind: "StaticEvidence",
      content_utf8: JSON.stringify(firstFeasible),
      origins: ["UntrustedRepo"],
    });
    facts.push({
      attempt_id: attemptId,
      candidate_id: cand.candidate_id,
      repo_revision: cand.repo_revision,
      base_tree_digest: cand.base_tree_digest,
      scope_digest: cand.base_tree_digest,
      claim: "StaticReachableWitness",
      subject: "Base",
      origin: "Static",
      status: "Admissible",
      evidence_refs: [witnessId],
    });
  }

  const caveats: Array<{
    code: string;
    subject: string;
    evidence_id: string;
    detail: string;
  }> = [];
  if (item.extra_caveats.length > 0) {
    const caveatArtId = `caveat-ev-${cand.candidate_id}`;
    extraArtifacts.push({
      id: caveatArtId,
      kind: "StaticEvidence",
      content_utf8: JSON.stringify(item.extra_caveats),
      origins: ["UntrustedIntel"],
    });
    for (const c of item.extra_caveats) {
      caveats.push({
        code: c.code,
        subject: c.subject,
        evidence_id: caveatArtId,
        detail: c.detail,
      });
    }
  }

  const incidents = [...new Set(mcpIncidents)].sort();
  const obligations =
    item.force_blocked_reason !== undefined
      ? [
          {
            name: "mcp_pin_verification",
            open: true,
            required_for_dismissal: true,
            affected_by_failure: true,
          },
        ]
      : [];

  // 6. Run pure deterministic `core-policy::PureDecisionEngine` via `core-napi`.
  const decisionInputJson = JSON.stringify({
    attempt_id: attemptId,
    candidate_id: cand.candidate_id,
    repo_revision: cand.repo_revision,
    base_tree_digest: cand.base_tree_digest,
    scope_digest: cand.base_tree_digest,
    target_resolution: cand.target_resolution,
    target_symbol_id: cand.target?.opaque_symbol_id ?? null,
    policy: config.policy,
    coverage: covEval.coverage_report,
    facts,
    obligations,
    incidents,
    static_only: staticOnly,
    mitigation: null,
    frozen_base_assessment: null,
    patch_status: "NotRequested",
    fix_comparison: null,
    remediation: [],
    caveats,
    uncertainty_reasons: [],
  });
  const decision = JSON.parse(policy.evaluateDecision(decisionInputJson)) as DecisionOutputJson;

  // 7. Deciding -> Sealing (freezing seq & prefix boundary per §10.3).
  ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "DecideNext", {
    fix_check_eligible: false,
  });
  const frozenSeq = ctx.frozen_seq ?? ctx.seq;

  const covRef = `cov-${cand.candidate_id}`;
  const budgetsRef = `budgets-${cand.candidate_id}`;
  const transitionsRef = `transitions-${cand.candidate_id}`;

  const bundleDraft = {
    schema_version: "lynceus-bundle/v3.1",
    attempt_id: attemptId,
    candidate_id: cand.candidate_id,
    source_type: cand.source_type,
    source_record_digest: item.source_record_digest,
    repo_id: session.repoId,
    repo_revision: cand.repo_revision,
    base_tree_digest: cand.base_tree_digest,
    scope_digest: cand.base_tree_digest,
    target_resolution: cand.target_resolution,
    target_symbol_id: cand.target?.opaque_symbol_id ?? null,
    policy_version: config.policy.version,
    policy_digest: config.policy.digest,
    decision_rule_id: decision.decision_rule_id,
    isolation_profile: "core-napi",
    static_only: staticOnly,
    verdict: decision.verdict,
    subject: decision.subject,
    advisory: decision.advisory,
    review_required: decision.review_required,
    proof_origin: decision.proof_origin,
    base_assessment: decision.base_assessment,
    facts: decision.facts,
    caveats: decision.caveats,
    uncertainty_reasons: decision.uncertainty_reasons,
    coverage_status: decision.coverage_status,
    coverage_assumptions: [],
    coverage_report_ref: covRef,
    validated_path_ids: validatedPathIds,
    static_certificate_ref: staticCertRef,
    mitigation_symbol_id: null,
    mitigation: {
      status: decision.mitigation_status,
      invoked_and_anchored: false,
      validated_path_count: 0,
      dominance_ref: null,
      all_paths_ref: null,
      control_run_ref: null,
    },
    patch: {
      status: decision.patch_status,
      diff_digest: null,
      applied_tree_digest: null,
      application_ref: null,
    },
    remediation: decision.remediation,
    comparison_id: null,
    regression_scope_ref: null,
    before: {
      security: { test_digest: null, oracle_digest: null, status: "NotRun", run_refs: [], test_count: 0, reason: "static-only" },
      regression: { test_digest: null, oracle_digest: null, status: "NotRun", run_refs: [], test_count: 0, reason: "static-only" },
    },
    after: {
      security: { test_digest: null, oracle_digest: null, status: "NotRun", run_refs: [], test_count: 0, reason: "static-only" },
      regression: { test_digest: null, oracle_digest: null, status: "NotRun", run_refs: [], test_count: 0, reason: "static-only" },
    },
    runs: [],
    incidents,
    obligations,
    budgets_ref: budgetsRef,
    routing_ref: null,
    transitions_ref: transitionsRef,
    frozen_seq: frozenSeq,
    artifacts: [],
  };

  const sealReq = {
    ledger_path: ledgerPath,
    cas_root: casRoot,
    key_path: config.key_path,
    key_id: config.key_id,
    sealed_at_rfc3339: nowRfc3339Utc(),
    seal_event_id: `ev-${ctx.seq + 1}-seal`,
    block_event_id: `ev-${ctx.seq + 1}-block`,
    bundle: bundleDraft,
    coverage_report: covEval.coverage_report,
    budgets: {
      max_steps: 0,
      used_steps: 0,
      model_tokens_used: 0,
      static_only: staticOnly,
    },
    static_certificate: staticCertJson,
    extra_artifacts: extraArtifacts,
  };

  try {
    policy.sealAndPublish(JSON.stringify(sealReq));
  } catch (err: unknown) {
    const stateObj = JSON.parse(policy.loadAttemptState(ledgerPath, attemptId)) as { state: string };
    const techStatus = stateObj.state === "Aborted" ? "Aborted" : "PublicationBlocked";
    return {
      attempt_id: attemptId,
      candidate_id: cand.candidate_id,
      source_id: cand.source_id,
      source_type: cand.source_type,
      technical_status: techStatus,
      target_resolution: cand.target_resolution,
      verdict: null,
      subject: null,
      decision_rule_id: null,
      proof_origin: null,
      advisory: null,
      review_required: true,
      coverage_status: decision.coverage_status,
      caveats: decision.caveats,
      uncertainty_reasons: decision.uncertainty_reasons,
      remediation: decision.remediation,
      bundle_digest: null,
      bundle_dir: null,
      error_reason: err instanceof Error ? err.message : String(err),
    };
  }

  // 8. Export verdicts ONLY after reading back the `Finalized` sealed bundle and re-verifying offline (§1.2, §9.3).
  const loaded = JSON.parse(
    policy.loadSealedBundle(ledgerPath, casRoot, attemptId),
  ) as {
    bundle_digest: string;
    manifest_json: string;
    seal_json: string;
  };
  const verified = JSON.parse(
    policy.verifyBundleOffline(
      loaded.manifest_json,
      loaded.seal_json,
      JSON.stringify(trustPolicy),
      casRoot,
      attemptId,
      cand.candidate_id,
      cand.repo_revision,
      loaded.bundle_digest,
    ),
  ) as {
    valid: boolean;
    reason?: string;
    verdict?: string;
    rule_id?: string;
    advisory?: boolean;
    review_required?: boolean;
  };

  if (!verified.valid) {
    return {
      attempt_id: attemptId,
      candidate_id: cand.candidate_id,
      source_id: cand.source_id,
      source_type: cand.source_type,
      technical_status: "InvalidEvidence",
      target_resolution: cand.target_resolution,
      verdict: null,
      subject: null,
      decision_rule_id: null,
      proof_origin: null,
      advisory: null,
      review_required: true,
      coverage_status: decision.coverage_status,
      caveats: decision.caveats,
      uncertainty_reasons: decision.uncertainty_reasons,
      remediation: decision.remediation,
      bundle_digest: loaded.bundle_digest,
      bundle_dir: null,
      error_reason: verified.reason ?? "offline read-back verification failed",
    };
  }

  const bundleDir =
    outDir !== undefined
      ? exportVerifiedBundleDirectory(casRoot, outDir, attemptId, loaded.manifest_json, loaded.seal_json)
      : null;

  return {
    attempt_id: attemptId,
    candidate_id: cand.candidate_id,
    source_id: cand.source_id,
    source_type: cand.source_type,
    technical_status: "Finalized",
    target_resolution: cand.target_resolution,
    verdict: verified.verdict ?? decision.verdict,
    subject: decision.subject,
    decision_rule_id: verified.rule_id ?? decision.decision_rule_id,
    proof_origin: decision.proof_origin,
    advisory: verified.advisory ?? decision.advisory,
    review_required: verified.review_required ?? decision.review_required,
    coverage_status: decision.coverage_status,
    caveats: decision.caveats,
    uncertainty_reasons: decision.uncertainty_reasons,
    remediation: decision.remediation,
    bundle_digest: loaded.bundle_digest,
    bundle_dir: bundleDir,
  };
}

export function runVerifyOrScanAiPipeline(
  command: "verify" | "scan-ai",
  opts: PipelineVerifyOptions,
): PipelineReport {
  const addon = loadCoreNapiAddon(opts.nativeAddonPath);
  const { config, trustPolicy, ledgerPath, casRoot, snapshotRoot } = loadOperatorConfig(opts.configDir);
  const policy = new addon.PolicyEngineBridge();
  const summariesDigest = opts.summariesDigestHex ?? sha256Hex("lynceus-default-summaries-v0.1");
  fs.mkdirSync(snapshotRoot, { recursive: true });

  const session = addon.RepoSessionBridge.openTrustedRepo(opts.repoPath, opts.rev, snapshotRoot);
  try {
    session.indexAndAnalyze(config.state_dir, summariesDigest);
    const workItems: CandidateWorkItem[] = [];
    const mcpPinChecks: Record<string, unknown>[] = [];
    const mcpIncidents: string[] = [];
    let sourceSarif: NormalizedSarifDocument | null = null;

    if (command === "verify") {
      if (opts.sarifPath !== undefined) {
        const sarifRes = loadSarifFile(opts.sarifPath, { basePrefix: path.resolve(opts.repoPath) });
        if (!sarifRes.ok) {
          throw new Error(`SARIF import failed: ${sarifRes.error}`);
        }
        sourceSarif = sarifRes.document;
        for (const finding of sourceSarif.findings) {
          const advisoryInput = {
            advisory_id: finding.rule_id,
            source_type: "Sarif",
            package_name: null,
            installed_version: null,
            affected_version: null,
            sarif_location:
              finding.normalized_path !== null && finding.start_line !== null
                ? { logical_path: finding.normalized_path, line: finding.start_line }
                : null,
            affected_functions: [],
            affected_imports: [],
            fix_diff: null,
            remote_fix_ref_required: false,
            remote_fix_ref_allowed: false,
          };
          const resolved = JSON.parse(
            session.resolveCveTargets(JSON.stringify(advisoryInput)),
          ) as ResolvedCandidateJson[];
          for (const candidate of resolved) {
            workItems.push({
              candidate,
              source_record_digest: sourceSarif.source_record_digest,
              sarif_key: `${finding.run_index}:${finding.result_index}`,
              extra_caveats: [],
            });
          }
        }
      } else if (opts.advisoryFile !== undefined && opts.source !== undefined) {
        const advRes = loadLocalAdvisoryFile(opts.advisoryFile, opts.source);
        if (!advRes.ok) {
          throw new Error(`Advisory import failed: ${advRes.error}`);
        }
        const adv = advRes.advisory;
        const resolved = JSON.parse(
          session.resolveCveTargets(
            JSON.stringify({
              advisory_id: adv.advisory_id,
              source_type: adv.source_type === "osv" ? "Osv" : "Ghsa",
              package_name: adv.package_name,
              installed_version: adv.installed_version,
              affected_version: adv.affected_version,
              sarif_location: null,
              affected_functions: adv.affected_functions,
              affected_imports: adv.affected_imports,
              fix_diff: null,
              remote_fix_ref_required: adv.remote_fix_ref_required,
              remote_fix_ref_allowed: opts.localOnly ? false : adv.remote_fix_ref_allowed,
            }),
          ),
        ) as ResolvedCandidateJson[];
        for (const candidate of resolved) {
          workItems.push({
            candidate,
            source_record_digest: adv.source_record_digest,
            extra_caveats: [],
          });
        }
      } else if (opts.cveId !== undefined) {
        // Without a local advisory or authorized remote source, surface Tier 3 Missing/Ambiguous cleanly (W-E).
        const resolved = JSON.parse(
          session.resolveCveTargets(
            JSON.stringify({
              advisory_id: opts.cveId,
              source_type: opts.source === "ghsa" ? "Ghsa" : "Osv",
              package_name: null,
              installed_version: null,
              affected_version: null,
              sarif_location: null,
              affected_functions: [],
              affected_imports: [],
              fix_diff: null,
              remote_fix_ref_required: true,
              remote_fix_ref_allowed: false,
            }),
          ),
        ) as ResolvedCandidateJson[];
        for (const candidate of resolved) {
          workItems.push({
            candidate,
            source_record_digest: sha256Hex(opts.cveId),
            extra_caveats: [],
          });
        }
      } else {
        throw new Error("verify requires one of --sarif <file>, --cve <id>, or --source <osv|ghsa>");
      }
    } else {
      // `scan-ai`: AI-Native flow discovery + MCP 2025-11-25 out-of-repo schema pinning (§4.2, X-05).
      let mcpBlockedReason: string | undefined;
      if (opts.mcpPinsPath !== undefined && opts.mcpDeclarationsPath !== undefined) {
        const rawDecls = JSON.parse(fs.readFileSync(opts.mcpDeclarationsPath, "utf8")) as unknown;
        const declList = Array.isArray(rawDecls) ? rawDecls : [rawDecls];
        for (const decl of declList) {
          const check = JSON.parse(
            session.pinMcpTool(opts.mcpPinsPath, JSON.stringify(decl)),
          ) as {
            status: string;
            integrity_verified: boolean;
            tool_use_permitted: boolean;
            review_signal: string | null;
          };
          mcpPinChecks.push(check);
          if (!check.tool_use_permitted) {
            mcpIncidents.push("InfraError");
            mcpBlockedReason = check.review_signal ?? `MCP pin check failed: ${check.status}`;
          }
        }
      } else if (opts.mcpPinsPath !== undefined) {
        // Verify pin store resides strictly outside repo even when declarations file isn't passed separately.
        const probeCheck = session.pinMcpTool(opts.mcpPinsPath, "{}");
        const parsed = JSON.parse(probeCheck) as Record<string, unknown>;
        if (parsed["status"] === "SchemaUnreadable") {
          mcpPinChecks.push({ status: "PinStoreVerifiedOutsideRepo", checked: true });
        }
      }

      const flows = JSON.parse(session.discoverAiFlows()) as ReadonlyArray<{
        candidate: ResolvedCandidateJson;
        has_retriever: boolean;
        ordered_steps: readonly Record<string, unknown>[];
      }>;
      for (const flow of flows) {
        const extraCaveats =
          mcpBlockedReason !== undefined
            ? [
                {
                  code: "McpPinViolation",
                  subject: flow.candidate.source_id,
                  evidence_id: "mcp-pin",
                  detail: mcpBlockedReason,
                },
              ]
            : [];
        const baseItem: CandidateWorkItem = {
          candidate: flow.candidate,
          source_record_digest: sha256Hex(JSON.stringify(flow.ordered_steps)),
          extra_caveats: extraCaveats,
        };
        workItems.push(
          mcpBlockedReason === undefined
            ? baseItem
            : { ...baseItem, force_blocked_reason: mcpBlockedReason },
        );
      }
    }

    const results: ExportedCandidateResult[] = [];
    const resultsBySarifKey = new Map<string, ExportedCandidateResult>();
    for (const item of workItems) {
      const res = executeCandidatePipeline({
        policy,
        session,
        item,
        config,
        trustPolicy,
        ledgerPath,
        casRoot,
        outDir: opts.outDir,
        staticOnly: opts.staticOnly,
        summariesDigest,
        mcpIncidents,
      });
      results.push(res);
      if (item.sarif_key !== undefined) {
        resultsBySarifKey.set(item.sarif_key, res);
      }
    }

    let rendered: string;
    if (opts.format === "markdown") {
      rendered = renderSanitizedMarkdown(policy, results, config.approved_markdown_hosts);
    } else if (opts.format === "sarif" && sourceSarif !== null) {
      rendered = `${JSON.stringify(renderAdvisorySarif(sourceSarif, resultsBySarifKey), null, 2)}\n`;
    } else {
      rendered = `${JSON.stringify(
        {
          command,
          repo_id: session.repoId,
          repo_revision: session.repoRevision,
          base_tree_digest: session.baseTreeDigest,
          static_only: opts.staticOnly,
          local_only: opts.localOnly,
          model_calls_made: 0,
          docker_calls_made: 0,
          mcp_pin_checks: mcpPinChecks,
          results,
        },
        null,
        2,
      )}\n`;
    }

    if (opts.outDir !== undefined) {
      fs.mkdirSync(opts.outDir, { recursive: true });
      const ext = opts.format === "markdown" ? "md" : opts.format === "sarif" ? "sarif" : "json";
      fs.writeFileSync(path.join(opts.outDir, `report.${ext}`), rendered, "utf8");
    }

    return {
      command,
      repo_id: session.repoId,
      repo_revision: session.repoRevision,
      base_tree_digest: session.baseTreeDigest,
      static_only: opts.staticOnly,
      local_only: opts.localOnly,
      model_calls_made: 0,
      docker_calls_made: 0,
      mcp_pin_checks: mcpPinChecks,
      results,
      rendered_output: rendered,
    };
  } finally {
    session.close();
  }
}

export interface VerifyBundleCommandOptions {
  readonly bundleDir: string;
  readonly trustPolicyPath: string;
  readonly expectedAttemptId?: string;
  readonly expectedCandidateId?: string;
  readonly expectedRev?: string;
  readonly expectedBundleDigest?: string;
  readonly nativeAddonPath?: string;
}

export interface VerifyBundleOutcome {
  readonly valid: boolean;
  readonly status: "ValidEvidence" | "InvalidEvidence";
  readonly verdict?: string;
  readonly rule_id?: string;
  readonly advisory?: boolean;
  readonly review_required?: boolean;
  readonly reason?: string;
}

/**
 * Offline `verify-bundle` command (§9.3): zero network, repo, Docker, model, or private key access.
 */
export function runVerifyBundleCommand(opts: VerifyBundleCommandOptions): VerifyBundleOutcome {
  const addon = loadCoreNapiAddon(opts.nativeAddonPath);
  const policy = new addon.PolicyEngineBridge();

  const trustRaw = fs.readFileSync(opts.trustPolicyPath, "utf8");
  const trustPolicy = TrustPolicyFileSchema.parse(JSON.parse(trustRaw) as unknown);

  const manifestPath = path.join(opts.bundleDir, "manifest.json");
  const sealPath = path.join(opts.bundleDir, "seal.json");
  const artifactsRoot = path.join(opts.bundleDir, "objects", "sha256");

  const manifestStat = fs.lstatSync(manifestPath);
  const sealStat = fs.lstatSync(sealPath);
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink()) {
    return { valid: false, status: "InvalidEvidence", reason: "manifest.json must be a regular non-symlink file" };
  }
  if (!sealStat.isFile() || sealStat.isSymbolicLink()) {
    return { valid: false, status: "InvalidEvidence", reason: "seal.json must be a regular non-symlink file" };
  }
  if (manifestStat.size > trustPolicy.max_manifest_bytes) {
    return { valid: false, status: "InvalidEvidence", reason: "SizeLimitExceeded(manifest)" };
  }
  if (sealStat.size > trustPolicy.max_seal_bytes) {
    return { valid: false, status: "InvalidEvidence", reason: "SizeLimitExceeded(seal)" };
  }

  const manifestJson = fs.readFileSync(manifestPath, "utf8");
  const sealJson = fs.readFileSync(sealPath, "utf8");

  let expectedAttempt = opts.expectedAttemptId;
  if (expectedAttempt === undefined) {
    const parsedManifest = JSON.parse(manifestJson) as { attempt_id?: unknown };
    if (typeof parsedManifest.attempt_id !== "string" || parsedManifest.attempt_id.length === 0) {
      return { valid: false, status: "InvalidEvidence", reason: "SchemaInvalid(missing attempt_id)" };
    }
    expectedAttempt = parsedManifest.attempt_id;
  }

  const rawResult = policy.verifyBundleOffline(
    manifestJson,
    sealJson,
    JSON.stringify(trustPolicy),
    artifactsRoot,
    expectedAttempt,
    opts.expectedCandidateId ?? null,
    opts.expectedRev ?? null,
    opts.expectedBundleDigest ?? null,
  );
  const parsed = JSON.parse(rawResult) as {
    valid: boolean;
    verdict?: string;
    rule_id?: string;
    advisory?: boolean;
    review_required?: boolean;
    reason?: string;
  };
  if (parsed.valid) {
    return {
      valid: true,
      status: "ValidEvidence",
      ...(parsed.verdict !== undefined ? { verdict: parsed.verdict } : {}),
      ...(parsed.rule_id !== undefined ? { rule_id: parsed.rule_id } : {}),
      ...(parsed.advisory !== undefined ? { advisory: parsed.advisory } : {}),
      ...(parsed.review_required !== undefined ? { review_required: parsed.review_required } : {}),
    };
  }
  return {
    valid: false,
    status: "InvalidEvidence",
    reason: parsed.reason ?? "Unknown verification failure",
  };
}

// Unified deterministic verification pipeline for `verify`, `scan-ai`, and offline
// `verify-bundle` (docs/Architecture.md v3.1 §2.2, §4.2, §4.4, §6, §8, §9.3, §10.3, §11.1).
//
// SOLE package authorized to invoke `RepoSessionBridge.openTrustedRepo(...)` (§3.2).

import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  computeRoutingDiversity,
  parseJsonRejectDuplicates,
  RepairTracker,
  runRoleWithBoundedRepair,
  type AgentRole,
  type AttemptId,
  type GitCommitSha,
  type ModelAdapter,
  type RoleRouteSpec,
  type RoleRoutingConfig,
  type SessionId,
  type Sha256Digest,
  type ToolCallRequest,
} from "@lynceus/agent-runtime";
import {
  fetchAuthorizedFixCommit,
  loadLocalAdvisoryFile,
  loadSarifFile,
  parseGhsaAdvisory,
  parseOsvAdvisory,
  readRegularFileNoFollow,
  validateStrictHttpAuthority,
  type NormalizedAdvisoryInput,
  type NormalizedSarifDocument,
} from "@lynceus/intake";
import {
  AuthorizedModelTransport,
  computeAuthorizedRequestDigest,
  type DestinationConfig,
  type PayloadRedactor,
} from "@lynceus/model-transport";
import { z } from "zod";
import {
  assertModelsAllowedUnderLocalOnly,
  DEFAULT_SANDBOX_CPU_CORES,
  DEFAULT_SANDBOX_MAX_LOG_BYTES,
  DEFAULT_SANDBOX_MAX_REPAIR_ATTEMPTS,
  DEFAULT_SANDBOX_MEMORY_MB,
  DEFAULT_SANDBOX_PIDS_LIMIT,
  DEFAULT_SANDBOX_TIMEOUT_MS,
  DEFAULT_SANDBOX_USER,
  DEFAULT_SANDBOX_WORK_TMPFS_MB,
  loadOperatorConfig,
  LocalOnlyViolationError,
  parseNumericSandboxUser,
  resolveModelsConfigToProvider,
  TrustPolicyFileSchema,
  type SandboxConfig,
  type TrustPolicyFile,
} from "./config.js";
import { createAuthorizedIntakeHttpPort, validateIntakeDestinationUrl } from "./intake-http.js";
import {
  loadCoreNapiAddon,
  type PolicyEngineBridgeHandle,
  type SandboxBridgeHandle,
} from "./native.js";
import {
  exportVerifiedBundleDirectory,
  renderAdvisorySarif,
  renderSanitizedMarkdown,
  type ExportedCandidateResult,
} from "./projections.js";

function sha256Hex(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

const MAX_JCS_DEPTH = 64;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertValidJcsString(s: string): string {
  if (LONE_SURROGATE_RE.test(s)) {
    throw new Error("Lone UTF-16 surrogate in canonical JCS payload");
  }
  return JSON.stringify(s);
}

export function toCanonicalJcsJson(value: unknown, depth = 0): string {
  if (depth > MAX_JCS_DEPTH) {
    throw new Error(`Canonical JCS nesting depth exceeded (${MAX_JCS_DEPTH})`);
  }
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (Object.is(value, -0)) {
      throw new Error("Negative zero (-0) is forbidden in canonical JCS payload");
    }
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
      throw new Error(`Non-safe-integer number in canonical JCS payload: ${String(value)}`);
    }
    return String(value);
  }
  if (typeof value === "string") return assertValidJcsString(value);
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      if (!(i in value) || value[i] === undefined) {
        throw new Error(
          `Sparse array hole or undefined element at index ${i} is forbidden in canonical JCS payload`,
        );
      }
      parts.push(toCanonicalJcsJson(value[i], depth + 1));
    }
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object") {
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("Non-plain object is forbidden in canonical JCS payload");
    }
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const k of keys) {
      const v = rec[k];
      if (v === undefined) {
        throw new Error(`Undefined value for object key '${k}' is forbidden in canonical JCS payload`);
      }
      parts.push(`${assertValidJcsString(k)}:${toCanonicalJcsJson(v, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JCS payload: ${typeof value}`);
}

export function redactCaveatDetail(raw: string, redactor: PayloadRedactor): string {
  const { candidates, depthExceeded } = collectUnescapeCandidates(raw);
  if (depthExceeded) return "[REDACTED]";
  let bestCount = 0;
  let bestText = raw;
  for (const candidate of candidates) {
    const red = redactor.redactSecrets(candidate, false);
    if (red.truncated) return "[REDACTED_TRUNCATED]";
    if (red.redaction_count > bestCount) {
      bestCount = red.redaction_count;
      bestText = red.redacted_text.trim().length > 0 ? red.redacted_text : "[REDACTED]";
    }
  }
  return bestCount > 0 ? bestText : raw;
}

export function parseSealedManifestCaveats(
  manifestJson: string,
  maxManifestBytes: number,
  fallback: readonly Record<string, unknown>[],
): readonly Record<string, unknown>[] {
  const sealedManifestParsed = parseJsonRejectDuplicates(manifestJson, maxManifestBytes);
  return sealedManifestParsed.ok &&
    sealedManifestParsed.value !== null &&
    typeof sealedManifestParsed.value === "object" &&
    Array.isArray((sealedManifestParsed.value as Record<string, unknown>)["caveats"])
    ? ((sealedManifestParsed.value as Record<string, unknown>)["caveats"] as readonly Record<string, unknown>[])
    : fallback;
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

const MAX_MCP_DECLARATIONS_BYTES = 4 * 1024 * 1024;
const MAX_TRUST_POLICY_BYTES = 1024 * 1024;
const MAX_ADVISORY_FETCH_BYTES = 4 * 1024 * 1024;
const MAX_U32_TOKENS = 4_294_967_295;
const ADVISORY_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

const FixDiffJsonSchema = z.strictObject({
  logical_path: z.string().min(1),
  before_source: z.string(),
  after_source: z.string(),
  expected_version: z.string().optional(),
});

interface ResolvedDepEntry {
  readonly ecosystem: string;
  readonly name: string;
  readonly version: string;
  readonly source_file: string;
  readonly direct: boolean;
}

function normalizePkgForLookup(ecosystem: string, raw: string): string {
  const trimmed = raw.trim();
  if (ecosystem.toLowerCase() === "pypi") {
    // M6A-15h: match Rust PEP 503 normalization (strip leading/trailing separators too).
    return trimmed
      .toLowerCase()
      .replace(/[._-]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }
  return trimmed.toLowerCase();
}

const SEMVER_STRICT_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const PEP440_STRICT_RE =
  /^(?:(0|[1-9]\d*)!)?((?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))+)(?:[._-]?(alpha|beta|preview|pre|rc|a|b|c)[._-]?(0|[1-9]\d*)?)?(?:-(0|[1-9]\d*)|[._-]?(post|rev|r)[._-]?(0|[1-9]\d*)?)?(?:[._-]?(dev)[._-]?(0|[1-9]\d*)?)?(?:\+[0-9A-Za-z._-]+)?$/i;

function isPypiEcosystem(ecosystem: string): boolean {
  return ecosystem.trim().toLowerCase() === "pypi";
}

type ParsedComparableVersion =
  | {
      readonly kind: "semver";
      readonly release: readonly [bigint, bigint, bigint];
      readonly pre: readonly string[] | null;
    }
  | {
      readonly kind: "pep440";
      readonly epoch: bigint;
      readonly release: readonly bigint[];
      readonly pre: readonly [number, bigint] | null;
      readonly post: bigint | null;
      readonly dev: bigint | null;
    };

function parseSemverVersion(raw: string): ParsedComparableVersion | null {
  const m = SEMVER_STRICT_RE.exec(raw);
  if (m === null) return null;
  const [, maj, min, pat, preStr] = m;
  if (maj === undefined || min === undefined || pat === undefined) return null;
  return {
    kind: "semver",
    release: [BigInt(maj), BigInt(min), BigInt(pat)],
    pre: preStr !== undefined ? preStr.split(".") : null,
  };
}

function parsePep440Version(raw: string): ParsedComparableVersion | null {
  const m = PEP440_STRICT_RE.exec(raw);
  if (m === null) return null;
  const epoch = m[1] !== undefined ? BigInt(m[1]) : 0n;
  const relStr = m[2];
  if (relStr === undefined) return null;
  const release = relStr.split(".").map((s) => BigInt(s));
  const preTag = m[3]?.toLowerCase();
  const preNum = m[4] !== undefined ? BigInt(m[4]) : 0n;
  let pre: readonly [number, bigint] | null = null;
  if (preTag !== undefined) {
    const rank =
      preTag === "a" || preTag === "alpha"
        ? 0
        : preTag === "b" || preTag === "beta"
          ? 1
          : 2;
    pre = [rank, preNum];
  }
  const post =
    m[5] !== undefined
      ? BigInt(m[5])
      : m[7] !== undefined
        ? BigInt(m[7])
        : m[6] !== undefined
          ? 0n
          : null;
  const dev = m[9] !== undefined ? BigInt(m[9]) : m[8] !== undefined ? 0n : null;
  return { kind: "pep440", epoch, release, pre, post, dev };
}

function parseComparableVersion(raw: string, ecosystem: string): ParsedComparableVersion | null {
  // P2-04: PyPI MUST parse exclusively as PEP 440 (never run SemVer regex first).
  if (isPypiEcosystem(ecosystem)) {
    return parsePep440Version(raw);
  }
  return parseSemverVersion(raw);
}

function compareBigInt(a: bigint, b: bigint): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareSemverPre(a: readonly string[] | null, b: readonly string[] | null): number {
  if (a === null && b === null) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i += 1) {
    const ai = a[i];
    const bi = b[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const cmp = compareBigInt(BigInt(ai), BigInt(bi));
      if (cmp !== 0) return cmp;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

/** Ecosystem-aware BigInt SemVer 2.0.0 / PEP 440 comparison returning -1, 0, 1, or null if unparseable. */
function comparePackageVersions(aRaw: string, bRaw: string, ecosystem: string): number | null {
  const a = parseComparableVersion(aRaw, ecosystem);
  const b = parseComparableVersion(bRaw, ecosystem);
  if (a === null || b === null || a.kind !== b.kind) return null;
  if (a.kind === "semver" && b.kind === "semver") {
    for (let i = 0; i < 3; i += 1) {
      const cmp = compareBigInt(a.release[i] ?? 0n, b.release[i] ?? 0n);
      if (cmp !== 0) return cmp;
    }
    return compareSemverPre(a.pre, b.pre);
  }
  if (a.kind !== "pep440" || b.kind !== "pep440") return null;
  const epochCmp = compareBigInt(a.epoch, b.epoch);
  if (epochCmp !== 0) return epochCmp;
  const maxLen = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < maxLen; i += 1) {
    const cmp = compareBigInt(a.release[i] ?? 0n, b.release[i] ?? 0n);
    if (cmp !== 0) return cmp;
  }
  // PEP 440 stage ordering: pure dev < pre (optional .dev) < final < post (optional .dev)
  const stage = (v: Extract<ParsedComparableVersion, { kind: "pep440" }>): number => {
    if (v.dev !== null && v.pre === null && v.post === null) return 0;
    if (v.pre !== null) return 1;
    if (v.post !== null) return 3;
    return 2;
  };
  const sa = stage(a);
  const sb = stage(b);
  if (sa !== sb) return sa < sb ? -1 : 1;
  if (sa === 0 && a.dev !== null && b.dev !== null) {
    return compareBigInt(a.dev, b.dev);
  }
  if (sa === 1 && a.pre !== null && b.pre !== null) {
    if (a.pre[0] !== b.pre[0]) return a.pre[0] < b.pre[0] ? -1 : 1;
    const preNumCmp = compareBigInt(a.pre[1], b.pre[1]);
    if (preNumCmp !== 0) return preNumCmp;
    // P2-C: PEP 440 pre-release post suffix sorts null < postN before dev suffix (devN < null).
    if (a.post !== null && b.post === null) return 1;
    if (a.post === null && b.post !== null) return -1;
    if (a.post !== null && b.post !== null) {
      const postCmp = compareBigInt(a.post, b.post);
      if (postCmp !== 0) return postCmp;
    }
  }
  if (sa === 3 && a.post !== null && b.post !== null) {
    const postCmp = compareBigInt(a.post, b.post);
    if (postCmp !== 0) return postCmp;
  }
  if (a.dev !== null && b.dev === null) return -1;
  if (a.dev === null && b.dev !== null) return 1;
  if (a.dev !== null && b.dev !== null) return compareBigInt(a.dev, b.dev);
  return 0;
}

function isStrictTier1Package(name: string): boolean {
  if (name.length === 0 || name.length > 128) return false;
  if (name.startsWith("@")) {
    const parts = name.slice(1).split("/");
    if (parts.length !== 2) return false;
    const segRe = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/;
    const [scope, pkg] = parts;
    return (
      scope !== undefined &&
      pkg !== undefined &&
      !scope.includes("..") &&
      !pkg.includes("..") &&
      segRe.test(scope) &&
      segRe.test(pkg)
    );
  }
  if (name.includes("..")) return false;
  return /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(name);
}

function isStrictTier1Version(ver: string, ecosystem: string): boolean {
  if (ver.length === 0 || ver.length > 128 || /[\s\u0000-\u001f\u007f]/.test(ver)) {
    return false;
  }
  return isPypiEcosystem(ecosystem) ? PEP440_STRICT_RE.test(ver) : SEMVER_STRICT_RE.test(ver);
}

function defaultAdvisoryBaseUrl(source: "osv" | "ghsa"): string {
  return source === "osv" ? "https://api.osv.dev/v1/vulns" : "https://api.github.com/advisories";
}

function buildAdvisoryFetchUrl(baseUrl: string, advisoryId: string): string {
  if (!ADVISORY_ID_RE.test(advisoryId) || advisoryId === "." || advisoryId.includes("..")) {
    throw new Error(`Invalid --advisory-id '${advisoryId}' (allowed: [A-Za-z0-9._-]{1,128}, not '.' or '..')`);
  }
  const check = validateIntakeDestinationUrl(baseUrl);
  if (!check.ok) {
    throw new Error(`Invalid --advisory-base-url: ${check.reason}`);
  }
  if (
    baseUrl.includes("?") ||
    baseUrl.includes("#") ||
    check.url.search !== "" ||
    check.url.hash !== ""
  ) {
    throw new Error("Invalid --advisory-base-url: query strings and fragments are forbidden");
  }
  const baseStr = check.url.toString().replace(/\/+$/, "");
  return `${baseStr}/${encodeURIComponent(advisoryId)}`;
}

function loadResolvedDepsFromInventory(rawInventoryJson: string): readonly ResolvedDepEntry[] {
  try {
    const obj = JSON.parse(rawInventoryJson) as { resolved_dependencies?: unknown };
    if (!Array.isArray(obj.resolved_dependencies)) return [];
    const out: ResolvedDepEntry[] = [];
    for (const item of obj.resolved_dependencies) {
      if (item === null || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      if (
        typeof rec["ecosystem"] === "string" &&
        typeof rec["name"] === "string" &&
        typeof rec["version"] === "string"
      ) {
        out.push({
          ecosystem: rec["ecosystem"],
          name: rec["name"],
          version: rec["version"],
          source_file: typeof rec["source_file"] === "string" ? rec["source_file"] : "",
          direct: rec["direct"] === true,
        });
      }
    }
    return out;
  } catch {
    return [];
  }
}

export interface PipelineModelProviderConfig {
  readonly destinations: ReadonlyMap<string, DestinationConfig>;
  readonly routing: RoleRoutingConfig;
  readonly patchGeneratorConfigured?: boolean;
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly clockMs?: () => number;
  readonly maxOutputTokens?: number;
  readonly timeoutMs?: number;
  readonly reservedTokensPerAttempt?: number;
  readonly maxSteps?: number;
  readonly maxTotalTokens?: number;
  readonly maxResponseBytes?: number;
}

export interface PipelineVerifyOptions {
  readonly repoPath: string;
  readonly rev: string;
  readonly configDir?: string;
  readonly sarifPath?: string;
  readonly cveId?: string;
  readonly advisoryFile?: string;
  readonly advisoryId?: string;
  readonly advisoryBaseUrl?: string;
  readonly allowedFixOrigins?: readonly string[];
  readonly allowTier3Guidance?: boolean;
  readonly source?: "osv" | "ghsa";
  readonly staticOnly: boolean;
  readonly localOnly: boolean;
  readonly outDir?: string;
  readonly format: "json" | "markdown" | "sarif";
  readonly summariesDigestHex?: string;
  readonly mcpPinsPath?: string;
  readonly mcpDeclarationsPath?: string;
  readonly nativeAddonPath?: string;
  readonly resumeAttemptId?: string;
  readonly sandboxEnabled?: boolean;
  readonly modelProvider?: PipelineModelProviderConfig;
  readonly intakeFetchImpl?: typeof globalThis.fetch;
  readonly intakeEnv?: Readonly<Record<string, string | undefined>>;
}

/** Extracts raw element JSON slices from a validated top-level array (or returns `[raw]`). */
function extractTopLevelRawJsonElements(rawText: string): readonly string[] {
  let pos = 0;
  const skipWs = (): void => {
    while (pos < rawText.length && /\s/.test(rawText[pos] ?? "")) pos += 1;
  };
  const skipString = (): void => {
    pos += 1;
    while (pos < rawText.length) {
      const ch = rawText[pos];
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return;
      }
      pos += 1;
    }
  };
  const skipValue = (): void => {
    skipWs();
    const ch = rawText[pos];
    if (ch === '"') {
      skipString();
      return;
    }
    if (ch === "{" || ch === "[") {
      const open = ch;
      const close = ch === "{" ? "}" : "]";
      let depth = 1;
      pos += 1;
      while (pos < rawText.length && depth > 0) {
        const cur = rawText[pos];
        if (cur === '"') {
          skipString();
          continue;
        }
        if (cur === open) depth += 1;
        else if (cur === close) depth -= 1;
        pos += 1;
      }
      return;
    }
    while (pos < rawText.length && !/[\s,\]}]/.test(rawText[pos] ?? "")) pos += 1;
  };

  skipWs();
  if (rawText[pos] !== "[") {
    return [rawText];
  }
  const elements: string[] = [];
  pos += 1;
  skipWs();
  if (rawText[pos] === "]") return elements;
  while (pos < rawText.length) {
    skipWs();
    const elemStart = pos;
    skipValue();
    elements.push(rawText.slice(elemStart, pos));
    skipWs();
    if (rawText[pos] === ",") {
      pos += 1;
      continue;
    }
    if (rawText[pos] === "]") {
      break;
    }
    throw new Error(`Malformed MCP declarations array at offset ${pos}`);
  }
  return elements;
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
  readonly summary_text?: string;
  readonly advisory?: NormalizedAdvisoryInput;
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

interface CandidateBudgetStats {
  readonly max_steps: number;
  readonly used_steps: number;
  readonly model_tokens_used: number;
}

function allowedToolsForRole(role: AgentRole): readonly ToolCallRequest["tool"][] {
  switch (role) {
    case "quarantined":
      return [];
    case "investigator":
      return ["read_symbol_slice", "propose_hypothesis"];
    case "skeptic":
      return ["propose_objection"];
    case "patch_generator":
      return ["propose_patch"];
  }
}

interface DynamicCaveatEntry {
  readonly code: string;
  readonly subject: string;
  readonly detail: string;
}

interface DynamicLoopResult {
  readonly model_calls_made: number;
  readonly budget_stats: CandidateBudgetStats;
  readonly routing_record: Record<string, unknown> | null;
  readonly extra_caveats: readonly DynamicCaveatEntry[];
  readonly extra_incidents: readonly string[];
  readonly dynamic_artifacts: ReadonlyArray<{
    readonly id: string;
    readonly kind: string;
    readonly content_utf8: string;
    readonly origins: readonly string[];
  }>;
  readonly grounded_mitigation_symbol_id: string | null;
  readonly investigator_verified: boolean;
  readonly patch_status: "NotRequested" | "AttemptedUnvalidated";
}

const MAX_UNESCAPE_PASSES = 8;
const SECRET_SCAN_CHUNK_BYTES = 128 * 1024;

function decodeUnicodeEscapesOnce(input: string): string | null {
  if (!input.includes("\\")) return null;
  let changed = false;
  let out = "";
  let i = 0;
  while (i < input.length) {
    if (input[i] === "\\" && i + 1 < input.length) {
      const next = input[i + 1];
      if (next === "\\") {
        out += "\\";
        i += 2;
        changed = true;
        continue;
      }
      if (next === "x" && i + 4 <= input.length) {
        const hex = input.slice(i + 2, i + 4);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          out += String.fromCharCode(Number.parseInt(hex, 16));
          i += 4;
          changed = true;
          continue;
        }
      }
      if (next === "u" && input[i + 2] === "{") {
        const closeIdx = input.indexOf("}", i + 3);
        if (closeIdx > i + 3 && closeIdx - (i + 3) <= 6) {
          const hex = input.slice(i + 3, closeIdx);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = Number.parseInt(hex, 16);
            if (cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
              out += String.fromCodePoint(cp);
              i = closeIdx + 1;
              changed = true;
              continue;
            }
          }
        }
      }
      if (next === "u" && i + 6 <= input.length) {
        const hiHex = input.slice(i + 2, i + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hiHex)) {
          const hi = Number.parseInt(hiHex, 16);
          if (
            hi >= 0xd800 &&
            hi <= 0xdbff &&
            input[i + 6] === "\\" &&
            input[i + 7] === "u" &&
            i + 12 <= input.length
          ) {
            const loHex = input.slice(i + 8, i + 12);
            if (/^[0-9a-fA-F]{4}$/.test(loHex)) {
              const lo = Number.parseInt(loHex, 16);
              if (lo >= 0xdc00 && lo <= 0xdfff) {
                out += String.fromCodePoint(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00));
                i += 12;
                changed = true;
                continue;
              }
            }
          }
          if (hi < 0xd800 || hi > 0xdfff) {
            out += String.fromCharCode(hi);
            i += 6;
            changed = true;
            continue;
          }
        }
      }
    }
    out += input[i] ?? "";
    i += 1;
  }
  return changed ? out : null;
}

function collectUnescapeCandidates(raw: string): {
  readonly candidates: readonly string[];
  readonly depthExceeded: boolean;
} {
  const candidates: string[] = [raw];
  let cur = raw;
  for (let pass = 0; pass < MAX_UNESCAPE_PASSES; pass += 1) {
    const next = decodeUnicodeEscapesOnce(cur);
    if (next === null) {
      if (cur.includes("\\") && (raw.includes("\\u") || raw.includes("\\x"))) {
        candidates.push(cur.replaceAll("\\", ""));
      }
      return { candidates, depthExceeded: false };
    }
    candidates.push(next);
    cur = next;
    if (pass + 1 === MAX_UNESCAPE_PASSES && decodeUnicodeEscapesOnce(cur) !== null) {
      return { candidates, depthExceeded: true };
    }
  }
  if (cur.includes("\\") && (raw.includes("\\u") || raw.includes("\\x"))) {
    candidates.push(cur.replaceAll("\\", ""));
  }
  return { candidates, depthExceeded: false };
}

export function batchHasSecret(
  strings: readonly string[],
  redactor: PayloadRedactor,
  isFixDiff: boolean,
): boolean {
  const seen = new Set<string>();
  const uniqueExpanded: string[] = [];
  for (const s of strings) {
    if (s.length === 0) continue;
    const { candidates, depthExceeded } = collectUnescapeCandidates(s);
    if (depthExceeded) return true;
    for (const c of candidates) {
      if (c.length > 0 && !seen.has(c)) {
        seen.add(c);
        uniqueExpanded.push(c);
      }
    }
  }
  // Scan in newline-delimited chunks (never splitting an individual string) to avoid per-element N-API amplification.
  let chunkParts: string[] = [];
  let chunkBytes = 0;
  const flushChunk = (): boolean => {
    if (chunkParts.length === 0) return false;
    const res = redactor.redactSecrets(chunkParts.join("\n"), isFixDiff);
    chunkParts = [];
    chunkBytes = 0;
    return res.redaction_count > 0 || res.truncated || (isFixDiff && res.required_evidence_destroyed);
  };
  for (const item of uniqueExpanded) {
    const itemBytes = Buffer.byteLength(item, "utf8") + 1;
    if (chunkParts.length > 0 && chunkBytes + itemBytes > SECRET_SCAN_CHUNK_BYTES) {
      if (flushChunk()) return true;
    }
    chunkParts.push(item);
    chunkBytes += itemBytes;
  }
  return flushChunk();
}

function collectJsonStrings(val: unknown, out: string[], depth = 0): boolean {
  if (depth > MAX_JCS_DEPTH) return false;
  if (typeof val === "string") {
    out.push(val);
    return true;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      if (!collectJsonStrings(item, out, depth + 1)) return false;
    }
    return true;
  }
  if (val !== null && typeof val === "object") {
    for (const [k, v] of Object.entries(val)) {
      out.push(k);
      if (!collectJsonStrings(v, out, depth + 1)) return false;
    }
  }
  return true;
}

function jsonValueHasSecret(
  val: unknown,
  redactor: PayloadRedactor,
  isFixDiff: boolean,
): boolean {
  const strings: string[] = [];
  if (!collectJsonStrings(val, strings, 0)) return true;
  return batchHasSecret(strings, redactor, isFixDiff);
}

function containsSecretInDecodedJson(
  raw: string,
  redactor: PayloadRedactor,
  isFixDiff: boolean,
): boolean {
  const strings: string[] = [raw];
  const parsed = parseJsonRejectDuplicates(raw);
  if (parsed.ok) {
    if (!collectJsonStrings(parsed.value, strings, 0)) return true;
  }
  return batchHasSecret(strings, redactor, isFixDiff);
}

function makeRedactingModelAdapter(
  inner: AuthorizedModelTransport,
  redactor: PayloadRedactor,
  isClosingEntered: () => boolean,
): ModelAdapter {
  return {
    async invoke(request) {
      if (isClosingEntered()) {
        return {
          ok: false,
          code: "AuthorizationDenied",
          reason: "Model call rejected after closing step entered",
        };
      }
      const res = await inner.invoke(request);
      if (!res.ok) return res;
      const isFixDiff = request.role === "patch_generator";
      if (res.response.raw_text !== null) {
        if (containsSecretInDecodedJson(res.response.raw_text, redactor, isFixDiff)) {
          return {
            ok: false,
            code: "RedactionBlocked",
            reason: "Model output contained sensitive secret material; stopped immediately without persisting raw secret",
          };
        }
      }
      for (const tc of res.response.tool_calls) {
        if (containsSecretInDecodedJson(tc.arguments_json, redactor, isFixDiff)) {
          return {
            ok: false,
            code: "RedactionBlocked",
            reason: "Model tool call contained sensitive secret material; stopped immediately without persisting raw secret",
          };
        }
      }
      return res;
    },
  };
}

function createRoleAuthIssuer(params: {
  readonly policy: PolicyEngineBridgeHandle;
  readonly mp: PipelineModelProviderConfig;
  readonly route: RoleRouteSpec;
  readonly redactor: PayloadRedactor;
  readonly sessionId: string;
  readonly systemPrompt: string;
  readonly maxOutputTokens: number;
  readonly timeoutMs: number;
}) {
  const { policy, mp, route, redactor, sessionId, systemPrompt, maxOutputTokens, timeoutMs } = params;
  const allowedTools = allowedToolsForRole(route.role);
  return {
    issueModelCallAuth: async (_role: AgentRole, destId: string, payloadUtf8: string, now: number) => {
      const dest = mp.destinations.get(destId);
      if (dest === undefined) {
        throw new Error(`Unknown model destination '${destId}'`);
      }
      const { payload_digest_hex } = computeAuthorizedRequestDigest(
        dest,
        {
          role: route.role,
          destination_id: destId,
          model_id: route.model_id,
          tool_mode: route.tool_mode,
          system_prompt: systemPrompt,
          user_payload: payloadUtf8,
          allowed_tools: allowedTools,
          max_output_tokens: maxOutputTokens,
          timeout_ms: timeoutMs,
        },
        redactor,
      );
      const nonce = `dyn-${randomUUID()}`;
      const expiresAtMs = now + timeoutMs;
      policy.issueSingleUseNetworkAuth(
        JSON.stringify({
          operation: "ModelCall",
          destination: dest.endpoint_url,
          method: "POST",
          session_id: sessionId,
          payload_digest_hex,
          nonce,
          expires_at_ms: expiresAtMs,
        }),
      );
      return {
        operation: "ModelCall" as const,
        destination: dest.endpoint_url,
        method: "POST" as const,
        session_id: sessionId as SessionId,
        payload_digest: payload_digest_hex as Sha256Digest,
        nonce,
        expires_at_ms: expiresAtMs,
      };
    },
  };
}

async function runDynamicDualLlmForCandidate(params: {
  readonly addon: ReturnType<typeof loadCoreNapiAddon>;
  readonly session: ReturnType<ReturnType<typeof loadCoreNapiAddon>["RepoSessionBridge"]["openTrustedRepo"]>;
  readonly mp: PipelineModelProviderConfig;
  readonly attemptId: string;
  readonly cand: ResolvedCandidateJson;
  readonly covEval: CoverageEvalJson;
  readonly localOnly: boolean;
  readonly deferPatchGeneratorToSandbox?: boolean;
}): Promise<DynamicLoopResult> {
  const {
    addon,
    session,
    mp,
    attemptId,
    cand,
    covEval,
    localOnly,
    deferPatchGeneratorToSandbox = false,
  } = params;
  const target = cand.target;
  if (target === null) {
    return {
      model_calls_made: 0,
      budget_stats: { max_steps: 0, used_steps: 0, model_tokens_used: 0 },
      routing_record: null,
      extra_caveats: [],
      extra_incidents: [],
      dynamic_artifacts: [],
      grounded_mitigation_symbol_id: null,
      investigator_verified: false,
      patch_status: "NotRequested",
    };
  }

  const attemptPolicy = new addon.PolicyEngineBridge();
  const clockMs = mp.clockMs ?? (() => Date.now());
  const redactor: PayloadRedactor = {
    redactSecrets: (raw, isFix) =>
      JSON.parse(attemptPolicy.redactSecrets(raw, isFix)) as ReturnType<
        PayloadRedactor["redactSecrets"]
      >,
  };

  let closingEntered = false;
  const transport = new AuthorizedModelTransport({
    destinations: mp.destinations,
    authConsumer: {
      consumeSingleUseAuth: (p) =>
        attemptPolicy.authorizeSingleUseNetwork(
          p.operation,
          p.destination,
          p.method,
          p.session_id,
          p.payload_digest_hex,
          p.nonce,
          p.now_ms,
          p.local_only,
        ),
    },
    redactor,
    localOnly,
    clockMs,
    ...(mp.maxResponseBytes !== undefined ? { maxResponseBytes: mp.maxResponseBytes } : {}),
    ...(mp.fetchImpl !== undefined ? { fetchImpl: mp.fetchImpl } : {}),
    ...(mp.env !== undefined ? { env: mp.env } : {}),
  });
  const modelAdapter = makeRedactingModelAdapter(transport, redactor, () => closingEntered);

  const maxSteps = mp.maxSteps ?? 12;
  const maxTokens = Math.min(mp.maxTotalTokens ?? 64_000, MAX_U32_TOKENS);
  const maxOutputTokens = mp.maxOutputTokens ?? 256;
  const timeoutMs = mp.timeoutMs ?? 15_000;
  const reserved = mp.reservedTokensPerAttempt ?? Math.min(1024, Math.max(1, maxTokens));
  const closingSteps = 2;
  attemptPolicy.initBudget(
    maxSteps,
    maxTokens,
    clockMs() + Math.max(60_000, timeoutMs * 8),
    closingSteps,
  );
  const routingRecord = computeRoutingDiversity(mp.routing) as unknown as Record<string, unknown>;

  const issuedGrantIds: string[] = [];
  const grantExpiry = clockMs() + Math.max(60_000, timeoutMs * 8);
  const issueGrant = (
    suffix: string,
    role: "Investigator" | "Skeptic" | "PatchGenerator",
    operation: "ReadSymbolSlice" | "ProposeHypothesis" | "ProposeObjection" | "ProposePatch",
    maxReadLimit: number,
  ): string => {
    const grantId = `gr-${attemptId}-${suffix}`;
    attemptPolicy.issueToolCapability(
      JSON.stringify({
        grant_id: grantId,
        session_id: session.sessionId,
        role,
        attempt_id: attemptId,
        revision_hex: session.repoRevision,
        operation,
        max_read_limit: maxReadLimit,
        expires_at_ms: grantExpiry,
      }),
    );
    issuedGrantIds.push(grantId);
    return grantId;
  };

  let runningAccountedTokens = 0;
  let totalModelCalls = 0;
  const extraCaveats: DynamicCaveatEntry[] = [];
  const extraIncidents: string[] = [];
  const dynamicArtifacts: Array<{
    id: string;
    kind: string;
    content_utf8: string;
    origins: readonly string[];
  }> = [];
  const verifiedCitations: Array<{ role: string; symbol_id: string }> = [];
  const ungroundedCitations: Array<{ role: string; symbol_id: string; reason: string }> = [];
  const roleOutcomes: Record<string, unknown> = {};

  let stopDynamic = false;
  let investigatorVerified = false;
  let groundedMitigationSymbolId: string | null = null;
  let patchStatus: "NotRequested" | "AttemptedUnvalidated" = "NotRequested";

  const candidatePathSymbolIds = [
    ...new Set([
      ...covEval.paths.flatMap((p) => p.symbol_chain),
      target.opaque_symbol_id,
    ]),
  ];

  const budgetPort = {
    reserveStepAndTokens: async (bound: number, now: number) => {
      if (closingEntered) {
        return {
          ok: false as const,
          code: "BudgetExhausted" as const,
          reason: "Closing step already entered; additional model calls forbidden",
        };
      }
      try {
        const r = JSON.parse(attemptPolicy.reserveBudgetTokens(bound, now)) as {
          ticket_id: string;
          reserved_tokens: number;
          used_steps: number;
          accounted_tokens: number;
        };
        runningAccountedTokens = r.accounted_tokens;
        return { ok: true as const, ...r };
      } catch (err: unknown) {
        return {
          ok: false as const,
          code: "BudgetExhausted" as const,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    },
    settleTokens: async (ticketId: string, attested: number | null) => {
      const safeAttested =
        attested !== null &&
        Number.isInteger(attested) &&
        attested >= 0 &&
        attested <= MAX_U32_TOKENS
          ? attested
          : null;
      const settled = JSON.parse(
        attemptPolicy.settleBudgetTokens(ticketId, safeAttested),
      ) as { accounted_tokens: number };
      runningAccountedTokens = settled.accounted_tokens;
    },
  };

  try {
    const invReadGrant = issueGrant("inv-read", "Investigator", "ReadSymbolSlice", 65_536);
    const invHypGrant = issueGrant("inv-hyp", "Investigator", "ProposeHypothesis", 65_536);
    // M6B-08: Skeptic operates strictly in isolated context over hypothesis & validated references (zero ReadSymbolSlice).
    const skObjGrant = issueGrant("sk-obj", "Skeptic", "ProposeObjection", 65_536);
    const pgGrant =
      mp.patchGeneratorConfigured === true
        ? issueGrant("pg-patch", "PatchGenerator", "ProposePatch", 262_144)
        : null;

    const grantForRoleOp = (role: AgentRole, tool: ToolCallRequest["tool"]): { id: string; op: string } | null => {
      if (role === "investigator") {
        if (tool === "read_symbol_slice") return { id: invReadGrant, op: "ReadSymbolSlice" };
        if (tool === "propose_hypothesis") return { id: invHypGrant, op: "ProposeHypothesis" };
      } else if (role === "skeptic") {
        if (tool === "propose_objection") return { id: skObjGrant, op: "ProposeObjection" };
      } else if (role === "patch_generator" && pgGrant !== null) {
        if (tool === "propose_patch") return { id: pgGrant, op: "ProposePatch" };
      }
      return null;
    };

    const toolsPort = {
      executeAuthorizedTool: async (
        ctx: {
          readonly grant_id: string;
          readonly role: AgentRole;
          readonly session_id: SessionId;
          readonly attempt_id: AttemptId;
          readonly revision: GitCommitSha;
          readonly now_ms: number;
        },
        call: ToolCallRequest,
      ) => {
        const mapped = grantForRoleOp(ctx.role, call.tool);
        if (mapped === null) {
          return {
            ok: false as const,
            code: "CapabilityDenied" as const,
            reason: `Tool '${call.tool}' has no issued grant for role '${ctx.role}'`,
          };
        }
        // M6B-02 defense-in-depth: reject secrets inside decoded tool-call arguments before any lookup or execution.
        if (jsonValueHasSecret(call, redactor, call.tool === "propose_patch")) {
          return {
            ok: false as const,
            code: "CapabilityDenied" as const,
            reason: "RedactionBlocked: tool argument contained sensitive secret material",
          };
        }
        const limit =
          call.tool === "read_symbol_slice"
            ? call.max_bytes
            : call.tool === "propose_patch"
              ? Buffer.byteLength(call.unified_diff, "utf8") || 1
              : 1;
        try {
          attemptPolicy.authorizeToolCapability(
            mapped.id,
            ctx.role,
            ctx.session_id,
            ctx.attempt_id,
            ctx.revision,
            mapped.op,
            limit,
            ctx.now_ms,
          );
        } catch (err: unknown) {
          return {
            ok: false as const,
            code: "CapabilityDenied" as const,
            reason: err instanceof Error ? err.message : String(err),
          };
        }

        if (call.tool === "read_symbol_slice") {
          let loc: {
            logical_path: string;
            qualified_name: string;
            start_line: number;
            end_line: number;
          };
          try {
            loc = JSON.parse(session.lookupSymbolLocation(call.symbol_id)) as typeof loc;
          } catch (err: unknown) {
            return {
              ok: false as const,
              code: "UnverifiedClaim" as const,
              reason: err instanceof Error ? err.message : "unknown opaque symbol_id",
            };
          }
          if (
            call.end_line < call.start_line ||
            call.start_line < loc.start_line ||
            call.end_line > loc.end_line
          ) {
            return {
              ok: false as const,
              code: "InvalidToolCall" as const,
              reason: `Requested line range ${call.start_line}..${call.end_line} falls outside symbol span ${loc.start_line}..${loc.end_line}`,
            };
          }
          const slice = JSON.parse(
            session.readBoundedSlice(loc.logical_path, call.start_line, call.end_line, call.max_bytes),
          ) as {
            content_utf8: string;
            start_line: number;
            end_line: number;
            sha256: string;
            truncated: boolean;
            origins: readonly string[];
          };
          let viewText = slice.content_utf8;
          let sanitized = false;
          try {
            const view = JSON.parse(
              session.getSanitizedView(loc.logical_path, call.start_line, call.end_line, call.max_bytes),
            ) as { sanitized_text: string };
            viewText = view.sanitized_text;
            sanitized = true;
          } catch {
            // Unsupported AST language: keep bounded slice redacted strictly below.
          }
          const red = redactor.redactSecrets(viewText, false);
          return {
            ok: true as const,
            tool: "read_symbol_slice" as const,
            payload_json: toCanonicalJcsJson({
              content: red.redacted_text,
              end_line: slice.end_line,
              origins: slice.origins,
              sanitized,
              sha256: slice.sha256,
              start_line: slice.start_line,
              symbol_id: call.symbol_id,
              truncated: slice.truncated,
            }),
            origins: ["UntrustedRepo"] as const,
          };
        }

        return {
          ok: true as const,
          tool: call.tool,
          payload_json: toCanonicalJcsJson({ accepted: true, tool: call.tool }),
          origins: ["UntrustedModel"] as const,
        };
      },
    };

    const SECURITY_POLICY_BLOCK_CODES = [
      "RedactionBlocked",
      "AuthorizationDenied",
      "LocalOnlyBlocked",
      "ProxyBlocked",
      "RedirectBlocked",
    ] as const;

    const recordRoleFailure = (
      roleLabel: string,
      outcome: {
        readonly code: string;
        readonly policy_block_code?: (typeof SECURITY_POLICY_BLOCK_CODES)[number];
        readonly reason: string;
        readonly attempts_used: number;
      },
    ): void => {
      stopDynamic = true;
      const matchedPolicyBlock =
        outcome.policy_block_code ??
        SECURITY_POLICY_BLOCK_CODES.find(
          (code) => outcome.reason.startsWith(`${code}:`) || outcome.reason.includes(`${code}:`),
        );
      const isRedactionBlocked = matchedPolicyBlock === "RedactionBlocked";
      const caveatCode = matchedPolicyBlock ?? outcome.code;
      const safeDetail = isRedactionBlocked
        ? `Role '${roleLabel}' output blocked by secret redactor; raw content discarded`
        : redactCaveatDetail(outcome.reason, redactor);
      extraCaveats.push({
        code: caveatCode,
        subject: cand.source_id,
        detail: safeDetail,
      });
      if (outcome.code === "BudgetExhausted") {
        extraIncidents.push("BudgetExhausted");
      } else if (outcome.code === "ModelOutputInvalid") {
        extraIncidents.push("ModelOutputInvalid");
      } else {
        extraIncidents.push("InfraError");
      }
      roleOutcomes[roleLabel] = {
        ok: false,
        code: caveatCode,
        attempts_used: outcome.attempts_used,
      };
    };

    const verifyGrounding = (
      roleLabel: string,
      symId: string,
      startLine: number,
      endLine: number,
      isMitigation: boolean,
      trackedVar: string | null,
    ): { readonly verified: boolean; readonly connectedToTainted: boolean; readonly reason: string | null } => {
      try {
        // M6B-01: NEVER pass untrusted model-supplied tracked_var as authoritative tracked_tainted_vars.
        // Until core-intel emits authoritative tainted variable sets per candidate path, pass [] so
        // mitigation grounding fails closed (§5.1, F-08).
        const res = JSON.parse(
          session.verifySymbolGrounding(
            session.repoRevision,
            symId,
            startLine,
            endLine,
            candidatePathSymbolIds,
            isMitigation,
            trackedVar,
            [],
          ),
        ) as {
          verified: boolean;
          connected_to_tainted_value?: boolean;
          reason: string | null;
        };
        if (res.verified) {
          verifiedCitations.push({ role: roleLabel, symbol_id: symId });
          return {
            verified: true,
            connectedToTainted: res.connected_to_tainted_value === true,
            reason: null,
          };
        }
        const reason = res.reason ?? "UnverifiedClaim";
        ungroundedCitations.push({ role: roleLabel, symbol_id: symId, reason });
        extraCaveats.push({
          code: "UnverifiedClaim",
          subject: symId,
          detail: reason,
        });
        return { verified: false, connectedToTainted: false, reason };
      } catch (err: unknown) {
        const reason = err instanceof Error ? err.message : String(err);
        ungroundedCitations.push({ role: roleLabel, symbol_id: symId, reason });
        extraCaveats.push({
          code: "UnverifiedClaim",
          subject: symId,
          detail: reason,
        });
        return { verified: false, connectedToTainted: false, reason };
      }
    };

    // 1. Investigator turn (bounded read-only snapshot tools + strict grounding).
    const invPrompt =
      "ROLE:investigator You analyze bounded sanitized repository slices. Never emit verdicts or host paths. Return strict JSON matching InvestigatorOutputSchema.";
    const invPayload = toCanonicalJcsJson({
      candidate_id: cand.candidate_id,
      coverage_status: covEval.status,
      end_line: target.end_line,
      source_id: cand.source_id,
      start_line: target.start_line,
      static_path_symbol_ids: candidatePathSymbolIds,
      target_symbol_id: target.opaque_symbol_id,
    });
    const invOut = await runRoleWithBoundedRepair(
      {
        route: mp.routing.investigator,
        session_id: session.sessionId as SessionId,
        attempt_id: attemptId as AttemptId,
        revision: session.repoRevision as GitCommitSha,
        grant_id: invReadGrant,
        obligation_name: `investigator:${cand.source_id}`,
        system_prompt: invPrompt,
        user_payload: invPayload,
        input_origins: ["UntrustedIntel", "UntrustedRepo"],
        reserved_tokens_per_attempt: reserved,
        max_output_tokens: maxOutputTokens,
        timeout_ms: timeoutMs,
        clock_ms: clockMs,
      },
      {
        model: modelAdapter,
        tools: toolsPort,
        budget: budgetPort,
        auth_issuer: createRoleAuthIssuer({
          policy: attemptPolicy,
          mp,
          route: mp.routing.investigator,
          redactor,
          sessionId: session.sessionId,
          systemPrompt: invPrompt,
          maxOutputTokens,
          timeoutMs,
        }),
      },
    );
    totalModelCalls += invOut.attempts_used;
    let invSummaryForSkeptic = "";
    if (!invOut.ok) {
      recordRoleFailure("investigator", invOut);
    } else if (invOut.output.role === "investigator") {
      const invVerifiedIds: string[] = [];
      for (const symId of invOut.output.cited_symbol_ids) {
        const g = verifyGrounding(
          "investigator",
          symId,
          invOut.output.start_line,
          invOut.output.end_line,
          false,
          null,
        );
        if (g.verified) invVerifiedIds.push(symId);
      }
      investigatorVerified = invVerifiedIds.length > 0;
      const summaryRed = redactor.redactSecrets(invOut.output.hypothesis_summary, false);
      if (summaryRed.redaction_count > 0) {
        recordRoleFailure("investigator", {
          code: "TransportError",
          reason: "RedactionBlocked: Investigator summary contained secret material",
          attempts_used: invOut.attempts_used,
        });
      } else {
        invSummaryForSkeptic = summaryRed.redacted_text;
        roleOutcomes["investigator"] = {
          ok: true,
          attempts_used: invOut.attempts_used,
          model_id: invOut.model_id_used,
          verified_symbol_count: invVerifiedIds.length,
        };
        dynamicArtifacts.push({
          id: `inv-report-${cand.candidate_id}`,
          kind: "StaticEvidence",
          content_utf8: toCanonicalJcsJson({
            attempts_used: invOut.attempts_used,
            cited_symbol_ids_verified: invVerifiedIds,
            end_line: invOut.output.end_line,
            hypothesis_summary: summaryRed.redacted_text,
            model_family: invOut.model_family_used,
            model_id: invOut.model_id_used,
            provider: invOut.provider_used,
            role: "investigator",
            start_line: invOut.output.start_line,
          }),
          origins: invOut.provenance_origins,
        });
      }
    }

    // 2. Skeptic turn (independent context; receives ONLY verified citations & redacted summary).
    if (!stopDynamic) {
      const skPrompt =
        "ROLE:skeptic Independently challenge the hypothesis and identify grounded mitigations. Never emit verdicts or host paths. Return strict JSON matching SkepticOutputSchema.";
      const skPayload = toCanonicalJcsJson({
        candidate_id: cand.candidate_id,
        end_line: target.end_line,
        hypothesis_summary: invSummaryForSkeptic,
        source_id: cand.source_id,
        start_line: target.start_line,
        target_symbol_id: target.opaque_symbol_id,
        verified_citations: verifiedCitations.map((c) => c.symbol_id),
      });
      const skOut = await runRoleWithBoundedRepair(
        {
          route: mp.routing.skeptic,
          session_id: session.sessionId as SessionId,
          attempt_id: attemptId as AttemptId,
          revision: session.repoRevision as GitCommitSha,
          grant_id: skObjGrant,
          obligation_name: `skeptic:${cand.source_id}`,
          system_prompt: skPrompt,
          user_payload: skPayload,
          input_origins: ["UntrustedIntel", "UntrustedRepo", "UntrustedModel"],
          reserved_tokens_per_attempt: reserved,
          max_output_tokens: maxOutputTokens,
          timeout_ms: timeoutMs,
          clock_ms: clockMs,
        },
        {
          model: modelAdapter,
          tools: toolsPort,
          budget: budgetPort,
          auth_issuer: createRoleAuthIssuer({
            policy: attemptPolicy,
            mp,
            route: mp.routing.skeptic,
            redactor,
            sessionId: session.sessionId,
            systemPrompt: skPrompt,
            maxOutputTokens,
            timeoutMs,
          }),
        },
      );
      totalModelCalls += skOut.attempts_used;
      if (!skOut.ok) {
        recordRoleFailure("skeptic", skOut);
      } else if (skOut.output.role === "skeptic") {
        const skVerifiedIds: string[] = [];
        for (const symId of skOut.output.cited_symbol_ids) {
          let spanStart = 1;
          let spanEnd = 1;
          try {
            const loc = JSON.parse(session.lookupSymbolLocation(symId)) as {
              start_line: number;
              end_line: number;
            };
            spanStart = loc.start_line;
            spanEnd = loc.end_line;
          } catch {
            // Leave 1..1 so Rust verifySymbolGrounding reports unknown symbol cleanly.
          }
          const g = verifyGrounding("skeptic", symId, spanStart, spanEnd, false, null);
          if (g.verified) skVerifiedIds.push(symId);
        }
        if (skOut.output.mitigation_symbol_id !== undefined) {
          let mStart = target.start_line;
          let mEnd = target.end_line;
          try {
            const mLoc = JSON.parse(
              session.lookupSymbolLocation(skOut.output.mitigation_symbol_id),
            ) as { start_line: number; end_line: number };
            mStart = mLoc.start_line;
            mEnd = mLoc.end_line;
          } catch {
            // Leave target span so Rust verifySymbolGrounding rejects unknown symbol cleanly.
          }
          const mg = verifyGrounding(
            "skeptic_mitigation",
            skOut.output.mitigation_symbol_id,
            mStart,
            mEnd,
            true,
            skOut.output.tracked_var ?? null,
          );
          if (mg.verified && mg.connectedToTainted) {
            groundedMitigationSymbolId = skOut.output.mitigation_symbol_id;
          }
        }
        const skRed = redactor.redactSecrets(skOut.output.objection_summary, false);
        if (skRed.redaction_count > 0) {
          recordRoleFailure("skeptic", {
            code: "TransportError",
            reason: "RedactionBlocked: Skeptic objection contained secret material",
            attempts_used: skOut.attempts_used,
          });
        } else {
          roleOutcomes["skeptic"] = {
            ok: true,
            attempts_used: skOut.attempts_used,
            grounded_mitigation: groundedMitigationSymbolId !== null,
            model_id: skOut.model_id_used,
            verified_symbol_count: skVerifiedIds.length,
          };
          dynamicArtifacts.push({
            id: `skeptic-report-${cand.candidate_id}`,
            kind: "StaticEvidence",
            content_utf8: toCanonicalJcsJson({
              attempts_used: skOut.attempts_used,
              cited_symbol_ids_verified: skVerifiedIds,
              grounded_mitigation_symbol_id: groundedMitigationSymbolId,
              model_family: skOut.model_family_used,
              model_id: skOut.model_id_used,
              objection_summary: skRed.redacted_text,
              provider: skOut.provider_used,
              role: "skeptic",
            }),
            origins: skOut.provenance_origins,
          });
        }
      }
    }

    // 3. Optional bounded PatchGenerator (M6B emits unvalidated PatchProposal ONLY — NEVER ValidatedFix!).
    // When M6C sandbox is active, patch generation runs inside the bounded RepairTracker loop AFTER
    // canary + before.security=Fail + before.regression=Pass succeed.
    if (
      !stopDynamic &&
      !deferPatchGeneratorToSandbox &&
      mp.patchGeneratorConfigured === true &&
      pgGrant !== null
    ) {
      const pgPrompt =
        "ROLE:patch_generator Propose a minimal unvalidated unified diff for human review and future sandbox validation. Never emit verdicts. Return strict JSON matching PatchGeneratorOutputSchema.";
      const pgPayload = toCanonicalJcsJson({
        candidate_id: cand.candidate_id,
        end_line: target.end_line,
        hypothesis_summary: invSummaryForSkeptic,
        source_id: cand.source_id,
        start_line: target.start_line,
        target_symbol_id: target.opaque_symbol_id,
        verified_citations: verifiedCitations.map((c) => c.symbol_id),
      });
      const pgOut = await runRoleWithBoundedRepair(
        {
          route: mp.routing.patch_generator,
          session_id: session.sessionId as SessionId,
          attempt_id: attemptId as AttemptId,
          revision: session.repoRevision as GitCommitSha,
          grant_id: pgGrant,
          obligation_name: `patch_generator:${cand.source_id}`,
          system_prompt: pgPrompt,
          user_payload: pgPayload,
          input_origins: ["UntrustedIntel", "UntrustedRepo", "UntrustedModel"],
          reserved_tokens_per_attempt: reserved,
          max_output_tokens: Math.max(maxOutputTokens, 512),
          timeout_ms: timeoutMs,
          clock_ms: clockMs,
        },
        {
          model: modelAdapter,
          tools: toolsPort,
          budget: budgetPort,
          auth_issuer: createRoleAuthIssuer({
            policy: attemptPolicy,
            mp,
            route: mp.routing.patch_generator,
            redactor,
            sessionId: session.sessionId,
            systemPrompt: pgPrompt,
            maxOutputTokens: Math.max(maxOutputTokens, 512),
            timeoutMs,
          }),
        },
      );
      totalModelCalls += pgOut.attempts_used;
      if (!pgOut.ok) {
        recordRoleFailure("patch_generator", pgOut);
      } else if (pgOut.output.role === "patch_generator") {
        const diffRed = redactor.redactSecrets(pgOut.output.unified_diff, true);
        const ratRed = redactor.redactSecrets(pgOut.output.rationale, false);
        if (
          diffRed.redaction_count > 0 ||
          diffRed.required_evidence_destroyed ||
          ratRed.redaction_count > 0
        ) {
          recordRoleFailure("patch_generator", {
            code: "TransportError",
            reason: "RedactionBlocked: Patch proposal contained secret material",
            attempts_used: pgOut.attempts_used,
          });
        } else {
          patchStatus = "AttemptedUnvalidated";
          roleOutcomes["patch_generator"] = {
            ok: true,
            attempts_used: pgOut.attempts_used,
            model_id: pgOut.model_id_used,
            pending_m6c_sandbox: true,
          };
          dynamicArtifacts.push({
            id: `patch-proposal-${cand.candidate_id}`,
            kind: "PatchDiff",
            content_utf8: pgOut.output.unified_diff,
            origins: pgOut.provenance_origins,
          });
          dynamicArtifacts.push({
            id: `patch-meta-${cand.candidate_id}`,
            kind: "StaticEvidence",
            content_utf8: toCanonicalJcsJson({
              label: "Unvalidated M6B proposal pending M6C sandbox verification",
              pending_m6c_sandbox: true,
              rationale: ratRed.redacted_text,
              target_paths: pgOut.output.target_paths,
            }),
            origins: pgOut.provenance_origins,
          });
        }
      }
    }

    // 4. Enter isolated closing envelope — rejects any extra model calls after this point (§5.3).
    closingEntered = true;
    attemptPolicy.consumeClosingStep();

    dynamicArtifacts.push({
      id: `grounding-${cand.candidate_id}`,
      kind: "StaticEvidence",
      content_utf8: toCanonicalJcsJson({
        grounded_mitigation_symbol_id: groundedMitigationSymbolId,
        investigator_verified: investigatorVerified,
        role_outcomes: roleOutcomes,
        routing_diversity: routingRecord,
        ungrounded_citations: ungroundedCitations,
        verified_citations: verifiedCitations,
      }),
      origins: ["UntrustedModel"],
    });
  } finally {
    closingEntered = true;
    for (const gid of issuedGrantIds) {
      try {
        attemptPolicy.revokeCapabilityGrant(gid);
      } catch {
        // Best-effort grant revocation on exit.
      }
    }
  }

  return {
    model_calls_made: totalModelCalls,
    budget_stats: {
      max_steps: maxSteps,
      used_steps: totalModelCalls,
      model_tokens_used: runningAccountedTokens,
    },
    routing_record: routingRecord,
    extra_caveats: extraCaveats,
    extra_incidents: extraIncidents,
    dynamic_artifacts: dynamicArtifacts,
    grounded_mitigation_symbol_id: groundedMitigationSymbolId,
    investigator_verified: investigatorVerified,
    patch_status: patchStatus,
  };
}

interface SandboxCheckOutputJson {
  readonly applied_tree_digest: string | null;
  readonly exit_code: number | null;
  readonly inconclusive_reason: string | null;
  readonly oom_killed: boolean;
  readonly output_truncated: boolean;
  readonly purpose: string;
  readonly redacted_stderr: string;
  readonly redacted_stdout: string;
  readonly run_record: Record<string, unknown>;
  readonly stderr_redaction_count: number;
  readonly stdout_redaction_count: number;
  readonly test_status: "Pass" | "Fail" | "Inconclusive";
  readonly timed_out: boolean;
}

interface Verified2x2Series {
  readonly comparison_id: string;
  readonly diff_digest: string;
  readonly applied_tree_digest: string;
  readonly patch_ref: string;
  readonly patch_diff_utf8: string;
  readonly application_ref: string;
  readonly regression_scope_ref: string;
  readonly before_security: Record<string, unknown>;
  readonly before_regression: Record<string, unknown>;
  readonly after_security: Record<string, unknown>;
  readonly after_regression: Record<string, unknown>;
  readonly runs: readonly Record<string, unknown>[];
  readonly winner_artifacts: ReadonlyArray<{
    readonly id: string;
    readonly kind: string;
    readonly content_utf8: string;
    readonly origins: readonly string[];
  }>;
}

async function runPatchProposalForRepair(params: {
  readonly addon: ReturnType<typeof loadCoreNapiAddon>;
  readonly session: ReturnType<ReturnType<typeof loadCoreNapiAddon>["RepoSessionBridge"]["openTrustedRepo"]>;
  readonly mp: PipelineModelProviderConfig;
  readonly attemptId: string;
  readonly cand: ResolvedCandidateJson;
  readonly hypothesisSummary: string;
  readonly verifiedCitationIds: readonly string[];
  readonly repairFeedback: string | undefined;
  readonly remainingSteps: number;
  readonly remainingTokens: number;
  readonly localOnly: boolean;
}): Promise<
  | {
      readonly ok: true;
      readonly rationale: string;
      readonly unified_diff: string;
      readonly target_paths: readonly string[];
      readonly attempts_used: number;
      readonly tokens_used: number;
      readonly origins: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly reason: string;
      readonly attempts_used: number;
      readonly tokens_used: number;
    }
> {
  const {
    addon,
    session,
    mp,
    attemptId,
    cand,
    hypothesisSummary,
    verifiedCitationIds,
    repairFeedback,
    remainingSteps,
    remainingTokens,
    localOnly,
  } = params;
  const target = cand.target;
  if (target === null) {
    return {
      ok: false,
      code: "UnresolvedTarget",
      reason: "Candidate target is null",
      attempts_used: 0,
      tokens_used: 0,
    };
  }
  if (remainingSteps < 1 || remainingTokens < 1) {
    return {
      ok: false,
      code: "BudgetExhausted",
      reason: "Insufficient remaining step or token budget for patch repair",
      attempts_used: 0,
      tokens_used: 0,
    };
  }

  const attemptPolicy = new addon.PolicyEngineBridge();
  const clockMs = mp.clockMs ?? (() => Date.now());
  const redactor: PayloadRedactor = {
    redactSecrets: (raw, isFix) =>
      JSON.parse(attemptPolicy.redactSecrets(raw, isFix)) as ReturnType<
        PayloadRedactor["redactSecrets"]
      >,
  };
  let closingEntered = false;
  const transport = new AuthorizedModelTransport({
    destinations: mp.destinations,
    authConsumer: {
      consumeSingleUseAuth: (p) =>
        attemptPolicy.authorizeSingleUseNetwork(
          p.operation,
          p.destination,
          p.method,
          p.session_id,
          p.payload_digest_hex,
          p.nonce,
          p.now_ms,
          p.local_only,
        ),
    },
    redactor,
    localOnly,
    clockMs,
    ...(mp.maxResponseBytes !== undefined ? { maxResponseBytes: mp.maxResponseBytes } : {}),
    ...(mp.fetchImpl !== undefined ? { fetchImpl: mp.fetchImpl } : {}),
    ...(mp.env !== undefined ? { env: mp.env } : {}),
  });
  const modelAdapter = makeRedactingModelAdapter(transport, redactor, () => closingEntered);
  const timeoutMs = mp.timeoutMs ?? 15_000;
  const maxOutputTokens = Math.max(mp.maxOutputTokens ?? 512, 512);
  const stepCap = Math.min(remainingSteps, 4);
  const tokCap = Math.min(remainingTokens, MAX_U32_TOKENS);
  const reserved = Math.min(mp.reservedTokensPerAttempt ?? 1024, Math.max(1, tokCap));
  attemptPolicy.initBudget(stepCap, tokCap, clockMs() + Math.max(60_000, timeoutMs * 4), 1);

  let accountedTokens = 0;
  const grantId = `gr-${attemptId}-pg-${randomUUID().slice(0, 8)}`;
  const grantExpiry = clockMs() + Math.max(60_000, timeoutMs * 4);
  attemptPolicy.issueToolCapability(
    JSON.stringify({
      grant_id: grantId,
      session_id: session.sessionId,
      role: "PatchGenerator",
      attempt_id: attemptId,
      revision_hex: session.repoRevision,
      operation: "ProposePatch",
      max_read_limit: 262_144,
      expires_at_ms: grantExpiry,
    }),
  );

  const budgetPort = {
    reserveStepAndTokens: async (bound: number, now: number) => {
      if (closingEntered) {
        return {
          ok: false as const,
          code: "BudgetExhausted" as const,
          reason: "Closing step already entered",
        };
      }
      try {
        const r = JSON.parse(attemptPolicy.reserveBudgetTokens(bound, now)) as {
          ticket_id: string;
          reserved_tokens: number;
          used_steps: number;
          accounted_tokens: number;
        };
        accountedTokens = r.accounted_tokens;
        return { ok: true as const, ...r };
      } catch (err: unknown) {
        return {
          ok: false as const,
          code: "BudgetExhausted" as const,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    },
    settleTokens: async (ticketId: string, attested: number | null) => {
      const safe =
        attested !== null && Number.isInteger(attested) && attested >= 0 && attested <= MAX_U32_TOKENS
          ? attested
          : null;
      const settled = JSON.parse(attemptPolicy.settleBudgetTokens(ticketId, safe)) as {
        accounted_tokens: number;
      };
      accountedTokens = settled.accounted_tokens;
    },
  };

  const toolsPort = {
    executeAuthorizedTool: async () => ({
      ok: false as const,
      code: "CapabilityDenied" as const,
      reason: "Return PatchGeneratorOutputSchema JSON directly during repair loop",
    }),
  };

  try {
    const pgPrompt =
      "ROLE:patch_generator Propose a minimal unified diff to fix the reproduced vulnerability without breaking regressions. Never emit verdicts or secrets. Return strict JSON matching PatchGeneratorOutputSchema.";
    const payloadObj: Record<string, unknown> = {
      candidate_id: cand.candidate_id,
      end_line: target.end_line,
      hypothesis_summary: hypothesisSummary,
      source_id: cand.source_id,
      start_line: target.start_line,
      target_symbol_id: target.opaque_symbol_id,
      verified_citations: verifiedCitationIds,
    };
    if (repairFeedback !== undefined) {
      payloadObj["repair_feedback"] = repairFeedback;
    }
    const pgOut = await runRoleWithBoundedRepair(
      {
        route: mp.routing.patch_generator,
        session_id: session.sessionId as SessionId,
        attempt_id: attemptId as AttemptId,
        revision: session.repoRevision as GitCommitSha,
        grant_id: grantId,
        obligation_name: `patch_generator:${cand.source_id}`,
        system_prompt: pgPrompt,
        user_payload: toCanonicalJcsJson(payloadObj),
        input_origins: ["UntrustedIntel", "UntrustedRepo", "UntrustedSandboxOutput", "UntrustedModel"],
        reserved_tokens_per_attempt: reserved,
        max_output_tokens: maxOutputTokens,
        timeout_ms: timeoutMs,
        clock_ms: clockMs,
      },
      {
        model: modelAdapter,
        tools: toolsPort,
        budget: budgetPort,
        auth_issuer: createRoleAuthIssuer({
          policy: attemptPolicy,
          mp,
          route: mp.routing.patch_generator,
          redactor,
          sessionId: session.sessionId,
          systemPrompt: pgPrompt,
          maxOutputTokens,
          timeoutMs,
        }),
      },
    );
    closingEntered = true;
    attemptPolicy.consumeClosingStep();
    if (!pgOut.ok || pgOut.output.role !== "patch_generator") {
      return {
        ok: false,
        code: pgOut.ok ? "ModelOutputInvalid" : pgOut.code,
        reason: pgOut.ok ? "Unexpected role output" : pgOut.reason,
        attempts_used: pgOut.attempts_used,
        tokens_used: accountedTokens,
      };
    }
    return {
      ok: true,
      rationale: pgOut.output.rationale,
      unified_diff: pgOut.output.unified_diff,
      target_paths: pgOut.output.target_paths,
      attempts_used: pgOut.attempts_used,
      tokens_used: accountedTokens,
      origins: pgOut.provenance_origins,
    };
  } finally {
    closingEntered = true;
    try {
      attemptPolicy.revokeCapabilityGrant(grantId);
    } catch {
      // Best-effort revocation.
    }
  }
}

function classifyCanaryErrorCode(message: string): "SandboxUnavailable" | "IsolationCanaryFailed" {
  const lower = message.toLowerCase();
  if (
    lower.includes("unavailable") ||
    lower.includes("connect") ||
    lower.includes("no such file") ||
    lower.includes("docker_host") ||
    lower.includes("not a unix domain socket") ||
    lower.includes("daemon error") ||
    lower.includes("docker unix socket path")
  ) {
    return "SandboxUnavailable";
  }
  return "IsolationCanaryFailed";
}

function canonicalizeDiffForDedup(rawDiff: string): string {
  const lines = rawDiff.replaceAll("\r\n", "\n").replaceAll("\r", "\n").split("\n");
  const normalized = lines.map((line) => {
    const base =
      line.startsWith("--- ") || line.startsWith("+++ ")
        ? (line.split("\t")[0] ?? line)
        : line;
    return base.replace(/[ \t]+$/g, "");
  });
  while (normalized.length > 0 && normalized[normalized.length - 1] === "") {
    normalized.pop();
  }
  return normalized.join("\n");
}

const FORBIDDEN_PATCH_DIRS = new Set([".git", ".github", "tests", "test", "__tests__"]);
const FORBIDDEN_PATCH_FILES = new Set([
  "conftest.py",
  "pytest.ini",
  "pyproject.toml",
  "package.json",
  "tsconfig.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "cargo.toml",
  "cargo.lock",
]);

function isForbiddenPatchPath(relPath: string, harnessPaths: ReadonlySet<string>): boolean {
  if (harnessPaths.has(relPath)) return true;
  const parts = relPath.split("/");
  for (const part of parts) {
    if (FORBIDDEN_PATCH_DIRS.has(part.toLowerCase())) return true;
  }
  const base = (parts[parts.length - 1] ?? "").toLowerCase();
  if (
    base.startsWith(".git") ||
    base.startsWith("test_") ||
    base.startsWith("sec_check") ||
    base.startsWith("reg_check") ||
    FORBIDDEN_PATCH_FILES.has(base) ||
    /(?:^|\.)(?:test|spec)\.[^.]+$/.test(base) ||
    /_test\.[^.]+$/.test(base)
  ) {
    return true;
  }
  return false;
}

function buildSandboxQuotas(sc: SandboxConfig): {
  readonly cpu_quota_us: number;
  readonly cpu_period_us: number;
  readonly memory_bytes: number;
  readonly pids_limit: number;
  readonly work_tmpfs_bytes: number;
  readonly work_tmpfs_noexec: boolean;
  readonly max_output_bytes: number;
  readonly timeout_ms: number;
} {
  return {
    cpu_quota_us: Math.round((sc.cpu_cores ?? DEFAULT_SANDBOX_CPU_CORES) * 100_000),
    cpu_period_us: 100_000,
    memory_bytes: (sc.memory_mb ?? DEFAULT_SANDBOX_MEMORY_MB) * 1024 * 1024,
    pids_limit: sc.pids_limit ?? DEFAULT_SANDBOX_PIDS_LIMIT,
    work_tmpfs_bytes: (sc.work_tmpfs_mb ?? DEFAULT_SANDBOX_WORK_TMPFS_MB) * 1024 * 1024,
    work_tmpfs_noexec: true,
    max_output_bytes: sc.max_log_bytes ?? DEFAULT_SANDBOX_MAX_LOG_BYTES,
    timeout_ms: sc.timeout_ms ?? DEFAULT_SANDBOX_TIMEOUT_MS,
  };
}

async function executeCandidatePipeline(params: {
  readonly addon: ReturnType<typeof loadCoreNapiAddon>;
  readonly policy: PolicyEngineBridgeHandle;
  readonly session: ReturnType<ReturnType<typeof loadCoreNapiAddon>["RepoSessionBridge"]["openTrustedRepo"]>;
  readonly item: CandidateWorkItem;
  readonly config: ReturnType<typeof loadOperatorConfig>["config"];
  readonly trustPolicy: TrustPolicyFile;
  readonly trustPolicyRawJson: string;
  readonly resolvedDeps: readonly ResolvedDepEntry[];
  readonly allowTier3Guidance: boolean;
  readonly ledgerPath: string;
  readonly casRoot: string;
  readonly outDir: string | undefined;
  readonly staticOnly: boolean;
  readonly localOnly: boolean;
  readonly summariesDigest: string;
  readonly indexDigest: string;
  readonly mcpIncidents: readonly string[];
  readonly modelProvider: PipelineModelProviderConfig | null;
  readonly sandboxConfig: SandboxConfig | null;
}): Promise<{
  readonly result: ExportedCandidateResult;
  readonly model_calls_made: number;
  readonly docker_calls_made: number;
}> {
  const {
    addon,
    policy,
    session,
    item,
    config,
    trustPolicy,
    trustPolicyRawJson,
    resolvedDeps,
    allowTier3Guidance,
    ledgerPath,
    casRoot,
    outDir,
    staticOnly,
    localOnly,
    summariesDigest,
    indexDigest,
    mcpIncidents,
    modelProvider,
    sandboxConfig,
  } = params;
  const cand = item.candidate;
  const attemptId = `att-${cand.candidate_id}-${randomUUID().slice(0, 8)}`;

  // 1. Evaluate 7-obligation coverage and Zero-Token Static Gate BEFORE creating an attempt (M6B-04).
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

  // Fail closed with exit 1 when --static-only is omitted, no valid models routing exists,
  // AND the Zero-Token Static Gate did NOT resolve this candidate as DismissedUnreachable.
  // Checking BEFORE createAttempt guarantees zero stranded Analyzing rows in ledger.sqlite.
  if (!staticOnly && !absenceProven && modelProvider === null) {
    throw new Error(
      "DynamicProvidersUnconfigured — pass --static-only or configure 'models' routing in config.json",
    );
  }

  // 2. Create admitted attempt in `Queued` inside SQLite WAL ledger.
  policy.createAttempt(ledgerPath, attemptId, config.policy.max_seal_retries);
  const caveatRedactor: PayloadRedactor = {
    redactSecrets: (raw, isFix) =>
      JSON.parse(policy.redactSecrets(raw, isFix)) as ReturnType<PayloadRedactor["redactSecrets"]>,
  };

  try {
  // 3. Queued -> Analyzing
  let ctx = submitFsm(policy, ledgerPath, attemptId, 0, "Queued", "StartAnalysis", {});

  const investigationAllowed =
    !staticOnly && !absenceProven && cand.target_resolution === "Resolved" && modelProvider !== null;

  // 4. Advance Analyzing -> Deciding / StaticReachable / UnknownCoverageGap / Investigating (§6.1).
  ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "AnalysisCompleted", {
    coverage_complete: coverageComplete,
    target_resolved: cand.target_resolution === "Resolved",
    absence_proven: absenceProven,
    feasible_path_proven: hasFeasibleStaticPath,
    investigation_allowed: investigationAllowed,
  });
  if (ctx.state === "StaticReachable" || ctx.state === "UnknownCoverageGap") {
    ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "DecideNext", {
      investigation_allowed: investigationAllowed,
      target_resolved: cand.target_resolution === "Resolved",
    });
  }

  // 4b. Run dynamic Dual-LLM loop ONLY when FSM entered Investigating (never on Zero-Token short-circuit!).
  const sandboxActive =
    !staticOnly &&
    !absenceProven &&
    cand.target_resolution === "Resolved" &&
    sandboxConfig !== null &&
    modelProvider !== null;
  let dynamicOutcome: DynamicLoopResult = {
    model_calls_made: 0,
    budget_stats: { max_steps: 0, used_steps: 0, model_tokens_used: 0 },
    routing_record: null,
    extra_caveats: [],
    extra_incidents: [],
    dynamic_artifacts: [],
    grounded_mitigation_symbol_id: null,
    investigator_verified: false,
    patch_status: "NotRequested",
  };
  let sandboxAttempted = false;
  if (ctx.state === "Investigating" && modelProvider !== null) {
    dynamicOutcome = await runDynamicDualLlmForCandidate({
      addon,
      session,
      mp: modelProvider,
      attemptId,
      cand,
      covEval,
      localOnly,
      deferPatchGeneratorToSandbox: sandboxActive && modelProvider.patchGeneratorConfigured === true,
    });
    const dynamicPolicyBlocked = dynamicOutcome.extra_caveats.some(
      (c) =>
        c.code === "RedactionBlocked" ||
        c.code === "AuthorizationDenied" ||
        c.code === "LocalOnlyBlocked" ||
        c.code === "ProxyBlocked" ||
        c.code === "RedirectBlocked",
    );
    const allowSandboxAfterDynamic = sandboxActive && !dynamicPolicyBlocked;
    if (dynamicOutcome.grounded_mitigation_symbol_id !== null) {
      ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "MitigationInvoked", {});
      ctx = submitFsm(
        policy,
        ledgerPath,
        attemptId,
        ctx.seq,
        ctx.state,
        "EvaluateMitigationPlan",
        {
          mitigation_check_authorized: false,
          reachability_sandbox_authorized: allowSandboxAfterDynamic,
        },
      );
    } else if (dynamicOutcome.investigator_verified || allowSandboxAfterDynamic) {
      ctx = submitFsm(
        policy,
        ledgerPath,
        attemptId,
        ctx.seq,
        ctx.state,
        "HypothesisLikelyReachable",
        {},
      );
      ctx = submitFsm(
        policy,
        ledgerPath,
        attemptId,
        ctx.seq,
        ctx.state,
        "EvaluateReachabilityPlan",
        {
          reachability_sandbox_authorized: allowSandboxAfterDynamic,
        },
      );
    } else {
      ctx = submitFsm(
        policy,
        ledgerPath,
        attemptId,
        ctx.seq,
        ctx.state,
        "InvestigationFinished",
        {},
      );
    }
  }

  // 5. Build and pre-seal link ALL evidence artifacts via `putAndLinkArtifact` BEFORE `evaluateDecision`!
  const linkedIds = new Set<string>();
  const linkPreSeal = (
    id: string,
    kind: string,
    contentUtf8: string,
    origins: readonly string[],
  ): void => {
    if (linkedIds.has(id)) return;
    linkedIds.add(id);
    policy.putAndLinkArtifact(
      JSON.stringify({
        ledger_path: ledgerPath,
        cas_root: casRoot,
        attempt_id: attemptId,
        artifact_id: id,
        kind,
        payload_utf8: contentUtf8,
        trust_policy_json: trustPolicyRawJson,
        origins: [...origins],
      }),
    );
  };

  const extraArtifacts: Array<{
    id: string;
    kind: string;
    content_utf8: string;
    origins: string[];
  }> = [];
  const addedExtraIds = new Set<string>();
  const addExtraArtifact = (id: string, kind: string, contentUtf8: string, origins: readonly string[]): void => {
    if (addedExtraIds.has(id)) return;
    addedExtraIds.add(id);
    linkPreSeal(id, kind, contentUtf8, origins);
    extraArtifacts.push({ id, kind, content_utf8: contentUtf8, origins: [...origins] });
  };

  // Materialize the manifest, index, and graph evidence artifacts referenced by coverage_report (D5).
  addExtraArtifact(
    `ev-manifest-${session.baseTreeDigest.slice(0, 12)}`,
    "StaticEvidence",
    toCanonicalJcsJson({
      base_tree_digest: session.baseTreeDigest,
      entries_digest: sha256Hex(session.listManifestEntries()),
      kind: "manifest_evidence",
      repo_revision: session.repoRevision,
    }),
    ["UntrustedRepo"],
  );
  addExtraArtifact(
    `ev-index-${indexDigest.slice(0, 12)}`,
    "StaticEvidence",
    toCanonicalJcsJson({
      index_digest: indexDigest,
      inventory_digest: sha256Hex(session.getIndexInventory()),
      kind: "index_evidence",
      summaries_digest: summariesDigest,
    }),
    ["UntrustedRepo"],
  );
  addExtraArtifact(
    `ev-graph-${covEval.graph_digest.slice(0, 12)}`,
    "StaticEvidence",
    toCanonicalJcsJson({
      graph_digest: covEval.graph_digest,
      kind: "graph_evidence",
      reconciled: covEval.reconciled,
    }),
    ["UntrustedRepo"],
  );

  for (const dynArt of dynamicOutcome.dynamic_artifacts) {
    addExtraArtifact(dynArt.id, dynArt.kind, dynArt.content_utf8, dynArt.origins);
  }

  const facts: Array<Record<string, unknown>> = [];
  const validatedPathIds: string[][] = covEval.paths.map((p) => [...p.symbol_chain]);

  const covRef = `cov-${cand.candidate_id}`;
  const budgetsRef = `budgets-${cand.candidate_id}`;
  const routingRef = dynamicOutcome.routing_record !== null ? `routing-${cand.candidate_id}` : null;
  linkPreSeal(covRef, "CoverageReport", toCanonicalJcsJson(covEval.coverage_report), ["UntrustedRepo"]);
  if (routingRef !== null && dynamicOutcome.routing_record !== null) {
    linkPreSeal(routingRef, "StaticEvidence", toCanonicalJcsJson(dynamicOutcome.routing_record), []);
  }

  let staticCertRef: string | null = null;
  let staticCertJson: Record<string, unknown> | null = null;
  if (absenceProven && covEval.unreachability_certificate !== null) {
    staticCertRef = `static-cert-${cand.candidate_id}`;
    staticCertJson = covEval.unreachability_certificate;
    linkPreSeal(staticCertRef, "StaticEvidence", toCanonicalJcsJson(staticCertJson), ["UntrustedRepo"]);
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
    addExtraArtifact(witnessId, "StaticEvidence", toCanonicalJcsJson(firstFeasible), ["UntrustedRepo"]);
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

  const sandboxCaveats: DynamicCaveatEntry[] = [];
  const sandboxIncidents: string[] = [];
  let effectivePatchStatus: string = dynamicOutcome.patch_status;
  let verified2x2: Verified2x2Series | null = null;
  let totalModelCallsMade = dynamicOutcome.model_calls_made;
  let totalUsedSteps = dynamicOutcome.budget_stats.used_steps;
  let totalTokensUsed = dynamicOutcome.budget_stats.model_tokens_used;
  let dockerCallsMade = 0;

  // 5b. M6C Live Docker Sandbox Execution: Isolation Canary -> before.security -> before.regression
  //     -> bounded RepairTracker loop -> after.security -> after.regression.
  //     NEVER falls back to host execution; fails closed on every check!
  if (ctx.state === "SandboxPending(Reachability)" && sandboxConfig !== null && modelProvider !== null) {
    sandboxAttempted = true;
    const sandbox: SandboxBridgeHandle = new addon.SandboxBridge(3, 5000);
    sandbox.bindSession(session);
    const quotas = buildSandboxQuotas(sandboxConfig);
    const { uid, gid } = parseNumericSandboxUser(sandboxConfig.user ?? DEFAULT_SANDBOX_USER);
    const passSig = sha256Hex("lynceus:operator-exit:0");
    const failSig = sha256Hex("lynceus:operator-exit:nonzero");
    // Hash argv AND immutable baseline snapshot harness file contents into test_digest (M6C-01).
    const secDigestInfo = JSON.parse(
      sandbox.computeTestCommandDigest(JSON.stringify(sandboxConfig.security_command)),
    ) as { test_digest: string; referenced_paths: string[] };
    const regDigestInfo = JSON.parse(
      sandbox.computeTestCommandDigest(JSON.stringify(sandboxConfig.regression_command)),
    ) as { test_digest: string; referenced_paths: string[] };
    const secTestDigest = secDigestInfo.test_digest;
    const regTestDigest = regDigestInfo.test_digest;
    const harnessPaths = new Set<string>([
      ...secDigestInfo.referenced_paths,
      ...regDigestInfo.referenced_paths,
    ]);
    const manifestRaw = JSON.parse(session.listManifestEntries()) as ReadonlyArray<{
      path?: string;
    }>;
    const forbiddenPathSet = new Set<string>(harnessPaths);
    for (const entry of manifestRaw) {
      const lp = entry.path;
      if (typeof lp === "string" && isForbiddenPatchPath(lp, harnessPaths)) {
        forbiddenPathSet.add(lp);
      }
    }
    const authoritativeAllowedPaths: readonly string[] =
      cand.target !== null && !isForbiddenPatchPath(cand.target.logical_path, forbiddenPathSet)
        ? [cand.target.logical_path]
        : [];
    const authoritativeForbiddenPaths: readonly string[] = [...forbiddenPathSet].sort();
    const secStimDigest = sha256Hex(
      toCanonicalJcsJson({ candidate_id: cand.candidate_id, kind: "security_stimulus" }),
    );
    const regStimDigest = sha256Hex(
      toCanonicalJcsJson({ candidate_id: cand.candidate_id, kind: "regression_stimulus" }),
    );
    const comparisonId = `cmp-${cand.candidate_id}-${randomUUID().slice(0, 8)}`;

    const canaryArtId = `canary-${cand.candidate_id}`;
    let canaryOk = false;
    let canaryProfileDigest = "";
    try {
      const canaryArgv = JSON.parse(sandbox.defaultCanaryArgv()) as string[];
      dockerCallsMade += 1;
      const canaryRaw = sandbox.runIsolationCanary(
        JSON.stringify({
          attempt_id: attemptId,
          canary_name: `ly-can-${attemptId.slice(-12)}`,
          now_ms: Date.now(),
          ledger_path: ledgerPath,
          ...(sandboxConfig.docker_socket !== undefined
            ? { docker_socket: sandboxConfig.docker_socket }
            : {}),
          spec: {
            image_digest_ref: sandboxConfig.image,
            argv: canaryArgv,
            uid,
            gid,
            quotas,
            session_id: session.sessionId,
            attempt_id: attemptId,
            purpose: "canary",
          },
        }),
      );
      const canaryParsed = JSON.parse(canaryRaw) as {
        verified: boolean;
        profile_digest: string;
        daemon_id: string;
        image_digest_ref: string;
        report: Record<string, unknown>;
      };
      canaryOk = canaryParsed.verified === true;
      canaryProfileDigest = canaryParsed.profile_digest;
      addExtraArtifact(
        canaryArtId,
        "StaticEvidence",
        toCanonicalJcsJson(canaryParsed),
        ["UntrustedSandboxOutput"],
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const code = classifyCanaryErrorCode(msg);
      const safeDetail = redactCaveatDetail(msg, caveatRedactor).slice(0, 512);
      addExtraArtifact(
        canaryArtId,
        "StaticEvidence",
        toCanonicalJcsJson({ code, detail: safeDetail, verified: false }),
        ["UntrustedSandboxOutput"],
      );
      sandboxCaveats.push({ code, subject: cand.source_id, detail: safeDetail });
      sandboxIncidents.push("InfraError");
    }

    let beforeSecOut: SandboxCheckOutputJson | null = null;
    let beforeRegOut: SandboxCheckOutputJson | null = null;
    let envDigest = "";
    const oracleSecRef = `oracle-sec-${cand.candidate_id}`;
    const oracleRegRef = `oracle-reg-${cand.candidate_id}`;
    const beforeSecLogId = `sandbox-log-bsec-${cand.candidate_id}`;
    const beforeRegLogId = `sandbox-log-breg-${cand.candidate_id}`;
    let beforeSecArtifact: { id: string; kind: string; content_utf8: string; origins: string[] } | null = null;
    let beforeRegArtifact: { id: string; kind: string; content_utf8: string; origins: string[] } | null = null;

    if (canaryOk) {
      envDigest = sha256Hex(
        toCanonicalJcsJson({
          image: sandboxConfig.image,
          profile_digest: canaryProfileDigest,
          quotas,
          user: `${uid}:${gid}`,
        }),
      );
      const oracleSecObj = {
        oracle_id: `orc-sec-${cand.candidate_id}`,
        property_name: "security",
        stimulus_digest: secStimDigest,
        expected_pass_signal_digest: passSig,
        expected_fail_signal_digest: failSig,
        require_liveness: true,
        expected_ref: oracleSecRef,
      };
      const oracleRegObj = {
        oracle_id: `orc-reg-${cand.candidate_id}`,
        property_name: "regression",
        stimulus_digest: regStimDigest,
        expected_pass_signal_digest: passSig,
        expected_fail_signal_digest: failSig,
        require_liveness: true,
        expected_ref: oracleRegRef,
      };
      addExtraArtifact(oracleSecRef, "StaticEvidence", toCanonicalJcsJson(oracleSecObj), []);
      addExtraArtifact(oracleRegRef, "StaticEvidence", toCanonicalJcsJson(oracleRegObj), []);

      const formatSandboxLog = (slot: string, out: SandboxCheckOutputJson): string =>
        toCanonicalJcsJson({
          collector_id: "lynceus-operator-command-oracle",
          exit_code: out.exit_code,
          oom_killed: out.oom_killed,
          output_truncated: out.output_truncated,
          redacted_stderr: out.output_truncated
            ? "[sandbox output truncated — omitted for secret safety]"
            : out.redacted_stderr,
          redacted_stdout: out.output_truncated
            ? "[sandbox output truncated — omitted for secret safety]"
            : out.redacted_stdout,
          run_id: String(out.run_record["run_id"] ?? ""),
          slot,
          test_status: out.test_status,
          timed_out: out.timed_out,
        });

      const invokeCheck = (args: {
        readonly cname: string;
        readonly specPurpose: "fix_before" | "fix_after";
        readonly argv: readonly string[];
        readonly runId: string;
        readonly subject: "Base" | "Patched";
        readonly treeDigest: string;
        readonly patchDigest: string | null;
        readonly testDigest: string;
        readonly oracle: Record<string, unknown>;
        readonly observedRef: string;
        readonly patchDiff?: {
          readonly unified_diff: string;
          readonly allowed_paths: readonly string[];
          readonly forbidden_paths: readonly string[];
        };
      }): SandboxCheckOutputJson => {
        dockerCallsMade += 1;
        const raw = sandbox.runSandboxCheck(
          JSON.stringify({
            purpose: "fix",
            attempt_id: attemptId,
            container_name: args.cname,
            now_ms: Date.now(),
            ledger_path: ledgerPath,
            ...(sandboxConfig.docker_socket !== undefined
              ? { docker_socket: sandboxConfig.docker_socket }
              : {}),
            spec: {
              image_digest_ref: sandboxConfig.image,
              argv: [...args.argv],
              uid,
              gid,
              quotas,
              session_id: session.sessionId,
              attempt_id: attemptId,
              purpose: args.specPurpose,
            },
            eval_ctx: {
              run_id: args.runId,
              comparison_id: comparisonId,
              subject: args.subject,
              tree_digest: args.treeDigest,
              patch_digest: args.patchDigest,
              test_digest: args.testDigest,
              environment_digest: envDigest,
              reproducible: true,
            },
            oracle: args.oracle,
            observation: null,
            controller_oracle: {
              mode: "operator_exit_code",
              collector_id: "lynceus-operator-command-oracle",
              observed_ref: args.observedRef,
            },
            ...(args.patchDiff !== undefined ? { patch_diff: args.patchDiff } : {}),
          }),
        );
        return JSON.parse(raw) as SandboxCheckOutputJson;
      };

      // Run before.security against immutable snapshot.
      try {
        beforeSecOut = invokeCheck({
          cname: `ly-bsec-${attemptId.slice(-10)}`,
          specPurpose: "fix_before",
          argv: sandboxConfig.security_command,
          runId: `run-bsec-${cand.candidate_id}`,
          subject: "Base",
          treeDigest: cand.base_tree_digest,
          patchDigest: null,
          testDigest: secTestDigest,
          oracle: oracleSecObj,
          observedRef: beforeSecLogId,
        });
        const bsecLogJson = formatSandboxLog("before.security", beforeSecOut);
        beforeSecArtifact = {
          id: beforeSecLogId,
          kind: "RunRecord",
          content_utf8: bsecLogJson,
          origins: ["UntrustedSandboxOutput"],
        };
        linkPreSeal(beforeSecLogId, "RunRecord", bsecLogJson, ["UntrustedSandboxOutput"]);
        addExtraArtifact(beforeSecLogId, "RunRecord", bsecLogJson, ["UntrustedSandboxOutput"]);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        sandboxCaveats.push({
          code: "SandboxUnavailable",
          subject: cand.source_id,
          detail: redactCaveatDetail(msg, caveatRedactor).slice(0, 512),
        });
        sandboxIncidents.push("InfraError");
      }

      if (beforeSecOut !== null) {
        if (beforeSecOut.test_status === "Pass") {
          sandboxCaveats.push({
            code: "SecurityOracleNotReproduced",
            subject: cand.source_id,
            detail: "before.security exited 0; vulnerability was not reproduced on unmodified base",
          });
        } else if (beforeSecOut.test_status !== "Fail") {
          sandboxCaveats.push({
            code: "PatchValidationFailed",
            subject: cand.source_id,
            detail: redactCaveatDetail(
              beforeSecOut.inconclusive_reason ?? "before.security was inconclusive",
              caveatRedactor,
            ),
          });
          sandboxIncidents.push(beforeSecOut.timed_out ? "Timeout" : "InfraError");
        } else {
          // Vulnerability reproduced on base: record RuntimeImpact fact (R-Impact)!
          facts.push({
            attempt_id: attemptId,
            candidate_id: cand.candidate_id,
            repo_revision: cand.repo_revision,
            base_tree_digest: cand.base_tree_digest,
            scope_digest: cand.base_tree_digest,
            claim: "RuntimeImpact",
            subject: "Base",
            origin: "RuntimeObserved",
            status: "Admissible",
            evidence_refs: [beforeSecLogId],
          });
          // Run before.regression against immutable snapshot.
          try {
            beforeRegOut = invokeCheck({
              cname: `ly-breg-${attemptId.slice(-10)}`,
              specPurpose: "fix_before",
              argv: sandboxConfig.regression_command,
              runId: `run-breg-${cand.candidate_id}`,
              subject: "Base",
              treeDigest: cand.base_tree_digest,
              patchDigest: null,
              testDigest: regTestDigest,
              oracle: oracleRegObj,
              observedRef: beforeRegLogId,
            });
            const bregLogJson = formatSandboxLog("before.regression", beforeRegOut);
            beforeRegArtifact = {
              id: beforeRegLogId,
              kind: "RunRecord",
              content_utf8: bregLogJson,
              origins: ["UntrustedSandboxOutput"],
            };
            linkPreSeal(beforeRegLogId, "RunRecord", bregLogJson, ["UntrustedSandboxOutput"]);
            addExtraArtifact(beforeRegLogId, "RunRecord", bregLogJson, ["UntrustedSandboxOutput"]);
            if (beforeRegOut.test_status !== "Pass") {
              sandboxCaveats.push({
                code: "BaselineRegressionFailed",
                subject: cand.source_id,
                detail: "before.regression failed on unmodified base; refusing ValidatedFix",
              });
            }
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            sandboxCaveats.push({
              code: "SandboxUnavailable",
              subject: cand.source_id,
              detail: redactCaveatDetail(msg, caveatRedactor).slice(0, 512),
            });
            sandboxIncidents.push("InfraError");
          }
        }
      }

      // Close SandboxPending(Reachability) -> Deciding.
      ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "ReachabilityCheckFinished", {});

      // Enter SandboxPending(Fix) ONLY when canary passed + before.security=Fail + before.regression=Pass!
      const baseReadyForFix =
        canaryOk &&
        beforeSecOut?.test_status === "Fail" &&
        beforeRegOut?.test_status === "Pass" &&
        beforeSecArtifact !== null &&
        beforeRegArtifact !== null &&
        modelProvider.patchGeneratorConfigured === true;

      if (baseReadyForFix && beforeSecOut !== null && beforeRegOut !== null) {
        const bsecArt = beforeSecArtifact;
        const bregArt = beforeRegArtifact;
        if (bsecArt === null || bregArt === null) {
          throw new Error("Internal invariant error: missing baseline sandbox artifacts");
        }
        // Compute authoritative R-Impact base_assessment via Rust evaluateDecision before FixStarted.
        const preFixBaseDec = JSON.parse(
          policy.evaluateDecision(
            JSON.stringify({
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
              obligations: [],
              incidents: [...new Set([...mcpIncidents, ...dynamicOutcome.extra_incidents, ...sandboxIncidents])].sort(),
              static_only: staticOnly,
              mitigation:
                dynamicOutcome.grounded_mitigation_symbol_id !== null
                  ? {
                      status: "Incomplete",
                      invoked_and_anchored: true,
                      validated_path_count: 0,
                      dominance_ref: null,
                      all_paths_ref: null,
                      control_run_ref: null,
                    }
                  : null,
              frozen_base_assessment: null,
              patch_status: "NotRequested",
              fix_comparison: null,
              remediation: [],
              caveats: [],
              uncertainty_reasons: [],
            }),
            ledgerPath,
            casRoot,
          ),
        ) as DecisionOutputJson;

        if (
          preFixBaseDec.verdict === "DemonstratedImpact" &&
          preFixBaseDec.decision_rule_id === "R-Impact"
        ) {
          ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "DecideNext", {
            fix_check_eligible: true,
            base_assessment: {
              rule_id: preFixBaseDec.base_assessment["rule_id"],
              verdict: preFixBaseDec.base_assessment["verdict"],
              proof_origin: preFixBaseDec.base_assessment["proof_origin"],
            },
          });

          const tracker = new RepairTracker(
            sandboxConfig.max_repair_attempts ?? DEFAULT_SANDBOX_MAX_REPAIR_ATTEMPTS,
          );
          const maxStepsTotal = modelProvider.maxSteps ?? 16;
          const maxTokensTotal = modelProvider.maxTotalTokens ?? 64_000;
          effectivePatchStatus = "AttemptedUnvalidated";
          let lastFailureWasRedaction = false;

          while (tracker.canAttempt()) {
            const iter = tracker.attemptsUsed;
            const pgRes = await runPatchProposalForRepair({
              addon,
              session,
              mp: modelProvider,
              attemptId,
              cand,
              hypothesisSummary: "Vulnerability reproduced by before.security",
              verifiedCitationIds: cand.target !== null ? [cand.target.opaque_symbol_id] : [],
              repairFeedback: tracker.formatRepairFeedback(),
              remainingSteps: Math.max(0, maxStepsTotal - totalUsedSteps),
              remainingTokens: Math.max(0, maxTokensTotal - totalTokensUsed),
              localOnly,
            });
            totalModelCallsMade += pgRes.attempts_used;
            totalUsedSteps += pgRes.attempts_used;
            totalTokensUsed += pgRes.tokens_used;

            if (!pgRes.ok) {
              if (pgRes.reason.includes("RedactionBlocked")) {
                lastFailureWasRedaction = true;
                sandboxCaveats.push({
                  code: "RedactionBlocked",
                  subject: cand.source_id,
                  detail: "Patch proposal contained secret material and was blocked",
                });
                break;
              }
              tracker.recordFailure(
                null,
                pgRes.code,
                redactCaveatDetail(pgRes.reason, caveatRedactor),
              );
              continue;
            }

            // Fixed-point secret guard BEFORE persisting or applying any PatchDiff!
            const diffRed = caveatRedactor.redactSecrets(pgRes.unified_diff, true);
            const ratRed = caveatRedactor.redactSecrets(pgRes.rationale, false);
            if (
              diffRed.redaction_count > 0 ||
              diffRed.required_evidence_destroyed ||
              diffRed.truncated ||
              ratRed.redaction_count > 0 ||
              ratRed.truncated ||
              batchHasSecret([pgRes.unified_diff], caveatRedactor, true)
            ) {
              lastFailureWasRedaction = true;
              sandboxCaveats.push({
                code: "RedactionBlocked",
                subject: cand.source_id,
                detail: "PatchDiff contained secret material (raw or escaped) and was blocked",
              });
              break;
            }

            const canonicalDiffDigest = sha256Hex(canonicalizeDiffForDedup(pgRes.unified_diff));
            const propCheck = tracker.checkProposal(canonicalDiffDigest);
            if (!propCheck.accepted) {
              continue;
            }

            if (authoritativeAllowedPaths.length === 0) {
              tracker.recordFailure(
                canonicalDiffDigest,
                "PatchRejected",
                "Target file is protected/forbidden for automated patching (M6C-01)",
              );
              continue;
            }

            let preview: {
              readonly valid: boolean;
              readonly diff_digest: string;
              readonly applied_tree_digest: string;
              readonly modified_paths: readonly string[];
            };
            try {
              preview = JSON.parse(
                sandbox.validateAndApplyPatchPreview(
                  JSON.stringify({
                    unified_diff: pgRes.unified_diff,
                    allowed_paths: authoritativeAllowedPaths,
                    forbidden_paths: authoritativeForbiddenPaths,
                  }),
                ),
              ) as typeof preview;
            } catch (err: unknown) {
              const msg = err instanceof Error ? err.message : String(err);
              if (msg.includes("RedactionBlocked")) {
                lastFailureWasRedaction = true;
                sandboxCaveats.push({
                  code: "RedactionBlocked",
                  subject: cand.source_id,
                  detail: "PatchDiff rejected by Rust fixed-point redactor",
                });
                break;
              }
              tracker.recordFailure(
                canonicalDiffDigest,
                "PatchRejected",
                redactCaveatDetail(msg, caveatRedactor),
              );
              continue;
            }

            const patchDiffArtId = `patch-diff-${cand.candidate_id}-a${iter}`;
            linkPreSeal(patchDiffArtId, "PatchDiff", pgRes.unified_diff, pgRes.origins);

            const afterSecLogId = `sandbox-log-asec-${cand.candidate_id}-a${iter}`;
            const afterRegLogId = `sandbox-log-areg-${cand.candidate_id}-a${iter}`;
            const patchDiffArg = {
              unified_diff: pgRes.unified_diff,
              allowed_paths: authoritativeAllowedPaths,
              forbidden_paths: authoritativeForbiddenPaths,
            };

            let afterSecOut: SandboxCheckOutputJson | null = null;
            let afterRegOut: SandboxCheckOutputJson | null = null;
            try {
              afterSecOut = invokeCheck({
                cname: `ly-asec-${attemptId.slice(-8)}-${iter}`,
                specPurpose: "fix_after",
                argv: sandboxConfig.security_command,
                runId: `run-asec-${cand.candidate_id}-a${iter}`,
                subject: "Patched",
                treeDigest: preview.applied_tree_digest,
                patchDigest: preview.diff_digest,
                testDigest: secTestDigest,
                oracle: oracleSecObj,
                observedRef: afterSecLogId,
                patchDiff: patchDiffArg,
              });
              linkPreSeal(
                afterSecLogId,
                "RunRecord",
                formatSandboxLog("after.security", afterSecOut),
                ["UntrustedSandboxOutput"],
              );

              afterRegOut = invokeCheck({
                cname: `ly-areg-${attemptId.slice(-8)}-${iter}`,
                specPurpose: "fix_after",
                argv: sandboxConfig.regression_command,
                runId: `run-areg-${cand.candidate_id}-a${iter}`,
                subject: "Patched",
                treeDigest: preview.applied_tree_digest,
                patchDigest: preview.diff_digest,
                testDigest: regTestDigest,
                oracle: oracleRegObj,
                observedRef: afterRegLogId,
                patchDiff: patchDiffArg,
              });
              linkPreSeal(
                afterRegLogId,
                "RunRecord",
                formatSandboxLog("after.regression", afterRegOut),
                ["UntrustedSandboxOutput"],
              );
            } catch (err: unknown) {
              const msg = err instanceof Error ? err.message : String(err);
              tracker.recordFailure(
                canonicalDiffDigest,
                "SandboxUnavailable",
                redactCaveatDetail(msg, caveatRedactor),
              );
              sandboxIncidents.push("InfraError");
              break;
            }

            if (afterSecOut.test_status === "Pass" && afterRegOut.test_status === "Pass") {
              tracker.recordSuccess(canonicalDiffDigest);
              const appRef = `patch-app-${cand.candidate_id}`;
              const regScopeRef = `reg-scope-${cand.candidate_id}`;
              const appContent = toCanonicalJcsJson({
                applied_tree_digest: preview.applied_tree_digest,
                attempt_index: iter,
                comparison_id: comparisonId,
                diff_digest: preview.diff_digest,
                modified_paths: preview.modified_paths,
                rationale: ratRed.redacted_text,
              });
              const regScopeContent = toCanonicalJcsJson({
                command: sandboxConfig.regression_command,
                comparison_id: comparisonId,
                environment_digest: envDigest,
                test_count: 1,
                test_digest: regTestDigest,
              });
              const asecLogJson = formatSandboxLog("after.security", afterSecOut);
              const aregLogJson = formatSandboxLog("after.regression", afterRegOut);
              linkPreSeal(appRef, "StaticEvidence", appContent, ["UntrustedModel"]);
              linkPreSeal(regScopeRef, "StaticEvidence", regScopeContent, []);

              verified2x2 = {
                comparison_id: comparisonId,
                diff_digest: preview.diff_digest,
                applied_tree_digest: preview.applied_tree_digest,
                patch_ref: patchDiffArtId,
                patch_diff_utf8: pgRes.unified_diff,
                application_ref: appRef,
                regression_scope_ref: regScopeRef,
                before_security: {
                  test_digest: secTestDigest,
                  oracle_digest: String(beforeSecOut.run_record["oracle_digest"] ?? ""),
                  status: "Fail",
                  run_refs: [String(beforeSecOut.run_record["run_id"] ?? "")],
                  test_count: 1,
                  reason: null,
                },
                before_regression: {
                  test_digest: regTestDigest,
                  oracle_digest: String(beforeRegOut.run_record["oracle_digest"] ?? ""),
                  status: "Pass",
                  run_refs: [String(beforeRegOut.run_record["run_id"] ?? "")],
                  test_count: 1,
                  reason: null,
                },
                after_security: {
                  test_digest: secTestDigest,
                  oracle_digest: String(afterSecOut.run_record["oracle_digest"] ?? ""),
                  status: "Pass",
                  run_refs: [String(afterSecOut.run_record["run_id"] ?? "")],
                  test_count: 1,
                  reason: null,
                },
                after_regression: {
                  test_digest: regTestDigest,
                  oracle_digest: String(afterRegOut.run_record["oracle_digest"] ?? ""),
                  status: "Pass",
                  run_refs: [String(afterRegOut.run_record["run_id"] ?? "")],
                  test_count: 1,
                  reason: null,
                },
                runs: [
                  beforeSecOut.run_record,
                  beforeRegOut.run_record,
                  afterSecOut.run_record,
                  afterRegOut.run_record,
                ],
                winner_artifacts: [
                  bsecArt,
                  bregArt,
                  {
                    id: afterSecLogId,
                    kind: "RunRecord",
                    content_utf8: asecLogJson,
                    origins: ["UntrustedSandboxOutput"],
                  },
                  {
                    id: afterRegLogId,
                    kind: "RunRecord",
                    content_utf8: aregLogJson,
                    origins: ["UntrustedSandboxOutput"],
                  },
                  {
                    id: patchDiffArtId,
                    kind: "PatchDiff",
                    content_utf8: pgRes.unified_diff,
                    origins: pgRes.origins,
                  },
                  {
                    id: appRef,
                    kind: "StaticEvidence",
                    content_utf8: appContent,
                    origins: ["UntrustedModel"],
                  },
                  {
                    id: regScopeRef,
                    kind: "StaticEvidence",
                    content_utf8: regScopeContent,
                    origins: [],
                  },
                ],
              };
              effectivePatchStatus = "Validated";
              break;
            }

            const failCode =
              afterSecOut.test_status !== "Pass"
                ? "AfterSecurityFailed"
                : "AfterRegressionFailed";
            const failedOut = afterSecOut.test_status !== "Pass" ? afterSecOut : afterRegOut;
            const feedbackSummary = failedOut.output_truncated
              ? "[sandbox output truncated — omitted for secret safety]"
              : redactCaveatDetail(
                  `${failedOut.redacted_stdout}\n${failedOut.redacted_stderr}`,
                  caveatRedactor,
                ).slice(0, 800);
            tracker.recordFailure(canonicalDiffDigest, failCode, feedbackSummary);
          }

          if (verified2x2 === null && !lastFailureWasRedaction) {
            sandboxCaveats.push({
              code: "PatchValidationFailed",
              subject: cand.source_id,
              detail: redactCaveatDetail(
                `Patch failed 2x2 verification after ${tracker.attemptsUsed} attempt(s)`,
                caveatRedactor,
              ),
            });
          }

          // Close SandboxPending(Fix) -> Deciding.
          ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "FixCheckFinished", {});
        }
      }
    } else {
      // Canary failed -> close SandboxPending(Reachability) -> Deciding immediately.
      ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "ReachabilityCheckFinished", {});
    }
  }

  // Register winning 2x2 artifacts into seal extraArtifacts (already pre-linked above via linkPreSeal).
  if (verified2x2 !== null) {
    for (const wa of verified2x2.winner_artifacts) {
      addExtraArtifact(wa.id, wa.kind, wa.content_utf8, wa.origins);
    }
  }
  const budgetsObj = {
    max_steps: staticOnly ? 0 : dynamicOutcome.budget_stats.max_steps,
    model_tokens_used: staticOnly ? 0 : totalTokensUsed,
    static_only: staticOnly,
    used_steps: staticOnly ? 0 : totalUsedSteps,
  };
  linkPreSeal(budgetsRef, "StaticEvidence", toCanonicalJcsJson(budgetsObj), []);

  const baseCaveatEntries: DynamicCaveatEntry[] = [
    ...item.extra_caveats.map((c) => ({
      code: c.code,
      subject: redactCaveatDetail(c.subject, caveatRedactor),
      detail: redactCaveatDetail(c.detail, caveatRedactor),
    })),
    ...dynamicOutcome.extra_caveats.map((c) => ({
      code: c.code,
      subject: redactCaveatDetail(c.subject, caveatRedactor),
      detail: redactCaveatDetail(c.detail, caveatRedactor),
    })),
    ...sandboxCaveats.map((c) => ({
      code: c.code,
      subject: redactCaveatDetail(c.subject, caveatRedactor),
      detail: redactCaveatDetail(c.detail, caveatRedactor),
    })),
  ];
  const initialCaveatsPayload: Array<{ code: string; subject: string; evidence_id: string; detail: string }> = [];
  if (baseCaveatEntries.length > 0) {
    const caveatArtId = `caveat-ev-${cand.candidate_id}`;
    addExtraArtifact(caveatArtId, "StaticEvidence", toCanonicalJcsJson(baseCaveatEntries), ["UntrustedIntel"]);
    for (const c of baseCaveatEntries) {
      initialCaveatsPayload.push({
        code: c.code,
        subject: c.subject,
        evidence_id: caveatArtId,
        detail: c.detail,
      });
    }
  }

  const incidents = [...new Set([...mcpIncidents, ...dynamicOutcome.extra_incidents, ...sandboxIncidents])].sort();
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

  const mitigationInput =
    dynamicOutcome.grounded_mitigation_symbol_id !== null
      ? {
          status: "Incomplete",
          invoked_and_anchored: true,
          validated_path_count: 0,
          dominance_ref: null,
          all_paths_ref: null,
          control_run_ref: null,
        }
      : null;

  // 6. Run real ledger/CAS-verified `core-policy::PureDecisionEngine` via `core-napi` (§8.1–§8.2).
  const activeFixComparison =
    verified2x2 !== null
      ? {
          comparison_id: verified2x2.comparison_id,
          diff_digest: verified2x2.diff_digest,
          applied_tree_digest: verified2x2.applied_tree_digest,
          before_security: verified2x2.before_security,
          before_regression: verified2x2.before_regression,
          after_security: verified2x2.after_security,
          after_regression: verified2x2.after_regression,
        }
      : null;
  const baseTier2Remediation: readonly Record<string, unknown>[] =
    verified2x2 !== null
      ? [
          {
            tier: 2,
            patch_ref: verified2x2.patch_ref,
            diff_digest: verified2x2.diff_digest,
          },
        ]
      : [];
  const makeDecisionInput = (
    curRemediation: readonly Record<string, unknown>[],
    curCaveats: readonly { code: string; subject: string; evidence_id: string; detail: string }[],
  ): string =>
    JSON.stringify({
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
      mitigation: mitigationInput,
      frozen_base_assessment: null,
      patch_status: effectivePatchStatus,
      fix_comparison: activeFixComparison,
      ...(verified2x2 !== null ? { runs: verified2x2.runs } : {}),
      remediation: curRemediation,
      caveats: curCaveats,
      uncertainty_reasons: [],
    });

  let decision = JSON.parse(
    policy.evaluateDecision(
      makeDecisionInput(baseTier2Remediation, initialCaveatsPayload),
      ledgerPath,
      casRoot,
    ),
  ) as DecisionOutputJson;

  // 6b. Construct signed Tier 1 & opt-in Tier 3 remediation[] for non-Dismissed* advisories (D8, W-C).
  //     Tier 2 (`Tier2VerifiedPatch`) is NEVER emitted in static-only mode (bound to M6C `ValidatedFix`).
  const isDismissed =
    decision.verdict === "DismissedUnreachable" || decision.verdict === "DismissedMitigated";
  if (!isDismissed && item.advisory !== undefined) {
    const adv = item.advisory;
    let tier1Entry: Record<string, unknown> | null = null;
    let tier1InvalidReason: string | null = null;

    for (const aff of adv.affected_entries) {
      if (aff.package_name === null || aff.fixed_versions.length === 0) continue;
      // M6A-07: require an explicit non-empty ecosystem match; never wildcard across ecosystems.
      const eco = (aff.ecosystem ?? "").trim();
      if (eco === "") continue;
      const normName = normalizePkgForLookup(eco, aff.package_name);
      const matchingPins = resolvedDeps.filter(
        (d) =>
          d.ecosystem.toLowerCase() === eco.toLowerCase() &&
          normalizePkgForLookup(d.ecosystem, d.name) === normName,
      );
      // P2-09b: select the minimal valid fixed_version strictly greater than installed.
      let bestMatch: { readonly pin: ResolvedDepEntry; readonly fixedVersion: string } | null = null;
      for (const candidateFixedVer of aff.fixed_versions) {
        if (!isStrictTier1Package(normName) || !isStrictTier1Version(candidateFixedVer, eco)) {
          tier1InvalidReason = "Advisory package or fixed version failed strict SemVer/PEP 440 grammar (W-C)";
          continue;
        }
        if (matchingPins.length === 0) {
          if (tier1InvalidReason === null) {
            tier1InvalidReason = "Affected package has no exact pinned version in lockfile";
          }
          continue;
        }
        // M6A-06 / P2-04: inspect all matching pins using ecosystem-aware BigInt comparison.
        for (const pin of matchingPins) {
          if (!isStrictTier1Version(pin.version, eco)) {
            tier1InvalidReason = "Installed lockfile version failed strict SemVer/PEP 440 grammar (W-C)";
            continue;
          }
          const cmp = comparePackageVersions(pin.version, candidateFixedVer, eco);
          if (cmp === null) {
            tier1InvalidReason = "Unable to compare installed and fixed versions strictly (W-C)";
            continue;
          }
          if (cmp >= 0) continue;
          if (bestMatch === null) {
            bestMatch = { pin, fixedVersion: candidateFixedVer };
            continue;
          }
          const fixCmp = comparePackageVersions(candidateFixedVer, bestMatch.fixedVersion, eco);
          if (fixCmp !== null && fixCmp < 0) {
            bestMatch = { pin, fixedVersion: candidateFixedVer };
          } else if (fixCmp === 0 && pin.direct && !bestMatch.pin.direct) {
            bestMatch = { pin, fixedVersion: candidateFixedVer };
          } else if (fixCmp === 0 && pin.direct === bestMatch.pin.direct) {
            const pinCmp = comparePackageVersions(pin.version, bestMatch.pin.version, eco);
            if (pinCmp !== null && pinCmp < 0) {
              bestMatch = { pin, fixedVersion: candidateFixedVer };
            }
          }
        }
      }
      if (bestMatch !== null) {
        tier1Entry = {
          tier: 1,
          package: normName,
          installed: bestMatch.pin.version,
          fixed_range: `>=${bestMatch.fixedVersion}`,
          fixed_version: bestMatch.fixedVersion,
          direct: bestMatch.pin.direct,
        };
        break;
      }
    }

    const candidateRemediation: Record<string, unknown>[] = [];
    const tier1CaveatEntries: DynamicCaveatEntry[] = [];
    if (tier1Entry !== null) {
      candidateRemediation.push(tier1Entry);
    } else if (tier1InvalidReason !== null) {
      tier1CaveatEntries.push({
        code: "Tier1ValidationFailed",
        subject: cand.source_id,
        detail: tier1InvalidReason,
      });
    }

    // Opt-in Tier 3 only when no higher-tier remediation applies AND trust-policy permits it.
    if (candidateRemediation.length === 0 && allowTier3Guidance) {
      const guidanceRef = `guidance-${cand.candidate_id}`;
      const rawGuidanceText =
        adv.summary !== null && adv.summary.length > 0
          ? adv.summary
          : `Review advisory ${adv.advisory_id} manually; no validated upgrade version available.`;
      const redactedGuidance = JSON.parse(policy.redactSecrets(rawGuidanceText, false)) as {
        redacted_text: string;
      };
      const sanitizedGuidance = JSON.parse(
        policy.sanitizeMarkdownOutput(
          redactedGuidance.redacted_text,
          [...config.approved_markdown_hosts],
          2048,
        ),
      ) as { text: string };
      addExtraArtifact(
        guidanceRef,
        "RemediationGuidance",
        toCanonicalJcsJson({
          advisory_id: adv.advisory_id,
          guidance: sanitizedGuidance.text,
          label: "Non vérifié, revue requise",
          review_required: true,
          unverified: true,
        }),
        ["UntrustedIntel"],
      );
      candidateRemediation.push({
        tier: 3,
        guidance_ref: guidanceRef,
      });
    }

    const buildTier1CaveatsPayload = (
      extraEntries: readonly DynamicCaveatEntry[],
    ): Array<{ code: string; subject: string; evidence_id: string; detail: string }> => {
      if (extraEntries.length === 0) return [...initialCaveatsPayload];
      const caveatTier1Id = `caveat-tier1-${cand.candidate_id}`;
      addExtraArtifact(caveatTier1Id, "StaticEvidence", toCanonicalJcsJson(extraEntries), ["UntrustedIntel"]);
      return [
        ...initialCaveatsPayload,
        ...extraEntries.map((c) => ({
          code: c.code,
          subject: c.subject,
          evidence_id: caveatTier1Id,
          detail: c.detail,
        })),
      ];
    };

    if (candidateRemediation.length > 0) {
      const rebuiltCaveats = buildTier1CaveatsPayload(tier1CaveatEntries);
      try {
        decision = JSON.parse(
          policy.evaluateDecision(
            makeDecisionInput(candidateRemediation, rebuiltCaveats),
            ledgerPath,
            casRoot,
          ),
        ) as DecisionOutputJson;
      } catch {
        // Fail closed: drop Tier 1 on Rust validation rejection and record caveat (W-C).
        const withoutTier1 = candidateRemediation.filter((r) => r["tier"] !== 1);
        const failEntries: DynamicCaveatEntry[] = candidateRemediation.some((r) => r["tier"] === 1)
          ? [
              ...tier1CaveatEntries,
              {
                code: "Tier1ValidationFailed",
                subject: cand.source_id,
                detail: "Rust policy engine rejected Tier 1 upgrade fields (W-C)",
              },
            ]
          : tier1CaveatEntries;
        decision = JSON.parse(
          policy.evaluateDecision(
            makeDecisionInput(withoutTier1, buildTier1CaveatsPayload(failEntries)),
            ledgerPath,
            casRoot,
          ),
        ) as DecisionOutputJson;
      }
    } else if (tier1CaveatEntries.length > 0) {
      decision = JSON.parse(
        policy.evaluateDecision(
          makeDecisionInput([], buildTier1CaveatsPayload(tier1CaveatEntries)),
          ledgerPath,
          casRoot,
        ),
      ) as DecisionOutputJson;
    }
  }

  // M6C Soundness Guarantee: NEVER emit ValidatedFix or Tier2VerifiedPatch unless full 2x2 proof passed!
  if (
    verified2x2 === null &&
    (decision.verdict === "ValidatedFix" ||
      decision.remediation.some((r) => r["tier"] === 2))
  ) {
    throw new Error(
      "M6C SoundnessViolation: ValidatedFix and Tier2VerifiedPatch are strictly forbidden without full verified 2x2 sandbox comparison",
    );
  }

  // 7. Deciding -> Sealing (freezing seq & prefix boundary per §10.3).
  ctx = submitFsm(policy, ledgerPath, attemptId, ctx.seq, ctx.state, "DecideNext", {
    fix_check_eligible: false,
  });
  const frozenSeq = ctx.frozen_seq ?? ctx.seq;

  const transitionsRef = `transitions-${cand.candidate_id}`;
  const notRunReason = staticOnly
    ? "static-only"
    : sandboxAttempted
      ? "sandbox-incomplete"
      : "no-sandbox";

  const emptyTestSlot = {
    test_digest: null,
    oracle_digest: null,
    status: "NotRun",
    run_refs: [],
    test_count: 0,
    reason: notRunReason,
  };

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
    isolation_profile: sandboxAttempted ? "docker-hardened" : "core-napi",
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
    mitigation_symbol_id: dynamicOutcome.grounded_mitigation_symbol_id,
    mitigation: {
      status: decision.mitigation_status,
      invoked_and_anchored: dynamicOutcome.grounded_mitigation_symbol_id !== null,
      validated_path_count: 0,
      dominance_ref: null,
      all_paths_ref: null,
      control_run_ref: null,
    },
    patch: {
      status: decision.patch_status,
      diff_digest: verified2x2?.diff_digest ?? null,
      applied_tree_digest: verified2x2?.applied_tree_digest ?? null,
      application_ref: verified2x2?.application_ref ?? null,
    },
    remediation: decision.remediation,
    comparison_id: verified2x2?.comparison_id ?? null,
    regression_scope_ref: verified2x2?.regression_scope_ref ?? null,
    before: {
      security: verified2x2?.before_security ?? emptyTestSlot,
      regression: verified2x2?.before_regression ?? emptyTestSlot,
    },
    after: {
      security: verified2x2?.after_security ?? emptyTestSlot,
      regression: verified2x2?.after_regression ?? emptyTestSlot,
    },
    runs: verified2x2?.runs ?? [],
    incidents,
    obligations,
    budgets_ref: budgetsRef,
    routing_ref: routingRef,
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
    trust_policy_json: trustPolicyRawJson,
    allow_unverified_guidance_tier3: allowTier3Guidance,
    bundle: bundleDraft,
    coverage_report: covEval.coverage_report,
    budgets: budgetsObj,
    routing: dynamicOutcome.routing_record,
    static_certificate: staticCertJson,
    extra_artifacts: extraArtifacts,
  };

  try {
    policy.sealAndPublish(JSON.stringify(sealReq));
  } catch (err: unknown) {
    const rawErrReason = err instanceof Error ? err.message : String(err);
    const safeErrReason = redactCaveatDetail(rawErrReason, caveatRedactor);
    let stateObj = JSON.parse(policy.loadAttemptState(ledgerPath, attemptId)) as { state: string };
    // M6B-P2-08: Ensure pre-publish sealAndPublish rejections never strand an attempt in Sealing.
    if (stateObj.state === "Sealing") {
      try {
        policy.blockPublication(ledgerPath, attemptId, safeErrReason.slice(0, 256));
        stateObj = JSON.parse(policy.loadAttemptState(ledgerPath, attemptId)) as { state: string };
      } catch {
        // Best-effort transition; still never emit a verdict.
      }
    }
    const techStatus = stateObj.state === "Aborted" ? "Aborted" : "PublicationBlocked";
    return {
      model_calls_made: totalModelCallsMade,
      docker_calls_made: dockerCallsMade,
      result: {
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
        error_reason: safeErrReason,
      },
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
      model_calls_made: totalModelCallsMade,
      docker_calls_made: dockerCallsMade,
      result: {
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
      },
    };
  }

  const bundleDir =
    outDir !== undefined
      ? exportVerifiedBundleDirectory(casRoot, outDir, attemptId, loaded.manifest_json, loaded.seal_json)
      : null;

  // M6B-P2-02: Return redacted/sealed manifest caveats rather than pre-seal decision.caveats.
  const sealedCaveats = parseSealedManifestCaveats(
    loaded.manifest_json,
    trustPolicy.max_manifest_bytes,
    decision.caveats,
  );

  return {
    model_calls_made: totalModelCallsMade,
    docker_calls_made: dockerCallsMade,
    result: {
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
      caveats: sealedCaveats,
      uncertainty_reasons: decision.uncertainty_reasons,
      remediation: decision.remediation,
      bundle_digest: loaded.bundle_digest,
      bundle_dir: bundleDir,
      ...(item.summary_text !== undefined ? { summary_text: item.summary_text } : {}),
    },
  };
  } catch (err: unknown) {
    try {
      const rawReason = err instanceof Error ? err.message : String(err);
      const safeReason = redactCaveatDetail(rawReason, caveatRedactor);
      policy.abortAttempt(ledgerPath, attemptId, safeReason.slice(0, 256));
    } catch {
      // Best-effort abort: never mask the original error or mutate terminal states.
    }
    throw err;
  }
}

export async function runVerifyOrScanAiPipeline(
  command: "verify" | "scan-ai",
  opts: PipelineVerifyOptions,
): Promise<PipelineReport> {
  // A-20: Fail upfront when --format sarif is requested without --sarif.
  if (opts.format === "sarif" && (command !== "verify" || opts.sarifPath === undefined)) {
    throw new Error("--format sarif requires --sarif <file> (refusing to write JSON into report.sarif)");
  }

  const addon = loadCoreNapiAddon(opts.nativeAddonPath);
  const { config, trustPolicy, trustPolicyPath, ledgerPath, casRoot, snapshotRoot } =
    loadOperatorConfig(opts.configDir);

  // Enforce --local-only BEFORE opening any repo session, issuing any Rust auth nonce, or opening any socket.
  if (!opts.staticOnly && opts.localOnly) {
    if (opts.modelProvider !== undefined) {
      for (const dest of opts.modelProvider.destinations.values()) {
        const check = validateStrictHttpAuthority(dest.endpoint_url);
        if (!check.ok || !check.isLoopback || !dest.is_local_loopback) {
          throw new LocalOnlyViolationError(
            `remote model endpoint '${dest.endpoint_url}' blocked by --local-only`,
          );
        }
      }
    } else if (config.models !== undefined) {
      assertModelsAllowedUnderLocalOnly(config.models);
    }
  }

  let activeModelProvider: PipelineModelProviderConfig | null = null;
  if (!opts.staticOnly) {
    if (opts.modelProvider !== undefined) {
      activeModelProvider = opts.modelProvider;
    } else if (config.models !== undefined) {
      const resolved = resolveModelsConfigToProvider(config.models, {
        localOnly: opts.localOnly,
      });
      activeModelProvider = {
        destinations: resolved.destinations,
        routing: resolved.routing,
        patchGeneratorConfigured: resolved.patchGeneratorConfigured,
        maxSteps: resolved.maxSteps,
        maxTotalTokens: resolved.maxTotalTokens,
        timeoutMs: resolved.timeoutMs,
        maxResponseBytes: resolved.maxResponseBytes,
      };
    }
  }
  const trustPolicyFileRes = readRegularFileNoFollow(
    trustPolicyPath,
    MAX_TRUST_POLICY_BYTES,
    "trust-policy.json",
  );
  if (!trustPolicyFileRes.ok) {
    throw new Error(trustPolicyFileRes.error);
  }
  const trustPolicyDupCheck = parseJsonRejectDuplicates(
    trustPolicyFileRes.text,
    MAX_TRUST_POLICY_BYTES,
  );
  if (!trustPolicyDupCheck.ok) {
    throw new Error(`Invalid trust-policy.json: ${trustPolicyDupCheck.error}`);
  }
  const trustPolicyRawJson = trustPolicyFileRes.text;

  // Enforce explicit Tier 3 opt-in and trust-policy authorization upfront (D8).
  const allowTier3Guidance =
    opts.allowTier3Guidance === true || config.policy.allow_unverified_guidance_tier3 === true;
  if (allowTier3Guidance) {
    const matchedPolicy = trustPolicy.trusted_policies.find(
      (p) => p.version === config.policy.version && p.digest === config.policy.digest,
    );
    if (matchedPolicy === undefined || !matchedPolicy.allow_unverified_guidance_tier3) {
      throw new Error(
        "Tier 3 unverified guidance requested (--allow-tier3-guidance) but not authorized by trust-policy.json",
      );
    }
  }

  const policy = new addon.PolicyEngineBridge();
  const summariesDigest = opts.summariesDigestHex ?? policy.builtinSummariesDigest();
  fs.mkdirSync(snapshotRoot, { recursive: true });

  // A-12: Wire startup recovery (resumed attempts) and orphan container reconciliation (when sandbox enabled).
  if (opts.resumeAttemptId !== undefined) {
    policy.recoverAttempt(
      JSON.stringify({
        ledger_path: ledgerPath,
        cas_root: casRoot,
        trust_policy: trustPolicy,
        expected_attempt_id: opts.resumeAttemptId,
        interrupt_event_id: `ev-resume-${randomUUID().slice(0, 8)}`,
        interrupt_payload_digest: sha256Hex(`resume:${opts.resumeAttemptId}`),
      }),
    );
  }
  const activeSandboxConfig: SandboxConfig | null =
    !opts.staticOnly && opts.sandboxEnabled !== false && config.sandbox?.enabled === true
      ? config.sandbox
      : null;
  if (opts.sandboxEnabled === true || activeSandboxConfig !== null) {
    const sandbox = new addon.SandboxBridge(3, 5000);
    try {
      sandbox.reconcileAbandonedContainers(
        ledgerPath,
        Date.now(),
        activeSandboxConfig?.docker_socket ?? null,
      );
    } catch {
      // Fail closed later during per-candidate isolation canary without host fallback.
      if (opts.sandboxEnabled === true && activeSandboxConfig === null) {
        throw new Error("Sandbox reconciliation failed while sandboxEnabled was explicitly true");
      }
    }
  }

  const session = addon.RepoSessionBridge.openTrustedRepo(opts.repoPath, opts.rev, snapshotRoot);
  try {
    const indexRes = JSON.parse(
      session.indexAndAnalyze(config.state_dir, summariesDigest),
    ) as { index_digest: string };
    const indexDigest = indexRes.index_digest;
    const resolvedDeps = loadResolvedDepsFromInventory(session.getIndexInventory());
    const workItems: CandidateWorkItem[] = [];
    const mcpPinChecks: Record<string, unknown>[] = [];
    const mcpIncidents: string[] = [];
    let sourceSarif: NormalizedSarifDocument | null = null;
    let modelCallsMade = 0;
    let dockerCallsMade = 0;

    const allowedFixOrigins = new Set<string>(opts.allowedFixOrigins ?? []);
    const buildIntakeHttp = (origins?: ReadonlySet<string>) =>
      createAuthorizedIntakeHttpPort({
        policy,
        ...(origins !== undefined ? { allowedOrigins: origins } : {}),
        ...(opts.intakeFetchImpl !== undefined ? { fetchImpl: opts.intakeFetchImpl } : {}),
        ...(opts.intakeEnv !== undefined ? { env: opts.intakeEnv } : {}),
      });

    const ingestAdvisoryAndResolve = async (adv: NormalizedAdvisoryInput): Promise<void> => {
      let fixDiffPayload: Record<string, unknown> | null = null;
      let remoteFixRefAllowed = false;
      const extraCaveats: Array<{
        code: string;
        subject: string;
        evidence_id: string;
        detail: string;
      }> = [];

      if (adv.fix_commit_url !== null && adv.remote_fix_ref_required) {
        const outcome = await fetchAuthorizedFixCommit({
          url: adv.fix_commit_url,
          commitSha: adv.fix_commit_sha,
          localOnly: opts.localOnly,
          allowedOrigins: allowedFixOrigins,
          httpPort: buildIntakeHttp(allowedFixOrigins),
          sessionId: session.sessionId,
          nonce: `fix-${randomUUID()}`,
          expiresAtMs: Date.now() + 30_000,
          maxBytes: MAX_ADVISORY_FETCH_BYTES,
        });
        remoteFixRefAllowed = outcome.remote_fix_ref_allowed;
        if (outcome.status === "fetched") {
          const parsedDiff = parseJsonRejectDuplicates(outcome.content, MAX_ADVISORY_FETCH_BYTES);
          if (parsedDiff.ok) {
            const diffValid = FixDiffJsonSchema.safeParse(parsedDiff.value);
            if (diffValid.success) {
              fixDiffPayload = {
                logical_path: diffValid.data.logical_path,
                before_source: diffValid.data.before_source,
                after_source: diffValid.data.after_source,
                ...(diffValid.data.expected_version !== undefined
                  ? { expected_version: diffValid.data.expected_version }
                  : {}),
              };
            } else {
              extraCaveats.push({
                code: "FixDiffUnparseable",
                subject: adv.advisory_id,
                evidence_id: "fix-diff",
                detail: "Fetched fix commit payload did not match structured FixDiffInput schema",
              });
            }
          } else {
            extraCaveats.push({
              code: "FixDiffUnparseable",
              subject: adv.advisory_id,
              evidence_id: "fix-diff",
              detail: "Fetched fix commit payload was not strict JSON FixDiffInput",
            });
          }
        } else {
          extraCaveats.push({
            code: "RemoteFixRefBlocked",
            subject: adv.advisory_id,
            evidence_id: "fix-ref",
            detail: outcome.reason,
          });
        }
      }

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
            fix_diff: fixDiffPayload,
            remote_fix_ref_required: adv.remote_fix_ref_required,
            remote_fix_ref_allowed: remoteFixRefAllowed,
          }),
        ),
      ) as ResolvedCandidateJson[];
      for (const candidate of resolved) {
        workItems.push({
          candidate,
          source_record_digest: adv.source_record_digest,
          advisory: adv,
          extra_caveats: extraCaveats,
        });
      }
    };

    if (command === "verify") {
      if (opts.sarifPath !== undefined) {
        // A-20: Normalize against realpath(repoPath) and resolved repoPath so macOS /var -> /private/var and symlinks align.
        const realRepoBase = fs.realpathSync(opts.repoPath);
        const resolvedRepoBase = path.resolve(opts.repoPath);
        const basePrefix =
          realRepoBase === resolvedRepoBase ? realRepoBase : [realRepoBase, resolvedRepoBase];
        const sarifRes = loadSarifFile(opts.sarifPath, { basePrefix });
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
              summary_text: finding.message_text,
              extra_caveats: [],
            });
          }
        }
      } else if (opts.advisoryFile !== undefined && opts.source !== undefined) {
        const advRes = loadLocalAdvisoryFile(opts.advisoryFile, opts.source);
        if (!advRes.ok) {
          throw new Error(`Advisory import failed: ${advRes.error}`);
        }
        await ingestAdvisoryAndResolve(advRes.advisory);
      } else if (opts.advisoryId !== undefined && opts.source !== undefined) {
        const baseUrl = opts.advisoryBaseUrl ?? defaultAdvisoryBaseUrl(opts.source);
        const targetUrl = buildAdvisoryFetchUrl(baseUrl, opts.advisoryId);
        const originCheck = validateIntakeDestinationUrl(targetUrl);
        if (!originCheck.ok) {
          throw new Error(`Invalid advisory URL: ${originCheck.reason}`);
        }
        const httpPort = buildIntakeHttp(new Set([originCheck.url.origin]));
        const fetched = await httpPort.fetchText({
          url: targetUrl,
          method: "GET",
          localOnly: opts.localOnly,
          maxBytes: MAX_ADVISORY_FETCH_BYTES,
          payloadDigestHex: createHash("sha256").update("").digest("hex"),
          sessionId: session.sessionId,
          nonce: `adv-${randomUUID()}`,
          expiresAtMs: Date.now() + 30_000,
        });
        if (!fetched.ok) {
          throw new Error(`Advisory HTTP fetch failed: ${fetched.reason}`);
        }
        const parsed =
          opts.source === "osv"
            ? parseOsvAdvisory(fetched.body)
            : parseGhsaAdvisory(fetched.body);
        if (!parsed.ok) {
          throw new Error(`Advisory parse failed: ${parsed.error}`);
        }
        await ingestAdvisoryAndResolve(parsed.advisory);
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
        // A-11: O_NOFOLLOW bounded read + strict duplicate-key rejection + raw slice forwarding.
        const declLoaded = readRegularFileNoFollow(
          opts.mcpDeclarationsPath,
          MAX_MCP_DECLARATIONS_BYTES,
          "MCP declarations",
        );
        if (!declLoaded.ok) {
          throw new Error(declLoaded.error);
        }
        const declParsed = parseJsonRejectDuplicates(declLoaded.text, MAX_MCP_DECLARATIONS_BYTES);
        if (!declParsed.ok) {
          throw new Error(`Invalid MCP declarations JSON: ${declParsed.error}`);
        }
        const rawSlices = extractTopLevelRawJsonElements(declLoaded.text);
        for (const rawDecl of rawSlices) {
          const check = JSON.parse(
            session.pinMcpTool(opts.mcpPinsPath, rawDecl),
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
    for (let idx = 0; idx < workItems.length; idx += 1) {
      const item = workItems[idx];
      if (item === undefined) continue;
      const out = await executeCandidatePipeline({
        addon,
        policy,
        session,
        item,
        config,
        trustPolicy,
        trustPolicyRawJson,
        resolvedDeps,
        allowTier3Guidance,
        ledgerPath,
        casRoot,
        outDir: opts.outDir,
        staticOnly: opts.staticOnly,
        localOnly: opts.localOnly,
        summariesDigest,
        indexDigest,
        mcpIncidents,
        modelProvider: activeModelProvider,
        sandboxConfig: activeSandboxConfig,
      });
      modelCallsMade += out.model_calls_made;
      dockerCallsMade += out.docker_calls_made;
      results.push(out.result);
      if (item.sarif_key !== undefined) {
        resultsBySarifKey.set(item.sarif_key, out.result);
      }
    }

    let rendered: string;
    if (opts.format === "markdown") {
      rendered = renderSanitizedMarkdown(policy, results, config.approved_markdown_hosts);
    } else if (opts.format === "sarif") {
      if (sourceSarif === null) {
        throw new Error("--format sarif requires --sarif <file>");
      }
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
          model_calls_made: modelCallsMade,
          docker_calls_made: dockerCallsMade,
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
      model_calls_made: modelCallsMade,
      docker_calls_made: dockerCallsMade,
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

  // A-19: Strict O_NOFOLLOW + duplicate-key-rejecting trust-policy.json read.
  const trustLoaded = readRegularFileNoFollow(
    opts.trustPolicyPath,
    MAX_TRUST_POLICY_BYTES,
    "trust-policy.json",
  );
  if (!trustLoaded.ok) {
    return { valid: false, status: "InvalidEvidence", reason: trustLoaded.error };
  }
  const trustJson = parseJsonRejectDuplicates(trustLoaded.text, MAX_TRUST_POLICY_BYTES);
  if (!trustJson.ok) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: `SchemaInvalid(trust-policy.json: ${trustJson.error})`,
    };
  }
  const trustParsed = TrustPolicyFileSchema.safeParse(trustJson.value);
  if (!trustParsed.success) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: `SchemaInvalid(trust-policy.json: ${trustParsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")})`,
    };
  }
  const trustPolicy = trustParsed.data;

  const manifestPath = path.join(opts.bundleDir, "manifest.json");
  const sealPath = path.join(opts.bundleDir, "seal.json");
  const artifactsRoot = path.join(opts.bundleDir, "objects", "sha256");

  // A-19: Catch ENOENT/ELOOP cleanly and return structured InvalidEvidence (exit code 2).
  const manifestLoaded = readRegularFileNoFollow(
    manifestPath,
    trustPolicy.max_manifest_bytes,
    "manifest.json",
  );
  if (!manifestLoaded.ok) {
    return { valid: false, status: "InvalidEvidence", reason: manifestLoaded.error };
  }
  const sealLoaded = readRegularFileNoFollow(
    sealPath,
    trustPolicy.max_seal_bytes,
    "seal.json",
  );
  if (!sealLoaded.ok) {
    return { valid: false, status: "InvalidEvidence", reason: sealLoaded.error };
  }
  const manifestJson = manifestLoaded.text;
  const sealJson = sealLoaded.text;

  let expectedAttempt = opts.expectedAttemptId;
  if (expectedAttempt === undefined) {
    const parsedManifest = parseJsonRejectDuplicates(manifestJson, trustPolicy.max_manifest_bytes);
    if (!parsedManifest.ok) {
      return {
        valid: false,
        status: "InvalidEvidence",
        reason: `SchemaInvalid(manifest.json: ${parsedManifest.error})`,
      };
    }
    const pm = parsedManifest.value as Record<string, unknown>;
    if (pm === null || typeof pm !== "object" || typeof pm["attempt_id"] !== "string" || pm["attempt_id"].length === 0) {
      return { valid: false, status: "InvalidEvidence", reason: "SchemaInvalid(missing attempt_id)" };
    }
    expectedAttempt = pm["attempt_id"];
  }

  if (opts.expectedAttemptId !== undefined && opts.expectedAttemptId.trim().length === 0) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: "IdentityMismatch(malformed --expected-attempt)",
    };
  }
  if (opts.expectedCandidateId !== undefined && opts.expectedCandidateId.trim().length === 0) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: "IdentityMismatch(malformed --expected-candidate)",
    };
  }
  if (
    opts.expectedRev !== undefined &&
    !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(opts.expectedRev)
  ) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: "IdentityMismatch(malformed --expected-rev; expected 40 or 64 lowercase hex)",
    };
  }
  if (
    opts.expectedBundleDigest !== undefined &&
    !/^[0-9a-f]{64}$/.test(opts.expectedBundleDigest)
  ) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: "IdentityMismatch(malformed --expected-bundle-digest; expected 64 lowercase hex)",
    };
  }

  let rawResult: string;
  try {
    rawResult = policy.verifyBundleOffline(
      manifestJson,
      sealJson,
      JSON.stringify(trustPolicy),
      artifactsRoot,
      expectedAttempt,
      opts.expectedCandidateId ?? null,
      opts.expectedRev ?? null,
      opts.expectedBundleDigest ?? null,
    );
  } catch (err: unknown) {
    return {
      valid: false,
      status: "InvalidEvidence",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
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

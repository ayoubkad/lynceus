// OSV / GHSA advisory ingestion and allowlisted Tier 2 fix-commit diff fetching
// (docs/Architecture.md v3.1 §3.3, §4.2, A2, W-E).
//
// Remote fetches strictly require Rust single-use network authorization, `--local-only`
// compliance, operator origin allowlist, and an immutable commit SHA (40/64 hex).
// When unavailable or forbidden, surfaces explicit unavailability so Rust Tier 3 emits
// `TargetResolution::Ambiguous` (W-E).

import { createHash } from "node:crypto";
import fs from "node:fs";
import { z } from "zod";
import { parseStrictIntakeJson } from "./sarif.js";

const DEFAULT_MAX_ADVISORY_BYTES = 4 * 1024 * 1024;
const IMMUTABLE_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

const OsvAdvisorySchema = z.strictObject({
  schema_version: z.string().optional(),
  id: z.string().min(1),
  summary: z.string().optional(),
  details: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  affected: z
    .array(
      z.strictObject({
        package: z
          .strictObject({
            name: z.string().min(1),
            ecosystem: z.string().min(1),
          })
          .optional(),
        versions: z.array(z.string()).optional(),
        ranges: z
          .array(
            z.strictObject({
              type: z.string(),
              repo: z.string().optional(),
              events: z.array(z.record(z.string(), z.string())),
            }),
          )
          .optional(),
        ecosystem_specific: z
          .strictObject({
            imports: z
              .array(
                z.strictObject({
                  path: z.string(),
                  symbols: z.array(z.string()).optional(),
                }),
              )
              .optional(),
            affected_functions: z.array(z.string()).optional(),
          })
          .optional(),
      }),
    )
    .optional(),
  references: z
    .array(
      z.strictObject({
        type: z.string(),
        url: z.string().url(),
      }),
    )
    .optional(),
});

const GhsaAdvisorySchema = z.strictObject({
  ghsa_id: z.string().min(1),
  cve_id: z.string().nullable().optional(),
  summary: z.string().optional(),
  package_name: z.string().optional(),
  vulnerable_version_range: z.string().optional(),
  first_patched_version: z.string().nullable().optional(),
  affected_functions: z.array(z.string()).optional(),
  affected_imports: z.array(z.string()).optional(),
  fix_commit_url: z.string().url().optional(),
  fix_commit_sha: z.string().optional(),
});

export interface NormalizedAdvisoryInput {
  readonly trust_level: "UntrustedIntel";
  readonly source_record_digest: string;
  readonly advisory_id: string;
  readonly source_type: "osv" | "ghsa";
  readonly package_name: string | null;
  readonly installed_version: string | null;
  readonly affected_version: string | null;
  readonly fixed_version: string | null;
  readonly affected_functions: readonly string[];
  readonly affected_imports: readonly string[];
  readonly fix_commit_url: string | null;
  readonly fix_commit_sha: string | null;
  readonly remote_fix_ref_required: boolean;
  readonly remote_fix_ref_allowed: boolean;
}

export interface AuthorizedIntakeHttpPort {
  fetchText(params: {
    readonly url: string;
    readonly method: "GET";
    readonly localOnly: boolean;
    readonly maxBytes: number;
    readonly payloadDigestHex: string;
    readonly sessionId: string;
    readonly nonce: string;
    readonly expiresAtMs: number;
  }): Promise<{ readonly ok: true; readonly body: string } | { readonly ok: false; readonly reason: string }>;
}

export function parseOsvAdvisory(
  rawText: string,
  options?: { readonly installedVersion?: string; readonly maxBytes?: number },
):
  | { readonly ok: true; readonly advisory: NormalizedAdvisoryInput }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_ADVISORY_BYTES;
  const parsed = parseStrictIntakeJson(rawText, maxBytes);
  if (!parsed.ok) return parsed;
  const valid = OsvAdvisorySchema.safeParse(parsed.value);
  if (!valid.success) {
    return {
      ok: false,
      error: `Invalid OSV advisory: ${valid.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    };
  }
  const adv = valid.data;
  const firstAff = adv.affected?.[0];
  const affectedFunctions = new Set<string>(firstAff?.ecosystem_specific?.affected_functions ?? []);
  const affectedImports = new Set<string>();
  for (const imp of firstAff?.ecosystem_specific?.imports ?? []) {
    affectedImports.add(imp.path);
    for (const sym of imp.symbols ?? []) affectedFunctions.add(sym);
  }
  let fixedVersion: string | null = null;
  let fixCommitSha: string | null = null;
  for (const range of firstAff?.ranges ?? []) {
    for (const ev of range.events) {
      if (ev["fixed"] !== undefined) {
        if (IMMUTABLE_SHA_RE.test(ev["fixed"])) {
          fixCommitSha = ev["fixed"];
        } else {
          fixedVersion = ev["fixed"];
        }
      }
    }
  }
  const fixRef = adv.references?.find((r) => r.type === "FIX")?.url ?? null;
  const hasTier1 = affectedFunctions.size > 0 || affectedImports.size > 0;
  return {
    ok: true,
    advisory: {
      trust_level: "UntrustedIntel",
      source_record_digest: createHash("sha256").update(rawText, "utf8").digest("hex"),
      advisory_id: adv.id,
      source_type: "osv",
      package_name: firstAff?.package?.name ?? null,
      installed_version: options?.installedVersion ?? null,
      affected_version: firstAff?.versions?.[0] ?? null,
      fixed_version: fixedVersion,
      affected_functions: [...affectedFunctions].sort(),
      affected_imports: [...affectedImports].sort(),
      fix_commit_url: fixRef,
      fix_commit_sha: fixCommitSha,
      remote_fix_ref_required: !hasTier1 && fixRef !== null,
      remote_fix_ref_allowed: false,
    },
  };
}

export function parseGhsaAdvisory(
  rawText: string,
  options?: { readonly installedVersion?: string; readonly maxBytes?: number },
):
  | { readonly ok: true; readonly advisory: NormalizedAdvisoryInput }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_ADVISORY_BYTES;
  const parsed = parseStrictIntakeJson(rawText, maxBytes);
  if (!parsed.ok) return parsed;
  const valid = GhsaAdvisorySchema.safeParse(parsed.value);
  if (!valid.success) {
    return {
      ok: false,
      error: `Invalid GHSA advisory: ${valid.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    };
  }
  const adv = valid.data;
  const funcs = [...(adv.affected_functions ?? [])].sort();
  const imps = [...(adv.affected_imports ?? [])].sort();
  const hasTier1 = funcs.length > 0 || imps.length > 0;
  const fixUrl = adv.fix_commit_url ?? null;
  const fixSha = adv.fix_commit_sha ?? null;
  return {
    ok: true,
    advisory: {
      trust_level: "UntrustedIntel",
      source_record_digest: createHash("sha256").update(rawText, "utf8").digest("hex"),
      advisory_id: adv.ghsa_id,
      source_type: "ghsa",
      package_name: adv.package_name ?? null,
      installed_version: options?.installedVersion ?? null,
      affected_version: adv.vulnerable_version_range ?? null,
      fixed_version: adv.first_patched_version ?? null,
      affected_functions: funcs,
      affected_imports: imps,
      fix_commit_url: fixUrl,
      fix_commit_sha: fixSha,
      remote_fix_ref_required: !hasTier1 && fixUrl !== null,
      remote_fix_ref_allowed: false,
    },
  };
}

export function loadLocalAdvisoryFile(
  filePath: string,
  source: "osv" | "ghsa",
  options?: { readonly installedVersion?: string; readonly maxBytes?: number },
):
  | { readonly ok: true; readonly advisory: NormalizedAdvisoryInput }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_ADVISORY_BYTES;
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err: unknown) {
    return { ok: false, error: `Cannot stat advisory file: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return { ok: false, error: "Advisory file must be a regular non-symlink file" };
  }
  if (stat.size > maxBytes) {
    return { ok: false, error: `Advisory file exceeds cap (${maxBytes} bytes)` };
  }
  const raw = fs.readFileSync(filePath, "utf8");
  return source === "osv"
    ? parseOsvAdvisory(raw, options)
    : parseGhsaAdvisory(raw, options);
}

export type FixCommitFetchOutcome =
  | { readonly status: "fetched"; readonly content: string; readonly remote_fix_ref_allowed: true }
  | { readonly status: "unavailable"; readonly remote_fix_ref_required: true; readonly remote_fix_ref_allowed: false; readonly reason: string };

/**
 * Fetches an authorized Tier 2 fix-commit diff strictly requiring:
 * - `--local-only` disabled (unless explicitly allowlisted loopback)
 * - operator origin allowlist match
 * - immutable 40/64-hex lowercase Git commit SHA (§3.3.1, §4.2, W-E)
 * - Rust single-use network auth via `httpPort`
 *
 * Returns explicit `unavailable` with `remote_fix_ref_allowed: false` whenever blocked
 * so Rust Tier 3 emits `TargetResolution::Ambiguous` (W-E).
 */
export async function fetchAuthorizedFixCommit(params: {
  readonly url: string;
  readonly commitSha: string | null;
  readonly localOnly: boolean;
  readonly allowedOrigins: ReadonlySet<string>;
  readonly httpPort: AuthorizedIntakeHttpPort;
  readonly sessionId: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
  readonly maxBytes?: number;
}): Promise<FixCommitFetchOutcome> {
  if (params.commitSha === null || !IMMUTABLE_SHA_RE.test(params.commitSha)) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: "Fix-commit reference lacks an immutable 40/64-hex commit SHA (§3.3.1, W-E)",
    };
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(params.url);
  } catch {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: `Malformed fix-commit URL '${params.url}'`,
    };
  }
  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: `Disallowed URL scheme '${parsedUrl.protocol}'`,
    };
  }
  const isLoopback =
    parsedUrl.hostname === "127.0.0.1" ||
    parsedUrl.hostname === "localhost" ||
    parsedUrl.hostname === "[::1]" ||
    parsedUrl.hostname === "::1";
  if (params.localOnly && !isLoopback) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: `Remote fix-commit destination '${parsedUrl.origin}' blocked by --local-only (W-E, F-D)`,
    };
  }
  if (!params.allowedOrigins.has(parsedUrl.origin)) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: `Fix-commit origin '${parsedUrl.origin}' is not in operator allowlist (W-E)`,
    };
  }
  const payloadDigestHex = createHash("sha256").update("").digest("hex");
  const resp = await params.httpPort.fetchText({
    url: parsedUrl.toString(),
    method: "GET",
    localOnly: params.localOnly,
    maxBytes: params.maxBytes ?? DEFAULT_MAX_ADVISORY_BYTES,
    payloadDigestHex,
    sessionId: params.sessionId,
    nonce: params.nonce,
    expiresAtMs: params.expiresAtMs,
  });
  if (!resp.ok) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: resp.reason,
    };
  }
  return {
    status: "fetched",
    content: resp.body,
    remote_fix_ref_allowed: true,
  };
}

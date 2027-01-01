// OSV / GHSA advisory ingestion and allowlisted Tier 2 fix-commit diff fetching
// (docs/Architecture.md v3.1 §3.3, §4.2, A2, W-E).
//
// Remote fetches strictly require Rust single-use network authorization, `--local-only`
// compliance, operator origin allowlist, and an immutable commit SHA (40/64 hex).
// When unavailable or forbidden, surfaces explicit unavailability so Rust Tier 3 emits
// `TargetResolution::Ambiguous` (W-E).

import { createHash } from "node:crypto";
import { z } from "zod";
import { parseStrictIntakeJson, readRegularFileNoFollow } from "./sarif.js";

const DEFAULT_MAX_ADVISORY_BYTES = 4 * 1024 * 1024;
const IMMUTABLE_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const FIX_REF_SHA_SEG_RE = /^([0-9a-f]{40}|[0-9a-f]{64})(?:\.(?:patch|diff))?$/;

function redactRawUrl(raw: string): string {
  const q = raw.indexOf("?");
  const h = raw.indexOf("#");
  let end = raw.length;
  if (q !== -1 && q < end) end = q;
  if (h !== -1 && h < end) end = h;
  let truncated = raw.slice(0, end);
  const schemeSep = truncated.indexOf("://");
  const authStart = schemeSep !== -1 ? schemeSep + 3 : 0;
  let authEnd = truncated.length;
  const slashIdx = truncated.indexOf("/", authStart);
  const backslashIdx = truncated.indexOf("\\", authStart);
  if (slashIdx !== -1 && slashIdx < authEnd) authEnd = slashIdx;
  if (backslashIdx !== -1 && backslashIdx < authEnd) authEnd = backslashIdx;
  const authority = truncated.slice(authStart, authEnd);
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    truncated = `${truncated.slice(0, authStart)}[REDACTED]@${authority.slice(atIdx + 1)}${truncated.slice(authEnd)}`;
  }
  return truncated.replace(/[\u0000-\u001f\u007f]/g, "");
}

function isHttpOrHttpsUrl(raw: string): boolean {
  const check = validateStrictHttpAuthority(raw);
  return check.ok;
}

function validateStrictPort(portRaw: string): boolean {
  if (portRaw.length === 0 || portRaw.length > 5 || portRaw.startsWith("0")) return false;
  if (!/^\d+$/.test(portRaw)) return false;
  const port = Number(portRaw);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isCanonicalIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function isNumericIpv4Like(host: string): boolean {
  const trimmed = host.endsWith(".") ? host.slice(0, -1) : host;
  if (trimmed.length === 0) return false;
  return trimmed.split(".").every((l) => /^(?:\d+|0x[0-9a-f]+)$/i.test(l));
}

export function validateStrictHttpAuthority(
  rawUrl: string,
): { readonly ok: true; readonly url: URL; readonly isLoopback: boolean } | { readonly ok: false; readonly reason: string } {
  const safeUrl = redactRawUrl(rawUrl);
  if (
    rawUrl.length === 0 ||
    rawUrl.trim() !== rawUrl ||
    rawUrl.includes("\\") ||
    /[\u0000-\u0020\u007f]/.test(rawUrl)
  ) {
    return { ok: false, reason: `Malformed URL '${safeUrl}'` };
  }
  if (rawUrl.endsWith("?") || rawUrl.endsWith("#") || rawUrl.includes("?#")) {
    return { ok: false, reason: `Malformed URL with bare trailing query/fragment '${safeUrl}'` };
  }
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)/.exec(rawUrl);
  if (match === null) return { ok: false, reason: `Malformed URL '${safeUrl}'` };
  const scheme = (match[1] ?? "").toLowerCase();
  const authority = match[2] ?? "";
  if (scheme !== "http" && scheme !== "https") {
    return { ok: false, reason: `Disallowed URL scheme '${scheme}:' (only http/https permitted)` };
  }
  if (
    authority.length === 0 ||
    authority.includes("@") ||
    authority.includes("%") ||
    !/^[\x21-\x7e]+$/.test(authority)
  ) {
    return { ok: false, reason: "URL authority must be non-empty ASCII without userinfo '@' or '%'" };
  }
  let rawHost: string;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx <= 1) return { ok: false, reason: `Malformed IPv6 host in '${safeUrl}'` };
    rawHost = authority.slice(0, closeIdx + 1);
    const trailing = authority.slice(closeIdx + 1);
    if (trailing.length > 0 && (!trailing.startsWith(":") || !validateStrictPort(trailing.slice(1)))) {
      return { ok: false, reason: `Invalid port in '${safeUrl}'` };
    }
    const inner = rawHost.slice(1, -1);
    let probeHostname: string;
    try {
      probeHostname = new URL(`http://${rawHost}/`).hostname.toLowerCase();
    } catch {
      return { ok: false, reason: `Malformed IPv6 host '${rawHost}'` };
    }
    const normHost =
      probeHostname.startsWith("[") && probeHostname.endsWith("]")
        ? probeHostname.slice(1, -1)
        : probeHostname;
    // M6A-09 / P2-11a: reject IPv4-mapped, IPv4-compatible, NAT64 well-known, unspecified [::], and non-canonical [::1].
    if (/^::ffff:/i.test(inner) || normHost.includes("::ffff:")) {
      return { ok: false, reason: `IPv4-mapped IPv6 host '${rawHost}' rejected` };
    }
    if (normHost === "::") {
      return { ok: false, reason: `Unspecified IPv6 host '${rawHost}' rejected` };
    }
    if (inner !== "::1" && normHost === "::1") {
      return { ok: false, reason: `Non-canonical IPv6 loopback host '${rawHost}' rejected` };
    }
    if (/^::\d+\.\d+\.\d+\.\d+$/.test(inner) || (normHost.startsWith("::") && normHost !== "::1")) {
      return { ok: false, reason: `IPv4-compatible IPv6 host '${rawHost}' rejected` };
    }
    if (normHost.startsWith("64:ff9b:")) {
      return { ok: false, reason: `NAT64 IPv6 host '${rawHost}' rejected` };
    }
  } else {
    if (authority.includes("]")) return { ok: false, reason: `Unmatched ']' in '${safeUrl}'` };
    const colonIdx = authority.indexOf(":");
    if (colonIdx !== -1) {
      const portRaw = authority.slice(colonIdx + 1);
      if (portRaw.includes(":") || !validateStrictPort(portRaw)) {
        return { ok: false, reason: `Invalid port in '${safeUrl}'` };
      }
      rawHost = authority.slice(0, colonIdx);
    } else {
      rawHost = authority;
    }
    if (rawHost.length === 0 || rawHost === "." || rawHost.includes("..") || !/^[A-Za-z0-9.-]+$/.test(rawHost)) {
      return { ok: false, reason: `Invalid host characters in '${safeUrl}'` };
    }
    if (isNumericIpv4Like(rawHost) && !isCanonicalIpv4(rawHost)) {
      return { ok: false, reason: `Non-canonical IPv4 host '${rawHost}' rejected` };
    }
    if (rawHost === "0.0.0.0") {
      return { ok: false, reason: "Unspecified IPv4 host '0.0.0.0' rejected" };
    }
    const lowerHost = rawHost.toLowerCase();
    if (
      lowerHost.endsWith(".") &&
      (lowerHost.slice(0, -1) === "localhost" ||
        lowerHost.slice(0, -1) === "127.0.0.1" ||
        lowerHost.slice(0, -1).endsWith(".localhost"))
    ) {
      return {
        ok: false,
        reason: `Trailing-dot loopback alias '${rawHost}' rejected`,
      };
    }
  }
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: `Malformed URL '${safeUrl}'` };
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username !== "" || url.password !== "") {
    return { ok: false, reason: `Disallowed URL '${safeUrl}'` };
  }
  const isLoopback = rawHost === "127.0.0.1" || rawHost === "[::1]" || rawHost.toLowerCase() === "localhost";
  // M6A-10: forbid plaintext http:// for non-loopback remote destinations.
  if (!isLoopback && scheme !== "https") {
    return {
      ok: false,
      reason: `Plaintext http:// is forbidden for non-loopback destination '${url.origin}' (https:// required)`,
    };
  }
  return { ok: true, url, isLoopback };
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const HttpUrlSchema = z.string().refine(isHttpOrHttpsUrl, "Must be a strict http/https URL");

const OsvSeveritySchema = z.strictObject({
  type: z.string().min(1),
  score: z.string().min(1),
});

const OsvCreditSchema = z.strictObject({
  name: z.string().min(1),
  contact: z.array(HttpUrlSchema).optional(),
  type: z.string().optional(),
});

const OsvEcosystemImportsSchema = z.strictObject({
  imports: z
    .array(
      z.strictObject({
        path: z.string(),
        symbols: z.array(z.string()).optional(),
      }),
    )
    .optional(),
  affected_functions: z.array(z.string()).optional(),
});

const OsvAffectedSchema = z.strictObject({
  package: z
    .strictObject({
      name: z.string().min(1),
      ecosystem: z.string().min(1),
      purl: z.string().optional(),
    })
    .optional(),
  severity: z.array(OsvSeveritySchema).optional(),
  versions: z.array(z.string()).optional(),
  ranges: z
    .array(
      z.strictObject({
        type: z.string().min(1),
        repo: HttpUrlSchema.optional(),
        events: z.array(z.record(z.string(), z.string())),
        database_specific: z.record(z.string(), z.unknown()).optional(),
      }),
    )
    .optional(),
  ecosystem_specific: z.record(z.string(), z.unknown()).optional(),
  database_specific: z.record(z.string(), z.unknown()).optional(),
});

const OsvAdvisorySchema = z.strictObject({
  schema_version: z.string().optional(),
  id: z.string().min(1),
  modified: z.string().optional(),
  published: z.string().optional(),
  withdrawn: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  related: z.array(z.string()).optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  severity: z.array(OsvSeveritySchema).optional(),
  affected: z.array(OsvAffectedSchema).optional(),
  references: z
    .array(
      z.strictObject({
        type: z.string().min(1),
        url: HttpUrlSchema,
      }),
    )
    .optional(),
  credits: z.array(OsvCreditSchema).optional(),
  database_specific: z.record(z.string(), z.unknown()).optional(),
  ecosystem_specific: z.record(z.string(), z.unknown()).optional(),
});

const GhsaAdvisorySchema = z.strictObject({
  ghsa_id: z.string().min(1),
  cve_id: z.string().nullable().optional(),
  summary: z.string().optional(),
  ecosystem: z
    .string()
    .refine((s) => s.trim().length > 0, "ecosystem must not be empty or whitespace")
    .optional(),
  package_name: z.string().optional(),
  vulnerable_version_range: z.string().optional(),
  first_patched_version: z.string().nullable().optional(),
  affected_functions: z.array(z.string()).optional(),
  affected_imports: z.array(z.string()).optional(),
  fix_commit_url: HttpUrlSchema.optional(),
  fix_commit_sha: z.string().optional(),
});

export interface NormalizedAffectedEntry {
  readonly package_name: string | null;
  readonly ecosystem: string | null;
  readonly versions: readonly string[];
  readonly fixed_versions: readonly string[];
  readonly fix_commit_shas: readonly string[];
}

export interface NormalizedAdvisoryInput {
  readonly trust_level: "UntrustedIntel";
  readonly source_record_digest: string;
  readonly advisory_id: string;
  readonly source_type: "osv" | "ghsa";
  readonly summary: string | null;
  readonly package_name: string | null;
  readonly installed_version: string | null;
  readonly affected_version: string | null;
  readonly fixed_version: string | null;
  readonly ecosystems: readonly string[];
  readonly affected_packages: readonly string[];
  readonly fixed_versions: readonly string[];
  readonly affected_entries: readonly NormalizedAffectedEntry[];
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
  const affectedFunctions = new Set<string>();
  const affectedImports = new Set<string>();
  const ecosystems = new Set<string>();
  const affectedPackages = new Set<string>();
  const allFixedVersions = new Set<string>();
  const allFixCommitShas = new Set<string>();
  const affectedEntries: NormalizedAffectedEntry[] = [];

  for (const aff of adv.affected ?? []) {
    const pkgName = aff.package?.name ?? null;
    const eco = aff.package?.ecosystem ?? null;
    if (pkgName !== null) affectedPackages.add(pkgName);
    if (eco !== null) ecosystems.add(eco);

    const entryFixedVersions = new Set<string>();
    const entryFixShas = new Set<string>();
    for (const range of aff.ranges ?? []) {
      for (const ev of range.events) {
        const fixedVal = ev["fixed"];
        if (fixedVal !== undefined) {
          if (IMMUTABLE_SHA_RE.test(fixedVal)) {
            entryFixShas.add(fixedVal);
            allFixCommitShas.add(fixedVal);
          } else {
            entryFixedVersions.add(fixedVal);
            allFixedVersions.add(fixedVal);
          }
        }
      }
    }

    if (aff.ecosystem_specific !== undefined) {
      // Extract structured `imports` and `affected_functions` when present, ignoring unrelated ecosystem metadata.
      const ecoSubset: Record<string, unknown> = {};
      if ("imports" in aff.ecosystem_specific) {
        ecoSubset["imports"] = aff.ecosystem_specific["imports"];
      }
      if ("affected_functions" in aff.ecosystem_specific) {
        ecoSubset["affected_functions"] = aff.ecosystem_specific["affected_functions"];
      }
      if (Object.keys(ecoSubset).length > 0) {
        const ecoValid = OsvEcosystemImportsSchema.safeParse(ecoSubset);
        if (!ecoValid.success) {
          return {
            ok: false,
            error: `Invalid OSV ecosystem_specific metadata: ${ecoValid.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
          };
        }
        for (const fn of ecoValid.data.affected_functions ?? []) {
          affectedFunctions.add(fn);
        }
        for (const imp of ecoValid.data.imports ?? []) {
          affectedImports.add(imp.path);
          for (const sym of imp.symbols ?? []) affectedFunctions.add(sym);
        }
      }
    }

    affectedEntries.push({
      package_name: pkgName,
      ecosystem: eco,
      versions: [...new Set(aff.versions ?? [])].sort(),
      fixed_versions: [...entryFixedVersions].sort(),
      fix_commit_shas: [...entryFixShas].sort(),
    });
  }

  affectedEntries.sort((a, b) => {
    const ecoCmp = compareCodeUnits(a.ecosystem ?? "", b.ecosystem ?? "");
    if (ecoCmp !== 0) return ecoCmp;
    return compareCodeUnits(a.package_name ?? "", b.package_name ?? "");
  });

  // M6A-14: prefer the commit SHA pinned directly in the matched fixRef URL; fall back to
  // affected[] range SHAs only when unambiguous (single unique SHA across entries).
  const fixRef = adv.references?.find((r) => r.type === "FIX")?.url ?? null;
  let fixCommitSha: string | null = null;
  if (fixRef !== null) {
    try {
      const segs = new URL(fixRef).pathname.split("/").filter((s) => s.length > 0);
      for (const seg of segs) {
        const matched = FIX_REF_SHA_SEG_RE.exec(seg);
        if (matched?.[1] !== undefined) {
          fixCommitSha = matched[1];
          break;
        }
      }
    } catch {
      // Invalid URL already filtered by HttpUrlSchema.
    }
  }
  if (fixCommitSha === null && allFixCommitShas.size === 1) {
    fixCommitSha = [...allFixCommitShas][0] ?? null;
  }
  const sortedFixedVersions = [...allFixedVersions].sort(compareCodeUnits);
  const sortedPackages = [...affectedPackages].sort(compareCodeUnits);
  const sortedEcosystems = [...ecosystems].sort(compareCodeUnits);
  const firstAff = adv.affected?.[0];
  const hasTier1 = affectedFunctions.size > 0 || affectedImports.size > 0;
  return {
    ok: true,
    advisory: {
      trust_level: "UntrustedIntel",
      source_record_digest: createHash("sha256").update(rawText, "utf8").digest("hex"),
      advisory_id: adv.id,
      source_type: "osv",
      summary: adv.summary ?? null,
      package_name: firstAff?.package?.name ?? sortedPackages[0] ?? null,
      installed_version: options?.installedVersion ?? null,
      affected_version: firstAff?.versions?.[0] ?? null,
      fixed_version: sortedFixedVersions[0] ?? null,
      ecosystems: sortedEcosystems,
      affected_packages: sortedPackages,
      fixed_versions: sortedFixedVersions,
      affected_entries: affectedEntries,
      affected_functions: [...affectedFunctions].sort(compareCodeUnits),
      affected_imports: [...affectedImports].sort(compareCodeUnits),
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
      summary: adv.summary ?? null,
      package_name: adv.package_name ?? null,
      installed_version: options?.installedVersion ?? null,
      affected_version: adv.vulnerable_version_range ?? null,
      fixed_version: adv.first_patched_version ?? null,
      ecosystems: adv.ecosystem !== undefined ? [adv.ecosystem] : [],
      affected_packages: adv.package_name !== undefined ? [adv.package_name] : [],
      fixed_versions:
        adv.first_patched_version !== undefined && adv.first_patched_version !== null
          ? [adv.first_patched_version]
          : [],
      affected_entries:
        adv.package_name !== undefined
          ? [
              {
                package_name: adv.package_name,
                ecosystem: adv.ecosystem ?? null,
                versions:
                  adv.vulnerable_version_range !== undefined ? [adv.vulnerable_version_range] : [],
                fixed_versions:
                  adv.first_patched_version !== undefined && adv.first_patched_version !== null
                    ? [adv.first_patched_version]
                    : [],
                fix_commit_shas: fixSha !== null ? [fixSha] : [],
              },
            ]
          : [],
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
  const loaded = readRegularFileNoFollow(filePath, maxBytes, "Advisory");
  if (!loaded.ok) return loaded;
  return source === "osv"
    ? parseOsvAdvisory(loaded.text, options)
    : parseGhsaAdvisory(loaded.text, options);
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
  const urlCheck = validateStrictHttpAuthority(params.url);
  if (!urlCheck.ok) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: urlCheck.reason,
    };
  }
  const parsedUrl = urlCheck.url;
  const isLoopback = urlCheck.isLoopback;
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
  // A-10: Require pathname to immutably pin the exact commitSha (reject mutable refs/heads or refs/tags).
  const pathLower = parsedUrl.pathname.toLowerCase();
  if (pathLower.includes("/refs/heads/") || pathLower.includes("/refs/tags/")) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: "Mutable branch/tag archive URLs are forbidden for fix-commit fetches (A-10)",
    };
  }
  const segments = parsedUrl.pathname.split("/").filter((s) => s.length > 0);
  const pinsExactSha = segments.some(
    (seg) => seg === params.commitSha || seg.startsWith(`${params.commitSha}.`),
  );
  if (!pinsExactSha) {
    return {
      status: "unavailable",
      remote_fix_ref_required: true,
      remote_fix_ref_allowed: false,
      reason: `Fix-commit URL pathname does not immutably pin commit '${params.commitSha}' (A-10)`,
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

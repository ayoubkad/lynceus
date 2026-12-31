// Strict SARIF 2.1.0 ingestion & normalization following `.agents/skills/sarif-parsing`
// and `docs/Architecture.md` v3.1 §1.2, §4.2, §8.2 (C-E, D2).
//
// NEVER emits `suppressions[]`, NEVER modifies original severity or state, and emits
// `UntrustedIntel` records only (Rust owns target resolution and verdicts).

import { createHash } from "node:crypto";
import fs from "node:fs";
import { z } from "zod";

export const DEFAULT_MAX_SARIF_BYTES = 16 * 1024 * 1024;
const MAX_JSON_DEPTH = 64;

export type SarifLevel = "error" | "warning" | "note" | "none";

const SarifLevelSchema = z.enum(["error", "warning", "note", "none"]);

const SarifRuleSchema = z.object({
  id: z.string().min(1),
  name: z.string().optional(),
  defaultConfiguration: z
    .object({
      level: SarifLevelSchema.optional(),
    })
    .optional(),
});

const SarifLocationSchema = z.object({
  physicalLocation: z
    .object({
      artifactLocation: z
        .object({
          uri: z.string().min(1),
        })
        .optional(),
      region: z
        .object({
          startLine: z.number().int().min(1).optional(),
          startColumn: z.number().int().min(1).optional(),
        })
        .optional(),
    })
    .optional(),
});

const SarifResultSchema = z.object({
  ruleId: z.string().min(1).optional(),
  ruleIndex: z.number().int().min(0).optional(),
  kind: z.string().optional(),
  level: SarifLevelSchema.optional(),
  message: z.object({
    text: z.string().optional(),
    markdown: z.string().optional(),
  }),
  locations: z.array(SarifLocationSchema).optional(),
  fingerprints: z.record(z.string(), z.string()).optional(),
  partialFingerprints: z.record(z.string(), z.string()).optional(),
});

const SarifRunSchema = z.object({
  tool: z.object({
    driver: z.object({
      name: z.string().min(1),
      version: z.string().optional(),
      rules: z.array(SarifRuleSchema).optional(),
    }),
  }),
  results: z.array(SarifResultSchema),
});

export const SarifLogSchema = z.object({
  version: z.literal("2.1.0"),
  $schema: z.string().optional(),
  runs: z.array(SarifRunSchema),
});

export type SarifLog = z.infer<typeof SarifLogSchema>;
export type SarifRun = z.infer<typeof SarifRunSchema>;
export type SarifResult = z.infer<typeof SarifResultSchema>;

export interface NormalizedSarifFinding {
  readonly trust_level: "UntrustedIntel";
  readonly run_index: number;
  readonly result_index: number;
  readonly tool_name: string;
  readonly rule_id: string;
  /** Severity resolved per SARIF 2.1.0 §3.27.10 (result.level → rule.defaultConfiguration.level → "warning"). */
  readonly resolved_level: SarifLevel;
  readonly original_kind: string;
  readonly message_text: string;
  readonly normalized_path: string | null;
  readonly start_line: number | null;
  readonly fingerprint: string;
  readonly raw_result: SarifResult;
}

export interface NormalizedSarifDocument {
  readonly trust_level: "UntrustedIntel";
  readonly source_record_digest: string;
  readonly raw_log: SarifLog;
  readonly findings: readonly NormalizedSarifFinding[];
}

/** Strict duplicate-key-rejecting JSON parse for intake payloads. */
export function parseStrictIntakeJson(
  rawText: string,
  maxBytes: number,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: string } {
  const byteLen = Buffer.byteLength(rawText, "utf8");
  if (byteLen > maxBytes) {
    return {
      ok: false,
      error: `Intake JSON payload (${byteLen} bytes) exceeds cap (${maxBytes} bytes)`,
    };
  }
  let pos = 0;
  const skipWs = (): void => {
    while (pos < rawText.length) {
      const c = rawText.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  };
  const parseString = (): string => {
    const start = pos;
    pos += 1;
    while (pos < rawText.length) {
      const ch = rawText[pos];
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return JSON.parse(rawText.slice(start, pos)) as string;
      }
      pos += 1;
    }
    throw new Error("Unterminated JSON string");
  };
  const parseVal = (depth: number): unknown => {
    if (depth > MAX_JSON_DEPTH) throw new Error("JSON nesting depth exceeded");
    skipWs();
    const ch = rawText[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      if (rawText[pos] === "}") {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        if (rawText[pos] !== '"') throw new Error(`Expected string key at ${pos}`);
        const key = parseString();
        if (seen.has(key)) throw new Error(`Duplicate JSON key '${key}' rejected`);
        seen.add(key);
        if (key === "__proto__" || key === "constructor" || key === "prototype") {
          throw new Error(`Forbidden JSON key '${key}' rejected`);
        }
        skipWs();
        if (rawText[pos] !== ":") throw new Error(`Expected ':' at ${pos}`);
        pos += 1;
        const val = parseVal(depth + 1);
        Object.defineProperty(obj, key, {
          value: val,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        skipWs();
        const sep = rawText[pos];
        if (sep === ",") {
          pos += 1;
          continue;
        }
        if (sep === "}") {
          pos += 1;
          return obj;
        }
        throw new Error(`Expected ',' or '}' at ${pos}`);
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr: unknown[] = [];
      if (rawText[pos] === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseVal(depth + 1));
        skipWs();
        const sep = rawText[pos];
        if (sep === ",") {
          pos += 1;
          continue;
        }
        if (sep === "]") {
          pos += 1;
          return arr;
        }
        throw new Error(`Expected ',' or ']' at ${pos}`);
      }
    }
    if (ch === '"') return parseString();
    const start = pos;
    while (pos < rawText.length && !/[\s,\]}]/.test(rawText[pos] ?? "")) pos += 1;
    return JSON.parse(rawText.slice(start, pos)) as unknown;
  };
  try {
    skipWs();
    const value = parseVal(0);
    skipWs();
    if (pos !== rawText.length) {
      return { ok: false, error: `Unexpected trailing characters at ${pos}` };
    }
    return { ok: true, value };
  } catch (err: unknown) {
    return { ok: false, error: err instanceof Error ? err.message : "Invalid JSON" };
  }
}

/**
 * Resolves SARIF 2.1.0 §3.27.10 severity level:
 * 1. `kind !== "fail"` -> `"none"`
 * 2. `result.level` when present
 * 3. `rule.defaultConfiguration.level` via `ruleIndex` or `ruleId` match
 * 4. `"warning"` (default)
 */
export function resolveSarifLevel(result: SarifResult, run: SarifRun): SarifLevel {
  if ((result.kind ?? "fail") !== "fail") {
    return "none";
  }
  if (result.level !== undefined) {
    return result.level;
  }
  const rules = run.tool.driver.rules ?? [];
  let matchedRule =
    result.ruleIndex !== undefined &&
    result.ruleIndex >= 0 &&
    result.ruleIndex < rules.length
      ? rules[result.ruleIndex]
      : undefined;
  if (matchedRule === undefined && result.ruleId !== undefined) {
    matchedRule = rules.find((r) => r.id === result.ruleId);
  }
  return matchedRule?.defaultConfiguration?.level ?? "warning";
}

/**
 * Normalizes a SARIF artifact URI into a clean directory-preserving repository-relative path:
 * - Strips `file://` / `file://localhost` scheme
 * - Safely percent-decodes (rejecting malformed `%` and NUL bytes)
 * - Normalizes `\` separators to `/`
 * - Optionally strips a matching `basePrefix`
 * - Rejects `..` traversal components so untrusted SARIF cannot escape repo root
 */
export function normalizeSarifPath(rawUri: string, basePrefix?: string): string | null {
  let cleaned = rawUri.trim();
  if (cleaned.length === 0) return null;

  if (/^file:\/\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\/(?:localhost)?/i, "");
    // Windows drive form `file:///C:/foo`
    if (/^\/[a-zA-Z]:\//.test(cleaned)) {
      cleaned = cleaned.slice(1);
    }
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(cleaned);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) return null;
  decoded = decoded.replace(/\\/g, "/");

  if (basePrefix !== undefined && basePrefix.length > 0) {
    const normBase = basePrefix.replace(/\\/g, "/").replace(/\/+$/, "");
    if (decoded.startsWith(`${normBase}/`)) {
      decoded = decoded.slice(normBase.length + 1);
    }
  }

  // Collapse repeated slashes and strip leading `./` or `/`.
  decoded = decoded.replace(/\/+/g, "/").replace(/^(?:\.\/)+/, "").replace(/^\/+/, "");
  const segments = decoded.split("/");
  const kept: string[] = [];
  for (const seg of segments) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") return null; // Reject path traversal from untrusted SARIF.
    kept.push(seg);
  }
  return kept.length > 0 ? kept.join("/") : null;
}

/**
 * Directory-preserving candidate fingerprint: prefers tool-supplied `fingerprints` /
 * `partialFingerprints`, else SHA-256 over `(ruleId, fullNormalizedPath, startLine, message)`.
 */
export function computeSarifFingerprint(
  ruleId: string,
  normalizedPath: string | null,
  startLine: number | null,
  messageText: string,
  result: SarifResult,
): string {
  const fpEntries = Object.entries(result.fingerprints ?? {}).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  if (fpEntries.length > 0) {
    return createHash("sha256")
      .update(JSON.stringify({ kind: "fingerprints", fpEntries }))
      .digest("hex");
  }
  const pfpEntries = Object.entries(result.partialFingerprints ?? {}).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  if (pfpEntries.length > 0) {
    return createHash("sha256")
      .update(JSON.stringify({ kind: "partialFingerprints", pfpEntries }))
      .digest("hex");
  }
  return createHash("sha256")
    .update(
      JSON.stringify({
        ruleId,
        path: normalizedPath ?? "unknown",
        line: startLine ?? 0,
        message: messageText,
      }),
    )
    .digest("hex");
}

export function parseAndNormalizeSarif(
  rawText: string,
  options?: { readonly maxBytes?: number; readonly basePrefix?: string },
):
  | { readonly ok: true; readonly document: NormalizedSarifDocument }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_SARIF_BYTES;
  const strict = parseStrictIntakeJson(rawText, maxBytes);
  if (!strict.ok) return strict;

  const validated = SarifLogSchema.safeParse(strict.value);
  if (!validated.success) {
    const details = validated.error.issues
      .map((i) => `${i.path.join(".") || "$"}: ${i.message}`)
      .join("; ");
    return { ok: false, error: `Invalid SARIF 2.1.0 schema: ${details}` };
  }

  const findings: NormalizedSarifFinding[] = [];
  validated.data.runs.forEach((run, runIndex) => {
    run.results.forEach((result, resultIndex) => {
      const ruleId = result.ruleId ?? `rule-index-${result.ruleIndex ?? resultIndex}`;
      const resolvedLevel = resolveSarifLevel(result, run);
      const messageText = result.message.text ?? result.message.markdown ?? "";
      const firstLoc = result.locations?.[0]?.physicalLocation;
      const rawUri = firstLoc?.artifactLocation?.uri;
      const normalizedPath =
        rawUri !== undefined ? normalizeSarifPath(rawUri, options?.basePrefix) : null;
      const startLine = firstLoc?.region?.startLine ?? null;
      const fingerprint = computeSarifFingerprint(
        ruleId,
        normalizedPath,
        startLine,
        messageText,
        result,
      );
      findings.push({
        trust_level: "UntrustedIntel",
        run_index: runIndex,
        result_index: resultIndex,
        tool_name: run.tool.driver.name,
        rule_id: ruleId,
        resolved_level: resolvedLevel,
        original_kind: result.kind ?? "fail",
        message_text: messageText,
        normalized_path: normalizedPath,
        start_line: startLine,
        fingerprint,
        raw_result: result,
      });
    });
  });

  const digest = createHash("sha256").update(rawText, "utf8").digest("hex");
  return {
    ok: true,
    document: {
      trust_level: "UntrustedIntel",
      source_record_digest: digest,
      raw_log: validated.data,
      findings,
    },
  };
}

/** Reads a local SARIF file enforcing non-symlink and byte-size cap before parsing. */
export function loadSarifFile(
  filePath: string,
  options?: { readonly maxBytes?: number; readonly basePrefix?: string },
):
  | { readonly ok: true; readonly document: NormalizedSarifDocument }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_SARIF_BYTES;
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err: unknown) {
    return {
      ok: false,
      error: `Cannot stat SARIF file: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return { ok: false, error: "SARIF input path must be a regular non-symlink file" };
  }
  if (stat.size > maxBytes) {
    return {
      ok: false,
      error: `SARIF file (${stat.size} bytes) exceeds cap (${maxBytes} bytes)`,
    };
  }
  const raw = fs.readFileSync(filePath, "utf8");
  return parseAndNormalizeSarif(raw, options);
}

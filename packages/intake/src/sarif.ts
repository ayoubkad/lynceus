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

const SarifRuleSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().optional(),
    defaultConfiguration: z
      .object({
        level: SarifLevelSchema.optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

const SarifLocationSchema = z
  .object({
    physicalLocation: z
      .object({
        artifactLocation: z
          .object({
            uri: z.string().min(1),
          })
          .passthrough()
          .optional(),
        region: z
          .object({
            startLine: z.number().int().min(1).optional(),
            startColumn: z.number().int().min(1).optional(),
          })
          .passthrough()
          .optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

const SarifResultSchema = z
  .object({
    ruleId: z.string().min(1).optional(),
    ruleIndex: z.number().int().min(0).optional(),
    kind: z.string().optional(),
    level: SarifLevelSchema.optional(),
    message: z
      .object({
        text: z.string().optional(),
        markdown: z.string().optional(),
      })
      .passthrough(),
    locations: z.array(SarifLocationSchema).optional(),
    fingerprints: z.record(z.string(), z.string()).optional(),
    partialFingerprints: z.record(z.string(), z.string()).optional(),
  })
  .passthrough();

const SarifRunSchema = z
  .object({
    tool: z
      .object({
        driver: z
          .object({
            name: z.string().min(1),
            version: z.string().optional(),
            rules: z.array(SarifRuleSchema).optional(),
          })
          .passthrough(),
      })
      .passthrough(),
    results: z.array(SarifResultSchema),
  })
  .passthrough();

export const SarifLogSchema = z
  .object({
    version: z.literal("2.1.0"),
    $schema: z.string().optional(),
    runs: z.array(SarifRunSchema),
  })
  .passthrough();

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
    pos += 1; // opening '"'
    let out = "";
    while (pos < rawText.length) {
      const ch = rawText[pos];
      if (ch === undefined) break;
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        pos += 1;
        return out;
      }
      if (code < 0x20) {
        throw new Error(`Unescaped control character in JSON string at ${pos}`);
      }
      if (ch === "\\") {
        pos += 1;
        const esc = rawText[pos];
        if (esc === undefined) {
          throw new Error("Unterminated escape sequence in JSON string");
        }
        pos += 1;
        switch (esc) {
          case '"':
          case "\\":
          case "/":
            out += esc;
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = rawText.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new Error(`Invalid unicode escape '\\u${hex}'`);
            }
            pos += 4;
            const unit = Number.parseInt(hex, 16);
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (!rawText.startsWith("\\u", pos)) {
                throw new Error("Lone high UTF-16 surrogate rejected");
              }
              const lowHex = rawText.slice(pos + 2, pos + 6);
              if (!/^[0-9a-fA-F]{4}$/.test(lowHex)) {
                throw new Error("Invalid low UTF-16 surrogate escape");
              }
              const low = Number.parseInt(lowHex, 16);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new Error("Invalid low UTF-16 surrogate range");
              }
              pos += 6;
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new Error("Lone low UTF-16 surrogate rejected");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new Error(`Invalid escape sequence '\\${esc}'`);
        }
      } else if (code >= 0xd800 && code <= 0xdbff) {
        const next = rawText.charCodeAt(pos + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          throw new Error("Lone high UTF-16 surrogate in JSON string rejected");
        }
        out += ch + (rawText[pos + 1] ?? "");
        pos += 2;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        throw new Error("Lone low UTF-16 surrogate in JSON string rejected");
      } else {
        out += ch;
        pos += 1;
      }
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
    const token = rawText.slice(start, pos);
    if (token === "true") return true;
    if (token === "false") return false;
    if (token === "null") return null;
    if (!/^-?(?:0|[1-9]\d*)$/.test(token)) {
      throw new Error(`Invalid or non-integer JSON number '${token}' at ${start}`);
    }
    if (token === "-0") {
      throw new Error("Negative zero (-0) rejected");
    }
    const exact = BigInt(token);
    if (exact < -9_007_199_254_740_991n || exact > 9_007_199_254_740_991n) {
      throw new Error(`JSON integer '${token}' outside IEEE-754 safe range`);
    }
    return Number(token);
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
 * - Rejects non-empty non-`localhost` `file://` authorities (e.g. `file://evil.example/...`)
 * - Iteratively percent-decodes (bounded) and rejects malformed `%`, residual `%2e`/`%2f`/`%5c`, and NUL bytes
 * - Normalizes `\` separators to `/`
 * - Optionally strips a matching `basePrefix`
 * - Rejects Windows drive prefixes (`^[a-zA-Z]:`) on repo-relative paths
 * - Rejects `..` traversal components so untrusted SARIF cannot escape repo root
 */
export function normalizeSarifPath(
  rawUri: string,
  basePrefix?: string | readonly string[],
): string | null {
  let cleaned = rawUri.trim();
  if (cleaned.length === 0) return null;

  if (/^file:\/\//i.test(cleaned)) {
    const afterScheme = cleaned.slice("file://".length);
    const slashIdx = afterScheme.indexOf("/");
    const authority = slashIdx === -1 ? afterScheme : afterScheme.slice(0, slashIdx);
    if (authority.length > 0 && authority.toLowerCase() !== "localhost") {
      return null;
    }
    cleaned = slashIdx === -1 ? "" : afterScheme.slice(slashIdx);
    if (cleaned.length === 0) return null;
  } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(cleaned)) {
    // Reject all non-file:// URI schemes (http:, https:, javascript:, data:, ftp:, file:relative, Windows drives).
    return null;
  }

  let decoded = cleaned;
  for (let pass = 0; pass < 3; pass += 1) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return null;
    }
    if (next === decoded) break;
    decoded = next;
  }
  // Reject encoding layers that have not converged or residual traversal/separator/NUL bytes.
  try {
    if (decodeURIComponent(decoded) !== decoded) {
      return null;
    }
  } catch {
    return null;
  }
  if (/%2e|%2f|%5c|%00/i.test(decoded) || decoded.includes("\0")) {
    return null;
  }
  decoded = decoded.replace(/\\/g, "/");

  if (basePrefix !== undefined) {
    const prefixes = typeof basePrefix === "string" ? [basePrefix] : basePrefix;
    for (const candidate of prefixes) {
      if (candidate.length === 0) continue;
      const normBase = candidate.replace(/\\/g, "/").replace(/\/+$/, "");
      if (decoded.startsWith(`${normBase}/`)) {
        decoded = decoded.slice(normBase.length + 1);
        break;
      }
    }
  }

  // Reject Windows drive prefixes (e.g. `C:/foo`, `C:foo`, or `/C:/foo`) on repo-relative paths (A-14).
  if (/^\/?[a-zA-Z]:/.test(decoded)) {
    return null;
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
  options?: { readonly maxBytes?: number; readonly basePrefix?: string | readonly string[] },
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
  for (let runIndex = 0; runIndex < validated.data.runs.length; runIndex += 1) {
    const run = validated.data.runs[runIndex];
    if (run === undefined) continue;
    const rules = run.tool.driver.rules ?? [];
    for (let resultIndex = 0; resultIndex < run.results.length; resultIndex += 1) {
      const result = run.results[resultIndex];
      if (result === undefined) continue;
      // A-15: Reject out-of-bounds ruleIndex instead of silently downgrading to "warning".
      if (
        result.ruleIndex !== undefined &&
        (result.ruleIndex < 0 || result.ruleIndex >= rules.length)
      ) {
        return {
          ok: false,
          error: `SARIF runs[${runIndex}].results[${resultIndex}].ruleIndex ${result.ruleIndex} is out of bounds (rules length ${rules.length})`,
        };
      }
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
    }
  }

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

/**
 * Atomically opens a regular non-symlink file via `O_NOFOLLOW`, validates `fstat` is a
 * regular file within `maxBytes`, and reads bounded chunks from the open fd (zero TOCTOU, A-21c).
 */
export function readRegularFileNoFollow(
  filePath: string,
  maxBytes: number,
  label: string,
): { readonly ok: true; readonly text: string } | { readonly ok: false; readonly error: string } {
  const noFollowFlag = typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
  const nonBlockFlag = typeof fs.constants.O_NONBLOCK === "number" ? fs.constants.O_NONBLOCK : 0;
  let fd: number;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | noFollowFlag | nonBlockFlag);
  } catch (err: unknown) {
    return {
      ok: false,
      error: `Cannot open ${label} file without following symlinks: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      return { ok: false, error: `${label} input path must be a regular non-symlink file` };
    }
    if (stat.size > maxBytes) {
      return {
        ok: false,
        error: `${label} file (${stat.size} bytes) exceeds cap (${maxBytes} bytes)`,
      };
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, Math.max(1024, maxBytes + 1));
    const scratch = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const read = fs.readSync(fd, scratch, 0, scratch.length, null);
      if (read === 0) break;
      total += read;
      if (total > maxBytes) {
        return {
          ok: false,
          error: `${label} file exceeded cap (${maxBytes} bytes) while reading`,
        };
      }
      chunks.push(Buffer.from(scratch.subarray(0, read)));
    }
    const combined = Buffer.concat(chunks, total);
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(combined);
    } catch (err: unknown) {
      return {
        ok: false,
        error: `${label} file is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    return { ok: true, text };
  } catch (err: unknown) {
    return {
      ok: false,
      error: `Cannot read ${label} file: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/** Reads a local SARIF file enforcing `O_NOFOLLOW` non-symlink open and byte-size cap before parsing. */
export function loadSarifFile(
  filePath: string,
  options?: { readonly maxBytes?: number; readonly basePrefix?: string | readonly string[] },
):
  | { readonly ok: true; readonly document: NormalizedSarifDocument }
  | { readonly ok: false; readonly error: string } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_SARIF_BYTES;
  const loaded = readRegularFileNoFollow(filePath, maxBytes, "SARIF");
  if (!loaded.ok) return loaded;
  return parseAndNormalizeSarif(loaded.text, options);
}

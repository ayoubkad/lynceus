// Destination validation, loopback guard, and Rust-bound authorization contracts
// for `@lynceus/model-transport` (docs/Architecture.md v3.1 §3.3, F-C, F-D, F-E).

import { createHash } from "node:crypto";
import type { NetworkMethod, Operation } from "@lynceus/agent-runtime";

export interface RedactionOutcome {
  readonly redacted_text: string;
  readonly raw_digest: string;
  readonly redacted_digest: string;
  readonly redaction_count: number;
  readonly required_evidence_destroyed: boolean;
  readonly truncated: boolean;
}

export interface PayloadRedactor {
  redactSecrets(rawUtf8: string, isFixDiff: boolean): RedactionOutcome;
}

export interface NetworkAuthConsumer {
  consumeSingleUseAuth(params: {
    readonly operation: Operation;
    readonly destination: string;
    readonly method: NetworkMethod;
    readonly session_id: string;
    readonly payload_digest_hex: string;
    readonly nonce: string;
    readonly now_ms: number;
    readonly local_only: boolean;
  }): boolean;
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function isStrictLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  // Exact loopback forms only — rejects decimal/octal/hex IPv4 tricks and IPv4-mapped IPv6 bypasses.
  return lower === "127.0.0.1" || lower === "localhost" || lower === "::1" || lower === "[::1]";
}

export type DestinationCheckResult =
  | { readonly ok: true; readonly url: URL; readonly isLoopback: boolean }
  | { readonly ok: false; readonly reason: string };

/**
 * Validates an outbound URL against scheme, credential-in-URL, optional `--local-only`
 * loopback enforcement, and explicit operator-approved origin allowlist (§3.3.1, §3.3.3, F-D).
 */
export function validateDestinationUrl(
  rawUrl: string,
  options: {
    readonly localOnly: boolean;
    readonly approvedOrigins: ReadonlySet<string>;
  },
): DestinationCheckResult {
  // Inspect the raw authority BEFORE `new URL()` because WHATWG URL silently normalizes
  // decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), and IPv4-mapped IPv6
  // forms into `127.0.0.1`!
  const authorityMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)/.exec(rawUrl);
  if (authorityMatch === null) {
    return { ok: false, reason: `Malformed destination URL: '${rawUrl}'` };
  }
  const rawScheme = (authorityMatch[1] ?? "").toLowerCase();
  const rawAuthority = authorityMatch[2] ?? "";
  if (rawScheme !== "http" && rawScheme !== "https") {
    return {
      ok: false,
      reason: `Disallowed URL scheme '${rawScheme}:' (only http/https permitted)`,
    };
  }
  if (rawAuthority.includes("@")) {
    return {
      ok: false,
      reason: "Embedded URL credentials are forbidden",
    };
  }
  const rawHost = rawAuthority.startsWith("[")
    ? (rawAuthority.slice(0, rawAuthority.indexOf("]") + 1) || rawAuthority)
    : (rawAuthority.split(":")[0] ?? "");
  const rawHostNoBrackets = rawHost.replace(/^\[|\]$/g, "");
  if (
    /^0x[0-9a-f]+$/i.test(rawHostNoBrackets) ||
    /^\d+$/.test(rawHostNoBrackets) ||
    /^0\d+\./.test(rawHostNoBrackets) ||
    /\.0\d+/.test(rawHostNoBrackets) ||
    /^::ffff:/i.test(rawHostNoBrackets)
  ) {
    return {
      ok: false,
      reason: `Non-canonical or IPv4-mapped host '${rawHost}' rejected`,
    };
  }

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: `Malformed destination URL: '${rawUrl}'` };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return {
      ok: false,
      reason: `Disallowed URL scheme '${url.protocol}' (only http/https permitted)`,
    };
  }
  if (url.username !== "" || url.password !== "") {
    return {
      ok: false,
      reason: "Embedded URL credentials are forbidden",
    };
  }

  const isLoopback = isStrictLoopbackHostname(url.hostname);
  if (options.localOnly && !isLoopback) {
    return {
      ok: false,
      reason: `Remote destination '${url.origin}' blocked by --local-only (F-D)`,
    };
  }
  if (!options.approvedOrigins.has(url.origin)) {
    return {
      ok: false,
      reason: `Destination origin '${url.origin}' is not in the operator-approved allowlist`,
    };
  }
  return { ok: true, url, isLoopback };
}

/** Reads a `Response` body with a strict pre-allocation byte cap (never trusting Content-Length). */
export async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly reason: string }> {
  const clHeader = response.headers.get("content-length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel();
      return {
        ok: false,
        reason: `Declared Content-Length ${declared} exceeds maxBytes ${maxBytes}`,
      };
    }
  }
  if (response.body === null) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return {
        ok: false,
        reason: `Response body exceeded maxBytes ${maxBytes}`,
      };
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: out };
}

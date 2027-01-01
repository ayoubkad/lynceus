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

function validatePort(portRaw: string): boolean {
  if (portRaw.length === 0 || portRaw.length > 5 || portRaw.startsWith("0")) return false;
  if (!/^\d+$/.test(portRaw)) return false;
  const port = Number(portRaw);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isCanonicalIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    if (Number(part) > 255) return false;
  }
  return true;
}

function isNumericIpv4Like(host: string): boolean {
  const trimmed = host.endsWith(".") ? host.slice(0, -1) : host;
  if (trimmed.length === 0) return false;
  const labels = trimmed.split(".");
  return labels.every((l) => /^(?:\d+|0x[0-9a-f]+)$/i.test(l));
}

function isStrictLoopbackHost(rawHost: string): boolean {
  return rawHost === "127.0.0.1" || rawHost === "[::1]" || rawHost.toLowerCase() === "localhost";
}

export type DestinationCheckResult =
  | { readonly ok: true; readonly url: URL; readonly isLoopback: boolean }
  | { readonly ok: false; readonly reason: string };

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

/**
 * Validates an outbound URL against scheme, raw authority hygiene, credential-in-URL,
 * non-canonical IPv4/IPv6 loopback aliases, optional `--local-only` loopback enforcement,
 * and explicit operator-approved origin allowlist (§3.3.1, §3.3.3, F-D, A-05).
 */
export function validateDestinationUrl(
  rawUrl: string,
  options: {
    readonly localOnly: boolean;
    readonly approvedOrigins: ReadonlySet<string>;
  },
): DestinationCheckResult {
  const safeUrl = redactRawUrl(rawUrl);
  if (
    rawUrl.length === 0 ||
    rawUrl.trim() !== rawUrl ||
    rawUrl.includes("\\") ||
    /[\u0000-\u0020\u007f]/.test(rawUrl)
  ) {
    return {
      ok: false,
      reason: `Malformed destination URL containing whitespace, control bytes, or backslash: '${safeUrl}'`,
    };
  }
  if (rawUrl.endsWith("?") || rawUrl.endsWith("#") || rawUrl.includes("?#")) {
    return {
      ok: false,
      reason: `Malformed destination URL with bare trailing query/fragment: '${safeUrl}'`,
    };
  }
  // Inspect the raw authority BEFORE `new URL()` because WHATWG URL silently normalizes
  // short-form (`127.1`), decimal (`2130706433`), hex (`0x7f.0.0.1`), octal (`0177.0.0.1`),
  // and expanded/IPv4-mapped IPv6 forms into `127.0.0.1` / `[::1]`!
  const authorityMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)/.exec(rawUrl);
  if (authorityMatch === null) {
    return { ok: false, reason: `Malformed destination URL: '${safeUrl}'` };
  }
  const rawScheme = (authorityMatch[1] ?? "").toLowerCase();
  const rawAuthority = authorityMatch[2] ?? "";
  if (rawScheme !== "http" && rawScheme !== "https") {
    return {
      ok: false,
      reason: `Disallowed URL scheme '${rawScheme}:' (only http/https permitted)`,
    };
  }
  if (
    rawAuthority.length === 0 ||
    rawAuthority.includes("@") ||
    rawAuthority.includes("%") ||
    !/^[\x21-\x7e]+$/.test(rawAuthority)
  ) {
    return {
      ok: false,
      reason: "Destination authority must be non-empty ASCII without userinfo '@' or '%'",
    };
  }

  let rawHost: string;
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    if (closeIdx <= 1) {
      return { ok: false, reason: `Malformed bracketed IPv6 host in '${safeUrl}'` };
    }
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    const trailing = rawAuthority.slice(closeIdx + 1);
    if (trailing.length > 0) {
      if (!trailing.startsWith(":") || !validatePort(trailing.slice(1))) {
        return { ok: false, reason: `Invalid port in destination URL '${safeUrl}'` };
      }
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
    // M6B-05: Match intake validateStrictHttpAuthority on IPv4-mapped, unspecified,
    // non-canonical loopback, IPv4-compatible, and NAT64 IPv6 literals.
    if (/^::ffff:/i.test(inner) || normHost.includes("::ffff:")) {
      return { ok: false, reason: `IPv4-mapped IPv6 host '${rawHost}' rejected` };
    }
    if (normHost === "::") {
      return { ok: false, reason: `Unspecified IPv6 host '${rawHost}' rejected` };
    }
    if (inner !== "::1" && normHost === "::1") {
      return {
        ok: false,
        reason: `Non-canonical IPv6 loopback host '${rawHost}' rejected`,
      };
    }
    if (/^::\d+\.\d+\.\d+\.\d+$/.test(inner) || (normHost.startsWith("::") && normHost !== "::1")) {
      return { ok: false, reason: `IPv4-compatible IPv6 host '${rawHost}' rejected` };
    }
    if (normHost.startsWith("64:ff9b:")) {
      return { ok: false, reason: `NAT64 IPv6 host '${rawHost}' rejected` };
    }
  } else {
    if (rawAuthority.includes("]")) {
      return { ok: false, reason: `Unmatched ']' in destination URL '${safeUrl}'` };
    }
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx !== -1) {
      const portRaw = rawAuthority.slice(colonIdx + 1);
      if (portRaw.includes(":") || !validatePort(portRaw)) {
        return { ok: false, reason: `Invalid port in destination URL '${safeUrl}'` };
      }
      rawHost = rawAuthority.slice(0, colonIdx);
    } else {
      rawHost = rawAuthority;
    }
    if (
      rawHost.length === 0 ||
      rawHost === "." ||
      rawHost.includes("..") ||
      !/^[A-Za-z0-9.-]+$/.test(rawHost)
    ) {
      return { ok: false, reason: `Invalid host characters in '${safeUrl}'` };
    }
    if (isNumericIpv4Like(rawHost) && !isCanonicalIpv4(rawHost)) {
      return {
        ok: false,
        reason: `Non-canonical IPv4 host '${rawHost}' rejected`,
      };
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
    return { ok: false, reason: `Malformed destination URL: '${safeUrl}'` };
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

  const isLoopback = isStrictLoopbackHost(rawHost);
  if (!isLoopback && rawScheme !== "https") {
    return {
      ok: false,
      reason: `Plaintext http:// is forbidden for non-loopback destination '${url.origin}' (https:// required)`,
    };
  }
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
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | {
      readonly ok: false;
      readonly code: "ResponseTooLarge" | "InvalidProviderResponse";
      readonly reason: string;
    }
> {
  const clHeader = response.headers.get("content-length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      return {
        ok: false,
        code: "ResponseTooLarge",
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
  let completed = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        completed = true;
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        return {
          ok: false,
          code: "ResponseTooLarge",
          reason: `Response body exceeded maxBytes ${maxBytes}`,
        };
      }
      chunks.push(value);
    }
  } catch (err: unknown) {
    return {
      ok: false,
      code: "InvalidProviderResponse",
      reason: `Failed reading provider response stream: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    if (!completed) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // Lock may already be released after cancellation/error.
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: out };
}

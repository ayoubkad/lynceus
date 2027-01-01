// Production Rust-authorized HTTP adapter implementing `@lynceus/intake`'s
// `AuthorizedIntakeHttpPort` (docs/Architecture.md v3.1 §3.3, §4.2, A2, F-C, F-D, W-E).
//
// Architectural boundary: lives inside `packages/cli` so `@lynceus/intake` never depends
// on `@lynceus/model-transport` or native bridges.

import { createHash } from "node:crypto";
import { validateStrictHttpAuthority, type AuthorizedIntakeHttpPort } from "@lynceus/intake";
import type { PolicyEngineBridgeHandle } from "./native.js";

const DEFAULT_MAX_TIMEOUT_MS = 30_000;
const FORBIDDEN_PROXY_ENV_KEYS_LOWER = new Set([
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "node_use_env_proxy",
]);
const EMPTY_SHA256_HEX = createHash("sha256").update("").digest("hex");

export const validateIntakeDestinationUrl = validateStrictHttpAuthority;

function redactUrlForError(url: URL): string {
  return `${url.origin}${url.pathname}`;
}

export class IntakeFetchError extends Error {
  constructor(
    public readonly code:
      | "LocalOnlyViolation"
      | "ProxyBlocked"
      | "RedirectBlocked"
      | "OriginBlocked"
      | "AuthorizationDenied"
      | "ResponseTooLarge"
      | "Timeout"
      | "TransportError",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "IntakeFetchError";
  }
}

export interface AuthorizedIntakeHttpPortOptions {
  readonly policy: PolicyEngineBridgeHandle;
  readonly allowedOrigins?: ReadonlySet<string>;
  readonly timeoutMs?: number;
  readonly clockMs?: () => number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly onAuthConsumed?: (nonce: string, destination: string) => void;
}

/**
 * Creates a Rust-authorized HTTP GET adapter for advisory and Tier 2 fix-commit fetches.
 * Enforces single-use Rust auth (`issueSingleUseNetworkAuth` -> `authorizeSingleUseNetwork`),
 * `--local-only`, proxy blocking, redirect blocking, timeout, bounded reads, and fatal UTF-8.
 */
export function createAuthorizedIntakeHttpPort(
  options: AuthorizedIntakeHttpPortOptions,
): AuthorizedIntakeHttpPort {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const clockMs = options.clockMs ?? (() => Date.now());
  const rawTimeout = options.timeoutMs ?? 15_000;

  return {
    async fetchText(params) {
      if (params.method !== "GET") {
        return { ok: false, reason: "AuthorizationDenied: intake HTTP port allows GET only" };
      }
      if (!Number.isFinite(rawTimeout) || rawTimeout <= 0) {
        return {
          ok: false,
          reason: `TransportError: invalid timeout_ms '${String(rawTimeout)}' (must be finite positive number)`,
        };
      }
      if (!Number.isFinite(params.maxBytes) || params.maxBytes <= 0) {
        return { ok: false, reason: "TransportError: maxBytes must be a finite positive integer" };
      }
      if (params.payloadDigestHex !== EMPTY_SHA256_HEX) {
        return {
          ok: false,
          reason: "AuthorizationDenied: GET request payloadDigestHex must equal SHA-256 of empty body",
        };
      }

      const activeEnv = options.env ?? process.env;
      for (const [key, val] of Object.entries(activeEnv)) {
        if (
          FORBIDDEN_PROXY_ENV_KEYS_LOWER.has(key.toLowerCase()) &&
          val !== undefined &&
          val.length > 0
        ) {
          return {
            ok: false,
            reason: `ProxyBlocked: implicit proxy environment variable '${key}' is forbidden during intake fetch`,
          };
        }
      }

      const urlCheck = validateIntakeDestinationUrl(params.url);
      if (!urlCheck.ok) {
        return { ok: false, reason: `OriginBlocked: ${urlCheck.reason}` };
      }
      const url = urlCheck.url;
      if (params.localOnly && !urlCheck.isLoopback) {
        return {
          ok: false,
          reason: `LocalOnlyViolation: remote intake destination '${url.origin}' blocked by --local-only`,
        };
      }
      if (options.allowedOrigins !== undefined && !options.allowedOrigins.has(url.origin)) {
        return {
          ok: false,
          reason: `OriginBlocked: destination origin '${url.origin}' is not in operator allowlist`,
        };
      }

      const destinationStr = url.toString();
      const nowMs = clockMs();
      try {
        options.policy.issueSingleUseNetworkAuth(
          JSON.stringify({
            operation: "IntelFetch",
            destination: destinationStr,
            method: "GET",
            session_id: params.sessionId,
            payload_digest_hex: params.payloadDigestHex,
            nonce: params.nonce,
            expires_at_ms: params.expiresAtMs,
          }),
        );
        const consumed = options.policy.authorizeSingleUseNetwork(
          "IntelFetch",
          destinationStr,
          "GET",
          params.sessionId,
          params.payloadDigestHex,
          params.nonce,
          nowMs,
          params.localOnly,
        );
        if (!consumed) {
          return {
            ok: false,
            reason: "AuthorizationDenied: Rust single-use network authorization returned false",
          };
        }
        options.onAuthConsumed?.(params.nonce, destinationStr);
      } catch (err: unknown) {
        return {
          ok: false,
          reason: `AuthorizationDenied: ${err instanceof Error ? err.message : "Rust authorization rejected"}`,
        };
      }

      const timeoutMs = Math.min(Math.max(100, rawTimeout), DEFAULT_MAX_TIMEOUT_MS);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let response: Response;
      try {
        response = await fetchImpl(destinationStr, {
          method: "GET",
          redirect: "error",
          signal: controller.signal,
          headers: { accept: "application/json" },
        });
      } catch (err: unknown) {
        clearTimeout(timer);
        const msg = err instanceof Error ? err.message : "network fetch failed";
        const causeMsg =
          err instanceof Error && err.cause instanceof Error ? err.cause.message : "";
        const combined = `${msg} ${causeMsg}`.trim();
        if (/redirect/i.test(combined)) {
          return {
            ok: false,
            reason: `RedirectBlocked: HTTP redirect blocked for '${redactUrlForError(url)}'`,
          };
        }
        if (err instanceof Error && (err.name === "AbortError" || err.name === "TimeoutError")) {
          return {
            ok: false,
            reason: `Timeout: intake request to '${redactUrlForError(url)}' timed out after ${timeoutMs}ms`,
          };
        }
        return {
          ok: false,
          reason: `TransportError: request to '${redactUrlForError(url)}' failed`,
        };
      }

      try {
        if (response.status >= 300 && response.status < 400) {
          await response.body?.cancel().catch(() => {});
          return {
            ok: false,
            reason: `RedirectBlocked: HTTP ${response.status} redirect explicitly rejected for '${redactUrlForError(url)}'`,
          };
        }
        if (!response.ok) {
          await response.body?.cancel().catch(() => {});
          return {
            ok: false,
            reason: `TransportError: intake HTTP status ${response.status} from '${redactUrlForError(url)}'`,
          };
        }

        const clHeader = response.headers.get("content-length");
        if (clHeader !== null) {
          const declared = Number(clHeader);
          if (Number.isFinite(declared) && declared > params.maxBytes) {
            await response.body?.cancel().catch(() => {});
            return {
              ok: false,
              reason: `ResponseTooLarge: declared Content-Length ${declared} exceeds maxBytes ${params.maxBytes}`,
            };
          }
        }
        if (response.body === null) {
          return { ok: true, body: "" };
        }

        let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
        const chunks: Uint8Array[] = [];
        let total = 0;
        let completed = false;
        try {
          reader = response.body.getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) {
              completed = true;
              break;
            }
            total += value.byteLength;
            if (total > params.maxBytes) {
              return {
                ok: false,
                reason: `ResponseTooLarge: intake response exceeded maxBytes ${params.maxBytes}`,
              };
            }
            chunks.push(value);
          }
        } catch (err: unknown) {
          if (
            controller.signal.aborted ||
            (err instanceof Error && (err.name === "AbortError" || err.name === "TimeoutError"))
          ) {
            return {
              ok: false,
              reason: `Timeout: intake request to '${redactUrlForError(url)}' timed out after ${timeoutMs}ms`,
            };
          }
          return {
            ok: false,
            reason: `TransportError: intake response stream failed for '${redactUrlForError(url)}'`,
          };
        } finally {
          if (reader !== undefined) {
            if (!completed) {
              await reader.cancel().catch(() => {});
            }
            try {
              reader.releaseLock();
            } catch {
              // Lock may already be released after cancellation/error.
            }
          }
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        try {
          const decoded = new TextDecoder("utf-8", { fatal: true }).decode(merged);
          return { ok: true, body: decoded };
        } catch {
          return {
            ok: false,
            reason: "TransportError: intake response body is not valid UTF-8",
          };
        }
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

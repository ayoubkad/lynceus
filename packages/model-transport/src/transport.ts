// Authorized single-use HTTP model transport implementing `@lynceus/agent-runtime`'s
// `ModelAdapter` port (docs/Architecture.md v3.1 §3.3.2–3.3.4, §5.2, F-C, F-D, F-E).
//
// Guarantees:
// - Validates `SingleUseAuthEnvelope` strictly.
// - Redacts payload via Rust `SecretRedactor` before digest check and dispatch (F-E).
// - Enforces `--local-only` and operator allowlist BEFORE opening any socket (F-D).
// - Atomically consumes single-use auth via Rust `PolicyEngineBridge` before fetch (F-C).
// - Disables HTTP redirects (`redirect: "error"` + explicit 3xx rejection), implicit retries,
//   implicit proxies, and silent fallback providers (F-D).
// - Bounds response size and timeout; never leaks credentials to `agent-runtime`.

import {
  SingleUseAuthEnvelopeSchema,
  safeParseUnknown,
  type ModelAdapter,
  type ModelAdapterResult,
  type ModelRequest,
} from "@lynceus/agent-runtime";
import {
  buildProviderHeaders,
  buildProviderPayloadObject,
  parseProviderResponse,
  type DestinationConfig,
} from "./adapters.js";
import {
  readBoundedResponseBytes,
  sha256Hex,
  validateDestinationUrl,
  type NetworkAuthConsumer,
  type PayloadRedactor,
} from "./auth.js";

const DEFAULT_MAX_REQUEST_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_TIMEOUT_MS = 30_000;
const FORBIDDEN_PROXY_ENV_KEYS_LOWER = new Set([
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "node_use_env_proxy",
]);

export interface AuthorizedModelTransportOptions {
  readonly destinations: ReadonlyMap<string, DestinationConfig>;
  readonly authConsumer: NetworkAuthConsumer;
  readonly redactor: PayloadRedactor;
  readonly localOnly: boolean;
  readonly maxRequestBytes?: number;
  readonly maxResponseBytes?: number;
  readonly clockMs: () => number;
  /** Optional injectable fetch strictly for testing; defaults to Node built-in `fetch`. */
  readonly fetchImpl?: typeof globalThis.fetch;
  /** Optional environment map override for testing; defaults to `process.env`. */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export class AuthorizedModelTransport implements ModelAdapter {
  private readonly approvedOrigins: ReadonlySet<string>;
  private readonly maxRequestBytes: number;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(private readonly opts: AuthorizedModelTransportOptions) {
    const origins = new Set<string>();
    for (const dest of opts.destinations.values()) {
      try {
        origins.add(new URL(dest.endpoint_url).origin);
      } catch {
        // Malformed configured destinations are rejected during dispatch.
      }
    }
    this.approvedOrigins = origins;
    this.maxRequestBytes = opts.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES;
    this.maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  }

  async invoke(request: ModelRequest): Promise<ModelAdapterResult> {
    // 1. Validate single-use authorization envelope strictly.
    const envCheck = safeParseUnknown(SingleUseAuthEnvelopeSchema, request.auth_envelope);
    if (!envCheck.ok) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: `Invalid SingleUseAuthEnvelope: ${envCheck.error}`,
      };
    }
    const authEnv = envCheck.data;

    // 2. Resolve operator-configured destination (no dynamic URLs from models, §3.3.1).
    const dest = this.opts.destinations.get(request.destination_id);
    if (dest === undefined) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: `Unknown operator destination '${request.destination_id}'`,
      };
    }
    if (authEnv.destination !== dest.endpoint_url) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: "Single-use auth destination does not match operator destination endpoint",
      };
    }
    if (authEnv.operation !== "ModelCall" || authEnv.method !== "POST") {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: "Model transport requires operation='ModelCall' and method='POST'",
      };
    }

    // 3. Enforce `--local-only`, implicit-proxy block, and allowlist BEFORE any socket or credential access (F-D, A-05).
    const activeEnv = this.opts.env ?? process.env;
    for (const [proxyKey, val] of Object.entries(activeEnv)) {
      if (
        FORBIDDEN_PROXY_ENV_KEYS_LOWER.has(proxyKey.toLowerCase()) &&
        val !== undefined &&
        val.length > 0
      ) {
        return {
          ok: false,
          code: "ProxyBlocked",
          reason: `Implicit proxy environment variable '${proxyKey}' is forbidden during model dispatch (A-05)`,
        };
      }
    }
    const urlCheck = validateDestinationUrl(dest.endpoint_url, {
      localOnly: this.opts.localOnly,
      approvedOrigins: this.approvedOrigins,
    });
    if (!urlCheck.ok) {
      return {
        ok: false,
        code: "LocalOnlyBlocked",
        reason: urlCheck.reason,
      };
    }
    if (this.opts.localOnly && !dest.is_local_loopback) {
      return {
        ok: false,
        code: "LocalOnlyBlocked",
        reason: `Destination '${dest.id}' is not marked local loopback under --local-only`,
      };
    }

    // 4. Redact outbound request payload via Rust SecretRedactor BEFORE digest check (F-E).
    const rawPayloadObj = buildProviderPayloadObject(dest.provider, request);
    const rawPayloadJson = JSON.stringify(rawPayloadObj);
    const redacted = this.opts.redactor.redactSecrets(rawPayloadJson, false);
    if (redacted.required_evidence_destroyed) {
      return {
        ok: false,
        code: "RedactionBlocked",
        reason: "Secret redaction altered required structured payload fields",
      };
    }
    if (!Number.isFinite(request.timeout_ms) || request.timeout_ms <= 0) {
      return {
        ok: false,
        code: "TransportError",
        reason: `Invalid timeout_ms '${String(request.timeout_ms)}': must be a finite positive number`,
      };
    }

    const redactedBytes = Buffer.from(redacted.redacted_text, "utf8");
    if (redactedBytes.byteLength > this.maxRequestBytes) {
      return {
        ok: false,
        code: "TransportError",
        reason: `Outbound request payload (${redactedBytes.byteLength} bytes) exceeds maxRequestBytes (${this.maxRequestBytes})`,
      };
    }
    const actualDigest = sha256Hex(redactedBytes);
    if (actualDigest !== redacted.redacted_digest) {
      return {
        ok: false,
        code: "RedactionBlocked",
        reason: "Redacted payload SHA-256 digest disagreed with Rust SecretRedactor",
      };
    }
    if (actualDigest !== authEnv.payload_digest) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: "payload_digest does not match exact redacted payload bytes (§3.3.2)",
      };
    }

    // 5. Atomically consume single-use authorization in Rust BEFORE opening a socket (F-C).
    let consumed = false;
    try {
      consumed = this.opts.authConsumer.consumeSingleUseAuth({
        operation: authEnv.operation,
        destination: authEnv.destination,
        method: authEnv.method,
        session_id: authEnv.session_id,
        payload_digest_hex: actualDigest,
        nonce: authEnv.nonce,
        now_ms: this.opts.clockMs(),
        local_only: this.opts.localOnly,
      });
    } catch (err: unknown) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: err instanceof Error ? err.message : "Rust authorization rejected",
      };
    }
    if (!consumed) {
      return {
        ok: false,
        code: "AuthorizationDenied",
        reason: "Rust authorization returned false",
      };
    }

    // 6. Attach destination-scoped credentials strictly post-authorization and dispatch once.
    const headers = buildProviderHeaders(dest);
    const timeoutMs = Math.min(Math.max(100, request.timeout_ms), DEFAULT_MAX_TIMEOUT_MS);

    let response: Response;
    try {
      response = await this.fetchImpl(urlCheck.url.toString(), {
        method: "POST",
        headers,
        body: redactedBytes,
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Network fetch failed";
      const causeMsg =
        err instanceof Error && err.cause instanceof Error ? err.cause.message : "";
      const combined = `${msg} ${causeMsg}`.trim();
      if (/redirect/i.test(combined)) {
        return {
          ok: false,
          code: "RedirectBlocked",
          reason: `HTTP redirect blocked: ${combined}`,
        };
      }
      if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
        return { ok: false, code: "Timeout", reason: `Model request timed out after ${timeoutMs}ms` };
      }
      return { ok: false, code: "TransportError", reason: combined };
    }

    // Explicit 3xx rejection defense-in-depth in addition to `redirect: "error"` (F-D).
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      return {
        ok: false,
        code: "RedirectBlocked",
        reason: `HTTP ${response.status} redirect explicitly rejected (no implicit redirect follow)`,
      };
    }
    if (!response.ok) {
      await response.body?.cancel();
      return {
        ok: false,
        code: "TransportError",
        reason: `Provider HTTP error ${response.status} (zero implicit retry/fallback)`,
      };
    }

    const bounded = await readBoundedResponseBytes(response, this.maxResponseBytes);
    if (!bounded.ok) {
      return { ok: false, code: bounded.code, reason: bounded.reason };
    }
    let responseText: string;
    try {
      responseText = new TextDecoder("utf-8", { fatal: true }).decode(bounded.bytes);
    } catch (err: unknown) {
      return {
        ok: false,
        code: "InvalidProviderResponse",
        reason: `Provider response body is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    const parsed = parseProviderResponse(dest, request.model_id, responseText, this.maxResponseBytes);
    if (!parsed.ok) {
      return { ok: false, code: "InvalidProviderResponse", reason: parsed.reason };
    }
    return { ok: true, response: parsed.envelope };
  }
}

/**
 * Helper computing the exact redacted payload bytes & SHA-256 digest used when issuing
 * single-use Rust authorizations before dispatch (zero secret leakage).
 */
export function computeAuthorizedRequestDigest(
  dest: DestinationConfig,
  request: Omit<ModelRequest, "auth_envelope">,
  redactor: PayloadRedactor,
): { readonly payload_digest_hex: string; readonly redacted_text: string } {
  const dummyRequest: ModelRequest = {
    ...request,
    auth_envelope: {
      operation: "ModelCall",
      destination: dest.endpoint_url,
      method: "POST",
      session_id: "pending" as ModelRequest["auth_envelope"]["session_id"],
      payload_digest: "0".repeat(64) as ModelRequest["auth_envelope"]["payload_digest"],
      nonce: "pending",
      expires_at_ms: 0,
    },
  };
  const rawJson = JSON.stringify(buildProviderPayloadObject(dest.provider, dummyRequest));
  const red = redactor.redactSecrets(rawJson, false);
  return {
    payload_digest_hex: red.redacted_digest,
    redacted_text: red.redacted_text,
  };
}

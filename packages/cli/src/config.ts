// Operator configuration, key management, and out-of-repo guards
// (docs/Architecture.md v3.1 §3.1, §10.1, §11.1).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import {
  parseJsonRejectDuplicates,
  type RoleRouteSpec,
  type RoleRoutingConfig,
} from "@lynceus/agent-runtime";
import { readRegularFileNoFollow, validateStrictHttpAuthority } from "@lynceus/intake";
import type { DestinationConfig, ProviderKind } from "@lynceus/model-transport";
import type { PolicyEngineBridgeHandle } from "./native.js";

export const DEFAULT_POLICY_VERSION = "lynceus-policy/v3.1";
export const DEFAULT_KEY_ID = "operator-v1";
export const DEFAULT_MAX_SEAL_RETRIES = 3;
export const DEFAULT_MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_SEAL_BYTES = 64 * 1024;
export const DEFAULT_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
export const MAX_U32_TOKENS = 4_294_967_295;

export const DEFAULT_MODEL_BUDGETS = {
  max_steps: 16,
  max_total_tokens: 64_000,
  timeout_ms: 30_000,
  max_response_bytes: 2 * 1024 * 1024,
} as const;

const FORBIDDEN_INLINE_SECRET_KEYS = new Set([
  "apikey",
  "token",
  "accesstoken",
  "authtoken",
  "bearertoken",
  "authheader",
  "headers",
  "secret",
  "clientsecret",
  "authorization",
  "password",
  "passwd",
  "privatekey",
  "xapikey",
]);

function normalizeSecretKey(key: string): string {
  return key.toLowerCase().replace(/[-_]/g, "");
}

export class LocalOnlyViolationError extends Error {
  public readonly code = "LocalOnlyViolation" as const;

  constructor(message: string) {
    super(`LocalOnlyViolation: ${message}`);
    this.name = "LocalOnlyViolationError";
  }
}

export const ModelProviderSchema = z.enum([
  "openai",
  "anthropic",
  "google",
  "openai_compatible",
]);
export type ConfigModelProvider = z.infer<typeof ModelProviderSchema>;

export const ModelToolModeSchema = z.enum(["native", "json-action"]);
export const EnvVarNameSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Z_][A-Z0-9_]*$/, "api_key_env must match ^[A-Z_][A-Z0-9_]*$");

export const ModelEndpointUrlSchema = z
  .string()
  .min(1)
  .max(2048)
  .superRefine((raw, ctx) => {
    const check = validateStrictHttpAuthority(raw);
    if (!check.ok) {
      ctx.addIssue({ code: "custom", message: check.reason });
      return;
    }
    if (
      raw.includes("?") ||
      raw.includes("#") ||
      check.url.search !== "" ||
      check.url.hash !== ""
    ) {
      ctx.addIssue({
        code: "custom",
        message: "model endpoint URL must not include query parameters or fragments",
      });
    }
  });

export const ModelRoleProfileSchema = z
  .strictObject({
    provider: ModelProviderSchema,
    endpoint: ModelEndpointUrlSchema,
    model_id: z
      .string()
      .min(1)
      .max(256)
      .refine(
        (s) => s.trim().length > 0 && !/[\u0000-\u001f\u007f]/.test(s),
        "model_id must be a non-empty bounded string without control characters",
      ),
    model_family: z
      .string()
      .min(1)
      .max(128)
      .refine(
        (s) => s.trim().length > 0 && !/[\u0000-\u001f\u007f]/.test(s),
        "model_family must be a non-empty bounded string without control characters",
      )
      .optional(),
    tool_mode: ModelToolModeSchema.optional(),
    api_key_env: EnvVarNameSchema.optional(),
  })
  .superRefine((profile, ctx) => {
    const check = validateStrictHttpAuthority(profile.endpoint);
    if (check.ok && !check.isLoopback && profile.api_key_env === undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["api_key_env"],
        message: "api_key_env is required for non-loopback remote model endpoints",
      });
    }
  });
export type ModelRoleProfile = z.infer<typeof ModelRoleProfileSchema>;

const safePositiveInt = (min: number, max: number) =>
  z
    .number()
    .refine(
      (n) => Number.isFinite(n) && Number.isSafeInteger(n) && n >= min && n <= max,
      `must be a finite safe integer in [${min}, ${max}]`,
    );

export const ModelBudgetsSchema = z.strictObject({
  max_steps: safePositiveInt(1, 1_000),
  max_total_tokens: safePositiveInt(1, MAX_U32_TOKENS),
  timeout_ms: safePositiveInt(100, 30_000),
  max_response_bytes: safePositiveInt(1024, 16 * 1024 * 1024),
});
export type ModelBudgetsConfig = z.infer<typeof ModelBudgetsSchema>;

export const ModelsConfigSchema = z.strictObject({
  investigator: ModelRoleProfileSchema,
  skeptic: ModelRoleProfileSchema,
  quarantined: ModelRoleProfileSchema.optional(),
  patch_generator: ModelRoleProfileSchema.optional(),
  budgets: ModelBudgetsSchema.optional(),
});
export type ModelsConfig = z.infer<typeof ModelsConfigSchema>;

function assertNoInlineSecrets(value: unknown, pathLabel = "$"): void {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoInlineSecrets(value[i], `${pathLabel}[${i}]`);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      if (FORBIDDEN_INLINE_SECRET_KEYS.has(normalizeSecretKey(key))) {
        throw new Error(
          `Inline secret field '${key}' at '${pathLabel}' is forbidden in config.json; use api_key_env to reference an environment variable`,
        );
      }
      assertNoInlineSecrets(val, `${pathLabel}.${key}`);
    }
  }
}

export function assertModelsAllowedUnderLocalOnly(models: ModelsConfig): void {
  const entries: ReadonlyArray<readonly [string, ModelRoleProfile | undefined]> = [
    ["investigator", models.investigator],
    ["skeptic", models.skeptic],
    ["quarantined", models.quarantined],
    ["patch_generator", models.patch_generator],
  ];
  for (const [role, profile] of entries) {
    if (profile === undefined) continue;
    const check = validateStrictHttpAuthority(profile.endpoint);
    if (!check.ok) {
      throw new LocalOnlyViolationError(
        `invalid model endpoint for role '${role}': ${check.reason}`,
      );
    }
    if (!check.isLoopback) {
      throw new LocalOnlyViolationError(
        `remote model endpoint '${check.url.origin}' for role '${role}' blocked by --local-only`,
      );
    }
  }
}

function mapProviderKind(provider: ConfigModelProvider): ProviderKind {
  return provider === "openai_compatible" ? "local_openai_compat" : provider;
}

function deriveModelFamily(profile: ModelRoleProfile): string {
  if (profile.model_family !== undefined) {
    return profile.model_family;
  }
  const base = profile.model_id.split(":")[0] ?? profile.model_id;
  return base.trim().toLowerCase() || profile.provider;
}

export interface ResolvedModelsRouting {
  readonly destinations: ReadonlyMap<string, DestinationConfig>;
  readonly routing: RoleRoutingConfig;
  readonly patchGeneratorConfigured: boolean;
  readonly maxSteps: number;
  readonly maxTotalTokens: number;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
}

/**
 * Resolves validated `config.json` `models` routing into transport destinations and role routes.
 * Enforces `--local-only` BEFORE reading any API key from `env` or returning destinations.
 */
export function resolveModelsConfigToProvider(
  models: ModelsConfig,
  options: {
    readonly localOnly: boolean;
    readonly env?: Readonly<Record<string, string | undefined>>;
  },
): ResolvedModelsRouting {
  if (options.localOnly) {
    assertModelsAllowedUnderLocalOnly(models);
  }
  const env = options.env ?? process.env;
  const destinations = new Map<string, DestinationConfig>();
  const registerRole = (
    role: RoleRouteSpec["role"],
    profile: ModelRoleProfile,
  ): RoleRouteSpec => {
    const check = validateStrictHttpAuthority(profile.endpoint);
    if (!check.ok) {
      throw new Error(`Invalid model endpoint for role '${role}': ${check.reason}`);
    }
    if (options.localOnly && !check.isLoopback) {
      throw new LocalOnlyViolationError(
        `remote model endpoint '${check.url.origin}' for role '${role}' blocked by --local-only`,
      );
    }
    let apiKey: string | undefined;
    if (profile.api_key_env !== undefined) {
      const val = env[profile.api_key_env];
      if (val !== undefined && val.length > 0) {
        if (val.trim().length === 0) {
          throw new Error(
            `Missing required environment variable '${profile.api_key_env}' (whitespace-only) for model endpoint '${check.url.origin}'`,
          );
        } else if (!/^[\x21-\x7e]+$/.test(val)) {
          throw new Error(
            `Invalid environment variable '${profile.api_key_env}': API key must contain printable non-whitespace ASCII characters only`,
          );
        } else {
          apiKey = val;
        }
      } else if (!check.isLoopback) {
        throw new Error(
          `Missing required environment variable '${profile.api_key_env}' for remote model endpoint '${check.url.origin}'`,
        );
      }
    } else if (!check.isLoopback) {
      throw new Error(
        `api_key_env is required for remote model endpoint '${check.url.origin}'`,
      );
    }
    const provider = mapProviderKind(profile.provider);
    const modelFamily = deriveModelFamily(profile);
    const destId = `cfg-${role}`;
    destinations.set(destId, {
      id: destId,
      provider,
      endpoint_url: profile.endpoint,
      model_family: modelFamily,
      is_local_loopback: check.isLoopback,
      ...(apiKey !== undefined ? { api_key: apiKey } : {}),
    });
    return {
      role,
      provider,
      model_id: profile.model_id,
      model_family: modelFamily,
      tool_mode: profile.tool_mode ?? "json-action",
      destination_id: destId,
    };
  };

  const investigator = registerRole("investigator", models.investigator);
  const skeptic = registerRole("skeptic", models.skeptic);
  const quarantined = registerRole("quarantined", models.quarantined ?? models.investigator);
  const patchGeneratorProfile = models.patch_generator;
  const patchGenerator =
    patchGeneratorProfile !== undefined
      ? registerRole("patch_generator", patchGeneratorProfile)
      : {
          ...investigator,
          role: "patch_generator" as const,
        };
  const budgets = models.budgets ?? DEFAULT_MODEL_BUDGETS;

  return {
    destinations,
    routing: {
      quarantined,
      investigator,
      skeptic,
      patch_generator: patchGenerator,
    },
    patchGeneratorConfigured: patchGeneratorProfile !== undefined,
    maxSteps: budgets.max_steps,
    maxTotalTokens: budgets.max_total_tokens,
    timeoutMs: budgets.timeout_ms,
    maxResponseBytes: budgets.max_response_bytes,
  };
}

export const OperatorPolicySpecSchema = z.strictObject({
  version: z.string().min(1),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
  max_seal_retries: z.number().int().min(1).max(32),
  allow_unverified_guidance_tier3: z.boolean(),
  is_watch_mode: z.boolean(),
});

export const DEFAULT_SANDBOX_USER = "65532:65532";
export const DEFAULT_SANDBOX_CPU_CORES = 1;
export const DEFAULT_SANDBOX_MEMORY_MB = 512;
export const DEFAULT_SANDBOX_PIDS_LIMIT = 128;
export const DEFAULT_SANDBOX_WORK_TMPFS_MB = 128;
export const DEFAULT_SANDBOX_TIMEOUT_MS = 30_000;
export const DEFAULT_SANDBOX_MAX_LOG_BYTES = 65_536;
export const DEFAULT_SANDBOX_MAX_REPAIR_ATTEMPTS = 2;

const DIGEST_PINNED_IMAGE_RE = /^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$/;
const NUMERIC_UID_GID_RE = /^[1-9][0-9]*:[1-9][0-9]*$/;
const SHELL_BINARIES = new Set([
  "sh",
  "bash",
  "ash",
  "dash",
  "zsh",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
]);
const EXEC_WRAPPERS = new Set([
  "env",
  "nohup",
  "timeout",
  "stdbuf",
  "nice",
  "command",
  "exec",
  "setsid",
  "busybox",
]);

function isValidPinnedImageRef(raw: string): boolean {
  if (!DIGEST_PINNED_IMAGE_RE.test(raw)) return false;
  const atIdx = raw.indexOf("@sha256:");
  if (atIdx <= 0) return false;
  const repo = raw.slice(0, atIdx);
  if (
    repo.startsWith("/") ||
    repo.endsWith("/") ||
    repo.includes("//") ||
    repo.includes("\\")
  ) {
    return false;
  }
  for (const seg of repo.split("/")) {
    if (
      seg.length === 0 ||
      seg === "." ||
      seg === ".." ||
      seg.startsWith(".") ||
      seg.endsWith(".")
    ) {
      return false;
    }
  }
  return true;
}

function isTimeoutDurationToken(tok: string): boolean {
  const num = /[smhd]$/.test(tok) ? tok.slice(0, -1) : tok;
  return num.length > 0 && /[0-9]/.test(num) && /^[0-9.]+$/.test(num);
}

function isShellExecFlagToken(arg: string, prog: string): boolean {
  const low = arg.toLowerCase();
  if (low === "/c" || arg === "-c") return true;
  if (
    prog === "powershell" ||
    prog === "powershell.exe" ||
    prog === "pwsh" ||
    prog === "pwsh.exe"
  ) {
    if (low === "-command" || low === "-encodedcommand" || low === "-enc" || low === "-c") {
      return true;
    }
  }
  return /^-[A-Za-z]+$/.test(arg) && arg.includes("c");
}

type ShortFlagOutcome = "continue" | "consumes_next_arg" | "forbidden_split_string";

function classifyWrapperShortFlags(prog: string, tok: string): ShortFlagOutcome {
  if (!tok.startsWith("-") || tok.startsWith("--") || tok.length <= 1) {
    return "continue";
  }
  const flags = tok.slice(1);
  for (let i = 0; i < flags.length; i += 1) {
    const ch = flags[i];
    if (prog === "env" && ch === "S") {
      return "forbidden_split_string";
    }
    const takesValue =
      (prog === "env" && (ch === "u" || ch === "C" || ch === "a")) ||
      (prog === "timeout" && (ch === "s" || ch === "k")) ||
      (prog === "nice" && ch === "n") ||
      (prog === "exec" && ch === "a") ||
      (prog === "stdbuf" && (ch === "i" || ch === "o" || ch === "e"));
    if (takesValue) {
      return i + 1 === flags.length ? "consumes_next_arg" : "continue";
    }
  }
  return "continue";
}

function isShellWrapperArgv(argv: readonly string[]): boolean {
  let idx = 0;
  while (idx < argv.length) {
    const raw = argv[idx];
    if (raw === undefined) return false;
    const prog = raw.split(/[\\/]/).pop()?.toLowerCase() ?? "";
    if (EXEC_WRAPPERS.has(prog)) {
      idx += 1;
      while (idx < argv.length) {
        const tok = argv[idx];
        if (tok === undefined) return false;
        if (tok === "--") {
          idx += 1;
          break;
        }
        if (prog === "env" && tok.includes("=") && !tok.startsWith("-")) {
          idx += 1;
          continue;
        }
        if (prog === "env" && (tok === "--split-string" || tok.startsWith("--split-string="))) {
          return true;
        }
        if (prog === "timeout" && isTimeoutDurationToken(tok)) {
          idx += 1;
          continue;
        }
        if (tok.startsWith("-") && tok.length > 1) {
          const longTakesValue =
            tok === "--unset" ||
            tok === "--chdir" ||
            tok === "--argv0" ||
            tok === "--signal" ||
            tok === "--kill-after" ||
            tok === "--adjustment" ||
            tok === "--input" ||
            tok === "--output" ||
            tok === "--error";
          if (longTakesValue) {
            idx += 2;
            continue;
          }
          const outcome = classifyWrapperShortFlags(prog, tok);
          if (outcome === "forbidden_split_string") {
            return true;
          }
          idx += outcome === "consumes_next_arg" && idx + 1 < argv.length ? 2 : 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (SHELL_BINARIES.has(prog)) {
      return argv.slice(idx + 1).some((arg) => isShellExecFlagToken(arg, prog));
    }
    return false;
  }
  return false;
}

export function parseNumericSandboxUser(user: string): { readonly uid: number; readonly gid: number } {
  if (!NUMERIC_UID_GID_RE.test(user)) {
    throw new Error(`Invalid sandbox user '${user}': must be non-root numeric '<uid>:<gid>' with uid>0 and gid>0`);
  }
  const [uidStr, gidStr] = user.split(":");
  const uid = Number(uidStr);
  const gid = Number(gidStr);
  if (
    !Number.isSafeInteger(uid) ||
    !Number.isSafeInteger(gid) ||
    uid <= 0 ||
    gid <= 0 ||
    uid > 4_294_967_294 ||
    gid > 4_294_967_294
  ) {
    throw new Error(`Invalid sandbox user '${user}': uid/gid out of range [1, 4294967294]`);
  }
  return { uid, gid };
}

const SandboxCommandArgvSchema = z
  .array(
    z
      .string()
      .min(1)
      .max(4_096)
      .refine((s) => !s.includes("\0"), "sandbox command argument must not contain NUL bytes"),
  )
  .min(1)
  .max(64)
  .refine((argv) => (argv[0] ?? "").trim().length > 0, "sandbox argv[0] must be non-empty")
  .refine((argv) => !isShellWrapperArgv(argv), "shell-wrapped sandbox commands (sh -c / bash -c) are forbidden");

const SandboxDockerSocketSchema = z
  .string()
  .min(1)
  .max(1_024)
  .refine((s) => s.startsWith("/"), "docker_socket must be an absolute local Unix socket path")
  .refine((s) => !s.includes("://") && !s.includes("?") && !s.includes("#"), "docker_socket must not be a URL")
  .refine((s) => !/[\u0000-\u001f\u007f]/.test(s), "docker_socket must not contain control or NUL characters")
  .refine((s) => !s.split("/").includes(".."), "docker_socket must not contain '..' path traversal");

const SandboxUserSchema = z
  .string()
  .min(3)
  .max(32)
  .superRefine((raw, ctx) => {
    try {
      parseNumericSandboxUser(raw);
    } catch (err: unknown) {
      ctx.addIssue({
        code: "custom",
        message: err instanceof Error ? err.message : "invalid sandbox user",
      });
    }
  });

export const SandboxConfigSchema = z.strictObject({
  enabled: z.boolean(),
  image: z
    .string()
    .refine(
      isValidPinnedImageRef,
      "sandbox.image must be digest-pinned without traversal or empty segments (e.g. 'python@sha256:<64-lowercase-hex>')",
    ),
  docker_socket: SandboxDockerSocketSchema.optional(),
  user: SandboxUserSchema.optional(),
  security_command: SandboxCommandArgvSchema,
  regression_command: SandboxCommandArgvSchema,
  cpu_cores: z
    .number()
    .refine((n) => Number.isFinite(n) && n >= 0.25 && n <= 8, "cpu_cores must be finite in [0.25, 8]")
    .optional(),
  memory_mb: safePositiveInt(64, 4_096).optional(),
  pids_limit: safePositiveInt(16, 512).optional(),
  work_tmpfs_mb: safePositiveInt(16, 1_024).optional(),
  timeout_ms: safePositiveInt(1_000, 120_000).optional(),
  max_log_bytes: safePositiveInt(1_024, 262_144).optional(),
  max_repair_attempts: safePositiveInt(0, 2).optional(),
});
export type SandboxConfig = z.infer<typeof SandboxConfigSchema>;

export const OperatorConfigSchema = z.strictObject({
  key_id: z.string().min(1),
  key_path: z.string().min(1),
  public_key_hex: z.string().regex(/^[0-9a-f]{64}$/),
  state_dir: z.string().min(1),
  policy: OperatorPolicySpecSchema,
  approved_markdown_hosts: z.array(z.string()),
  models: ModelsConfigSchema.optional(),
  sandbox: SandboxConfigSchema.optional(),
});
export type OperatorConfig = z.infer<typeof OperatorConfigSchema>;

export const TrustPolicyFileSchema = z.strictObject({
  allowed_keys: z.record(z.string(), z.string().regex(/^[0-9a-f]{64}$/)),
  revoked_key_ids: z.array(z.string().min(1)),
  trusted_policies: z.array(OperatorPolicySpecSchema).min(1),
  max_manifest_bytes: z.number().int().min(1),
  max_seal_bytes: z.number().int().min(1),
  max_artifact_bytes: z.number().int().min(1),
  revocation_state_fresh: z.boolean(),
});
export type TrustPolicyFile = z.infer<typeof TrustPolicyFileSchema>;

function writeFileExclusiveNoFollow(filePath: string, content: string, mode: number): void {
  const noFollowFlag = typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollowFlag;
  const fd = fs.openSync(filePath, flags, mode);
  try {
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function defaultConfigDir(): string {
  return path.join(os.homedir(), ".config", "lynceus");
}

export function defaultStateDir(): string {
  return path.join(os.homedir(), ".local", "share", "lynceus");
}

function checkAncestorsForGitRepo(startPath: string): void {
  let cur = startPath;
  while (true) {
    if (fs.existsSync(path.join(cur, ".git"))) {
      throw new Error(
        `Refusing to store operator config or signing keys inside Git repository '${cur}' (§10.1, §11.1)`,
      );
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
}

/**
 * Ensures operator config/keys live strictly outside any target Git repository (§10.1, §11.1),
 * resolving the deepest existing ancestor via `fs.realpathSync` and checking symlinked ancestors
 * including dangling symlinks pointing into a Git repository (A-09).
 */
export function assertOutsideGitRepo(dirPath: string, visited: Set<string> = new Set(), depth = 0): void {
  if (depth > 16) {
    throw new Error(`Refusing to follow excessive symlink nesting while validating '${dirPath}'`);
  }
  const resolved = path.resolve(dirPath);
  if (visited.has(resolved)) return;
  visited.add(resolved);
  checkAncestorsForGitRepo(resolved);

  let cur = resolved;
  let deepestExistingResolved: string | null = null;
  while (true) {
    let lst: fs.Stats | null = null;
    try {
      lst = fs.lstatSync(cur);
    } catch {
      lst = null;
    }
    if (lst !== null) {
      try {
        const real = fs.realpathSync(cur);
        if (deepestExistingResolved === null) {
          deepestExistingResolved = real;
        }
        if (lst.isSymbolicLink() || real !== cur) {
          checkAncestorsForGitRepo(real);
        }
      } catch {
        // Dangling symlink: resolve its link target recursively so it cannot point into a Git repo.
        if (lst.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(cur);
          const resolvedTarget = path.resolve(path.dirname(cur), linkTarget);
          assertOutsideGitRepo(resolvedTarget, visited, depth + 1);
        }
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  if (deepestExistingResolved !== null) {
    checkAncestorsForGitRepo(deepestExistingResolved);
  }
}

export interface InitResult {
  readonly status: "Initialized";
  readonly config_dir: string;
  readonly state_dir: string;
  readonly key_path: string;
  readonly public_key_hex: string;
  readonly key_id: string;
  readonly config_path: string;
  readonly trust_policy_path: string;
  readonly policy_digest: string;
}

/**
 * Initializes operator configuration and Ed25519 keypair (`0600` on Unix) strictly
 * outside any Git repository. NEVER overwrites an existing `operator.key` (§11.1).
 */
export function initOperatorEnvironment(
  policy: PolicyEngineBridgeHandle,
  options?: {
    readonly configDir?: string;
    readonly stateDir?: string;
    readonly keyId?: string;
  },
): InitResult {
  const configDir = path.resolve(options?.configDir ?? defaultConfigDir());
  const stateDir = path.resolve(
    options?.stateDir ?? (options?.configDir !== undefined ? path.join(configDir, "state") : defaultStateDir()),
  );
  const keyId = options?.keyId ?? DEFAULT_KEY_ID;

  assertOutsideGitRepo(configDir);
  assertOutsideGitRepo(stateDir);

  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(stateDir, "objects", "sha256"), { recursive: true, mode: 0o700 });

  const keyPath = path.join(configDir, "operator.key");
  // Fail loudly if key already exists — Rust enforces O_CREAT|O_EXCL + 0600 atomically (§10.1, §11.1).
  const keyMetaRaw = policy.initOperatorKey(keyPath, keyId);
  const keyMeta = z
    .strictObject({
      key_id: z.string().min(1),
      public_key_hex: z.string().regex(/^[0-9a-f]{64}$/),
    })
    .parse(JSON.parse(keyMetaRaw) as unknown);

  const policyCanonicalInput = JSON.stringify({
    version: DEFAULT_POLICY_VERSION,
    max_seal_retries: DEFAULT_MAX_SEAL_RETRIES,
    allow_unverified_guidance_tier3: false,
    is_watch_mode: false,
  });
  const policyDigest = policy.canonicalJcsSha256(policyCanonicalInput);

  const policySpec = {
    version: DEFAULT_POLICY_VERSION,
    digest: policyDigest,
    max_seal_retries: DEFAULT_MAX_SEAL_RETRIES,
    allow_unverified_guidance_tier3: false,
    is_watch_mode: false,
  };

  const config: OperatorConfig = {
    key_id: keyMeta.key_id,
    key_path: keyPath,
    public_key_hex: keyMeta.public_key_hex,
    state_dir: stateDir,
    policy: policySpec,
    approved_markdown_hosts: [],
  };
  const trustPolicy: TrustPolicyFile = {
    allowed_keys: { [keyMeta.key_id]: keyMeta.public_key_hex },
    revoked_key_ids: [],
    trusted_policies: [policySpec],
    max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
    max_seal_bytes: DEFAULT_MAX_SEAL_BYTES,
    max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
    revocation_state_fresh: true,
  };

  const pubPath = path.join(configDir, "operator.pub");
  const configPath = path.join(configDir, "config.json");
  const trustPolicyPath = path.join(configDir, "trust-policy.json");

  writeFileExclusiveNoFollow(pubPath, `${keyMeta.public_key_hex}\n`, 0o644);
  writeFileExclusiveNoFollow(configPath, `${JSON.stringify(config, null, 2)}\n`, 0o600);
  writeFileExclusiveNoFollow(trustPolicyPath, `${JSON.stringify(trustPolicy, null, 2)}\n`, 0o644);

  // Confirm SQLite WAL ledger initializes cleanly with durability pragmas (§10.1).
  policy.verifyLedgerReady(path.join(stateDir, "ledger.sqlite"));

  return {
    status: "Initialized",
    config_dir: configDir,
    state_dir: stateDir,
    key_path: keyPath,
    public_key_hex: keyMeta.public_key_hex,
    key_id: keyMeta.key_id,
    config_path: configPath,
    trust_policy_path: trustPolicyPath,
    policy_digest: policyDigest,
  };
}

export function loadOperatorConfig(configDir?: string): {
  readonly config: OperatorConfig;
  readonly trustPolicy: TrustPolicyFile;
  readonly trustPolicyPath: string;
  readonly ledgerPath: string;
  readonly casRoot: string;
  readonly snapshotRoot: string;
} {
  const dir = path.resolve(configDir ?? defaultConfigDir());
  const configPath = path.join(dir, "config.json");
  const trustPolicyPath = path.join(dir, "trust-policy.json");
  const configRes = readRegularFileNoFollow(configPath, 1024 * 1024, "config.json");
  if (!configRes.ok) {
    throw new Error(configRes.error);
  }
  const trustRes = readRegularFileNoFollow(trustPolicyPath, 1024 * 1024, "trust-policy.json");
  if (!trustRes.ok) {
    throw new Error(trustRes.error);
  }
  const configParsed = parseJsonRejectDuplicates(configRes.text, 1024 * 1024);
  if (!configParsed.ok) {
    throw new Error(`Invalid config.json: ${configParsed.error}`);
  }
  // Hard Secret Guard: reject inline api_key/token/secret/authorization literals before Zod parsing.
  assertNoInlineSecrets(configParsed.value, "config.json");
  const trustParsed = parseJsonRejectDuplicates(trustRes.text, 1024 * 1024);
  if (!trustParsed.ok) {
    throw new Error(`Invalid trust-policy.json: ${trustParsed.error}`);
  }
  const config = OperatorConfigSchema.parse(configParsed.value);
  const trustPolicy = TrustPolicyFileSchema.parse(trustParsed.value);
  return {
    config,
    trustPolicy,
    trustPolicyPath,
    ledgerPath: path.join(config.state_dir, "ledger.sqlite"),
    casRoot: path.join(config.state_dir, "objects", "sha256"),
    snapshotRoot: path.join(config.state_dir, "snapshots"),
  };
}

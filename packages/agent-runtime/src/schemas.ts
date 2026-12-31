// Strict Zod schemas for Dual-LLM roles, dual tool-calling (`tool_calls` and `JSON-Action`),
// and Rust-authorized request envelopes (docs/Architecture.md v3.1 §3.3, §5.1–§5.2, O5, X-03).

import { z } from "zod";
import { materializePlainObject, parseJsonRejectDuplicates } from "./json.js";

const FORBIDDEN_VERDICT_TOKEN_RE =
  /\b(?:ConfirmedReachable|DemonstratedImpact|ValidatedFix|DismissedUnreachable|DismissedMitigated|NeedsHumanReview)\b/;
const FORBIDDEN_VERDICT_ASSIGN_RE =
  /\b(?:final_verdict|decision_rule_id|verdict)\s*["']?\s*[:=]\s*["']?[A-Za-z-]/i;

function isSafeRelativeWorkPath(p: string): boolean {
  if (p.length === 0 || p.includes("\0") || p.includes("\\")) return false;
  if (p.startsWith("/") || /^[a-zA-Z]:/.test(p)) return false;
  const parts = p.split("/");
  for (const part of parts) {
    if (part === "" || part === "." || part === "..") return false;
    if (part.toLowerCase() === ".git") return false;
  }
  return true;
}

// Branded domain identifiers
export const NonEmptyStringSchema = z
  .string()
  .min(1, "Must not be empty")
  .refine((s) => s.trim().length > 0, "Must not be whitespace-only");

export const AttemptIdSchema = NonEmptyStringSchema.brand<"AttemptId">();
export type AttemptId = z.infer<typeof AttemptIdSchema>;

export const SessionIdSchema = NonEmptyStringSchema.brand<"SessionId">();
export type SessionId = z.infer<typeof SessionIdSchema>;

export const OpaqueSymbolIdSchema = NonEmptyStringSchema.brand<"OpaqueSymbolId">();
export type OpaqueSymbolId = z.infer<typeof OpaqueSymbolIdSchema>;

export const GitCommitShaSchema = z
  .string()
  .regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/, "Must be lowercase 40- or 64-hex Git SHA")
  .brand<"GitCommitSha">();
export type GitCommitSha = z.infer<typeof GitCommitShaSchema>;

export const Sha256DigestSchema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, "Must be lowercase 64-hex SHA-256 digest")
  .brand<"Sha256Digest">();
export type Sha256Digest = z.infer<typeof Sha256DigestSchema>;

export const SafeRelativeWorkPathSchema = z
  .string()
  .min(1)
  .max(512)
  .refine(isSafeRelativeWorkPath, "Path must be a clean /work-relative path without traversal or .git");

export const TrustLevelSchema = z.enum([
  "UntrustedIntel",
  "UntrustedRepo",
  "UntrustedSandboxOutput",
  "UntrustedModel",
]);
export type TrustLevel = z.infer<typeof TrustLevelSchema>;

export const RoleSchema = z.enum([
  "quarantined",
  "investigator",
  "skeptic",
  "patch_generator",
]);
export type AgentRole = z.infer<typeof RoleSchema>;

export const OperationSchema = z.enum([
  "ReadSymbolSlice",
  "ProposeHypothesis",
  "ProposeObjection",
  "ProposePatch",
  "ModelCall",
  "IntelFetch",
]);
export type Operation = z.infer<typeof OperationSchema>;

export const NetworkMethodSchema = z.enum(["GET", "POST"]);
export type NetworkMethod = z.infer<typeof NetworkMethodSchema>;

export const ToolCallModeSchema = z.enum(["native", "json-action"]);
export type ToolCallMode = z.infer<typeof ToolCallModeSchema>;

// Identical strict tool-call schema enforced across BOTH native `tool_calls` AND `JSON-Action` fallback (§5.2, X-03).
export const ReadSymbolSliceCallSchema = z.strictObject({
  tool: z.literal("read_symbol_slice"),
  symbol_id: OpaqueSymbolIdSchema,
  start_line: z.number().int().min(1).max(1_000_000),
  end_line: z.number().int().min(1).max(1_000_000),
  max_bytes: z.number().int().min(1).max(262_144),
});

export const ProposeHypothesisCallSchema = z.strictObject({
  tool: z.literal("propose_hypothesis"),
  summary: NonEmptyStringSchema.max(4_096),
  cited_symbol_ids: z.array(OpaqueSymbolIdSchema).min(1).max(32),
  start_line: z.number().int().min(1).max(1_000_000),
  end_line: z.number().int().min(1).max(1_000_000),
});

export const ProposeObjectionCallSchema = z.strictObject({
  tool: z.literal("propose_objection"),
  objection_summary: NonEmptyStringSchema.max(4_096),
  cited_symbol_ids: z.array(OpaqueSymbolIdSchema).min(1).max(32),
  mitigation_symbol_id: OpaqueSymbolIdSchema.optional(),
  tracked_var: NonEmptyStringSchema.max(256).optional(),
});

export const ProposePatchCallSchema = z.strictObject({
  tool: z.literal("propose_patch"),
  unified_diff: NonEmptyStringSchema.max(262_144),
  allowed_paths: z.array(SafeRelativeWorkPathSchema).min(1).max(32),
});

export const ToolCallRequestSchema = z.discriminatedUnion("tool", [
  ReadSymbolSliceCallSchema,
  ProposeHypothesisCallSchema,
  ProposeObjectionCallSchema,
  ProposePatchCallSchema,
]);
export type ToolCallRequest = z.infer<typeof ToolCallRequestSchema>;

export const JsonActionEnvelopeSchema = z.strictObject({
  mode: z.literal("json-action"),
  action: ToolCallRequestSchema,
});
export type JsonActionEnvelope = z.infer<typeof JsonActionEnvelopeSchema>;

// Strict role output schemas (§5.1): ZERO verdicts / ZERO NeedsHumanReview allowed!
export const QuarantinedOutputSchema = z.strictObject({
  role: z.literal("quarantined"),
  trust_level: z.literal("Untrusted"),
  extracted_summary: NonEmptyStringSchema.max(8_192),
  candidate_hints: z.array(NonEmptyStringSchema.max(512)).max(64),
  diagnostics: z.array(NonEmptyStringSchema.max(1_024)).max(64),
});
export type QuarantinedOutput = z.infer<typeof QuarantinedOutputSchema>;

export const InvestigatorOutputSchema = z.strictObject({
  role: z.literal("investigator"),
  hypothesis_summary: NonEmptyStringSchema.max(8_192),
  cited_symbol_ids: z.array(OpaqueSymbolIdSchema).min(1).max(32),
  start_line: z.number().int().min(1).max(1_000_000),
  end_line: z.number().int().min(1).max(1_000_000),
});
export type InvestigatorOutput = z.infer<typeof InvestigatorOutputSchema>;

export const SkepticOutputSchema = z.strictObject({
  role: z.literal("skeptic"),
  objection_summary: NonEmptyStringSchema.max(8_192),
  cited_symbol_ids: z.array(OpaqueSymbolIdSchema).min(1).max(32),
  mitigation_symbol_id: OpaqueSymbolIdSchema.optional(),
  tracked_var: NonEmptyStringSchema.max(256).optional(),
});
export type SkepticOutput = z.infer<typeof SkepticOutputSchema>;

export const PatchGeneratorOutputSchema = z.strictObject({
  role: z.literal("patch_generator"),
  rationale: NonEmptyStringSchema.max(4_096),
  unified_diff: NonEmptyStringSchema.max(262_144),
  target_paths: z.array(SafeRelativeWorkPathSchema).min(1).max(32),
});
export type PatchGeneratorOutput = z.infer<typeof PatchGeneratorOutputSchema>;

export const RoleOutputSchema = z.discriminatedUnion("role", [
  QuarantinedOutputSchema,
  InvestigatorOutputSchema,
  SkepticOutputSchema,
  PatchGeneratorOutputSchema,
]);
export type RoleOutput = z.infer<typeof RoleOutputSchema>;

// Rust-authorized single-use outbound request envelope (§3.3.2).
export const SingleUseAuthEnvelopeSchema = z.strictObject({
  operation: OperationSchema,
  destination: NonEmptyStringSchema.max(2_048),
  method: NetworkMethodSchema,
  session_id: SessionIdSchema,
  payload_digest: Sha256DigestSchema,
  nonce: NonEmptyStringSchema.max(256),
  expires_at_ms: z.number().int().min(0).max(9_007_199_254_740_991),
});
export type SingleUseAuthEnvelope = z.infer<typeof SingleUseAuthEnvelopeSchema>;

export const UsageSchema = z.strictObject({
  input_tokens: z.number().int().min(0).max(9_007_199_254_740_991),
  output_tokens: z.number().int().min(0).max(9_007_199_254_740_991),
});
export type ModelUsage = z.infer<typeof UsageSchema>;

export const NativeToolCallSchema = z.strictObject({
  id: NonEmptyStringSchema.max(256),
  name: NonEmptyStringSchema.max(128),
  arguments_json: z.string().max(262_144),
});
export type NativeToolCall = z.infer<typeof NativeToolCallSchema>;

export const ModelResponseEnvelopeSchema = z.strictObject({
  provider: NonEmptyStringSchema.max(128),
  model_id: NonEmptyStringSchema.max(256),
  model_family: NonEmptyStringSchema.max(128),
  raw_text: z.string().max(524_288).nullable(),
  tool_calls: z.array(NativeToolCallSchema).max(16),
  usage: UsageSchema.nullable(),
});
export type ModelResponseEnvelope = z.infer<typeof ModelResponseEnvelopeSchema>;

export interface SchemaValidationIssue {
  readonly path: string;
  readonly message: string;
}

export type StrictParseResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: string; readonly issues: readonly SchemaValidationIssue[] };

/** Recursively checks that parsed JSON objects never contain verdict-injection fields or embedded verdict overrides. */
export function containsForbiddenVerdictAttempt(value: unknown): boolean {
  if (typeof value === "string") {
    return FORBIDDEN_VERDICT_TOKEN_RE.test(value) || FORBIDDEN_VERDICT_ASSIGN_RE.test(value);
  }
  if (Array.isArray(value)) {
    return value.some(containsForbiddenVerdictAttempt);
  }
  if (value !== null && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      if (key === "verdict" || key === "final_verdict" || key === "decision_rule_id") {
        return true;
      }
      if (containsForbiddenVerdictAttempt(val)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Parses raw JSON rejecting duplicate object keys, then validates strictly against `schema`.
 * Reports all Zod validation issues with dotted paths (never swallows partial errors).
 */
export function safeParseStrictJson<S extends z.ZodType>(
  schema: S,
  rawJson: string,
  maxBytes?: number,
): StrictParseResult<z.infer<S>> {
  const parsed = parseJsonRejectDuplicates(rawJson, maxBytes);
  if (!parsed.ok) {
    return {
      ok: false,
      error: parsed.error,
      issues: [{ path: "$", message: parsed.error }],
    };
  }
  const plain = materializePlainObject(parsed.value);
  const result = schema.safeParse(plain);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => ({
      path: issue.path.length > 0 ? issue.path.join(".") : "$",
      message: issue.message,
    }));
    const summary = issues.map((i) => `${i.path}: ${i.message}`).join("; ");
    return { ok: false, error: summary, issues };
  }
  return { ok: true, data: result.data };
}

/** Validates an unknown already-parsed value strictly against `schema`. */
export function safeParseUnknown<S extends z.ZodType>(
  schema: S,
  value: unknown,
): StrictParseResult<z.infer<S>> {
  const result = schema.safeParse(value);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => ({
      path: issue.path.length > 0 ? issue.path.join(".") : "$",
      message: issue.message,
    }));
    const summary = issues.map((i) => `${i.path}: ${i.message}`).join("; ");
    return { ok: false, error: summary, issues };
  }
  return { ok: true, data: result.data };
}

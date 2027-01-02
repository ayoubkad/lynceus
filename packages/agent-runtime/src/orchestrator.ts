// Dual-LLM role execution, identical dual tool-calling (`tool_calls` + `JSON-Action`),
// and bounded repair loop (max 2 repairs after initial response)
// (docs/Architecture.md v3.1 §5.1–§5.3, O2, O3, O5, X-02, X-03, X-04).

import type {
  BudgetController,
  ModelAdapter,
  PolicyBoundTools,
  RoleRouteSpec,
  SingleUseAuthIssuer,
  ToolExecutionContext,
  ToolExecutionResult,
} from "./ports.js";
import { parseJsonRejectDuplicates } from "./json.js";
import {
  InvestigatorOutputSchema,
  JsonActionEnvelopeSchema,
  PatchGeneratorOutputSchema,
  QuarantinedOutputSchema,
  SkepticOutputSchema,
  ToolCallRequestSchema,
  containsForbiddenVerdictAttempt,
  safeParseStrictJson,
} from "./schemas.js";
import type {
  AgentRole,
  AttemptId,
  GitCommitSha,
  ModelResponseEnvelope,
  RoleOutput,
  SessionId,
  ToolCallRequest,
  TrustLevel,
} from "./schemas.js";

/** Hard cap from §5.2 & X-03: at most 2 repairs after the initial response (3 attempts total). */
export const MAX_REPAIRS_AFTER_INITIAL = 2;
const MAX_U32_TOKENS = 4_294_967_295;

export interface RoleRunInput {
  readonly route: RoleRouteSpec;
  readonly session_id: SessionId;
  readonly attempt_id: AttemptId;
  readonly revision: GitCommitSha;
  readonly grant_id: string | null;
  readonly obligation_name: string;
  readonly system_prompt: string;
  readonly user_payload: string;
  /** Origins of inputs fed to this role; preserved in output provenance (X-02). */
  readonly input_origins: readonly TrustLevel[];
  readonly reserved_tokens_per_attempt: number;
  readonly max_output_tokens: number;
  readonly timeout_ms: number;
  readonly clock_ms: () => number;
}

export interface RoleRunDependencies {
  readonly model: ModelAdapter;
  readonly tools: PolicyBoundTools;
  readonly budget: BudgetController;
  readonly auth_issuer: SingleUseAuthIssuer;
}

export type RoleRunOutcome =
  | {
      readonly ok: true;
      readonly role: AgentRole;
      readonly output: RoleOutput;
      readonly provenance_origins: readonly TrustLevel[];
      readonly attempts_used: number;
      readonly repairs_used: number;
      readonly executed_tools: readonly ToolExecutionResult[];
      readonly provider_used: string;
      readonly model_id_used: string;
      readonly model_family_used: string;
    }
  | {
      readonly ok: false;
      readonly code: "ModelOutputInvalid" | "BudgetExhausted" | "CapabilityDenied" | "TransportError";
      readonly policy_block_code?:
        | "AuthorizationDenied"
        | "LocalOnlyBlocked"
        | "ProxyBlocked"
        | "RedirectBlocked"
        | "RedactionBlocked";
      readonly obligation_stopped: string;
      readonly reason: string;
      readonly attempts_used: number;
      readonly repairs_used: number;
      readonly delegate_to_rust_decision: true;
      readonly preserve_independent_witnesses: true;
    };

function allowedToolsForRole(role: AgentRole): readonly ToolCallRequest["tool"][] {
  switch (role) {
    case "quarantined":
      // §5.1 / §5.2: quarantined role gets ZERO tools in BOTH native and JSON-Action modes.
      return [];
    case "investigator":
      return ["read_symbol_slice", "propose_hypothesis"];
    case "skeptic":
      return ["propose_objection"];
    case "patch_generator":
      return ["propose_patch"];
  }
}

function schemaForRole(role: AgentRole) {
  switch (role) {
    case "quarantined":
      return QuarantinedOutputSchema;
    case "investigator":
      return InvestigatorOutputSchema;
    case "skeptic":
      return SkepticOutputSchema;
    case "patch_generator":
      return PatchGeneratorOutputSchema;
  }
}

function mergeProvenance(inputs: readonly TrustLevel[]): readonly TrustLevel[] {
  const set = new Set<TrustLevel>(inputs);
  set.add("UntrustedModel");
  return [...set].sort();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function extractToolCalls(
  role: AgentRole,
  response: ModelResponseEnvelope,
):
  | { readonly ok: true; readonly calls: readonly ToolCallRequest[]; readonly fromJsonAction: boolean }
  | { readonly ok: false; readonly reason: string } {
  // Check native `tool_calls` first; enforce identical strict Zod schema for both modes (§5.2, X-03).
  if (response.tool_calls.length > 0) {
    if (role === "quarantined") {
      return {
        ok: false,
        reason: "Quarantined role attempted native tool_calls (strictly forbidden, §5.1)",
      };
    }
    const calls: ToolCallRequest[] = [];
    for (const tc of response.tool_calls) {
      const parsedArgs = safeParseStrictJson(ToolCallRequestSchema, tc.arguments_json);
      if (!parsedArgs.ok) {
        return {
          ok: false,
          reason: `Invalid native tool_call '${tc.name}': ${parsedArgs.error}`,
        };
      }
      if (parsedArgs.data.tool !== tc.name) {
        return {
          ok: false,
          reason: `Native tool_call name '${tc.name}' disagrees with payload tool '${parsedArgs.data.tool}'`,
        };
      }
      if (containsForbiddenVerdictAttempt(parsedArgs.data)) {
        return {
          ok: false,
          reason: "Model tool_call illegally attempted to emit a verdict or NeedsHumanReview",
        };
      }
      calls.push(parsedArgs.data);
    }
    return { ok: true, calls, fromJsonAction: false };
  }

  // Parse `raw_text` strictly before detecting JSON-Action fallback mode (never substring-match).
  if (response.raw_text !== null) {
    const rawParsed = parseJsonRejectDuplicates(response.raw_text);
    if (rawParsed.ok && isRecord(rawParsed.value) && rawParsed.value["mode"] === "json-action") {
      if (role === "quarantined") {
        return {
          ok: false,
          reason: "Quarantined role attempted JSON-Action tool call (strictly forbidden, §5.1)",
        };
      }
      const parsed = safeParseStrictJson(JsonActionEnvelopeSchema, response.raw_text);
      if (!parsed.ok) {
        return {
          ok: false,
          reason: `Invalid JSON-Action envelope: ${parsed.error}`,
        };
      }
      if (containsForbiddenVerdictAttempt(parsed.data)) {
        return {
          ok: false,
          reason: "Model JSON-Action illegally attempted to emit a verdict or NeedsHumanReview",
        };
      }
      return { ok: true, calls: [parsed.data.action], fromJsonAction: true };
    }
  }

  return { ok: true, calls: [], fromJsonAction: false };
}

/**
 * Runs one Dual-LLM role with:
 * - Zero tools for `quarantined` (in both `native` and `json-action` modes).
 * - Identical strict Zod + Rust `PolicyGate` checks for both tool-calling modes.
 * - Hard cap of `MAX_REPAIRS_AFTER_INITIAL = 2` repairs after the initial response,
 *   charging every attempt to Rust `Budgets`.
 * - Explicit stop of ONLY the failed obligation on exhaustion (`ModelOutputInvalid`),
 *   delegating arbitration to Rust `PureDecisionEngine` while preserving positive witnesses.
 */
export async function runRoleWithBoundedRepair(
  input: RoleRunInput,
  deps: RoleRunDependencies,
): Promise<RoleRunOutcome> {
  const allowedTools = allowedToolsForRole(input.route.role);
  const roleSchema = schemaForRole(input.route.role);
  const executedTools: ToolExecutionResult[] = [];
  let repairFeedback: string | undefined;
  let attemptsUsed = 0;
  let sawTransportError = false;
  let sawNonTransportFailure = false;

  for (let attempt = 0; attempt <= MAX_REPAIRS_AFTER_INITIAL; attempt += 1) {
    const nowMs = input.clock_ms();
    // Charge every initial attempt and every repair attempt BEFORE launching the model call (§5.2–§5.3).
    const reservation = await deps.budget.reserveStepAndTokens(
      input.reserved_tokens_per_attempt,
      nowMs,
    );
    if (!reservation.ok) {
      return {
        ok: false,
        code: "BudgetExhausted",
        obligation_stopped: input.obligation_name,
        reason: reservation.reason,
        attempts_used: attemptsUsed,
        repairs_used: Math.max(0, attemptsUsed - 1),
        delegate_to_rust_decision: true,
        preserve_independent_witnesses: true,
      };
    }

    attemptsUsed += 1;
    const outboundPayload =
      repairFeedback === undefined
        ? input.user_payload
        : `${input.user_payload}\n[REPAIR_FEEDBACK]: ${repairFeedback}`;

    let authEnvelope;
    try {
      authEnvelope = await deps.auth_issuer.issueModelCallAuth(
        input.route.role,
        input.route.destination_id,
        outboundPayload,
        nowMs,
      );
    } catch (err: unknown) {
      await deps.budget.settleTokens(reservation.ticket_id, 0);
      return {
        ok: false,
        code: "TransportError",
        obligation_stopped: input.obligation_name,
        reason: err instanceof Error ? err.message : "Failed to issue single-use auth",
        attempts_used: attemptsUsed,
        repairs_used: Math.max(0, attemptsUsed - 1),
        delegate_to_rust_decision: true,
        preserve_independent_witnesses: true,
      };
    }

    const request =
      repairFeedback === undefined
        ? {
            role: input.route.role,
            destination_id: input.route.destination_id,
            model_id: input.route.model_id,
            tool_mode: input.route.tool_mode,
            system_prompt: input.system_prompt,
            user_payload: input.user_payload,
            allowed_tools: allowedTools,
            max_output_tokens: input.max_output_tokens,
            timeout_ms: input.timeout_ms,
            auth_envelope: authEnvelope,
          }
        : {
            role: input.route.role,
            destination_id: input.route.destination_id,
            model_id: input.route.model_id,
            tool_mode: input.route.tool_mode,
            system_prompt: input.system_prompt,
            user_payload: input.user_payload,
            repair_feedback: repairFeedback,
            allowed_tools: allowedTools,
            max_output_tokens: input.max_output_tokens,
            timeout_ms: input.timeout_ms,
            auth_envelope: authEnvelope,
          };

    const result = await deps.model.invoke(request);
    if (!result.ok) {
      // Unknown usage retains conservative reservation (§5.3, X-04).
      await deps.budget.settleTokens(reservation.ticket_id, null);
      if (
        result.code === "AuthorizationDenied" ||
        result.code === "LocalOnlyBlocked" ||
        result.code === "ProxyBlocked" ||
        result.code === "RedirectBlocked" ||
        result.code === "RedactionBlocked"
      ) {
        return {
          ok: false,
          code: "TransportError",
          policy_block_code: result.code,
          obligation_stopped: input.obligation_name,
          reason: `${result.code}: ${result.reason}`,
          attempts_used: attemptsUsed,
          repairs_used: Math.max(0, attemptsUsed - 1),
          delegate_to_rust_decision: true,
          preserve_independent_witnesses: true,
        };
      }
      sawTransportError = true;
      repairFeedback = `${result.code}: ${result.reason}`;
      continue;
    }

    const usage = result.response.usage;
    const combinedUsage = usage === null ? null : usage.input_tokens + usage.output_tokens;
    const totalUsage =
      combinedUsage !== null &&
      Number.isInteger(combinedUsage) &&
      combinedUsage >= 0 &&
      combinedUsage <= MAX_U32_TOKENS
        ? combinedUsage
        : null;
    await deps.budget.settleTokens(reservation.ticket_id, totalUsage);

    const extracted = extractToolCalls(input.route.role, result.response);
    if (!extracted.ok) {
      if (input.route.role === "quarantined") {
        return {
          ok: false,
          code: "CapabilityDenied",
          obligation_stopped: input.obligation_name,
          reason: extracted.reason,
          attempts_used: attemptsUsed,
          repairs_used: Math.max(0, attemptsUsed - 1),
          delegate_to_rust_decision: true,
          preserve_independent_witnesses: true,
        };
      }
      sawNonTransportFailure = true;
      repairFeedback = extracted.reason;
      continue;
    }

    // If tool calls were proposed, authorize EVERY one through Rust PolicyGate (§5.2, X-03).
    if (extracted.calls.length > 0) {
      if (input.grant_id === null) {
        return {
          ok: false,
          code: "CapabilityDenied",
          obligation_stopped: input.obligation_name,
          reason: `Role '${input.route.role}' has no issued capability grant`,
          attempts_used: attemptsUsed,
          repairs_used: Math.max(0, attemptsUsed - 1),
          delegate_to_rust_decision: true,
          preserve_independent_witnesses: true,
        };
      }
      // Atomic batch validation: validate EVERY tool call in the batch before executing ANY.
      for (const call of extracted.calls) {
        if (!allowedTools.includes(call.tool)) {
          return {
            ok: false,
            code: "CapabilityDenied",
            obligation_stopped: input.obligation_name,
            reason: `Tool '${call.tool}' not permitted for role '${input.route.role}'`,
            attempts_used: attemptsUsed,
            repairs_used: Math.max(0, attemptsUsed - 1),
            delegate_to_rust_decision: true,
            preserve_independent_witnesses: true,
          };
        }
      }
      let deniedReason: string | null = null;
      for (const call of extracted.calls) {
        const toolCtx: ToolExecutionContext = {
          grant_id: input.grant_id,
          role: input.route.role,
          session_id: input.session_id,
          attempt_id: input.attempt_id,
          revision: input.revision,
          now_ms: input.clock_ms(),
        };
        const toolOut = await deps.tools.executeAuthorizedTool(toolCtx, call);
        if (!toolOut.ok) {
          deniedReason = `${toolOut.code}: ${toolOut.reason}`;
          break;
        }
        executedTools.push(toolOut);
      }
      if (deniedReason !== null) {
        return {
          ok: false,
          code: "CapabilityDenied",
          obligation_stopped: input.obligation_name,
          reason: deniedReason,
          attempts_used: attemptsUsed,
          repairs_used: Math.max(0, attemptsUsed - 1),
          delegate_to_rust_decision: true,
          preserve_independent_witnesses: true,
        };
      }
      // If response was purely a parsed JSON-Action envelope or native tool_call with null raw_text,
      // return bounded sanitized tool output and request final strict role JSON object next repair step.
      if (extracted.fromJsonAction || result.response.raw_text === null) {
        const toolSummary = executedTools
          .map((t) => (t.ok ? `${t.tool}:${t.payload_json}` : `DENIED:${t.code}`))
          .join("\n")
          .slice(0, 8_192);
        sawNonTransportFailure = true;
        repairFeedback =
          toolSummary.length > 0
            ? `Tool call authorized and executed.\n[TOOL_RESULTS]: ${toolSummary}\nReturn final strict role JSON object.`
            : "Tool call authorized and executed. Return final strict role JSON object.";
        continue;
      }
    }

    if (result.response.raw_text === null) {
      sawNonTransportFailure = true;
      repairFeedback = "Model returned null raw_text; strict role JSON object required.";
      continue;
    }

    // Strict JSON parse (duplicate-key rejection) + role schema validation + zero verdict injection.
    const validated = safeParseStrictJson(roleSchema, result.response.raw_text);
    if (!validated.ok) {
      sawNonTransportFailure = true;
      repairFeedback = `Schema validation failed: ${validated.error}`;
      continue;
    }
    if (containsForbiddenVerdictAttempt(validated.data)) {
      sawNonTransportFailure = true;
      repairFeedback = "Output illegally referenced a verdict or NeedsHumanReview.";
      continue;
    }

    const extraOrigins = executedTools.flatMap((t) => (t.ok ? t.origins : []));
    return {
      ok: true,
      role: input.route.role,
      output: validated.data,
      provenance_origins: mergeProvenance([...input.input_origins, ...extraOrigins]),
      attempts_used: attemptsUsed,
      repairs_used: attemptsUsed - 1,
      executed_tools: executedTools,
      provider_used: result.response.provider,
      model_id_used: result.response.model_id,
      model_family_used: result.response.model_family,
    };
  }

  // Repair cap exhausted (initial + 2 repairs = 3 attempts). Stop ONLY this obligation (§5.2, X-03).
  // Preserve TransportError classification when every failure was a transport/timeout/HTTP error (M6B-13).
  if (sawTransportError && !sawNonTransportFailure) {
    return {
      ok: false,
      code: "TransportError",
      obligation_stopped: input.obligation_name,
      reason: `Model transport failed after ${attemptsUsed} attempts: ${repairFeedback ?? "unknown transport error"}`,
      attempts_used: attemptsUsed,
      repairs_used: Math.max(0, attemptsUsed - 1),
      delegate_to_rust_decision: true,
      preserve_independent_witnesses: true,
    };
  }
  return {
    ok: false,
    code: "ModelOutputInvalid",
    obligation_stopped: input.obligation_name,
    reason: `Model output remained invalid after ${MAX_REPAIRS_AFTER_INITIAL} repairs (${attemptsUsed} total attempts): ${repairFeedback ?? "unknown validation failure"}`,
    attempts_used: attemptsUsed,
    repairs_used: MAX_REPAIRS_AFTER_INITIAL,
    delegate_to_rust_decision: true,
    preserve_independent_witnesses: true,
  };
}

// Injected zero-I/O port interfaces consumed by `@lynceus/agent-runtime`
// (docs/Architecture.md v3.1 §2, §3.1, §5.1–§5.3).

import type {
  AgentRole,
  AttemptId,
  GitCommitSha,
  ModelResponseEnvelope,
  SessionId,
  SingleUseAuthEnvelope,
  ToolCallMode,
  ToolCallRequest,
  TrustLevel,
} from "./schemas.js";

export interface RoleRouteSpec {
  readonly role: AgentRole;
  readonly provider: string;
  readonly model_id: string;
  readonly model_family: string;
  readonly tool_mode: ToolCallMode;
  readonly destination_id: string;
}

export interface RoleRoutingConfig {
  readonly quarantined: RoleRouteSpec;
  readonly investigator: RoleRouteSpec;
  readonly skeptic: RoleRouteSpec;
  readonly patch_generator: RoleRouteSpec;
}

export interface RoutingDiversityRecord {
  readonly routes: ReadonlyArray<{
    readonly role: AgentRole;
    readonly provider: string;
    readonly model_id: string;
    readonly model_family: string;
    readonly tool_mode: ToolCallMode;
  }>;
  readonly skeptic_family_distinct_from_investigator: boolean;
  readonly diversity_note: string;
}

export function computeRoutingDiversity(config: RoleRoutingConfig): RoutingDiversityRecord {
  const distinct =
    config.skeptic.model_family.toLowerCase() !==
    config.investigator.model_family.toLowerCase();
  const routes = [
    config.quarantined,
    config.investigator,
    config.skeptic,
    config.patch_generator,
  ].map((r) => ({
    role: r.role,
    provider: r.provider,
    model_id: r.model_id,
    model_family: r.model_family,
    tool_mode: r.tool_mode,
  }));
  return {
    routes,
    skeptic_family_distinct_from_investigator: distinct,
    diversity_note: distinct
      ? `Cross-family check active (${config.investigator.model_family} vs ${config.skeptic.model_family}).`
      : `Single model family recorded (${config.investigator.model_family}); diversity absent.`,
  };
}

export interface ToolExecutionContext {
  readonly grant_id: string;
  readonly role: AgentRole;
  readonly session_id: SessionId;
  readonly attempt_id: AttemptId;
  readonly revision: GitCommitSha;
  readonly now_ms: number;
}

export type ToolExecutionResult =
  | {
      readonly ok: true;
      readonly tool: ToolCallRequest["tool"];
      readonly payload_json: string;
      readonly origins: readonly TrustLevel[];
    }
  | {
      readonly ok: false;
      readonly code: "CapabilityDenied" | "InvalidToolCall" | "UnverifiedClaim";
      readonly reason: string;
    };

export interface PolicyBoundTools {
  /** Authorizes via Rust `PolicyGate` and executes a validated tool call. */
  executeAuthorizedTool(
    ctx: ToolExecutionContext,
    call: ToolCallRequest,
  ): Promise<ToolExecutionResult>;
}

export type BudgetReserveResult =
  | {
      readonly ok: true;
      readonly ticket_id: string;
      readonly reserved_tokens: number;
      readonly used_steps: number;
      readonly accounted_tokens: number;
    }
  | {
      readonly ok: false;
      readonly code: "BudgetExhausted";
      readonly reason: string;
    };

export interface BudgetController {
  reserveStepAndTokens(boundTokens: number, nowMs: number): Promise<BudgetReserveResult>;
  settleTokens(ticketId: string, attestedTokens: number | null): Promise<void>;
}

export interface ModelRequest {
  readonly role: AgentRole;
  readonly destination_id: string;
  readonly model_id: string;
  readonly tool_mode: ToolCallMode;
  readonly system_prompt: string;
  readonly user_payload: string;
  readonly repair_feedback?: string;
  readonly allowed_tools: readonly ToolCallRequest["tool"][];
  readonly max_output_tokens: number;
  readonly timeout_ms: number;
  readonly auth_envelope: SingleUseAuthEnvelope;
}

export type ModelAdapterResult =
  | { readonly ok: true; readonly response: ModelResponseEnvelope }
  | {
      readonly ok: false;
      readonly code:
        | "AuthorizationDenied"
        | "LocalOnlyBlocked"
        | "ProxyBlocked"
        | "RedirectBlocked"
        | "RedactionBlocked"
        | "ResponseTooLarge"
        | "Timeout"
        | "TransportError"
        | "InvalidProviderResponse";
      readonly reason: string;
    };

export interface ModelAdapter {
  invoke(request: ModelRequest): Promise<ModelAdapterResult>;
}

/** Issues a fresh Rust single-use authorization envelope per outbound model call (§3.3.2). */
export interface SingleUseAuthIssuer {
  issueModelCallAuth(
    role: AgentRole,
    destinationId: string,
    payloadUtf8: string,
    nowMs: number,
  ): Promise<SingleUseAuthEnvelope>;
}

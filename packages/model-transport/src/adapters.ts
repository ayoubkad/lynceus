// Provider protocol adapters for Anthropic, OpenAI, Google (Gemini), and local
// OpenAI-compatible servers (Ollama, MLX mlx_lm.server, vLLM)
// (docs/Architecture.md v3.1 §5.2, O4). Zero implicit fallback providers.

import { z } from "zod";
import {
  safeParseStrictJson,
  type ModelRequest,
  type ModelResponseEnvelope,
  type NativeToolCall,
} from "@lynceus/agent-runtime";

export type ProviderKind = "anthropic" | "openai" | "google" | "local_openai_compat";

export interface DestinationConfig {
  readonly id: string;
  readonly provider: ProviderKind;
  readonly endpoint_url: string;
  readonly model_family: string;
  readonly is_local_loopback: boolean;
  /** Destination-scoped credential (NEVER passed to `@lynceus/agent-runtime`). */
  readonly api_key?: string;
}

export interface FormattedHttpRequest {
  readonly url: string;
  readonly method: "POST";
  readonly headers: Record<string, string>;
  readonly redacted_body_utf8: string;
}

function buildToolSchemasForPrompt(request: ModelRequest): readonly Record<string, unknown>[] {
  if (request.allowed_tools.length === 0) return [];
  return request.allowed_tools.map((name) => ({
    type: "function",
    function: {
      name,
      description: `Lynceus policy-gated tool '${name}'`,
      parameters: { type: "object", additionalProperties: false },
    },
  }));
}

/** Builds provider-specific JSON payload body (before secret redaction). */
export function buildProviderPayloadObject(
  provider: ProviderKind,
  request: ModelRequest,
): Record<string, unknown> {
  const userContent =
    request.repair_feedback === undefined
      ? request.user_payload
      : `${request.user_payload}\n[REPAIR_FEEDBACK]: ${request.repair_feedback}`;

  switch (provider) {
    case "anthropic": {
      const body: Record<string, unknown> = {
        model: request.model_id,
        max_tokens: request.max_output_tokens,
        system: request.system_prompt,
        messages: [{ role: "user", content: userContent }],
      };
      if (request.tool_mode === "native" && request.allowed_tools.length > 0) {
        body["tools"] = request.allowed_tools.map((name) => ({
          name,
          description: `Lynceus policy-gated tool '${name}'`,
          input_schema: { type: "object", additionalProperties: false },
        }));
      }
      return body;
    }
    case "google": {
      const body: Record<string, unknown> = {
        // Include model_id in the canonical request payload so the signed SHA-256 digest binds the model.
        model: request.model_id,
        systemInstruction: { parts: [{ text: request.system_prompt }] },
        contents: [{ role: "user", parts: [{ text: userContent }] }],
        generationConfig: { maxOutputTokens: request.max_output_tokens },
      };
      if (request.tool_mode === "native" && request.allowed_tools.length > 0) {
        body["tools"] = [
          {
            functionDeclarations: request.allowed_tools.map((name) => ({
              name,
              description: `Lynceus policy-gated tool '${name}'`,
              parameters: { type: "OBJECT", properties: {} },
            })),
          },
        ];
      }
      return body;
    }
    case "openai":
    case "local_openai_compat": {
      const body: Record<string, unknown> = {
        model: request.model_id,
        max_tokens: request.max_output_tokens,
        messages: [
          { role: "system", content: request.system_prompt },
          { role: "user", content: userContent },
        ],
      };
      if (request.tool_mode === "native" && request.allowed_tools.length > 0) {
        body["tools"] = buildToolSchemasForPrompt(request);
      }
      return body;
    }
  }
}

/** Attaches destination-scoped credentials strictly AFTER Rust auth consumption (§3.3.2). */
export function buildProviderHeaders(dest: DestinationConfig): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json",
  };
  if (dest.api_key !== undefined) {
    if (dest.api_key.length === 0 || !/^[\x21-\x7e]+$/.test(dest.api_key)) {
      throw new Error(
        `Invalid api_key configured for destination '${dest.id}': must contain printable non-whitespace ASCII characters only`,
      );
    }
    switch (dest.provider) {
      case "anthropic":
        headers["x-api-key"] = dest.api_key;
        headers["anthropic-version"] = "2023-06-01";
        break;
      case "google":
        headers["x-goog-api-key"] = dest.api_key;
        break;
      case "openai":
      case "local_openai_compat":
        headers["authorization"] = `Bearer ${dest.api_key}`;
        break;
    }
  } else if (dest.provider === "anthropic") {
    headers["anthropic-version"] = "2023-06-01";
  }
  return headers;
}

const MAX_U32_TOKENS = 4_294_967_295;
const TokenCountSchema = z.number().int().min(0).max(MAX_U32_TOKENS);

const AnthropicRespSchema = z.object({
  content: z.array(
    z.object({
      type: z.string().min(1),
      text: z.string().optional(),
      id: z.string().min(1).optional(),
      name: z.string().min(1).optional(),
      input: z.unknown().optional(),
    }),
  ),
  usage: z
    .object({
      input_tokens: TokenCountSchema,
      output_tokens: TokenCountSchema,
    })
    .refine(
      (u) => u.input_tokens + u.output_tokens <= MAX_U32_TOKENS,
      "Combined input_tokens + output_tokens exceeds u32::MAX",
    )
    .optional(),
});

const OpenAiRespSchema = z.object({
  choices: z
    .array(
      z.object({
        message: z.object({
          content: z.string().nullable().optional(),
          tool_calls: z
            .array(
              z.object({
                id: z.string().min(1),
                type: z.literal("function").optional(),
                function: z.object({
                  name: z.string().min(1),
                  arguments: z.string(),
                }),
              }),
            )
            .optional(),
        }),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: TokenCountSchema,
      completion_tokens: TokenCountSchema,
      total_tokens: TokenCountSchema.optional(),
    })
    .refine(
      (u) => u.prompt_tokens + u.completion_tokens <= MAX_U32_TOKENS,
      "Combined prompt_tokens + completion_tokens exceeds u32::MAX",
    )
    .optional(),
});

const GoogleRespSchema = z.object({
  candidates: z
    .array(
      z.object({
        content: z.object({
          parts: z.array(
            z.object({
              text: z.string().optional(),
              functionCall: z
                .object({
                  name: z.string().min(1),
                  args: z.unknown().optional(),
                })
                .optional(),
            }),
          ),
        }),
      }),
    )
    .min(1),
  usageMetadata: z
    .object({
      promptTokenCount: TokenCountSchema.optional(),
      candidatesTokenCount: TokenCountSchema.optional(),
      totalTokenCount: TokenCountSchema.optional(),
    })
    .refine(
      (u) =>
        u.promptTokenCount === undefined ||
        u.candidatesTokenCount === undefined ||
        u.promptTokenCount + u.candidatesTokenCount <= MAX_U32_TOKENS,
      "Combined promptTokenCount + candidatesTokenCount exceeds u32::MAX",
    )
    .optional(),
});

export function parseProviderResponse(
  dest: DestinationConfig,
  modelId: string,
  rawJson: string,
  maxBytes: number,
):
  | { readonly ok: true; readonly envelope: ModelResponseEnvelope }
  | { readonly ok: false; readonly reason: string } {
  switch (dest.provider) {
    case "anthropic": {
      const parsed = safeParseStrictJson(AnthropicRespSchema, rawJson, maxBytes);
      if (!parsed.ok) return { ok: false, reason: `Anthropic response invalid: ${parsed.error}` };
      const texts: string[] = [];
      const calls: NativeToolCall[] = [];
      for (const block of parsed.data.content) {
        if (block.type === "text" && block.text !== undefined) {
          texts.push(block.text);
        } else if (block.type === "tool_use" && block.id !== undefined && block.name !== undefined) {
          calls.push({
            id: block.id,
            name: block.name,
            arguments_json: JSON.stringify(block.input ?? {}),
          });
        }
      }
      return {
        ok: true,
        envelope: {
          provider: dest.provider,
          model_id: modelId,
          model_family: dest.model_family,
          raw_text: texts.length > 0 ? texts.join("\n") : null,
          tool_calls: calls,
          usage:
            parsed.data.usage !== undefined
              ? {
                  input_tokens: parsed.data.usage.input_tokens,
                  output_tokens: parsed.data.usage.output_tokens,
                }
              : null,
        },
      };
    }
    case "google": {
      const parsed = safeParseStrictJson(GoogleRespSchema, rawJson, maxBytes);
      if (!parsed.ok) return { ok: false, reason: `Google response invalid: ${parsed.error}` };
      const firstCandidate = parsed.data.candidates[0];
      if (firstCandidate === undefined) {
        return { ok: false, reason: "Google response contained empty candidates[]" };
      }
      const texts: string[] = [];
      const calls: NativeToolCall[] = [];
      let idx = 0;
      for (const part of firstCandidate.content.parts) {
        if (part.text !== undefined) texts.push(part.text);
        if (part.functionCall !== undefined) {
          idx += 1;
          calls.push({
            id: `google-call-${idx}`,
            name: part.functionCall.name,
            arguments_json: JSON.stringify(part.functionCall.args ?? {}),
          });
        }
      }
      const um = parsed.data.usageMetadata;
      const usage =
        um !== undefined &&
        um.promptTokenCount !== undefined &&
        um.candidatesTokenCount !== undefined
          ? {
              input_tokens: um.promptTokenCount,
              output_tokens: um.candidatesTokenCount,
            }
          : null;
      return {
        ok: true,
        envelope: {
          provider: dest.provider,
          model_id: modelId,
          model_family: dest.model_family,
          raw_text: texts.length > 0 ? texts.join("\n") : null,
          tool_calls: calls,
          usage,
        },
      };
    }
    case "openai":
    case "local_openai_compat": {
      const parsed = safeParseStrictJson(OpenAiRespSchema, rawJson, maxBytes);
      if (!parsed.ok) return { ok: false, reason: `OpenAI-compat response invalid: ${parsed.error}` };
      const choice = parsed.data.choices[0];
      if (choice === undefined) {
        return { ok: false, reason: "OpenAI-compat response contained empty choices[]" };
      }
      const calls: NativeToolCall[] = (choice.message.tool_calls ?? []).map((tc) => ({
        id: tc.id,
        name: tc.function.name,
        arguments_json: tc.function.arguments,
      }));
      return {
        ok: true,
        envelope: {
          provider: dest.provider,
          model_id: modelId,
          model_family: dest.model_family,
          raw_text: choice.message.content ?? null,
          tool_calls: calls,
          usage:
            parsed.data.usage !== undefined
              ? {
                  input_tokens: parsed.data.usage.prompt_tokens,
                  output_tokens: parsed.data.usage.completion_tokens,
                }
              : null,
        },
      };
    }
  }
}

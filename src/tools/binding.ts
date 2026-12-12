import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { ConcurrencyLimiter } from "../utils/concurrency-limiter.js";
import { toToolError, type ToolErrorCode } from "../utils/tool-error.js";

/**
 * Binds every tool of one McpServer to ONE configured connection (HTTP mode,
 * endpoint /mcp/<connectionName>). A bound tool has no connectionName
 * parameter, so there is no way to reach another connection and no silent
 * default to the first config.
 */
export interface ToolBinding {
  connectionName: string;
  endpoint: string;
  limiter?: ConcurrencyLimiter;
}

export type AuditOutcome = "allowed" | "refused" | "error";

/** Error codes that mean a guard said no, as opposed to something failing. */
const REFUSAL_CODES: ReadonlySet<string> = new Set<ToolErrorCode>([
  "COMMAND_VALIDATION_FAILED",
  "LOCAL_PATH_NOT_ALLOWED",
  "REMOTE_PATH_NOT_ALLOWED",
  "HOST_KEY_REJECTED",
  "HOST_KEY_UNVERIFIABLE",
  "CONNECTION_NOT_BOUND",
  "UNSUPPORTED_IN_SHELL_MODE",
]);

function safeToken(value: string): string {
  // Audit fields are identifiers we control (endpoint, tool, error code). Strip
  // anything outside a conservative set so a caller cannot forge a log line.
  return value.replace(/[^A-Za-z0-9_./:-]/g, "_").slice(0, 128);
}

/**
 * One audit line per tool call, to stderr: time, endpoint, tool, outcome and
 * (on a failure) the error code. Never the command, its output, or any
 * argument value - those can carry secrets.
 */
export function auditToolCall(
  endpoint: string,
  tool: string,
  outcome: AuditOutcome,
  code?: string,
): void {
  const parts = [
    `[${new Date().toISOString()}] [AUDIT]`,
    `endpoint=${safeToken(endpoint)}`,
    `tool=${safeToken(tool)}`,
    `outcome=${outcome}`,
  ];
  if (code) {
    parts.push(`code=${safeToken(code)}`);
  }
  process.stderr.write(parts.join(" ") + "\n");
}

export function toolErrorResult(error: unknown): CallToolResult {
  const toolError = toToolError(error, "UNKNOWN_ERROR");
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(
          {
            code: toolError.code,
            message: toolError.message,
            retriable: toolError.retriable,
          },
          null,
          2,
        ),
      },
    ],
    isError: true,
  };
}

function errorCodeOf(result: CallToolResult): string | undefined {
  const first = result.content?.[0];
  if (!first || first.type !== "text") {
    return undefined;
  }
  try {
    const parsed = JSON.parse(first.text) as { code?: unknown };
    return typeof parsed.code === "string" ? parsed.code : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Run a bound tool call: through the connection's concurrency limiter when
 * `usesSsh`, then write the audit line from the RESULT the caller receives.
 */
export async function runBoundToolCall(
  binding: ToolBinding,
  tool: string,
  usesSsh: boolean,
  call: () => Promise<CallToolResult>,
): Promise<CallToolResult> {
  let result: CallToolResult;
  try {
    result =
      usesSsh && binding.limiter
        ? await binding.limiter.run(call)
        : await call();
  } catch (error) {
    result = toolErrorResult(error);
  }

  if (!result.isError) {
    auditToolCall(binding.endpoint, tool, "allowed");
  } else {
    const code = errorCodeOf(result) ?? "UNKNOWN_ERROR";
    auditToolCall(
      binding.endpoint,
      tool,
      REFUSAL_CODES.has(code) ? "refused" : "error",
      code,
    );
  }
  return result;
}

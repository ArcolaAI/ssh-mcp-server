import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { Logger } from "../utils/logger.js";
import { toToolError } from "../utils/tool-error.js";
import { runBoundToolCall, type ToolBinding } from "./binding.js";

const DESCRIPTION = "Execute command on connected server and get output result";

const baseShape = {
  cmdString: z.string().describe("Command to execute"),
  directory: z.string().optional().describe("Working directory for command execution"),
};

const timeoutShape = {
  timeout: z
    .number()
    .optional()
    .describe(
      "Command execution timeout in milliseconds (optional; overrides the connection's commandTimeoutMs or shellCommandTimeoutMs, which defaults to 30000ms)",
    ),
};

/**
 * Register execute command tool. With a binding (HTTP mode) the tool has no
 * connectionName parameter and always runs on the bound connection.
 */
export function registerExecuteCommandTool(server: McpServer, binding?: ToolBinding): void {
  const sshManager = SSHConnectionManager.getInstance();

  const run = async (
    cmdString: string,
    directory: string | undefined,
    connectionName: string | undefined,
    timeout: number | undefined,
  ): Promise<CallToolResult> => {
    try {
      const result = await sshManager.executeCommand(
        cmdString,
        directory,
        connectionName,
        {
          timeout,
        },
      );
      return {
        content: [{ type: "text", text: result }],
      };
    } catch (error: unknown) {
      const toolError = toToolError(error, "UNKNOWN_ERROR");
      Logger.handleError(toolError, "Failed to execute command");
      return {
        content: [{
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
        }],
        isError: true,
      };
    }
  };

  if (binding) {
    server.registerTool(
      "execute-command",
      {
        description: DESCRIPTION,
        inputSchema: { ...baseShape, ...timeoutShape },
      },
      async ({ cmdString, directory, timeout }) =>
        runBoundToolCall(binding, "execute-command", true, () =>
          run(cmdString, directory, binding.connectionName, timeout),
        ),
    );
    return;
  }

  server.registerTool(
    "execute-command",
    {
      description: DESCRIPTION,
      inputSchema: {
        ...baseShape,
        connectionName: z
          .string()
          .optional()
          .describe("SSH connection name (optional, default is 'default')"),
        ...timeoutShape,
      },
    },
    async ({ cmdString, directory, connectionName, timeout }) =>
      run(cmdString, directory, connectionName, timeout),
  );
}

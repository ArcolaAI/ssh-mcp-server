import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { Logger } from "../utils/logger.js";
import { toToolError } from "../utils/tool-error.js";
import { runBoundToolCall, type ToolBinding } from "./binding.js";

const DESCRIPTION = "Download file from connected server";

const baseShape = {
  remotePath: z.string().describe("Remote path"),
  localPath: z.string().describe("Local path"),
};

/**
 * Register file download tool. With a binding (HTTP mode) the tool has no
 * connectionName parameter and always uses the bound connection.
 */
export function registerDownloadTool(server: McpServer, binding?: ToolBinding): void {
  const sshManager = SSHConnectionManager.getInstance();

  const run = async (
    remotePath: string,
    localPath: string,
    connectionName: string | undefined,
  ): Promise<CallToolResult> => {
    try {
      const result = await sshManager.download(remotePath, localPath, connectionName);
      return {
        content: [{ type: "text", text: result }],
      };
    } catch (error: unknown) {
      const toolError = toToolError(error, "UNKNOWN_ERROR");
      Logger.handleError(toolError, "Failed to download file");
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
      "download",
      { description: DESCRIPTION, inputSchema: baseShape },
      async ({ remotePath, localPath }) =>
        runBoundToolCall(binding, "download", true, () =>
          run(remotePath, localPath, binding.connectionName),
        ),
    );
    return;
  }

  server.registerTool(
    "download",
    {
      description: DESCRIPTION,
      inputSchema: {
        ...baseShape,
        connectionName: z.string().optional().describe("SSH connection name (optional, default is 'default')"),
      },
    },
    async ({ remotePath, localPath, connectionName }) =>
      run(remotePath, localPath, connectionName),
  );
}

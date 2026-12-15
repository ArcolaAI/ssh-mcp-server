import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { Logger } from "../utils/logger.js";
import { toToolError } from "../utils/tool-error.js";
import { runBoundToolCall, type ToolBinding } from "./binding.js";

const DESCRIPTION = "Upload file to connected server";

const baseShape = {
  localPath: z.string().describe("Local path"),
  remotePath: z.string().describe("Remote path"),
};

/**
 * Register file upload tool. With a binding (HTTP mode) the tool has no
 * connectionName parameter and always uses the bound connection.
 */
export function registerUploadTool(server: McpServer, binding?: ToolBinding): void {
  const sshManager = SSHConnectionManager.getInstance();

  const run = async (
    localPath: string,
    remotePath: string,
    connectionName: string | undefined,
  ): Promise<CallToolResult> => {
    try {
      const result = await sshManager.upload(localPath, remotePath, connectionName);
      return {
        content: [{ type: "text", text: result }],
      };
    } catch (error: unknown) {
      const toolError = toToolError(error, "UNKNOWN_ERROR");
      Logger.handleError(toolError, "Failed to upload file");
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
      "upload",
      { description: DESCRIPTION, inputSchema: baseShape },
      async ({ localPath, remotePath }) =>
        runBoundToolCall(binding, "upload", true, () =>
          run(localPath, remotePath, binding.connectionName),
        ),
    );
    return;
  }

  server.registerTool(
    "upload",
    {
      description: DESCRIPTION,
      inputSchema: {
        ...baseShape,
        connectionName: z.string().optional().describe("SSH connection name (optional, default is 'default')"),
      },
    },
    async ({ localPath, remotePath, connectionName }) =>
      run(localPath, remotePath, connectionName),
  );
}

import { registerExecuteCommandTool } from "./execute-command.js";
import { registerUploadTool } from "./upload.js";
import { registerDownloadTool } from "./download.js";
import { registerListServersTool } from "./list-servers.js";
/**
 * Register all tools
 * @param server MCP server instance
 * @param binding HTTP mode: bind every tool to one connection (no connectionName parameter)
 */
export function registerAllTools(server, binding) {
    registerExecuteCommandTool(server, binding);
    registerUploadTool(server, binding);
    registerDownloadTool(server, binding);
    registerListServersTool(server, binding);
}

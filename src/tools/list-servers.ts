import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { runBoundToolCall, type ToolBinding } from "./binding.js";

type ServerInfo = ReturnType<SSHConnectionManager["getAllServerInfos"]>[number];

export function formatServerList(servers: ServerInfo[]): string {
  if (servers.length === 0) {
    return "No SSH servers configured.";
  }

  const summary = servers.map((server) => {
    const parts = [
      `[${server.connected ? "connected" : "disconnected"}] ${server.name}`,
      `${server.username}@${server.host}:${server.port}`,
    ];

    if (server.status?.hostname) {
      parts.push(`hostname=${server.status.hostname}`);
    }

    if (server.status?.osName) {
      parts.push(`os=${server.status.osName}`);
    }

    if (server.status?.lastUpdated) {
      parts.push(`updated=${server.status.lastUpdated}`);
    }

    return parts.join(" | ");
  });

  return [
    "Configured SSH servers:",
    ...summary,
    "",
    "Raw JSON:",
    // Not indented: the pretty printed form is roughly 40% larger for the same
    // data, and this output is fed to a model rather than read as a document.
    JSON.stringify(servers),
  ].join("\n");
}

/**
 * Register list-servers tool. With a binding (HTTP mode) it lists only the
 * bound connection: an endpoint does not disclose its siblings.
 */
export function registerListServersTool(server: McpServer, binding?: ToolBinding): void {
  const list = () => {
    const sshManager = SSHConnectionManager.getInstance();
    const servers = sshManager
      .getAllServerInfos()
      .filter((info) => !binding || info.name === binding.connectionName);
    return {
      content: [
        {
          type: "text" as const,
          text: formatServerList(servers),
        },
      ],
    };
  };

  server.registerTool(
    "list-servers",
    {
      description: "List all available SSH server configurations",
    },
    async () =>
      binding
        ? runBoundToolCall(binding, "list-servers", false, async () => list())
        : list(),
  );
}

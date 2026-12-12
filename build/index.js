#!/usr/bin/env node
import { SshMcpServer } from "./core/mcp-server.js";
import { SERVER_CONFIG } from "./config/server.js";
import { Logger } from "./utils/logger.js";
import { CommandLineParser } from "./cli/command-line-parser.js";
const HELP_TEXT = `Usage: ssh-mcp-server [options] [host port username password]

Options:
  --config-file <path>             Load SSH server configs from a JSON file
  --ssh-config-file <path>         Read host aliases from SSH config (default: ~/.ssh/config)
  --ssh <config>                   Add an SSH config as JSON or legacy key=value pairs (repeatable)
  -h, --host <host>                SSH host or SSH config alias for single-host mode
  -p, --port <port>                SSH port for single-host mode
  -u, --username <name>            SSH username for single-host mode
  -w, --password <password>        SSH password for single-host mode
  -k, --privateKey <path>          SSH private key path for single-host mode
  -P, --passphrase <passphrase>    SSH private key passphrase
  -a, --agent <path>               SSH agent socket path or pageant on Windows
  -W, --whitelist <patterns>       Command whitelist regexes, comma-separated
  -B, --blacklist <patterns>       Command blacklist regexes, comma-separated
  --proxy <url>                    Proxy URL (SOCKS5, HTTP, or HTTPS)
  -s, --socksProxy <url>           Legacy SOCKS5 proxy URL
  -J, --jump <[user@]host[:port]>  Reach the host through one jump host (ProxyJump); its key is checked too
  --allowed-local-paths <paths>    Extra allowed local paths, comma-separated
  --allowed-remote-paths <paths>   Allowed remote POSIX absolute paths, comma-separated
  --transport-mode <mode>          SSH transport mode: exec or shell (default: exec)
  --shell-ready-timeout <ms>       Shell readiness probe timeout (default: 10000)
  --command-template <template>    Wrap commands with <command> or <quotedCommand>
  --pty <true|false>              Allocate pseudo-tty for exec mode commands (default: true)
  --try-keyboard                  Enable keyboard-interactive authentication
  --pre-connect                   Pre-connect to all SSH servers on startup
  --mcp-transport <stdio|http>    MCP transport (default: stdio)
  --http-host <host>              HTTP mode bind address: 127.0.0.1 (default) or ::1 only
  --http-port <port>              HTTP mode port (required in HTTP mode)
  --http-token-file <path>        HTTP mode bearer token: first line of this file
                                  (else env SSH_MCP_HTTP_TOKEN; no token, no start)
  --http-max-concurrency <n>      HTTP mode tool calls in flight per connection (default: 4)
  --http-queue-timeout-ms <ms>    HTTP mode wait for a free slot before refusing (default: 60000)
  --version, -v                   Print package version
  --help                          Print this help message`;
function hasArg(...names) {
    return process.argv.slice(2).some((arg) => names.includes(arg));
}
/**
 * Main program entry
 */
async function main() {
    if (hasArg("--help")) {
        console.log(HELP_TEXT);
        return;
    }
    if (hasArg("--version", "-v")) {
        console.log(SERVER_CONFIG.version);
        return;
    }
    const parsedArgs = CommandLineParser.parseArgs();
    if (parsedArgs.mcpTransport === "http") {
        // Loaded only in HTTP mode, so stdio start-up does not pay for node:http
        // and the SDK's HTTP transport. Validate everything (token, loopback host,
        // port) before touching SSH.
        const { resolveHttpServerOptions, runHttpDaemon } = await import("./core/http-server.js");
        const options = resolveHttpServerOptions(parsedArgs.http);
        await runHttpDaemon(parsedArgs.configs, options, parsedArgs.preConnect);
        return;
    }
    const sshMcpServer = new SshMcpServer();
    await sshMcpServer.run(parsedArgs);
}
main().catch((error) => Logger.handleError(error, "【SSH MCP Server Error】", true));

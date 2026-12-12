import { createHash, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SERVER_CONFIG } from "../config/server.js";
import type { HttpCliOptions, SshConnectionConfigMap } from "../models/types.js";
import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { registerAllTools } from "../tools/index.js";
import { auditToolCall, type ToolBinding } from "../tools/binding.js";
import { ConcurrencyLimiter } from "../utils/concurrency-limiter.js";
import { Logger } from "../utils/logger.js";

/**
 * HTTP transport (ArcolaAI fork): ONE supervised localhost daemon per
 * workstation instead of one stdio process per server per seat.
 *
 * Every configured connection gets its own endpoint, POST /mcp/<name>, and each
 * request builds a fresh McpServer whose tools are BOUND to that connection
 * (stateless Streamable HTTP). SSH connections are shared process-wide through
 * the SSHConnectionManager singleton, behind a per-connection concurrency
 * limit. Every guard here fails closed: no token, no start; a non-loopback
 * bind address, no start; a wrong token, an Origin header, a foreign Host
 * header, an over-size body or an unknown path, no request.
 */

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
export const DEFAULT_MAX_CONCURRENCY = 4;
export const DEFAULT_QUEUE_TIMEOUT_MS = 60_000;
export const MIN_TOKEN_LENGTH = 16;
export const TOKEN_ENV_VAR = "SSH_MCP_HTTP_TOKEN";
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1", "::1"]);
const ENDPOINT_PREFIX = "/mcp/";

export interface HttpServerOptions {
  host: string;
  port: number;
  token: string;
  maxConcurrency: number;
  queueTimeoutMs: number;
  maxBodyBytes: number;
}

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host);
}

/**
 * Read the bearer token: the first line of --http-token-file, else the
 * SSH_MCP_HTTP_TOKEN environment variable. Throws when neither yields a token
 * of at least MIN_TOKEN_LENGTH characters. The token value is never logged.
 */
export function readHttpToken(
  tokenFile: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): string {
  let token: string | undefined;
  let source: string;
  if (tokenFile !== undefined && tokenFile !== "") {
    source = `--http-token-file ${tokenFile}`;
    let content: string;
    try {
      content = fs.readFileSync(tokenFile, "utf8");
    } catch (error) {
      throw new Error(
        `HTTP mode refuses to start: cannot read ${source} (${(error as NodeJS.ErrnoException).code ?? "read error"})`,
      );
    }
    token = content.split(/\r?\n/, 1)[0]?.trim();
  } else {
    source = `environment variable ${TOKEN_ENV_VAR}`;
    token = env[TOKEN_ENV_VAR]?.trim();
  }

  if (!token) {
    throw new Error(
      `HTTP mode refuses to start without a bearer token: pass --http-token-file <path> or set ${TOKEN_ENV_VAR} (looked at ${source})`,
    );
  }
  if (token.length < MIN_TOKEN_LENGTH) {
    throw new Error(
      `HTTP mode refuses to start: the token from ${source} is shorter than ${MIN_TOKEN_LENGTH} characters`,
    );
  }
  return token;
}

function parsePositiveInt(value: string | undefined, flag: string, fallback?: number): number {
  if (value === undefined || value === "") {
    if (fallback === undefined) {
      throw new Error(`HTTP mode requires ${flag}`);
    }
    return fallback;
  }
  if (!/^[0-9]+$/.test(value)) {
    throw new Error(`${flag} must be a positive integer, got: ${value}`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${flag} must be a positive integer, got: ${value}`);
  }
  return parsed;
}

/**
 * Validate the HTTP-mode command line. Throws (the daemon does not start) on a
 * missing token, a non-loopback host, or a missing or invalid port.
 */
export function resolveHttpServerOptions(
  cli: HttpCliOptions | undefined,
  env: NodeJS.ProcessEnv = process.env,
): HttpServerOptions {
  const host = cli?.host === undefined || cli.host === "" ? "127.0.0.1" : cli.host;
  if (!isLoopbackHost(host)) {
    throw new Error(
      `HTTP mode refuses to start: --http-host must be 127.0.0.1 or ::1 (loopback only), got: ${host}`,
    );
  }

  const port = parsePositiveInt(cli?.port, "--http-port");
  if (port > 65535) {
    throw new Error(`--http-port must be 1-65535, got: ${port}`);
  }

  const token = readHttpToken(cli?.tokenFile, env);

  return {
    host,
    port,
    token,
    maxConcurrency: parsePositiveInt(
      cli?.maxConcurrency,
      "--http-max-concurrency",
      DEFAULT_MAX_CONCURRENCY,
    ),
    queueTimeoutMs: parsePositiveInt(
      cli?.queueTimeoutMs,
      "--http-queue-timeout-ms",
      DEFAULT_QUEUE_TIMEOUT_MS,
    ),
    maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
  };
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

class BodyTooLargeError extends Error {}

function readBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;
    req.on("data", (chunk: Buffer) => {
      if (done) {
        return;
      }
      total += chunk.length;
      if (total > maxBytes) {
        done = true;
        reject(new BodyTooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on("error", (error) => {
      if (!done) {
        done = true;
        reject(error);
      }
    });
  });
}

function jsonRpcError(
  res: http.ServerResponse,
  status: number,
  message: string,
  extraHeaders: Record<string, string> = {},
  id: unknown = null,
): void {
  if (res.headersSent) {
    return;
  }
  const body = JSON.stringify({
    jsonrpc: "2.0",
    error: { code: -32000, message },
    id,
  });
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

interface JsonRpcLike {
  method?: unknown;
  id?: unknown;
  params?: { name?: unknown; arguments?: Record<string, unknown> };
}

/**
 * Find a tools/call message whose arguments name a connection other than the
 * endpoint's. The bound schema has no connectionName, so such a call would
 * otherwise be stripped and run on the endpoint's connection - refuse it
 * instead, so the caller learns it is on the wrong endpoint.
 */
function findForeignConnectionCall(
  body: unknown,
  connectionName: string,
): JsonRpcLike | undefined {
  const messages = Array.isArray(body) ? body : [body];
  for (const message of messages) {
    if (!message || typeof message !== "object") {
      continue;
    }
    const m = message as JsonRpcLike;
    if (m.method !== "tools/call") {
      continue;
    }
    const args = m.params?.arguments;
    if (
      args &&
      typeof args === "object" &&
      Object.prototype.hasOwnProperty.call(args, "connectionName") &&
      args.connectionName !== connectionName
    ) {
      return m;
    }
  }
  return undefined;
}

export class SshMcpHttpServer {
  private readonly server: http.Server;
  private readonly tokenDigest: Buffer;
  private readonly limiters = new Map<string, ConcurrencyLimiter>();
  private boundPort?: number;

  constructor(
    private readonly configs: SshConnectionConfigMap,
    private readonly options: HttpServerOptions,
  ) {
    if (!isLoopbackHost(options.host)) {
      throw new Error(`HTTP mode refuses a non-loopback host: ${options.host}`);
    }
    if (!options.token || options.token.length < MIN_TOKEN_LENGTH) {
      throw new Error("HTTP mode refuses to start without a bearer token");
    }
    this.tokenDigest = digest(options.token);

    for (const [name, config] of Object.entries(configs)) {
      this.limiters.set(
        name,
        new ConcurrencyLimiter(
          config.maxConcurrentRequests ?? options.maxConcurrency,
          options.queueTimeoutMs,
          name,
        ),
      );
    }

    this.server = http.createServer((req, res) => {
      void this.handle(req, res).catch((error) => {
        Logger.log(`HTTP request failed: ${(error as Error).message}`, "error");
        jsonRpcError(res, 500, "Internal server error");
      });
    });
  }

  /** Start listening. Port 0 picks a free port (tests); returns the bound port. */
  public listen(): Promise<number> {
    return new Promise((resolve, reject) => {
      const onError = (error: Error) => reject(error);
      this.server.once("error", onError);
      this.server.listen(this.options.port, this.options.host, () => {
        this.server.off("error", onError);
        this.boundPort = (this.server.address() as AddressInfo).port;
        resolve(this.boundPort);
      });
    });
  }

  public close(): Promise<void> {
    return new Promise((resolve) => {
      this.server.close(() => resolve());
      this.server.closeAllConnections?.();
    });
  }

  public getLimiter(name: string): ConcurrencyLimiter | undefined {
    return this.limiters.get(name);
  }

  public allowedHosts(): string[] {
    const port = this.boundPort ?? this.options.port;
    return [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
  }

  private isAuthorised(req: http.IncomingMessage): boolean {
    const header = req.headers.authorization;
    if (typeof header !== "string") {
      return false;
    }
    const match = /^Bearer (.+)$/.exec(header);
    if (!match) {
      return false;
    }
    // Compare fixed-length digests so neither the length nor the content of
    // the token leaks through timing.
    return timingSafeEqual(digest(match[1]), this.tokenDigest);
  }

  private resolveEndpoint(rawUrl: string | undefined): string | undefined {
    const pathname = (rawUrl ?? "").split("?", 1)[0];
    if (!pathname.startsWith(ENDPOINT_PREFIX)) {
      return undefined;
    }
    const encoded = pathname.slice(ENDPOINT_PREFIX.length);
    if (encoded.length === 0 || encoded.includes("/")) {
      return undefined;
    }
    let name: string;
    try {
      name = decodeURIComponent(encoded);
    } catch {
      return undefined;
    }
    return Object.prototype.hasOwnProperty.call(this.configs, name) ? name : undefined;
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const endpoint = (req.url ?? "").split("?", 1)[0];

    // A browser always sends Origin on a cross-site POST; no legitimate client
    // of this daemon does. Refuse before anything else is looked at.
    if (req.headers.origin !== undefined) {
      auditToolCall(endpoint, "-", "refused", "HTTP_ORIGIN_REFUSED");
      jsonRpcError(res, 403, "Requests carrying an Origin header are refused");
      return;
    }

    if (req.method !== "POST") {
      jsonRpcError(res, 405, "Method not allowed: this server is stateless, use POST", {
        Allow: "POST",
      });
      return;
    }

    if (!this.isAuthorised(req)) {
      auditToolCall(endpoint, "-", "refused", "HTTP_UNAUTHORISED");
      jsonRpcError(res, 401, "Unauthorised", { "WWW-Authenticate": "Bearer" });
      return;
    }

    const connectionName = this.resolveEndpoint(req.url);
    if (connectionName === undefined) {
      jsonRpcError(res, 404, "Not found: use POST /mcp/<connectionName>");
      return;
    }

    const declaredLength = Number(req.headers["content-length"]);
    if (Number.isFinite(declaredLength) && declaredLength > this.options.maxBodyBytes) {
      auditToolCall(endpoint, "-", "refused", "HTTP_BODY_TOO_LARGE");
      jsonRpcError(res, 413, `Request body exceeds ${this.options.maxBodyBytes} bytes`, {
        Connection: "close",
      });
      req.resume();
      return;
    }

    let raw: Buffer;
    try {
      raw = await readBody(req, this.options.maxBodyBytes);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        auditToolCall(endpoint, "-", "refused", "HTTP_BODY_TOO_LARGE");
        jsonRpcError(res, 413, `Request body exceeds ${this.options.maxBodyBytes} bytes`, {
          Connection: "close",
        });
        return;
      }
      throw error;
    }

    let body: unknown;
    try {
      body = JSON.parse(raw.toString("utf8"));
    } catch {
      jsonRpcError(res, 400, "Parse error: body is not JSON");
      return;
    }

    const foreign = findForeignConnectionCall(body, connectionName);
    if (foreign) {
      const tool = typeof foreign.params?.name === "string" ? foreign.params.name : "-";
      auditToolCall(endpoint, tool, "refused", "CONNECTION_NOT_BOUND");
      jsonRpcError(
        res,
        403,
        `This endpoint is bound to connection '${connectionName}'; connectionName may not name another connection`,
        {},
        foreign.id ?? null,
      );
      return;
    }

    const binding: ToolBinding = {
      connectionName,
      endpoint: `${ENDPOINT_PREFIX}${connectionName}`,
      limiter: this.limiters.get(connectionName),
    };
    const mcpServer = new McpServer(SERVER_CONFIG);
    registerAllTools(mcpServer, binding);

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
      enableDnsRebindingProtection: true,
      allowedHosts: this.allowedHosts(),
    });

    res.on("close", () => {
      void transport.close();
      void mcpServer.close();
    });

    await mcpServer.connect(transport);
    await transport.handleRequest(req, res, body);
  }
}

/**
 * Entry point for `--mcp-transport http`: configure the shared SSH manager
 * for daemon use and serve until SIGINT or SIGTERM.
 */
export async function runHttpDaemon(
  configs: SshConnectionConfigMap,
  options: HttpServerOptions,
  preConnect: boolean,
): Promise<SshMcpHttpServer> {
  const sshManager = SSHConnectionManager.getInstance();
  sshManager.setConfig(configs);
  // The daemon's cwd is no seat's workspace: local paths come from config only.
  sshManager.setLocalPathPolicy({ includeCwd: false, requireConfiguredRoots: true });

  const httpServer = new SshMcpHttpServer(configs, options);
  const port = await httpServer.listen();
  const hostForUrl = options.host.includes(":") ? `[${options.host}]` : options.host;
  Logger.log(
    `SSH MCP HTTP server listening on http://${hostForUrl}:${port}${ENDPOINT_PREFIX}<name> for ${Object.keys(configs).length} connection(s): ${Object.keys(configs).join(", ")}`,
    "info",
  );

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    Logger.log(`Received ${signal}, shutting down SSH MCP HTTP server...`, "info");
    sshManager.disconnect();
    void httpServer.close().then(() => process.exit(0));
  };
  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));

  if (preConnect) {
    void sshManager.connectAll().catch((error) => {
      Logger.log(
        `Warning: Some SSH connections failed during pre-connect: ${(error as Error).message}`,
        "error",
      );
    });
  }

  return httpServer;
}

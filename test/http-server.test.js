// HTTP transport (ArcolaAI fork): every security refusal of --mcp-transport http
// has a test here that goes red when its guard is removed, plus the endpoint
// binding (/mcp/a can never reach connection b), the concurrency limit, the
// audit line, the config-file array fields and the unreachable-node behaviour.
//
// No test reaches a real host. Every fixture connection is 127.0.0.1 on a port
// this file has just bound and released (so nothing listens there), and the
// one test that lets the real SSH client run asserts that first.

import { describe, it, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  SshMcpHttpServer,
  resolveHttpServerOptions,
  readHttpToken,
  isLoopbackHost,
  DEFAULT_MAX_BODY_BYTES,
} from '../build/core/http-server.js';
import { ConcurrencyLimiter } from '../build/utils/concurrency-limiter.js';
import { SSHConnectionManager } from '../build/services/ssh-connection-manager.js';
import { CommandLineParser } from '../build/cli/command-line-parser.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const entrypoint = path.join(__dirname, '..', 'build', 'index.js');

const TOKEN = 'synthetic-test-token-0123456789abcdef';
const ACCEPT = 'application/json, text/event-stream';

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function request(port, { method = 'POST', urlPath = '/mcp/a', headers = {}, body, rawBody } = {}) {
  return new Promise((resolve, reject) => {
    const payload = rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined;
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: urlPath,
        headers: {
          Host: `127.0.0.1:${port}`,
          Authorization: `Bearer ${TOKEN}`,
          Accept: ACCEPT,
          'Content-Type': 'application/json',
          ...(payload !== undefined && typeof payload === 'string'
            ? { 'Content-Length': Buffer.byteLength(payload) }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (payload !== undefined) {
      req.write(payload);
    }
    req.end();
  });
}

let rpcId = 0;
function rpc(method, params) {
  rpcId += 1;
  return { jsonrpc: '2.0', id: rpcId, method, params };
}

function callTool(name, args) {
  return rpc('tools/call', { name, arguments: args });
}

function toolText(res) {
  assert.strictEqual(res.status, 200, `HTTP ${res.status}: ${res.text}`);
  assert.ok(res.json?.result, `no result: ${res.text}`);
  return res.json.result.content[0].text;
}

function captureStderr() {
  const lines = [];
  const original = process.stderr.write.bind(process.stderr);
  process.stderr.write = (chunk, ...rest) => {
    lines.push(String(chunk));
    return original(chunk, ...rest);
  };
  return {
    lines,
    restore: () => {
      process.stderr.write = original;
    },
  };
}

function baseOptions(overrides = {}) {
  return {
    host: '127.0.0.1',
    port: 0,
    token: TOKEN,
    maxConcurrency: 4,
    queueTimeoutMs: 5000,
    maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Start-up refusals (fail closed)
// ---------------------------------------------------------------------------

describe('HTTP mode start-up refusals', () => {
  let tmpDir;
  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-http-opts-'));
  });
  after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  it('refuses to start without a token (no file, no env)', () => {
    assert.throws(
      () => resolveHttpServerOptions({ port: '7001' }, {}),
      /refuses to start without a bearer token/,
    );
  });

  it('refuses an empty token file and a token shorter than 16 characters', () => {
    const empty = path.join(tmpDir, 'empty');
    fs.writeFileSync(empty, '\n');
    assert.throws(() => resolveHttpServerOptions({ port: '7001', tokenFile: empty }, {}), /without a bearer token/);
    const short = path.join(tmpDir, 'short');
    fs.writeFileSync(short, 'abc\n');
    assert.throws(() => resolveHttpServerOptions({ port: '7001', tokenFile: short }, {}), /shorter than 16/);
  });

  it('refuses an unreadable token file rather than falling back to the environment', () => {
    assert.throws(
      () =>
        resolveHttpServerOptions(
          { port: '7001', tokenFile: path.join(tmpDir, 'missing') },
          { SSH_MCP_HTTP_TOKEN: TOKEN },
        ),
      /cannot read --http-token-file/,
    );
  });

  it('reads the FIRST line of the token file, trimmed, and the env var otherwise', () => {
    const f = path.join(tmpDir, 'tok');
    fs.writeFileSync(f, `${TOKEN}\r\nsecond-line-ignored\n`);
    assert.strictEqual(readHttpToken(f, {}), TOKEN);
    assert.strictEqual(readHttpToken(undefined, { SSH_MCP_HTTP_TOKEN: ` ${TOKEN} ` }), TOKEN);
  });

  it('refuses a non-loopback --http-host; allows 127.0.0.1 (default) and ::1', () => {
    const env = { SSH_MCP_HTTP_TOKEN: TOKEN };
    for (const host of ['0.0.0.0', '::', '192.168.1.10', 'localhost', 'example.com']) {
      assert.throws(
        () => resolveHttpServerOptions({ port: '7001', host }, env),
        /loopback only/,
        `host ${host} must be refused`,
      );
    }
    assert.strictEqual(resolveHttpServerOptions({ port: '7001' }, env).host, '127.0.0.1');
    assert.strictEqual(resolveHttpServerOptions({ port: '7001', host: '::1' }, env).host, '::1');
    assert.strictEqual(isLoopbackHost('0.0.0.0'), false);
  });

  it('the server class itself refuses a non-loopback host and a missing token', () => {
    assert.throws(() => new SshMcpHttpServer({}, baseOptions({ host: '0.0.0.0' })), /non-loopback/);
    assert.throws(() => new SshMcpHttpServer({}, baseOptions({ token: '' })), /without a bearer token/);
  });

  it('requires --http-port and validates concurrency settings', () => {
    const env = { SSH_MCP_HTTP_TOKEN: TOKEN };
    assert.throws(() => resolveHttpServerOptions({}, env), /requires --http-port/);
    assert.throws(() => resolveHttpServerOptions({ port: '70000' }, env), /1-65535/);
    assert.throws(() => resolveHttpServerOptions({ port: '7001', maxConcurrency: '0' }, env), /positive integer/);
    const ok = resolveHttpServerOptions({ port: '7001' }, env);
    assert.strictEqual(ok.maxConcurrency, 4);
    assert.strictEqual(ok.maxBodyBytes, 1024 * 1024);
  });

  it('the CLI parses --mcp-transport and stdio stays the default', () => {
    const original = process.argv;
    try {
      process.argv = ['node', 'x', '--host', '127.0.0.1', '--username', 'u', '--password', 'p'];
      assert.strictEqual(CommandLineParser.parseArgs().mcpTransport, 'stdio');
      process.argv = [...process.argv, '--mcp-transport', 'http', '--http-port', '7001', '--http-token-file', 'f'];
      const parsed = CommandLineParser.parseArgs();
      assert.strictEqual(parsed.mcpTransport, 'http');
      assert.strictEqual(parsed.http.port, '7001');
      assert.strictEqual(parsed.http.tokenFile, 'f');
      process.argv = ['node', 'x', '--host', 'h', '--username', 'u', '--password', 'p', '--mcp-transport', 'sse'];
      assert.throws(() => CommandLineParser.parseArgs(), /must be 'stdio' or 'http'/);
    } finally {
      process.argv = original;
    }
  });

  it('the built binary exits non-zero in http mode with no token, and with a non-loopback host', async () => {
    const cfg = path.join(tmpDir, 'cfg.json');
    fs.writeFileSync(cfg, JSON.stringify({ a: { host: '127.0.0.1', port: 1, username: 'u', password: 'p' } }));
    const run = (args, env) =>
      new Promise((resolve) => {
        const child = spawn(process.execPath, [entrypoint, ...args], {
          env,
          stdio: ['ignore', 'ignore', 'pipe'],
        });
        let err = '';
        child.stderr.on('data', (c) => (err += c));
        const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
        child.on('exit', (code) => {
          clearTimeout(timer);
          resolve({ code, err });
        });
      });
    const cleanEnv = { ...process.env };
    delete cleanEnv.SSH_MCP_HTTP_TOKEN;
    const noToken = await run(['--mcp-transport', 'http', '--http-port', '7001', '--config-file', cfg], cleanEnv);
    assert.strictEqual(noToken.code, 1);
    assert.match(noToken.err, /without a bearer token/);
    const wideHost = await run(
      ['--mcp-transport', 'http', '--http-port', '7001', '--http-host', '0.0.0.0', '--config-file', cfg],
      { ...cleanEnv, SSH_MCP_HTTP_TOKEN: TOKEN },
    );
    assert.strictEqual(wideHost.code, 1);
    assert.match(wideHost.err, /loopback only/);
  });
});

// ---------------------------------------------------------------------------
// Config file: array fields keep regex alternation intact
// ---------------------------------------------------------------------------

describe('config file array fields', () => {
  it('commandWhitelist/commandBlacklist arrays keep (a|b) intact; a string whitelist is split on |', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-http-cfg-'));
    const cfg = path.join(tmpDir, 'cfg.json');
    fs.writeFileSync(
      cfg,
      JSON.stringify({
        a: {
          host: '127.0.0.1',
          port: 22,
          username: 'u',
          password: 'p',
          commandWhitelist: ['^(docker|uptime)( ps)?$'],
          commandBlacklist: ['(rm|dd) '],
          allowedLocalPaths: [tmpDir],
          maxConcurrentRequests: 2,
        },
        legacy: { host: '127.0.0.1', port: 22, username: 'u', password: 'p', whitelist: '^(docker|uptime)$' },
      }),
    );
    const original = process.argv;
    try {
      process.argv = ['node', 'x', '--config-file', cfg];
      const { configs } = CommandLineParser.parseArgs();
      assert.deepStrictEqual(configs.a.commandWhitelist, ['^(docker|uptime)( ps)?$']);
      assert.deepStrictEqual(configs.a.commandBlacklist, ['(rm|dd) ']);
      assert.strictEqual(configs.a.maxConcurrentRequests, 2);
      assert.strictEqual(configs.a.allowedLocalPaths.length, 1);
      // The hazard the array form avoids: the string form is split on '|'.
      assert.deepStrictEqual(configs.legacy.commandWhitelist, ['^(docker', 'uptime)$']);

      const mgr = SSHConnectionManager.getInstance();
      mgr.setConfig({ a: configs.a });
      assert.strictEqual(mgr.validateCommand('docker ps', 'a').isAllowed, true);
      assert.strictEqual(mgr.validateCommand('uptime', 'a').isAllowed, true);
      assert.strictEqual(mgr.validateCommand('whoami', 'a').isAllowed, false);
    } finally {
      process.argv = original;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// Concurrency limiter
// ---------------------------------------------------------------------------

describe('ConcurrencyLimiter', () => {
  it('queues beyond the limit and runs everything', async () => {
    const limiter = new ConcurrencyLimiter(2, 5000, 't');
    let active = 0;
    let peak = 0;
    const work = () =>
      limiter.run(async () => {
        active += 1;
        peak = Math.max(peak, active);
        await new Promise((r) => setTimeout(r, 20));
        active -= 1;
        return 'ok';
      });
    const results = await Promise.all(Array.from({ length: 7 }, work));
    assert.deepStrictEqual(results, Array(7).fill('ok'));
    assert.strictEqual(peak, 2);
    assert.strictEqual(limiter.inFlight, 0);
  });

  it('refuses a queued call after the queue timeout and frees nothing it did not take', async () => {
    const limiter = new ConcurrencyLimiter(1, 50, 't');
    let release;
    const held = limiter.run(() => new Promise((r) => (release = r)));
    await assert.rejects(limiter.run(async () => 'never'), (e) => e.code === 'CONCURRENCY_QUEUE_TIMEOUT');
    release('done');
    assert.strictEqual(await held, 'done');
    assert.strictEqual(limiter.inFlight, 0);
    assert.strictEqual(await limiter.run(async () => 'after'), 'after');
  });
});

// ---------------------------------------------------------------------------
// The running server
// ---------------------------------------------------------------------------

describe('HTTP server endpoints', () => {
  let server;
  let port;
  let tmpDir;
  let mgr;
  let calls;
  const configs = {};

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-http-srv-'));
    const deadPort = await freePort();
    configs.a = {
      name: 'a',
      host: '127.0.0.1',
      port: deadPort,
      username: 'u',
      password: 'p',
      commandWhitelist: ['^(echo|uptime)( [a-z]+)?$'],
      allowedLocalPaths: [tmpDir],
      maxConcurrentRequests: 2,
    };
    configs.b = {
      name: 'b',
      host: '127.0.0.1',
      port: deadPort,
      username: 'u',
      password: 'p',
      commandWhitelist: ['^(echo|uptime)( [a-z]+)?$'],
    };
    mgr = SSHConnectionManager.getInstance();
    mgr.setConfig(configs);
    mgr.setLocalPathPolicy({ includeCwd: false, requireConfiguredRoots: true });
    server = new SshMcpHttpServer(configs, baseOptions());
    port = await server.listen();
  });

  after(async () => {
    await server.close();
    mgr.disconnect();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  beforeEach(() => {
    calls = [];
    // A fake for the SSH side: records which connection each call reached.
    mgr.executeCommand = async (cmd, dir, name) => {
      calls.push({ cmd, name });
      await new Promise((r) => setTimeout(r, 30));
      return `fake-output-for-${name}`;
    };
  });

  afterEach(() => {
    delete mgr.executeCommand;
  });

  it('serves tools/list on /mcp/a with no connectionName parameter on any tool', async () => {
    const res = await request(port, { body: rpc('tools/list', {}) });
    assert.strictEqual(res.status, 200, res.text);
    const tools = res.json.result.tools;
    assert.deepStrictEqual(
      tools.map((t) => t.name).sort(),
      ['download', 'execute-command', 'list-servers', 'upload'],
    );
    for (const tool of tools) {
      const props = tool.inputSchema?.properties ?? {};
      assert.ok(!('connectionName' in props), `${tool.name} exposes connectionName`);
    }
  });

  it('binds: a call on /mcp/a reaches a and /mcp/b reaches b', async () => {
    assert.strictEqual(toolText(await request(port, { body: callTool('execute-command', { cmdString: 'uptime' }) })), 'fake-output-for-a');
    assert.strictEqual(
      toolText(await request(port, { urlPath: '/mcp/b', body: callTool('execute-command', { cmdString: 'uptime' }) })),
      'fake-output-for-b',
    );
    assert.deepStrictEqual(calls.map((c) => c.name), ['a', 'b']);
  });

  it('binds: connectionName naming another connection is refused and never runs', async () => {
    const res = await request(port, {
      body: callTool('execute-command', { cmdString: 'uptime', connectionName: 'b' }),
    });
    assert.strictEqual(res.status, 403, res.text);
    assert.match(res.json.error.message, /bound to connection 'a'/);
    assert.strictEqual(calls.length, 0);
  });

  it('binds: list-servers on /mcp/a lists a only', async () => {
    const text = toolText(await request(port, { body: callTool('list-servers', {}) }));
    assert.match(text, /\] a \|/);
    assert.doesNotMatch(text, /\] b \|/);
  });

  it('refuses a missing or wrong bearer token (401) and runs nothing', async () => {
    const none = await request(port, { headers: { Authorization: '' }, body: callTool('execute-command', { cmdString: 'uptime' }) });
    assert.strictEqual(none.status, 401);
    const wrong = await request(port, {
      headers: { Authorization: `Bearer ${TOKEN}x` },
      body: callTool('execute-command', { cmdString: 'uptime' }),
    });
    assert.strictEqual(wrong.status, 401);
    const basic = await request(port, {
      headers: { Authorization: `Basic ${TOKEN}` },
      body: callTool('execute-command', { cmdString: 'uptime' }),
    });
    assert.strictEqual(basic.status, 401);
    assert.strictEqual(calls.length, 0);
  });

  it('refuses any request carrying an Origin header (403), even a localhost one', async () => {
    for (const origin of [`http://127.0.0.1:${port}`, 'https://evil.example', 'null']) {
      const res = await request(port, { headers: { Origin: origin }, body: callTool('execute-command', { cmdString: 'uptime' }) });
      assert.strictEqual(res.status, 403, `Origin ${origin}: ${res.text}`);
    }
    assert.strictEqual(calls.length, 0);
  });

  it('refuses a Host header outside 127.0.0.1/localhost/[::1]:<port> (DNS rebinding, 403)', async () => {
    for (const host of ['evil.example', `evil.example:${port}`, `127.0.0.1:${port + 1}`, '127.0.0.1']) {
      const res = await request(port, { headers: { Host: host }, body: callTool('execute-command', { cmdString: 'uptime' }) });
      assert.strictEqual(res.status, 403, `Host ${host}: ${res.text}`);
    }
    assert.strictEqual(calls.length, 0);
    for (const host of [`localhost:${port}`, `[::1]:${port}`]) {
      const res = await request(port, { headers: { Host: host }, body: rpc('tools/list', {}) });
      assert.strictEqual(res.status, 200, `Host ${host}: ${res.text}`);
    }
  });

  it('sends no CORS headers and refuses non-POST methods', async () => {
    const ok = await request(port, { body: rpc('tools/list', {}) });
    const options = await request(port, { method: 'OPTIONS' });
    const get = await request(port, { method: 'GET' });
    assert.strictEqual(options.status, 405);
    assert.strictEqual(get.status, 405);
    for (const res of [ok, options, get]) {
      const cors = Object.keys(res.headers).filter((h) => h.startsWith('access-control-'));
      assert.deepStrictEqual(cors, []);
    }
  });

  it('returns 404 for an unknown path or connection', async () => {
    for (const urlPath of ['/mcp/zzz', '/mcp/', '/mcp', '/', '/mcp/a/extra', '/mcp/..%2Fa', '/other/a', '/mcp/constructor']) {
      const res = await request(port, { urlPath, body: rpc('tools/list', {}) });
      assert.strictEqual(res.status, 404, `${urlPath}: ${res.text}`);
    }
  });

  it('refuses a body over 1 MiB (413), declared or streamed', async () => {
    const big = JSON.stringify(callTool('execute-command', { cmdString: 'x'.repeat(DEFAULT_MAX_BODY_BYTES + 10) }));
    // The server stops reading at the cap and closes, so the client may see
    // the 413 or a reset while it is still writing; both are a refusal.
    const declared = await request(port, { rawBody: big }).catch((e) =>
      e.code === 'ECONNRESET' || e.code === 'EPIPE' ? { status: 'reset' } : Promise.reject(e),
    );
    assert.ok(declared.status === 413 || declared.status === 'reset', `declared body got ${declared.status}`);
    // Chunked: no Content-Length, so the streaming counter must catch it.
    const streamed = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/mcp/a',
          headers: {
            Host: `127.0.0.1:${port}`,
            Authorization: `Bearer ${TOKEN}`,
            Accept: ACCEPT,
            'Content-Type': 'application/json',
            'Transfer-Encoding': 'chunked',
          },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        },
      );
      req.on('error', (e) => (e.code === 'ECONNRESET' || e.code === 'EPIPE' ? resolve('reset') : reject(e)));
      const chunk = 'y'.repeat(64 * 1024);
      for (let i = 0; i < 20; i += 1) req.write(chunk);
      req.end();
    });
    assert.ok(streamed === 413 || streamed === 'reset', `streamed body got ${streamed}`);
    assert.strictEqual(calls.length, 0);
  });

  it('applies the whitelist of the bound connection (real validateCommand)', async () => {
    delete mgr.executeCommand; // the real path: validation happens before any connect
    const res = await request(port, { body: callTool('execute-command', { cmdString: 'cat /etc/shadow' }) });
    const text = toolText(res);
    assert.strictEqual(res.json.result.isError, true);
    assert.match(text, /COMMAND_VALIDATION_FAILED/);
    const chained = await request(port, { body: callTool('execute-command', { cmdString: 'echo hi; uptime' }) });
    assert.match(toolText(chained), /COMMAND_VALIDATION_FAILED/);
  });

  it('refuses upload/download on a connection with no allowedLocalPaths, and outside them on one that has', async () => {
    const onB = await request(port, {
      urlPath: '/mcp/b',
      body: callTool('download', { remotePath: '/tmp/x', localPath: path.join(tmpDir, 'x') }),
    });
    assert.match(toolText(onB), /LOCAL_PATH_NOT_ALLOWED/);
    assert.match(toolText(onB), /configures no allowedLocalPaths/);
    // The daemon cwd is not an allowed root in HTTP mode.
    const cwdFile = path.join(process.cwd(), 'package.json');
    const onA = await request(port, { body: callTool('upload', { localPath: cwdFile, remotePath: '/tmp/x' }) });
    assert.match(toolText(onA), /LOCAL_PATH_NOT_ALLOWED/);
  });

  it('writes one audit line per tool call: endpoint, tool, outcome - no output, command or token', async () => {
    const cap = captureStderr();
    try {
      await request(port, { body: callTool('execute-command', { cmdString: 'echo secretword' }) });
      delete mgr.executeCommand;
      await request(port, { body: callTool('execute-command', { cmdString: 'cat /etc/hiddenword' }) });
      await request(port, { headers: { Authorization: 'Bearer nope' }, body: callTool('list-servers', {}) });
    } finally {
      cap.restore();
    }
    const audit = cap.lines.filter((l) => l.includes('[AUDIT]'));
    assert.strictEqual(audit.length, 3, audit.join(''));
    assert.match(audit[0], /^\[\d{4}-\d\d-\d\dT[^\]]+\] \[AUDIT\] endpoint=\/mcp\/a tool=execute-command outcome=allowed\n$/);
    assert.match(audit[1], /endpoint=\/mcp\/a tool=execute-command outcome=refused code=COMMAND_VALIDATION_FAILED/);
    assert.match(audit[2], /outcome=refused code=HTTP_UNAUTHORISED/);
    const all = cap.lines.join('');
    for (const leak of ['secretword', 'hiddenword', 'fake-output-for', TOKEN]) {
      assert.ok(!all.includes(leak), `stderr leaked ${leak}`);
    }
  });

  it('limits concurrency per connection: queues instead of failing', async () => {
    let active = 0;
    let peak = 0;
    mgr.executeCommand = async (cmd, dir, name) => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 60));
      active -= 1;
      return `fake-output-for-${name}`;
    };
    const results = await Promise.all(
      Array.from({ length: 6 }, () => request(port, { body: callTool('execute-command', { cmdString: 'uptime' }) })),
    );
    for (const res of results) assert.strictEqual(toolText(res), 'fake-output-for-a');
    assert.strictEqual(peak, 2, 'connection a sets maxConcurrentRequests 2');
    assert.strictEqual(server.getLimiter('b').max, 4, 'default limit is 4');
  });

  it('an unreachable node errors on its endpoint while the others keep serving', async () => {
    // Guard: the real SSH client may only aim at a loopback port nothing listens on.
    assert.strictEqual(configs.b.host, '127.0.0.1');
    const probe = await new Promise((resolve) => {
      const s = net.connect(configs.b.port, '127.0.0.1');
      s.once('connect', () => {
        s.destroy();
        resolve('open');
      });
      s.once('error', () => resolve('closed'));
    });
    assert.strictEqual(probe, 'closed', 'fixture port must be closed');

    delete mgr.executeCommand;
    const knownHosts = path.join(tmpDir, 'known_hosts');
    // A synthetic host-key entry so verification passes its pre-connect stage
    // and the failure is the TCP refusal itself.
    const keyBlob = Buffer.concat([
      Buffer.from([0, 0, 0, 11]),
      Buffer.from('ssh-ed25519'),
      Buffer.from([0, 0, 0, 32]),
      Buffer.alloc(32, 7),
    ]).toString('base64');
    fs.writeFileSync(knownHosts, `[127.0.0.1]:${configs.b.port} ssh-ed25519 ${keyBlob}\n`);
    configs.b.knownHostsFile = knownHosts;
    configs.b.connectionTimeoutMs = 5000;

    const down = await request(port, { urlPath: '/mcp/b', body: callTool('execute-command', { cmdString: 'uptime' }) });
    assert.strictEqual(down.json.result.isError, true);
    assert.match(toolText(down), /SSH_CONNECTION_FAILED|SSH_CONNECTION_TIMEOUT/);

    const up = await request(port, { body: callTool('list-servers', {}) });
    assert.match(toolText(up), /\] a \|/);
    mgr.executeCommand = async (cmd, dir, name) => `fake-output-for-${name}`;
    assert.strictEqual(toolText(await request(port, { body: callTool('execute-command', { cmdString: 'uptime' }) })), 'fake-output-for-a');
  });
});

// ---------------------------------------------------------------------------
// The built binary, end to end on the integrator's interface
// ---------------------------------------------------------------------------

describe('HTTP daemon binary', () => {
  it('starts with --mcp-transport http --http-port --http-token-file --config-file and answers tools/list', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-http-bin-'));
    const cfg = path.join(tmpDir, 'cfg.json');
    const tok = path.join(tmpDir, 'token');
    const deadPort = await freePort();
    fs.writeFileSync(
      cfg,
      JSON.stringify([{ name: 'a', host: '127.0.0.1', port: deadPort, username: 'u', password: 'p', commandWhitelist: ['^uptime$'] }]),
    );
    fs.writeFileSync(tok, `${TOKEN}\n`);
    const port = await freePort();
    const env = { ...process.env };
    delete env.SSH_MCP_HTTP_TOKEN;
    const child = spawn(
      process.execPath,
      [entrypoint, '--mcp-transport', 'http', '--http-port', String(port), '--http-token-file', tok, '--config-file', cfg],
      { env, stdio: ['ignore', 'ignore', 'pipe'] },
    );
    let err = '';
    child.stderr.on('data', (c) => (err += c));
    try {
      const started = Date.now();
      while (!/listening on http:\/\/127\.0\.0\.1:\d+\/mcp\/<name>/.test(err)) {
        assert.strictEqual(child.exitCode, null, `daemon exited: ${err}`);
        assert.ok(Date.now() - started < 10000, `daemon did not start: ${err}`);
        await new Promise((r) => setTimeout(r, 50));
      }
      const res = await request(port, { body: rpc('tools/list', {}) });
      assert.strictEqual(res.status, 200, res.text);
      assert.strictEqual(res.json.result.tools.length, 4);
      const unauth = await request(port, { headers: { Authorization: '' }, body: rpc('tools/list', {}) });
      assert.strictEqual(unauth.status, 401);
      assert.ok(!err.includes(TOKEN), 'daemon logged its token');
    } finally {
      child.kill();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

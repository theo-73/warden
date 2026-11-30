import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { promises as fs } from 'node:fs';
import { timingSafeEqual, randomBytes } from 'node:crypto';
import { GatekeeperProxy } from '../gatekeeper/proxy.js';
import { KillDaemon } from '../kill/daemon.js';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { analyzeCapabilityGraph } from '../lease/capability_graph.js';
import { WardenMcpServer } from '../mcp/server.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { MONITOR_CSS, MONITOR_HTML, MONITOR_JS } from './html.js';
import type { JSONRPCRequest } from '../types.js';

export interface MonitorServerOptions {
  port: number;
  host?: string;
  proxy: GatekeeperProxy;
  killDaemon: KillDaemon;
  logger: HashChainedAuditLogger;
}

export function startMonitorServer(options: MonitorServerOptions) {
  const { port, proxy, killDaemon, logger } = options;
  const host = options.host || process.env.WARDEN_HOST || '127.0.0.1';
  const operatorToken = randomBytes(24).toString('hex');
  const csrfToken = randomBytes(16).toString('hex');
  const sseClients = new Set<ServerResponse>();
  let killSwitchExecuted = 0;
  const defaultMcpServer = new WardenMcpServer(proxy);
  const activeMcpTransports = new Map<string, SSEServerTransport>();

  function safeTokenCompare(provided: string, expected: string): boolean {
    if (!provided || !expected) return false;
    const bufA = Buffer.from(provided, 'utf-8');
    const bufB = Buffer.from(expected, 'utf-8');
    return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
  }

  function broadcastSSE(eventType: string, data: unknown) {
    const message = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of sseClients) {
      try {
        if (res.writableEnded || res.destroyed) {
          sseClients.delete(res);
          continue;
        }
        res.write(message);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  function hasDuplicateJsonKeys(raw: string): boolean {
    const stack: Array<{ type: 'object' | 'array'; expectKey?: boolean; keys?: Set<string> }> = [];
    const n = raw.length;
    let i = 0;
    while (i < n) {
      const ch = raw[i];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        i++;
        continue;
      }
      if (ch === '{') {
        stack.push({ type: 'object', expectKey: true, keys: new Set<string>() });
        i++;
        continue;
      }
      if (ch === '[') {
        stack.push({ type: 'array' });
        i++;
        continue;
      }
      if (ch === '}' || ch === ']') {
        stack.pop();
        i++;
        continue;
      }
      if (ch === ',') {
        const top = stack[stack.length - 1];
        if (top && top.type === 'object') top.expectKey = true;
        i++;
        continue;
      }
      if (ch === ':') {
        const top = stack[stack.length - 1];
        if (top && top.type === 'object') top.expectKey = false;
        i++;
        continue;
      }
      if (ch === '"') {
        const start = i;
        i++;
        while (i < n) {
          if (raw[i] === '\\') {
            i += 2;
          } else if (raw[i] === '"') {
            i++;
            break;
          } else {
            i++;
          }
        }
        const top = stack[stack.length - 1];
        if (top && top.type === 'object' && top.expectKey && top.keys) {
          try {
            const key = JSON.parse(raw.slice(start, i)) as string;
            if (top.keys.has(key)) return true;
            top.keys.add(key);
          } catch {
            return false; // Let JSON.parse report syntax errors cleanly
          }
          top.expectKey = false;
        }
        continue;
      }
      i++;
    }
    return false;
  }

  function isLocalOrigin(origin: string | undefined): boolean {
    if (!origin) return false;
    return /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
  }

  function checkOriginAllowed(req: IncomingMessage): boolean {
    if (req.headers['sec-fetch-site'] === 'cross-site') return false;
    const origin = req.headers['origin'];
    if (origin && !isLocalOrigin(origin)) return false;
    return true;
  }

  function getJsonDepth(val: unknown, depth = 0): number {
    if (depth > 32) return depth;
    if (val && typeof val === 'object') {
      let max = depth;
      for (const v of Object.values(val as Record<string, unknown>)) {
        const d = getJsonDepth(v, depth + 1);
        if (d > max) max = d;
        if (max > 32) return max;
      }
      return max;
    }
    return depth;
  }

  function checkAuth(req: IncomingMessage, url: URL): boolean {
    if (url.searchParams.has('token')) return false;
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace(/^Bearer\s+/i, '');
    if (token) {
      return safeTokenCompare(token, operatorToken) || safeTokenCompare(token, proxy.masterSecret);
    }
    const cookieHeader = req.headers['cookie'] || '';
    const match = cookieHeader.match(/warden_operator=([a-f0-9]+)/);
    if (!match || !safeTokenCompare(match[1], operatorToken)) {
      return false;
    }
    if (req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE') {
      const csrfHdr = String(req.headers['x-warden-csrf'] || '');
      if (!csrfHdr || !safeTokenCompare(csrfHdr, csrfToken)) {
        return false;
      }
    }
    return true;
  }

  // Hook proxy events into SSE stream
  proxy.stateMachine.on('change', (evt) => {
    broadcastSSE('state_change', evt);
  });

  proxy.on('tool_call', (evt) => {
    const capAnalysis = analyzeCapabilityGraph(proxy.getRegisteredTools());
    broadcastSSE('tool_call', {
      ...evt,
      remaining_budget: proxy.spendBreaker.remainingBudgetCents,
      current_spend: proxy.spendBreaker.currentSpendCents,
      capability_score: capAnalysis.blast_radius_score,
      violates_rule_of_two: capAnalysis.violates_rule_of_two
    });
  });

  killDaemon.on('kill_executed', (evt) => {
    proxy.stateMachine.kill('Kill switch triggered via Daemon/Web UI');
    proxy.abortInFlight();
    broadcastSSE('kill_executed', evt);
  });

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);

    // Restrict CORS to localhost/127.0.0.1 to block Drive-By cross-origin requests
    const origin = req.headers['origin'];
    if (isLocalOrigin(origin) && origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Warden-CSRF, X-Warden-Lease');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    // 1. Dashboard UI (HttpOnly operator session cookie + non-secret CSRF token; NEVER inject secrets into JS)
    if (url.pathname === '/' || url.pathname === '/monitor') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': [
          `warden_operator=${operatorToken}; Path=/; HttpOnly; SameSite=Strict`,
          `warden_csrf=${csrfToken}; Path=/; SameSite=Strict`
        ],
        'Cache-Control': 'no-store, max-age=0'
      });
      return res.end(MONITOR_HTML);
    }

    if (url.pathname === '/assets/styles.css' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/css; charset=utf-8',
        'Cache-Control': 'no-store, max-age=0'
      });
      return res.end(MONITOR_CSS);
    }

    if (url.pathname === '/assets/app.js' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'no-store, max-age=0'
      });
      return res.end(MONITOR_JS);
    }

    if (url.pathname === '/api/runs' && req.method === 'GET') {
      if (!checkAuth(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized: valid operator token or session required' }));
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ runs: [] }));
    }

    // 2. Server-Sent Events (SSE) Stream (Protected by operator token / session)
    if (url.pathname === '/api/stream') {
      if (!checkAuth(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized: valid operator token or session required' }));
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive'
      });
      res.write(': connected\n\n');
      sseClients.add(res);

      // Send initial state snapshot with tool capabilities
      const capAnalysis = analyzeCapabilityGraph(proxy.getRegisteredTools());
      res.write(`event: snapshot\ndata: ${JSON.stringify({
        state: proxy.stateMachine.state,
        budget_limit: proxy.spendBreaker.budgetLimitCents,
        current_spend: proxy.spendBreaker.currentSpendCents,
        remaining_budget: proxy.spendBreaker.remainingBudgetCents,
        capability_score: capAnalysis.blast_radius_score,
        violates_rule_of_two: capAnalysis.violates_rule_of_two,
        tools: proxy.getRegisteredTools().map(t => t.name)
      })}\n\n`);

      const keepalive = setInterval(() => {
        try {
          if (res.writableEnded || res.destroyed) {
            clearInterval(keepalive);
            sseClients.delete(res);
            return;
          }
          res.write(': ping\n\n');
        } catch {
          clearInterval(keepalive);
          sseClients.delete(res);
        }
      }, 15000);
      keepalive.unref();

      req.on('close', () => {
        clearInterval(keepalive);
        sseClients.delete(res);
      });
      return;
    }

    // 3. Emergency Kill Switch API (Protected by operator token or master secret + Origin check)
    if (url.pathname === '/api/kill' && req.method === 'POST') {
      if (!checkOriginAllowed(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Forbidden: cross-origin request rejected' }));
      }
      if (!checkAuth(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized: valid operator token or master secret required' }));
      }
      const result = await killDaemon.executeKill();
      killSwitchExecuted++;
      proxy.stateMachine.kill('Manual emergency kill button clicked');
      proxy.abortInFlight();

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(result));
    }

    // 4. Owner Resume API (Protected by operator token or master secret + Origin check)
    if (url.pathname === '/api/resume' && req.method === 'POST') {
      if (!checkOriginAllowed(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Forbidden: cross-origin request rejected' }));
      }
      if (!checkAuth(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized: valid operator token or master secret required' }));
      }
      try {
        proxy.stateMachine.ownerResume();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ success: true, state: proxy.stateMachine.state }));
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ success: false, error: msg }));
      }
    }

    // 5. Audit Log Export API (Protected by operator token or master secret)
    if (url.pathname === '/api/audit/export' && req.method === 'GET') {
      if (!checkAuth(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized: operator authorization required' }));
      }
      try {
        const data = await fs.readFile('warden_audit.jsonl', 'utf-8');
        res.writeHead(200, {
          'Content-Type': 'application/x-jsonlines',
          'Content-Disposition': 'attachment; filename="warden_audit.jsonl"'
        });
        return res.end(data);
      } catch {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Audit log not found' }));
      }
    }

    // 6. JSON-RPC MCP Proxy Endpoint (Bounded body & depth, no query-string token)
    if (url.pathname === '/rpc' && req.method === 'POST') {
      if (!checkOriginAllowed(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Forbidden: cross-origin RPC rejected' }));
      }
      if (url.searchParams.has('token')) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32002, message: 'Query-string tokens are prohibited' } }));
      }
      let totalBytes = 0;
      const chunks: Buffer[] = [];
      let tooLarge = false;
      req.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        if (totalBytes > 1024 * 1024) {
          tooLarge = true;
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', async () => {
        if (tooLarge) {
          if (!res.headersSent) {
            res.writeHead(413, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Request body exceeds 1 MiB limit' }));
          }
          return;
        }
        try {
          const leaseHdr = req.headers['x-warden-lease'];
          const authHeader = req.headers['authorization'] || '';
          const token = (typeof leaseHdr === 'string' && leaseHdr) || authHeader.replace(/^Bearer\s+/i, '') || undefined;
          const rawBody = Buffer.concat(chunks).toString('utf-8');
          if (hasDuplicateJsonKeys(rawBody)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Duplicate JSON object key rejected' } }));
          }
          const rpcRequest = JSON.parse(rawBody) as JSONRPCRequest;
          if (getJsonDepth(rpcRequest) > 32) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'JSON nesting depth exceeds maximum' } }));
          }

          const intercept = await proxy.handleRequest(rpcRequest, token);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(intercept.response));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
        }
      });
      return;
    }

    // 7. Streamable HTTP MCP Endpoint (Stateless MCP 2025-03-26+ transport)
    if (url.pathname === '/mcp') {
      if (!checkOriginAllowed(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Forbidden: cross-origin MCP request rejected' }));
      }
      if (url.searchParams.has('token')) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Query-string tokens are prohibited' }));
      }
      const leaseHdr = req.headers['x-warden-lease'];
      const authHeader = req.headers['authorization'] || '';
      const token = (typeof leaseHdr === 'string' && leaseHdr) || authHeader.replace(/^Bearer\s+/i, '') || undefined;

      const sessionMcpServer = new WardenMcpServer(proxy, {
        defaultLeaseToken: token
      });
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined
      });
      res.on('close', () => {
        void transport.close();
        void sessionMcpServer.close();
      });
      try {
        await sessionMcpServer.connect(transport);
        await transport.handleRequest(req, res);
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: err instanceof Error ? err.message : 'MCP transport error' } }));
        }
      }
      return;
    }

    // 8. Legacy MCP SSE Transport Endpoint (Isolated server per session)
    if (url.pathname === '/mcp/sse' && req.method === 'GET') {
      if (url.searchParams.has('token')) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Query-string tokens are prohibited' }));
      }
      const leaseHdr = req.headers['x-warden-lease'];
      const authHeader = req.headers['authorization'] || '';
      const token = (typeof leaseHdr === 'string' && leaseHdr) || authHeader.replace(/^Bearer\s+/i, '') || undefined;

      const sessionMcpServer = new WardenMcpServer(proxy, {
        defaultLeaseToken: token
      });

      const transport = new SSEServerTransport('/mcp/messages', res);
      const sessionId = transport.sessionId;
      activeMcpTransports.set(sessionId, transport);

      transport.onclose = async () => {
        activeMcpTransports.delete(sessionId);
        await sessionMcpServer.close();
      };

      await sessionMcpServer.connect(transport);
      return;
    }

    // 8. Standard MCP POST Messages Endpoint
    if (url.pathname === '/mcp/messages' && req.method === 'POST') {
      const sessionId = url.searchParams.get('sessionId') || '';
      const transport = activeMcpTransports.get(sessionId);
      if (!transport) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'MCP session not found or expired' }));
      }
      await transport.handlePostMessage(req, res);
      return;
    }

    // 9. Standard Prometheus Metrics Endpoint
    if (url.pathname === '/metrics' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      const lines: string[] = [];

      lines.push('# HELP warden_active_state Current gateway state (1 if active, 0 otherwise)');
      lines.push('# TYPE warden_active_state gauge');
      const st = proxy.stateMachine.state;
      for (const s of ['ACTIVE', 'STALE', 'LOCKED', 'KILLED']) {
        lines.push(`warden_active_state{state="${s}"} ${st === s ? 1 : 0}`);
      }

      lines.push('\n# HELP warden_budget_spent_cents_total Total budget spent in cents');
      lines.push('# TYPE warden_budget_spent_cents_total counter');
      lines.push(`warden_budget_spent_cents_total ${proxy.spendBreaker.currentSpendCents}`);

      lines.push('\n# HELP warden_budget_remaining_cents Total budget remaining in cents');
      lines.push('# TYPE warden_budget_remaining_cents gauge');
      lines.push(`warden_budget_remaining_cents ${proxy.spendBreaker.remainingBudgetCents}`);

      lines.push('\n# HELP warden_active_sessions_total Active capability lease sessions');
      lines.push('# TYPE warden_active_sessions_total gauge');
      lines.push(`warden_active_sessions_total ${proxy.getActiveSessionsCount()}`);

      lines.push('\n# HELP warden_kill_switch_executions_total Kill switch executions');
      lines.push('# TYPE warden_kill_switch_executions_total counter');
      lines.push(`warden_kill_switch_executions_total ${killSwitchExecuted}`);

      res.end(lines.join('\n') + '\n');
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  });

  server.listen(port, host);
  return Object.assign(server, { mcpServer: defaultMcpServer });
}

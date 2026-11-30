import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { promises as fs } from 'node:fs';
import { timingSafeEqual, randomBytes } from 'node:crypto';
import { GatekeeperProxy } from '../gatekeeper/proxy.js';
import { KillDaemon } from '../kill/daemon.js';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { analyzeCapabilityGraph } from '../lease/capability_graph.js';
import { WardenMcpServer } from '../mcp/server.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { MONITOR_HTML } from './html.js';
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
      res.write(message);
    }
  }

  function checkAuth(req: IncomingMessage, url: URL): boolean {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace(/^Bearer\s+/i, '');
    if (!token) {
      // Check operator cookie for browser sessions
      const cookieHeader = req.headers['cookie'] || '';
      const match = cookieHeader.match(/warden_operator=([a-f0-9]+)/);
      if (match && safeTokenCompare(match[1], operatorToken)) {
        return true;
      }
      return false;
    }
    return safeTokenCompare(token, operatorToken) || safeTokenCompare(token, proxy.masterSecret);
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
    const isLocalOrigin = !origin || /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
    if (isLocalOrigin && origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    // 1. Dashboard UI (Inject ephemeral operator token, NEVER the root masterSecret)
    if (url.pathname === '/' || url.pathname === '/monitor') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': `warden_operator=${operatorToken}; Path=/; HttpOnly; SameSite=Strict`,
        'Cache-Control': 'no-store, max-age=0'
      });
      const htmlWithSecret = MONITOR_HTML.replace(
        '</head>',
        `<script>window.__WARDEN_OPERATOR_TOKEN = ${JSON.stringify(operatorToken)}; window.__WARDEN_SECRET = ${JSON.stringify(operatorToken)};</script></head>`
      );
      return res.end(htmlWithSecret);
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

      req.on('close', () => {
        sseClients.delete(res);
      });
      return;
    }

    // 3. Emergency Kill Switch API (Protected by operator token or master secret)
    if (url.pathname === '/api/kill' && req.method === 'POST') {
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

    // 4. Owner Resume API (Protected by operator token or master secret)
    if (url.pathname === '/api/resume' && req.method === 'POST') {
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

    // 6. JSON-RPC MCP Proxy Endpoint
    if (url.pathname === '/rpc' && req.method === 'POST') {
      let body = '';
      req.on('data', chunk => body += chunk);
      req.on('end', async () => {
        try {
          const authHeader = req.headers['authorization'] || '';
          const token = authHeader.replace(/^Bearer\s+/i, '') || (url.searchParams.get('token') ?? undefined);
          const rpcRequest = JSON.parse(body) as JSONRPCRequest;

          const intercept = await proxy.handleRequest(rpcRequest, token);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(intercept.response));
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${msg}` } }));
        }
      });
      return;
    }

    // 7. Standard MCP SSE Transport Endpoint (Isolated server per session)
    if (url.pathname === '/mcp/sse' && req.method === 'GET') {
      const authHeader = req.headers['authorization'] || '';
      const token = authHeader.replace(/^Bearer\s+/i, '') || (url.searchParams.get('token') ?? undefined);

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

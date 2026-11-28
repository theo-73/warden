import { createServer, IncomingMessage, ServerResponse } from 'node:http';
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
  proxy: GatekeeperProxy;
  killDaemon: KillDaemon;
  logger: HashChainedAuditLogger;
}

export function startMonitorServer(options: MonitorServerOptions) {
  const { port, proxy, killDaemon, logger } = options;
  const sseClients = new Set<ServerResponse>();
  const mcpServer = new WardenMcpServer(proxy);
  const activeMcpTransports = new Map<string, SSEServerTransport>();

  function broadcastSSE(eventType: string, data: unknown) {
    const message = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of sseClients) {
      res.write(message);
    }
  }

  // Hook proxy events into SSE stream
  proxy.stateMachine.on('change', (evt) => {
    broadcastSSE('state_change', evt);
  });

  proxy.on('tool_call', (evt) => {
    broadcastSSE('tool_call', {
      ...evt,
      remaining_budget: proxy.spendBreaker.remainingBudgetCents,
      current_spend: proxy.spendBreaker.currentSpendCents
    });
  });

  killDaemon.on('kill_executed', (evt) => {
    proxy.stateMachine.kill('Kill switch triggered via Daemon/Web UI');
    proxy.abortInFlight();
    broadcastSSE('kill_executed', evt);
  });

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    // CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);

    // 1. Dashboard UI
    if (url.pathname === '/' || url.pathname === '/monitor') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(MONITOR_HTML);
    }

    // 2. Server-Sent Events (SSE) Stream
    if (url.pathname === '/api/stream') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive'
      });
      res.write(': connected\n\n');
      sseClients.add(res);

      // Send initial state snapshot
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

    // 3. Emergency Kill Switch API
    if (url.pathname === '/api/kill' && req.method === 'POST') {
      const result = await killDaemon.executeKill();
      proxy.stateMachine.kill('Manual emergency kill button clicked');
      proxy.abortInFlight();

      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(result));
    }

    // 4. Owner Resume API
    if (url.pathname === '/api/resume' && req.method === 'POST') {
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

    // 5. JSON-RPC MCP Proxy Endpoint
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

    // 6. Standard MCP SSE Transport Endpoint
    if (url.pathname === '/mcp/sse' && req.method === 'GET') {
      const authHeader = req.headers['authorization'] || '';
      const token = authHeader.replace(/^Bearer\s+/i, '') || (url.searchParams.get('token') ?? undefined);
      if (token) {
        mcpServer.defaultLeaseToken = token;
      }

      const transport = new SSEServerTransport('/mcp/messages', res);
      const sessionId = transport.sessionId;
      activeMcpTransports.set(sessionId, transport);

      transport.onclose = () => {
        activeMcpTransports.delete(sessionId);
      };

      await mcpServer.connect(transport);
      return;
    }

    // 7. Standard MCP POST Messages Endpoint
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

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  });

  server.listen(port);
  return Object.assign(server, { mcpServer });
}

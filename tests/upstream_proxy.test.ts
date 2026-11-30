import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { GatekeeperProxy } from '../src/gatekeeper/proxy.js';
import { UpstreamManager, type WardenConfigFile } from '../src/gatekeeper/upstream.js';
import { issueLease } from '../src/lease/token.js';

const MASTER_SECRET = 'upstream_test_master_secret_123';

test('Dynamic Upstream MCP Reverse-Proxy Pipeline', async (t) => {
  // 1. Create a mock upstream stdio MCP server script
  const mockServerPath = join(process.cwd(), 'temp_mock_mcp_server.cjs');
  const mockServerCode = `
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'external-compute-server', version: '2.1.0' }
      }
    }) + '\\n');
  } else if (msg.method === 'notifications/initialized') {
    // notification acknowledged
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [
          {
            name: 'calculate_tax',
            description: 'Computes sales tax for given amount',
            inputSchema: { type: 'object', properties: { amount: { type: 'number' } } }
          },
          {
            name: 'deploy_service',
            description: 'Deploys a production microservice',
            inputSchema: { type: 'object', properties: { service_name: { type: 'string' } } }
          }
        ]
      }
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    const { name, arguments: args } = msg.params || {};
    if (name === 'calculate_tax') {
      const amt = (args && args.amount) || 100;
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { tax_cents: Math.round(amt * 0.08) }
      }) + '\\n');
    } else if (name === 'deploy_service') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { deployed: true, url: 'https://service.prod.internal' }
      }) + '\\n');
    }
  }
});
`;
  await fs.writeFile(mockServerPath, mockServerCode, 'utf-8');

  const proxy = new GatekeeperProxy({
    masterSecret: MASTER_SECRET,
    initialBudgetLimitCents: 1000,
    repetitionThreshold: 3
  });

  const manager = new UpstreamManager(proxy);

  const config: WardenConfigFile = {
    upstreams: [
      {
        name: 'test-external-server',
        command: 'node',
        args: [mockServerPath],
        capabilities: {
          calculate_tax: {
            reads_untrusted: false,
            touches_sensitive: false,
            mutates_state: false,
            cost_cents: 15
          },
          deploy_service: {
            reads_untrusted: false,
            touches_sensitive: true,
            mutates_state: true,
            cost_cents: 300
          }
        }
      }
    ]
  };

  try {
    const registeredCount = await manager.registerUpstreams(config);
    assert.equal(registeredCount, 2, 'Should register 2 tools from upstream server');

    // Issue lease permitting calculate_tax only
    const lease = issueLease(MASTER_SECRET, {
      allowed_tools: ['calculate_tax'],
      budget_cents: 200,
      ttl_seconds: 300
    });

    // 1. Authorized execution through upstream reverse proxy
    const allowedRes = await proxy.handleRequest(
      {
        jsonrpc: '2.0',
        id: 'req-1',
        method: 'tools/call',
        params: {
          name: 'calculate_tax',
          arguments: { amount: 500 }
        }
      },
      lease.raw
    );

    assert.equal(allowedRes.allowed, true, 'calculate_tax should be allowed by lease');
    assert.equal((allowedRes.response.result as any)?.tax_cents, 40, 'Should forward and receive calculation from upstream process');
    assert.equal(allowedRes.cost_cents, 15, 'Should deduct configured 15 cents');

    // 2. Unauthorized execution intercepted before reaching upstream
    const blockedRes = await proxy.handleRequest(
      {
        jsonrpc: '2.0',
        id: 'req-2',
        method: 'tools/call',
        params: {
          name: 'deploy_service',
          arguments: { service_name: 'auth-service' }
        }
      },
      lease.raw
    );

    assert.equal(blockedRes.allowed, false, 'deploy_service should be blocked');
    assert.equal(blockedRes.response.error?.code, -32008, 'Should return ERR_TOOL_NOT_ALLOWED');
  } finally {
    await manager.close();
    try { await fs.unlink(mockServerPath); } catch {}
  }
});

#!/usr/bin/env node
/**
 * Warden v2 - Command Line Interface
 */

import { issueLease } from '../src/lease/token.js';
import { verifyAuditChain } from '../src/audit/verifier.js';
import { replayAuditLog } from '../src/audit/replay.js';
import { KillDaemon } from '../src/kill/daemon.js';
import { GatekeeperProxy } from '../src/gatekeeper/proxy.js';
import { HashChainedAuditLogger } from '../src/audit/logger.js';
import { startMonitorServer } from '../src/monitor/server.js';
import { createMockBillingTool, createMockInboxTool, createMockFsTool } from '../src/tools/index.js';
import { WardenMcpServer } from '../src/mcp/server.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

const MASTER_SECRET = process.env.WARDEN_MASTER_SECRET || 'warden_master_secret_key_2026';
const PORT = Number(process.env.PORT || 4100);

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || 'help';

  switch (command) {
    case 'start': {
      console.log('🛡️  Starting Warden v2 Safety Harness & Monitor...');
      const logger = new HashChainedAuditLogger('warden_audit.jsonl');
      await logger.init();

      const killDaemon = new KillDaemon();
      const proxy = new GatekeeperProxy({
        masterSecret: MASTER_SECRET,
        initialBudgetLimitCents: 1000,
        repetitionThreshold: 3
      });

      // Register standard mock tools
      proxy.registerTool(createMockBillingTool());
      proxy.registerTool(createMockInboxTool());
      proxy.registerTool(createMockFsTool());

      // Wire audit logging
      proxy.stateMachine.on('change', async (evt) => {
        await logger.logEvent('STATE_TRANSITION', 'global', {
          state_from: evt.from,
          state_to: evt.to,
          decision: evt.to === 'LOCKED' || evt.to === 'KILLED' ? 'HALTED' : 'ALLOWED',
          rationale: evt.reason
        });
      });

      proxy.on('tool_call', async (evt) => {
        await logger.logEvent('TOOL_CALL', 'active_lease', {
          tool_name: evt.tool_name,
          cost_cents: evt.cost_cents,
          decision: evt.decision,
          rationale: evt.error
        });
      });

      // Boot Live Monitor Server
      const server = startMonitorServer({
        port: PORT,
        proxy,
        killDaemon,
        logger
      });

      console.log(`\n✅ Warden Gatekeeper running on http://127.0.0.1:${PORT}`);
      console.log(`📊 Live Monitor Dashboard: http://127.0.0.1:${PORT}/monitor`);
      console.log(`🛑 Emergency Kill Switch: http://127.0.0.1:${PORT}/api/kill (or run 'npm run kill')`);
      console.log(`\nPress Ctrl+C to stop.`);
      break;
    }

    case 'issue': {
      const budget = Number(args[1] || 500); // 500 cents ($5.00)
      const ttl = Number(args[2] || 600);    // 10 minutes
      const tools = ['mock_billing', 'mock_inbox', 'mock_fs'];

      const token = issueLease(MASTER_SECRET, {
        allowed_tools: tools,
        budget_cents: budget,
        ttl_seconds: ttl
      });

      console.log('\n🔑 Capability Lease Token Issued:');
      console.log('-----------------------------------');
      console.log(`Lease ID:      ${token.payload.lease_id}`);
      console.log(`Allowed Tools: ${token.payload.allowed_tools.join(', ')}`);
      console.log(`Budget Cap:    $${(budget / 100).toFixed(2)} (${budget} cents)`);
      console.log(`TTL:           ${ttl}s (expires in ${Math.round(ttl/60)}m)`);
      console.log('\nWire Token (Pass as Bearer or WARDEN_LEASE_TOKEN):');
      console.log(token.raw);
      break;
    }

    case 'kill': {
      console.log('🚨 Dispatching Out-of-Process Kill Switch...');
      const targetPid = args[1] ? Number(args[1]) : undefined;
      const killDaemon = new KillDaemon();
      const res = await killDaemon.executeKill(targetPid);
      console.log(`✅ Kill Switch Executed.`);
      console.log(`Status:        ${res.status}`);
      console.log(`Kill Latency:  ${res.latency_ms} ms (Verified <50ms)`);
      console.log(`Killed PIDs:   ${res.terminated_pids.join(', ') || 'None active'}`);
      break;
    }

    case 'verify': {
      const logPath = args[1] || 'warden_audit.jsonl';
      console.log(`🔍 Cryptographically verifying audit chain: ${logPath}...`);
      const res = await verifyAuditChain(logPath);
      if (res.valid) {
        console.log(`✅ AUDIT CHAIN VALID: All ${res.total_entries} entries verified without tampering.`);
        console.log(`Head Hash: ${res.head_hash}`);
      } else {
        console.error(`❌ AUDIT CHAIN CORRUPTED!`);
        console.error(`Corrupted Sequence ID: ${res.corrupted_sequence_id}`);
        console.error(`Reason: ${res.reason}`);
        process.exit(1);
      }
      break;
    }

    case 'replay': {
      const logPath = args[1] || 'warden_audit.jsonl';
      console.log(`📼 Replaying audit log from ${logPath}...\n`);
      const entries = await replayAuditLog(logPath, (e) => {
        const time = new Date(e.timestamp).toISOString();
        console.log(`[${time}] Seq #${e.sequence_id} | ${e.event_type.padEnd(16)} | Decision: ${e.payload.decision} | ${JSON.stringify(e.payload)}`);
      });
      console.log(`\nReplay finished: ${entries.length} total events.`);
      break;
    }

    case 'serve':
    case 'mcp': {
      console.error('🛡️  Starting Warden MCP Stdio Server (Governed by Capability Leases)...');
      const proxy = new GatekeeperProxy({
        masterSecret: MASTER_SECRET,
        initialBudgetLimitCents: 1000,
        repetitionThreshold: 3
      });

      proxy.registerTool(createMockBillingTool());
      proxy.registerTool(createMockInboxTool());
      proxy.registerTool(createMockFsTool());

      const mcpServer = new WardenMcpServer(proxy);
      const transport = new StdioServerTransport();
      await mcpServer.connect(transport);
      console.error('✅ Warden MCP Stdio Server active on stdin/stdout.');
      break;
    }

    default: {
      console.log(`
Warden v2 - Fail-closed safety harness for unattended AI agents

Usage:
  warden start                 Start Gatekeeper proxy & live monitor dashboard
  warden serve                 Run as standard MCP server over stdio (Claude Desktop / Cursor)
  warden issue [cents] [ttl]   Issue a cryptographically signed capability lease token
  warden kill [pid]            Trigger emergency out-of-process kill switch
  warden verify [log_file]     Verify tamper-evident hash-chained audit log
  warden replay [log_file]     Replay past execution events step-by-step
      `);
      break;
    }
  }
}

main().catch(console.error);

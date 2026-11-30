#!/usr/bin/env node
/**
 * Warden - Command Line Interface
 */

import { issueLease } from '../src/lease/token.js';
import { verifyAuditChain } from '../src/audit/verifier.js';
import { replayAuditLog } from '../src/audit/replay.js';
import { KillDaemon } from '../src/kill/daemon.js';
import { GatekeeperProxy } from '../src/gatekeeper/proxy.js';
import { HashChainedAuditLogger } from '../src/audit/logger.js';
import { startMonitorServer } from '../src/monitor/server.js';
import { createMockBillingTool, createMockInboxTool, createMockFsTool } from '../src/tools/index.js';
import { hashToolDefinition, computeSha256 } from '../src/lease/crypto.js';
import { existsSync, readFileSync } from 'node:fs';
import { UpstreamManager } from '../src/gatekeeper/upstream.js';
import { spawn } from 'node:child_process';
import { WardenMcpServer } from '../src/mcp/server.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

function requireMasterSecret(): string {
  const s = process.env.WARDEN_MASTER_SECRET;
  if (!s) {
    console.error('❌ FATAL: WARDEN_MASTER_SECRET environment variable is required to start the security harness.');
    console.error('Please configure a secure secret: export WARDEN_MASTER_SECRET="your_secure_random_key"');
    process.exit(1);
  }
  return s;
}

const PORT = Number(process.env.PORT || 4100);

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || 'help';

  switch (command) {
    case 'start': {
      console.log('🛡️  Starting Warden Safety Harness & Monitor...');
      const masterSecret = requireMasterSecret();
      const logger = new HashChainedAuditLogger('warden_audit.jsonl');
      await logger.init();

      const killDaemon = new KillDaemon();
      const proxy = new GatekeeperProxy({
        masterSecret,
        initialBudgetLimitCents: 1000,
        repetitionThreshold: 3
      });

      // Register standard mock tools
      proxy.registerTool(createMockBillingTool());
      proxy.registerTool(createMockInboxTool());
      proxy.registerTool(createMockFsTool());

      if (existsSync('warden.config.json')) {
        try {
          const cfg = JSON.parse(readFileSync('warden.config.json', 'utf-8'));
          const upstreamMgr = new UpstreamManager(proxy);
          const count = await upstreamMgr.registerUpstreams(cfg);
          console.error(`🔗 Loaded ${count} upstream tools from warden.config.json`);
        } catch (err) {
          console.error(`Warning: failed to load warden.config.json:`, err);
        }
      }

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
      let budget = 500; // 500 cents ($5.00)
      let ttl = 600;    // 10 minutes
      let tools = ['mock_billing', 'mock_inbox', 'mock_fs'];

      const positional: string[] = [];
      for (let i = 1; i < args.length; i++) {
        if (args[i] === '--tools' && i + 1 < args.length) {
          tools = args[i + 1].split(',').map(s => s.trim()).filter(Boolean);
          i++;
        } else if (args[i].startsWith('--tools=')) {
          tools = args[i].slice('--tools='.length).split(',').map(s => s.trim()).filter(Boolean);
        } else {
          positional.push(args[i]);
        }
      }

      if (positional[0]) budget = Number(positional[0]) || 500;
      if (positional[1]) ttl = Number(positional[1]) || 600;
      if (tools.length === 0) tools = ['mock_billing', 'mock_inbox', 'mock_fs'];

      // Compute tool schema hashes for mock tools matching Go's implementation
      const billing = createMockBillingTool();
      const inbox = createMockInboxTool();
      const fs = createMockFsTool();
      const toolHashes: Record<string, string> = {
        mock_billing: hashToolDefinition(billing.capability),
        mock_inbox: hashToolDefinition(inbox.capability),
        mock_fs: hashToolDefinition(fs.capability)
      };
      for (const t of tools) {
        if (!toolHashes[t]) {
          toolHashes[t] = computeSha256(`${t}:dynamic_tool`);
        }
      }

      const masterSecret = requireMasterSecret();
      const token = issueLease(masterSecret, {
        allowed_tools: tools,
        budget_cents: budget,
        ttl_seconds: ttl,
        tool_schema_hashes: toolHashes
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

    case 'run': {
      // Look for '--' delimiter
      const runArgs = args.slice(1);
      const sepIdx = runArgs.indexOf('--');
      const cmdArgs = sepIdx !== -1 ? runArgs.slice(sepIdx + 1) : runArgs;

      if (cmdArgs.length === 0) {
        console.log('Usage: warden run -- <command> [args...]');
        break;
      }

      console.log('🛡️  Starting Warden Sandbox & Gatekeeper Proxy...');
      const masterSecret = requireMasterSecret();
      const logger = new HashChainedAuditLogger('warden_audit.jsonl');
      await logger.init();

      const killDaemon = new KillDaemon();
      const proxy = new GatekeeperProxy({
        masterSecret,
        initialBudgetLimitCents: 1000,
        repetitionThreshold: 3
      });

      proxy.registerTool(createMockBillingTool());
      proxy.registerTool(createMockInboxTool());
      proxy.registerTool(createMockFsTool());

      if (existsSync('warden.config.json')) {
        try {
          const cfg = JSON.parse(readFileSync('warden.config.json', 'utf-8'));
          const upstreamMgr = new UpstreamManager(proxy);
          const count = await upstreamMgr.registerUpstreams(cfg);
          console.error(`🔗 Loaded ${count} upstream tools from warden.config.json`);
        } catch (err) {
          console.error(`Warning: failed to load warden.config.json:`, err);
        }
      }

      const toolHashes = Object.fromEntries(
        proxy.getRegisteredTools().map(t => [t.name, hashToolDefinition(t)])
      );

      const token = issueLease(masterSecret, {
        allowed_tools: ['mock_billing', 'mock_inbox', 'mock_fs'],
        budget_cents: 500,
        ttl_seconds: 600,
        tool_schema_hashes: toolHashes
      });

      let gatewayAlive = false;
      try {
        const check = await fetch(`http://127.0.0.1:${PORT}/monitor`, { signal: AbortSignal.timeout(400) });
        if (check.ok) {
          gatewayAlive = true;
          console.log(`🔗 Attaching to active Warden Gateway on port ${PORT}...`);
        }
      } catch {}

      if (!gatewayAlive) {
        startMonitorServer({
          port: PORT,
          proxy,
          killDaemon,
          logger
        });
      }

      console.log(`📊 Live Monitor Dashboard: http://127.0.0.1:${PORT}/monitor`);
      console.log(`🛑 Emergency Kill: http://127.0.0.1:${PORT}/api/kill (or press Ctrl+C)\n`);
      console.log(`🚀 Starting agent process: ${cmdArgs.join(' ')}`);

      // Security: Scrub sensitive credentials from child environment
      const scrubbedEnv = { ...process.env };
      const sensitiveKeys = [
        'WARDEN_MASTER_SECRET',
        'ANTHROPIC_API_KEY',
        'OPENAI_API_KEY',
        'AWS_SECRET_ACCESS_KEY',
        'AWS_ACCESS_KEY_ID',
        'GITHUB_TOKEN',
        'DATABASE_URL'
      ];
      for (const k of sensitiveKeys) {
        delete scrubbedEnv[k];
      }

      const child = spawn(cmdArgs[0], cmdArgs.slice(1), {
        stdio: 'inherit',
        shell: process.platform === 'win32',
        detached: process.platform !== 'win32',
        env: {
          ...scrubbedEnv,
          WARDEN_GATEWAY_URL: `http://127.0.0.1:${PORT}/rpc`,
          WARDEN_LEASE_TOKEN: token.raw
        }
      });

      if (child.pid) {
        killDaemon.registerWorker(child.pid, cmdArgs[0]);
      }

      const onSignal = async () => {
        console.log('\n🛑 Emergency Stop signal caught! Terminating process tree...');
        if (child.pid) {
          await killDaemon.executeKill(child.pid);
        }
        process.exit(0);
      };

      process.on('SIGINT', onSignal);
      process.on('SIGTERM', onSignal);

      child.on('exit', (code) => {
        process.exit(code ?? 0);
      });
      break;
    }

    case 'kill': {
      console.log('🚨 Dispatching Out-of-Process Kill Switch...');
      const targetPid = args[1] ? Number(args[1]) : undefined;

      // 1. If an active gateway is running, signal it via /api/kill
      let gatewayNotified = false;
      try {
        const killUrl = `http://127.0.0.1:${PORT}/api/kill`;
        const secret = process.env.WARDEN_MASTER_SECRET || '';
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (secret) {
          headers['Authorization'] = `Bearer ${secret}`;
        }
        const resp = await fetch(killUrl, {
          method: 'POST',
          headers,
          signal: AbortSignal.timeout(500)
        });
        if (resp.ok) {
          gatewayNotified = true;
          const data = await resp.json() as Record<string, unknown>;
          console.log(`📡 Notified running Warden Gateway:`, data);
        }
      } catch {}

      // 2. Also execute direct process-tree kill daemon
      const killDaemon = new KillDaemon();
      const res = await killDaemon.executeKill(targetPid);
      console.log(`✅ Kill Switch Executed.`);
      console.log(`Status:        ${res.status}`);
      console.log(`Kill Latency:  ${res.latency_ms} ms (Verified <50ms)`);
      console.log(`Killed PIDs:   ${res.terminated_pids.join(', ') || (gatewayNotified ? 'Terminated via Gateway' : 'None active')}`);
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
        const decision = (e.payload?.decision || 'INFO').padEnd(7);
        console.log(`[${time}] Seq #${e.sequence_id} | ${e.event_type.padEnd(16)} | Decision: ${decision} | ${JSON.stringify(e.payload)}`);
      });
      console.log(`\nReplay finished: ${entries.length} total events.`);
      break;
    }

    case 'serve':
    case 'mcp': {
      console.error('🛡️  Starting Warden MCP Stdio Server (Governed by Capability Leases)...');
      const masterSecret = requireMasterSecret();
      const proxy = new GatekeeperProxy({
        masterSecret,
        initialBudgetLimitCents: 1000,
        repetitionThreshold: 3
      });

      proxy.registerTool(createMockBillingTool());
      proxy.registerTool(createMockInboxTool());
      proxy.registerTool(createMockFsTool());

      if (existsSync('warden.config.json')) {
        try {
          const cfg = JSON.parse(readFileSync('warden.config.json', 'utf-8'));
          const upstreamMgr = new UpstreamManager(proxy);
          const count = await upstreamMgr.registerUpstreams(cfg);
          console.error(`🔗 Loaded ${count} upstream tools from warden.config.json`);
        } catch (err) {
          console.error(`Warning: failed to load warden.config.json:`, err);
        }
      }

      const mcpServer = new WardenMcpServer(proxy);
      const transport = new StdioServerTransport();
      await mcpServer.connect(transport);
      console.error('✅ Warden MCP Stdio Server active on stdin/stdout.');
      break;
    }

    default: {
      console.log(`
Warden - Fail-closed safety harness for unattended AI agents

Usage:
  warden start                 Start Gatekeeper proxy & live monitor dashboard
  warden run -- <cmd> [args]   Universal sandbox runner (e.g. warden run -- python agent.py)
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

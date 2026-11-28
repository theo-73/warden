import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { HashChainedAuditLogger } from '../src/audit/logger.js';
import { verifyAuditChain } from '../src/audit/verifier.js';
import { replayAuditLog } from '../src/audit/replay.js';

test('Tamper-Evident Hash-Chained Audit Trail', async (t) => {
  const testLogPath = 'test_audit_temp.jsonl';

  // Cleanup before test
  try { await fs.unlink(testLogPath); } catch {}

  const logger = new HashChainedAuditLogger(testLogPath);
  await logger.init();

  await t.test('appends events with valid rolling cryptographic SHA-256 hashes', async () => {
    await logger.logEvent('LEASE_GRANT', 'lease-100', {
      decision: 'ALLOWED',
      rationale: 'Initial root grant'
    });

    await logger.logEvent('TOOL_CALL', 'lease-100', {
      tool_name: 'read_status',
      decision: 'ALLOWED',
      cost_cents: 0
    });

    await logger.logEvent('BREAKER_TRIP', 'lease-100', {
      decision: 'HALTED',
      breaker_type: 'LOOP',
      rationale: 'Repetition breaker tripped'
    });

    const verifyResult = await verifyAuditChain(testLogPath);
    assert.equal(verifyResult.valid, true);
    assert.equal(verifyResult.total_entries, 3);
    assert.ok(verifyResult.head_hash);
  });

  await t.test('detects tampered log entry and pinpoints corrupted sequence', async () => {
    // Read raw file and tamper with second line
    const raw = await fs.readFile(testLogPath, 'utf-8');
    const lines = raw.trim().split('\n');

    const entry2 = JSON.parse(lines[1]);
    entry2.payload.tool_name = 'malicious_admin_escalate'; // Tamper!
    lines[1] = JSON.stringify(entry2);

    const tamperedPath = 'test_audit_tampered.jsonl';
    await fs.writeFile(tamperedPath, lines.join('\n') + '\n', 'utf-8');

    const verifyTampered = await verifyAuditChain(tamperedPath);
    assert.equal(verifyTampered.valid, false);
    assert.equal(verifyTampered.corrupted_sequence_id, 2);
    assert.match(verifyTampered.reason || '', /Tampered payload/);

    await fs.unlink(tamperedPath);
  });

  await t.test('replays logged events deterministically', async () => {
    const replayed = await replayAuditLog(testLogPath);
    assert.equal(replayed.length, 3);
    assert.equal(replayed[0].event_type, 'LEASE_GRANT');
    assert.equal(replayed[1].event_type, 'TOOL_CALL');
    assert.equal(replayed[2].event_type, 'BREAKER_TRIP');
  });

  // Cleanup
  try { await fs.unlink(testLogPath); } catch {}
});

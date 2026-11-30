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

  await t.test('cryptographically rotates audit log and chains checkpointing', async () => {
    const rotateLogPath = 'test_audit_rotate.jsonl';
    try { await fs.unlink(rotateLogPath); } catch {}

    const rLogger = new HashChainedAuditLogger(rotateLogPath);
    await rLogger.init();

    await rLogger.logEvent('TOOL_CALL', 'lease-rot', { tool_name: 'step_1', decision: 'ALLOWED' });
    await rLogger.logEvent('TOOL_CALL', 'lease-rot', { tool_name: 'step_2', decision: 'ALLOWED' });

    const rotatedFile = await rLogger.rotate();
    assert.ok(rotatedFile.includes('.rotated'));

    // Verify rotated segment (TOOL_CALL, TOOL_CALL, ROTATION_CHECKPOINT)
    const rotVerify = await verifyAuditChain(rotatedFile);
    assert.equal(rotVerify.valid, true);
    assert.equal(rotVerify.total_entries, 3);

    // Continue logging to new file
    const e4 = await rLogger.logEvent('TOOL_CALL', 'lease-rot', { tool_name: 'step_3', decision: 'ALLOWED' });
    assert.equal(e4.sequence_id, 4);
    assert.equal(e4.prev_entry_hash, rotVerify.head_hash);

    // Verify new active segment
    const newVerify = await verifyAuditChain(rotateLogPath);
    assert.equal(newVerify.valid, true);
    assert.equal(newVerify.total_entries, 1);

    try { await fs.unlink(rotatedFile); } catch {}
    try { await fs.unlink(rotateLogPath); } catch {}
  });

  // Cleanup
  try { await fs.unlink(testLogPath); } catch {}
});

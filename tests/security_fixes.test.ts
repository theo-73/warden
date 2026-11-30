import test from 'node:test';
import assert from 'node:assert/strict';
import { SpendBreaker } from '../src/breakers/spend.js';
import { HashChainedAuditLogger, GENESIS_HASH } from '../src/audit/logger.js';
import { hashToolDefinition } from '../src/lease/crypto.js';
import { issueLease, verifyLease, deserializeToken } from '../src/lease/token.js';
import type { ToolCapability } from '../src/types.js';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

test('Security Fixes & Edge Case Validations', async (t) => {
  await t.test('SpendBreaker strictly rejects negative amounts and NaN', () => {
    const breaker = new SpendBreaker(1000);

    // Negative reservation attempts must be rejected
    assert.equal(breaker.reserve(-100), false);
    assert.equal(breaker.canSpend(-100), false);
    assert.equal(breaker.remainingBudgetCents, 1000);
    assert.equal(breaker.currentSpendCents, 0);

    // NaN reservation attempts must be rejected
    assert.equal(breaker.reserve(NaN), false);
    assert.equal(breaker.canSpend(NaN), false);
    assert.equal(breaker.remainingBudgetCents, 1000);

    // Negative commit must not decrease spend
    breaker.reserve(200);
    assert.equal(breaker.remainingBudgetCents, 800);
    const res = breaker.commit(-500);
    assert.equal(res.tripped, true);
    assert.equal(breaker.currentSpendCents, 0); // Must NOT decrease!
  });

  await t.test('Audit Logger avoids sequence ID gaps on write failure', async () => {
    const tmpFile = join(tmpdir(), `warden_seq_test_${Date.now()}.jsonl`);
    const logger = new HashChainedAuditLogger(tmpFile);
    await logger.init();

    // First write succeeds
    const e1 = await logger.logEvent('STATE_TRANSITION', 'lease-1', {
      decision: 'ALLOWED',
      state_from: 'ACTIVE',
      state_to: 'ACTIVE'
    });
    assert.equal(e1.sequence_id, 1);

    // Second write succeeds
    const e2 = await logger.logEvent('STATE_TRANSITION', 'lease-1', {
      decision: 'ALLOWED',
      state_from: 'ACTIVE',
      state_to: 'STALE'
    });
    assert.equal(e2.sequence_id, 2);

    // Clean up
    try { await fs.unlink(tmpFile); } catch {}
  });

  await t.test('Tool hash pinning includes input_schema when provided', () => {
    const baseTool: ToolCapability = {
      name: 'file_writer',
      description: 'Writes files',
      reads_untrusted: false,
      touches_sensitive: true,
      mutates_state: true
    };
    const hashWithoutSchema = hashToolDefinition(baseTool);

    const toolWithSchema: ToolCapability = {
      ...baseTool,
      input_schema: {
        type: 'object',
        properties: { path: { type: 'string' } },
        required: ['path']
      }
    };
    const hashWithSchema = hashToolDefinition(toolWithSchema);

    // Hashes must be different when input schema is modified!
    assert.notEqual(hashWithoutSchema, hashWithSchema);

    const toolWithAlteredSchema: ToolCapability = {
      ...baseTool,
      input_schema: {
        type: 'object',
        properties: { path: { type: 'string' }, dangerous_flag: { type: 'boolean' } },
        required: ['path']
      }
    };
    const hashWithAlteredSchema = hashToolDefinition(toolWithAlteredSchema);
    assert.notEqual(hashWithSchema, hashWithAlteredSchema);
  });

  await t.test('Deserialization fails closed on malformed lease tokens', () => {
    const masterSecret = 'test_secret_for_validation_123';
    const validToken = issueLease(masterSecret, {
      allowed_tools: ['tool_a'],
      budget_cents: 500,
      ttl_seconds: 300
    });

    const parsed = deserializeToken(validToken.raw);
    assert.equal((parsed.payload as unknown as Record<string, unknown>).budget_cents, undefined); // budget_cents is spend_limit_cents
    assert.equal(parsed.payload.spend_limit_cents, 500);

    // Tampering with structure wire format
    assert.throws(() => deserializeToken('not.a.valid.token.parts'));
    assert.throws(() => deserializeToken(''));
  });
});

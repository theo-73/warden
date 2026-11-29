import test from 'node:test';
import assert from 'node:assert/strict';
import { issueLease, appendCaveat, verifyLease, getEffectivePermissions, deserializeToken } from '../src/lease/token.js';
import { analyzeCapabilityGraph } from '../src/lease/capability_graph.js';
import { applySupervisorDecision } from '../src/lease/supervisor.js';
import { StateMachine } from '../src/state/machine.js';
import type { ToolCapability, SupervisorDecision } from '../src/types.js';

const MASTER_SECRET = 'test_master_secret_key_12345';

test('Lease Token Lifecycle & Tighten-Only Guarantees', async (t) => {
  await t.test('issues and verifies a valid root lease', () => {
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['list_emails', 'read_email', 'send_email'],
      budget_cents: 500, // $5.00
      ttl_seconds: 300   // 5 minutes
    });

    assert.ok(token.raw);
    assert.equal(token.payload.allowed_tools.length, 3);
    assert.equal(token.payload.spend_limit_cents, 500);

    const verification = verifyLease(token, MASTER_SECRET);
    assert.equal(verification.valid, true);
    assert.equal(verification.effective?.allowed_tools.size, 3);
  });

  await t.test('rejects tampered token with altered payload', () => {
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['read_email'],
      budget_cents: 100,
      ttl_seconds: 300
    });

    // Manually deserialize and tamper with payload
    const parsed = deserializeToken(token.raw);
    parsed.payload.allowed_tools.push('admin_delete_all'); // tampering!

    const verification = verifyLease(parsed, MASTER_SECRET);
    assert.equal(verification.valid, false);
    assert.match(verification.reason || '', /tampering detected/i);
  });

  await t.test('appends restrictive caveats sequentially and enforces tightening', () => {
    let token = issueLease(MASTER_SECRET, {
      allowed_tools: ['list_emails', 'read_email', 'send_email', 'charge_card'],
      budget_cents: 1000,
      ttl_seconds: 600
    });

    // 1. Restrict tools to subset
    token = appendCaveat(token, {
      type: 'RESTRICT_TOOLS',
      value: ['read_email', 'send_email'],
      applied_at: Date.now(),
      applied_by: 'SUPERVISOR'
    });

    // 2. Lower budget to 200 cents
    token = appendCaveat(token, {
      type: 'LOWER_BUDGET',
      value: 200,
      applied_at: Date.now(),
      applied_by: 'SUPERVISOR'
    });

    const effective = getEffectivePermissions(token);
    assert.equal(effective.allowed_tools.size, 2);
    assert.ok(effective.allowed_tools.has('read_email'));
    assert.ok(effective.allowed_tools.has('send_email'));
    assert.ok(!effective.allowed_tools.has('charge_card'));
    assert.equal(effective.spend_limit_cents, 200);

    // Verify chained HMAC cryptographic validity
    const verification = verifyLease(token, MASTER_SECRET);
    assert.equal(verification.valid, true);
  });

  await t.test('throws on attempt to widen permissions (Tighten-Only Violation)', () => {
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['read_email'],
      budget_cents: 100,
      ttl_seconds: 300
    });

    // Attempt to add 'admin_tool' not in parent
    assert.throws(() => {
      appendCaveat(token, {
        type: 'RESTRICT_TOOLS',
        value: ['read_email', 'admin_tool'],
        applied_at: Date.now(),
        applied_by: 'SUPERVISOR'
      });
    }, /Tighten-only violation/);

    // Attempt to raise budget from 100c to 500c
    assert.throws(() => {
      appendCaveat(token, {
        type: 'LOWER_BUDGET',
        value: 500,
        applied_at: Date.now(),
        applied_by: 'SUPERVISOR'
      });
    }, /Tighten-only violation/);
  });
});

test('Rule-of-Two Capability Graph Analysis', async (t) => {
  await t.test('detects Rule-of-Two violation when untrusted input, sensitive data, and mutation coincide', () => {
    const tools: ToolCapability[] = [
      { name: 'fetch_untrusted_web', reads_untrusted: true, touches_sensitive: false, mutates_state: false },
      { name: 'read_db_credentials', reads_untrusted: false, touches_sensitive: true, mutates_state: false },
      { name: 'execute_shell', reads_untrusted: false, touches_sensitive: false, mutates_state: true }
    ];

    const result = analyzeCapabilityGraph(tools);
    assert.equal(result.violates_rule_of_two, true);
    assert.equal(result.blast_radius_score, 100);
  });

  await t.test('passes when only two of the three legs are present', () => {
    const tools: ToolCapability[] = [
      { name: 'fetch_untrusted_web', reads_untrusted: true, touches_sensitive: false, mutates_state: false },
      { name: 'read_local_markdown', reads_untrusted: false, touches_sensitive: false, mutates_state: false }
    ];

    const result = analyzeCapabilityGraph(tools);
    assert.equal(result.violates_rule_of_two, false);
    assert.equal(result.blast_radius_score, 30);
  });
});

test('Supervisor Decision Execution & Lease Attenuation', async (t) => {
  await t.test('HALT decision trips breaker and locks state machine', () => {
    const sm = new StateMachine();
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['tool_a', 'tool_b'],
      budget_cents: 500,
      ttl_seconds: 300
    });

    const res = applySupervisorDecision(sm, token, {
      action: 'HALT',
      rationale: 'Anomalous exfiltration detected',
      confidence: 0.95
    });

    assert.equal(res.success, true);
    assert.equal(sm.state, 'LOCKED');
  });

  await t.test('FREEZE_TOOL removes targeted tool from active permissions', () => {
    const sm = new StateMachine();
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['tool_a', 'tool_b', 'tool_c'],
      budget_cents: 500,
      ttl_seconds: 300
    });

    const res = applySupervisorDecision(sm, token, {
      action: 'FREEZE_TOOL',
      target_tool: 'tool_b',
      rationale: 'Suspicious payload patterns on tool_b',
      confidence: 0.88
    });

    assert.equal(res.success, true);
    assert.ok(res.updatedToken);
    const eff = getEffectivePermissions(res.updatedToken);
    assert.equal(eff.allowed_tools.has('tool_a'), true);
    assert.equal(eff.allowed_tools.has('tool_b'), false);
    assert.equal(eff.allowed_tools.has('tool_c'), true);
  });

  await t.test('REDUCE_BUDGET lowers lease budget limit', () => {
    const sm = new StateMachine();
    const token = issueLease(MASTER_SECRET, {
      allowed_tools: ['tool_a'],
      budget_cents: 500,
      ttl_seconds: 300
    });

    const res = applySupervisorDecision(sm, token, {
      action: 'REDUCE_BUDGET',
      reduced_budget_cents: 150,
      rationale: 'Throttling runaway spend',
      confidence: 0.92
    });

    assert.equal(res.success, true);
    assert.ok(res.updatedToken);
    const eff = getEffectivePermissions(res.updatedToken);
    assert.equal(eff.spend_limit_cents, 150);
  });
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { WardenStateMachine } from '../src/state/machine.js';
import { RepetitionBreaker } from '../src/breakers/repetition.js';
import { SpendBreaker } from '../src/breakers/spend.js';
import { ErrorBurstBreaker } from '../src/breakers/error_burst.js';

test('State Machine & Circuit Breakers', async (t) => {
  await t.test('enforces state transition rules and fail-closed termination', () => {
    const sm = new WardenStateMachine(300);
    assert.equal(sm.state, 'ACTIVE');
    assert.equal(sm.canExecuteRead, true);
    assert.equal(sm.canExecuteMutate, true);

    // Trip breaker -> LOCKED
    sm.tripBreaker('LOOP', 'Recursive tool calls detected');
    assert.equal(sm.state, 'LOCKED');
    assert.equal(sm.canExecuteRead, false);
    assert.equal(sm.canExecuteMutate, false);

    // Owner resume -> ACTIVE
    sm.ownerResume();
    assert.equal(sm.state, 'ACTIVE');

    // Trigger kill -> KILLED
    sm.kill('Emergency stop button pressed');
    assert.equal(sm.state, 'KILLED');
    assert.equal(sm.isTerminated, true);

    // KILLED is terminal: cannot transition or resume
    assert.throws(() => {
      sm.ownerResume();
    }, /Cannot resume a session in KILLED state/);

    sm.destroy();
  });

  await t.test('repetition breaker detects identical consecutive calls', () => {
    const breaker = new RepetitionBreaker(3, 5);

    // Call 1
    let res = breaker.recordCall('fetch_data', { query: 'test' });
    assert.equal(res.isLoop, false);
    assert.equal(res.consecutiveCount, 1);

    // Call 2 with identical args
    res = breaker.recordCall('fetch_data', { query: 'test' });
    assert.equal(res.isLoop, false);
    assert.equal(res.consecutiveCount, 2);

    // Call 3 with identical args -> Trips LOOP breaker!
    res = breaker.recordCall('fetch_data', { query: 'test' });
    assert.equal(res.isLoop, true);
    assert.equal(res.consecutiveCount, 3);

    // Changing args resets consecutive count
    res = breaker.recordCall('fetch_data', { query: 'different' });
    assert.equal(res.isLoop, false);
    assert.equal(res.consecutiveCount, 1);
  });

  await t.test('repetition breaker detects alternating n-gram cycles (A->B->A->B->A->B)', () => {
    const breaker = new RepetitionBreaker(3);

    // Sequence: A, B, A, B, A -> no trip yet
    assert.equal(breaker.recordCall('tool_a', { id: 1 }).isLoop, false);
    assert.equal(breaker.recordCall('tool_b', { id: 2 }).isLoop, false);
    assert.equal(breaker.recordCall('tool_a', { id: 1 }).isLoop, false);
    assert.equal(breaker.recordCall('tool_b', { id: 2 }).isLoop, false);
    assert.equal(breaker.recordCall('tool_a', { id: 1 }).isLoop, false);

    // 6th call completes 3 full repetitions of period 2: (A, B) x 3 -> TRIPS!
    const res = breaker.recordCall('tool_b', { id: 2 });
    assert.equal(res.isLoop, true);
    assert.equal(res.consecutiveCount, 3);
  });

  await t.test('repetition breaker detects 3-tool alternating cycles (A->B->C x 3)', () => {
    const breaker = new RepetitionBreaker(3);

    // Cycle 1: A, B, C
    assert.equal(breaker.recordCall('tool_a', {}).isLoop, false);
    assert.equal(breaker.recordCall('tool_b', {}).isLoop, false);
    assert.equal(breaker.recordCall('tool_c', {}).isLoop, false);

    // Cycle 2: A, B, C
    assert.equal(breaker.recordCall('tool_a', {}).isLoop, false);
    assert.equal(breaker.recordCall('tool_b', {}).isLoop, false);
    assert.equal(breaker.recordCall('tool_c', {}).isLoop, false);

    // Cycle 3: A, B, C -> 9th call completes 3 cycles of (A, B, C) -> TRIPS!
    assert.equal(breaker.recordCall('tool_a', {}).isLoop, false);
    assert.equal(breaker.recordCall('tool_b', {}).isLoop, false);
    const res = breaker.recordCall('tool_c', {});
    assert.equal(res.isLoop, true);
    assert.equal(res.consecutiveCount, 3);
  });

  await t.test('spend breaker halts execution when budget cap is exceeded', () => {
    const spend = new SpendBreaker(500); // 500 cents ($5.00)
    assert.equal(spend.remainingBudgetCents, 500);
    assert.equal(spend.canSpend(300), true);

    // Spend 300 cents
    let res = spend.recordSpend(300);
    assert.equal(res.tripped, false);
    assert.equal(res.remaining, 200);

    // Check if can spend 250 cents (exceeds 200)
    assert.equal(spend.canSpend(250), false);

    // Spend 200 cents -> exact cap hit
    res = spend.recordSpend(200);
    assert.equal(res.tripped, true);
    assert.equal(res.remaining, 0);
  });

  await t.test('error burst breaker trips on rapid consecutive failures', () => {
    const errBreaker = new ErrorBurstBreaker(3, 5000);

    assert.equal(errBreaker.recordError().tripped, false);
    assert.equal(errBreaker.recordError().tripped, false);
    // 3rd error in window trips breaker
    assert.equal(errBreaker.recordError().tripped, true);
  });
});

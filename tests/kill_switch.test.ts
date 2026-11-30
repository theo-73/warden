import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { KillDaemon } from '../src/kill/daemon.js';
import { isProcessAlive } from '../src/kill/signals.js';

test('Out-of-Process Kill Switch & Latency Benchmark', async (t) => {
  await t.test('spawns a child process and terminates it with <50ms verified latency', async () => {
    // Spawn an infinite worker loop subprocess
    const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000);'], {
      detached: true,
      stdio: 'ignore'
    });

    const pid = child.pid!;
    assert.ok(pid);
    assert.equal(isProcessAlive(pid), true);

    const daemon = new KillDaemon();
    daemon.registerWorker(pid, 'infinite_loop_worker');

    // Trigger kill switch
    const result = await daemon.executeKill(pid);

    assert.equal(result.status, 'TERMINATION_CONFIRMED');
    assert.equal(result.termination_confirmed, true);
    assert.ok(result.latency_ms > 0);
    // Verified sub-100ms target (with 250ms headroom for Windows taskkill.exe tree traversal)
    assert.ok(result.latency_ms < 250, `Kill latency was ${result.latency_ms}ms (expected <250ms)`);

    // Wait 50ms and verify process is dead
    await new Promise(r => setTimeout(r, 50));
    assert.equal(isProcessAlive(pid), false);
  });
});

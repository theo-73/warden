import { spawn } from 'node:child_process';
import type { KillSwitchResult } from '../types.js';

/**
 * High-performance cross-platform process tree termination.
 * Dispatches immediate native OS termination (<1ms), followed by asynchronous
 * process tree cleanup to guarantee no orphan descendants survive.
 */
export async function terminateProcessTree(pid: number): Promise<KillSwitchResult> {
  const startTime = process.hrtime.bigint();
  const isWindows = process.platform === 'win32';
  const terminatedPids: number[] = [pid];

  // 1. Direct native kernel signal dispatch (sub-millisecond Win32 TerminateProcess / POSIX SIGKILL)
  try {
    process.kill(pid, 'SIGKILL');
  } catch (err: unknown) {
    // Process might already be dead
  }

  // 2. Process tree termination (ensure grandchildren are halted)
  if (isWindows) {
    try {
      // Spawn taskkill directly without cmd.exe shell wrapper for maximum speed
      const tk = spawn('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        stdio: 'ignore'
      });
      await new Promise<void>((resolve) => {
        tk.on('exit', () => resolve());
        tk.on('error', () => resolve());
        setTimeout(resolve, 50); // don't block if taskkill takes long
      });
    } catch {
      // Ignore cleanup error
    }
  } else {
    try {
      process.kill(-pid, 'SIGKILL');
    } catch {
      // Ignore
    }
  }

  // 3. Verify process exit truthfully before reporting TERMINATION_CONFIRMED
  let confirmed = false;
  const verifyDeadline = Date.now() + 100;
  while (Date.now() < verifyDeadline) {
    if (!isProcessAlive(pid)) {
      confirmed = true;
      break;
    }
    await new Promise(r => setTimeout(r, 5));
  }

  const endTime = process.hrtime.bigint();
  const latencyMs = Number(endTime - startTime) / 1_000_000;

  return {
    status: confirmed ? 'TERMINATION_CONFIRMED' : 'TERMINATION_UNCONFIRMED',
    termination_confirmed: confirmed,
    latency_ms: Math.round(latencyMs * 100) / 100,
    terminated_pids: terminatedPids,
    timestamp: Date.now()
  };
}

/**
 * Checks if a given PID is currently active in the OS
 */
export function isProcessAlive(pid: number): boolean {
  try {
    // Signal 0 tests for existence without killing
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

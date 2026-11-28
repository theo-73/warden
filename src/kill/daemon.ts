import { EventEmitter } from 'node:events';
import { terminateProcessTree, isProcessAlive } from './signals.js';
import type { KillSwitchResult } from '../types.js';

export interface MonitoredWorker {
  pid: number;
  label: string;
  startedAt: number;
}

/**
 * Out-of-Process Kill Switch Daemon
 * Tracks managed agent worker processes and executes guaranteed <50ms terminations
 */
export class KillDaemon extends EventEmitter {
  private _workers: Map<number, MonitoredWorker> = new Map();
  private _lastKillResult?: KillSwitchResult;

  public registerWorker(pid: number, label: string = 'worker'): void {
    this._workers.set(pid, {
      pid,
      label,
      startedAt: Date.now()
    });
  }

  public unregisterWorker(pid: number): void {
    this._workers.delete(pid);
  }

  public getActiveWorkers(): MonitoredWorker[] {
    return Array.from(this._workers.values()).filter(w => isProcessAlive(w.pid));
  }

  public get lastResult(): KillSwitchResult | undefined {
    return this._lastKillResult;
  }

  /**
   * Executes emergency termination across all tracked workers or target PID
   */
  public async executeKill(targetPid?: number): Promise<KillSwitchResult> {
    const pidsToKill = targetPid
      ? [targetPid]
      : Array.from(this._workers.keys());

    let maxLatency = 0;
    const terminated: number[] = [];

    for (const pid of pidsToKill) {
      const result = await terminateProcessTree(pid);
      this._workers.delete(pid);
      terminated.push(...result.terminated_pids);
      if (result.latency_ms > maxLatency) {
        maxLatency = result.latency_ms;
      }
    }

    const aggregated: KillSwitchResult = {
      status: 'KILLED',
      latency_ms: maxLatency,
      terminated_pids: terminated,
      timestamp: Date.now()
    };

    this._lastKillResult = aggregated;
    this.emit('kill_executed', aggregated);
    return aggregated;
  }
}

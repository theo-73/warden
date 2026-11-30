import { EventEmitter } from 'node:events';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { terminateProcessTree, isProcessAlive } from './signals.js';
import type { KillSwitchResult } from '../types.js';

export interface MonitoredWorker {
  pid: number;
  label: string;
  startedAt: number;
}

const STATE_FILE = join(process.cwd(), '.warden_pids.json');

/**
 * Out-of-Process Kill Switch Daemon
 * Tracks managed agent worker processes and executes guaranteed <50ms terminations
 */
export class KillDaemon extends EventEmitter {
  private _workers: Map<number, MonitoredWorker> = new Map();
  private _lastKillResult?: KillSwitchResult;

  constructor() {
    super();
    this._loadPersistedWorkers();
  }

  private _loadPersistedWorkers(): void {
    try {
      const data = readFileSync(STATE_FILE, 'utf-8');
      const list = JSON.parse(data) as MonitoredWorker[];
      for (const w of list) {
        if (isProcessAlive(w.pid)) {
          this._workers.set(w.pid, w);
        }
      }
    } catch {}
  }

  private _syncPersistedWorkers(): void {
    try {
      const active = this.getActiveWorkers();
      if (active.length > 0) {
        writeFileSync(STATE_FILE, JSON.stringify(active, null, 2), 'utf-8');
      } else {
        try { unlinkSync(STATE_FILE); } catch {}
      }
    } catch {}
  }

  public registerWorker(pid: number, label: string = 'worker'): void {
    this._workers.set(pid, {
      pid,
      label,
      startedAt: Date.now()
    });
    this._syncPersistedWorkers();
  }

  public unregisterWorker(pid: number): void {
    this._workers.delete(pid);
    this._syncPersistedWorkers();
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
    this._loadPersistedWorkers();
    const pidsToKill = targetPid
      ? [targetPid]
      : Array.from(this._workers.keys());

    let maxLatency = 0;
    const terminated: number[] = [];

    let allConfirmed = true;
    for (const pid of pidsToKill) {
      const result = await terminateProcessTree(pid);
      this._workers.delete(pid);
      terminated.push(...result.terminated_pids);
      if (result.status !== 'TERMINATION_CONFIRMED') {
        allConfirmed = false;
      }
      if (result.latency_ms > maxLatency) {
        maxLatency = result.latency_ms;
      }
    }

    this._syncPersistedWorkers();

    const aggregated: KillSwitchResult = {
      status: allConfirmed ? 'TERMINATION_CONFIRMED' : 'TERMINATION_UNCONFIRMED',
      termination_confirmed: allConfirmed,
      latency_ms: maxLatency,
      terminated_pids: terminated,
      timestamp: Date.now()
    };

    this._lastKillResult = aggregated;
    this.emit('kill_executed', aggregated);
    return aggregated;
  }
}

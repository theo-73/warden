import { EventEmitter } from 'node:events';
import type { WardenState, BreakerTripType } from '../types.js';

export interface StateChangeEvent {
  from: WardenState;
  to: WardenState;
  reason: string;
  timestamp: number;
  metadata?: Record<string, unknown>;
}

export class WardenStateMachine extends EventEmitter {
  private _state: WardenState = 'ACTIVE';
  private _heartbeatTtlMs: number;
  private _lastHeartbeatMs: number;
  private _heartbeatTimer?: NodeJS.Timeout;

  constructor(heartbeatTtlSeconds: number = 300) {
    super();
    this._heartbeatTtlMs = heartbeatTtlSeconds * 1000;
    this._lastHeartbeatMs = Date.now();
    this.startHeartbeatWatcher();
  }

  public get state(): WardenState {
    return this._state;
  }

  public get isTerminated(): boolean {
    return this._state === 'KILLED';
  }

  public get canExecuteRead(): boolean {
    return this._state === 'ACTIVE' || this._state === 'STALE';
  }

  public get canExecuteMutate(): boolean {
    return this._state === 'ACTIVE';
  }

  /**
   * Heartbeat refresh from internal activity (keeps ACTIVE fresh, but cannot revive STALE)
   */
  public recordHeartbeat(): void {
    if (this._state === 'KILLED') return;
    this._lastHeartbeatMs = Date.now();
  }

  /**
   * Only an external supervisor signal or authorized operator can revive a STALE session back to ACTIVE
   */
  public supervisorHeartbeat(): void {
    if (this._state === 'KILLED') return;
    this._lastHeartbeatMs = Date.now();
    if (this._state === 'STALE') {
      this.transitionTo('ACTIVE', 'Heartbeat refreshed by supervisor');
    }
  }

  /**
   * Enforces valid state transitions:
   * ACTIVE -> STALE (timeout) | LOCKED (breaker) | KILLED (kill switch)
   * STALE -> ACTIVE (heartbeat) | LOCKED (write attempt or breaker) | KILLED
   * LOCKED -> ACTIVE (owner resume) | KILLED
   * KILLED -> [TERMINAL]
   */
  public transitionTo(
    nextState: WardenState,
    reason: string,
    metadata?: Record<string, unknown>
  ): void {
    if (this._state === nextState) return;
    if (this._state === 'KILLED') {
      // Terminal state. Nothing can revive a KILLED session.
      return;
    }

    const previous = this._state;
    this._state = nextState;

    const event: StateChangeEvent = {
      from: previous,
      to: nextState,
      reason,
      timestamp: Date.now(),
      metadata
    };

    this.emit('change', event);
    this.emit(nextState.toLowerCase(), event);
  }

  public tripBreaker(type: BreakerTripType, message: string, details?: Record<string, unknown>): void {
    if (this._state === 'KILLED') return;
    this.transitionTo('LOCKED', `Circuit breaker tripped: [${type}] ${message}`, {
      breaker_type: type,
      ...details
    });
  }

  public kill(reason: string = 'Manual kill switch triggered'): void {
    if (this._heartbeatTimer) clearInterval(this._heartbeatTimer);
    this.transitionTo('KILLED', reason);
  }

  public ownerResume(reason: string = 'Authorized owner resume'): void {
    if (this._state === 'KILLED') {
      throw new Error('Cannot resume a session in KILLED state.');
    }
    this._lastHeartbeatMs = Date.now();
    this.transitionTo('ACTIVE', reason);
  }

  private startHeartbeatWatcher(): void {
    this._heartbeatTimer = setInterval(() => {
      if (this._state === 'ACTIVE' && Date.now() - this._lastHeartbeatMs > this._heartbeatTtlMs) {
        this.transitionTo('STALE', 'Heartbeat expired (fail-closed downgrade)');
      }
    }, 1000);
    // Don't keep event loop alive just for timer
    if (this._heartbeatTimer.unref) this._heartbeatTimer.unref();
  }

  public destroy(): void {
    if (this._heartbeatTimer) clearInterval(this._heartbeatTimer);
    this.removeAllListeners();
  }
}

export { WardenStateMachine as StateMachine };

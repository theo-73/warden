import { computeSha256 } from '../lease/crypto.js';

export interface CallRecord {
  tool_name: string;
  arguments_hash: string;
  timestamp: number;
}

/**
 * Detects runaway recursive loops by inspecting a circular ring buffer of tool calls.
 * If >= threshold consecutive calls have identical tool names and parameter hashes,
 * the breaker trips to prevent infinite spend and compute burn.
 */
export class RepetitionBreaker {
  private _threshold: number;
  private _history: CallRecord[] = [];
  private _windowSize: number;

  constructor(threshold: number = 3, windowSize: number = 5) {
    this._threshold = threshold;
    this._windowSize = windowSize;
  }

  public recordCall(toolName: string, args: Record<string, unknown> = {}): {
    isLoop: boolean;
    consecutiveCount: number;
  } {
    const argsHash = computeSha256(args);
    const record: CallRecord = {
      tool_name: toolName,
      arguments_hash: argsHash,
      timestamp: Date.now()
    };

    this._history.push(record);
    if (this._history.length > this._windowSize) {
      this._history.shift();
    }

    // Check consecutive matching calls from the end
    let consecutive = 1;
    for (let i = this._history.length - 2; i >= 0; i--) {
      const prev = this._history[i];
      if (prev.tool_name === record.tool_name && prev.arguments_hash === record.arguments_hash) {
        consecutive++;
      } else {
        break;
      }
    }

    return {
      isLoop: consecutive >= this._threshold,
      consecutiveCount: consecutive
    };
  }

  public reset(): void {
    this._history = [];
  }
}

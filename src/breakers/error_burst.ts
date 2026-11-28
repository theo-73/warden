/**
 * Sliding window error burst detector.
 * If an agent causes >= threshold errors within a rolling time window,
 * trips breaker to prevent infinite crashing and retry loops.
 */
export class ErrorBurstBreaker {
  private _threshold: number;
  private _windowMs: number;
  private _errorTimestamps: number[] = [];

  constructor(threshold: number = 5, windowMs: number = 60000) {
    this._threshold = threshold;
    this._windowMs = windowMs;
  }

  public recordError(): { tripped: boolean; errorCount: number } {
    const now = Date.now();
    this._errorTimestamps.push(now);

    // Prune timestamps older than window
    const cutoff = now - this._windowMs;
    this._errorTimestamps = this._errorTimestamps.filter(t => t > cutoff);

    const count = this._errorTimestamps.length;
    return {
      tripped: count >= this._threshold,
      errorCount: count
    };
  }

  public reset(): void {
    this._errorTimestamps = [];
  }
}

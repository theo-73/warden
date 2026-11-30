import { promises as fs } from 'node:fs';
import { computeSha256, canonicalizeJson } from '../lease/crypto.js';
import type { AuditLogEntry } from '../types.js';

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

/**
 * Append-only, tamper-evident hash-chained audit logger.
 * Every entry cryptographically commits to the hash of the preceding entry.
 */
export class HashChainedAuditLogger {
  private _logFilePath: string;
  private _lastHash: string = GENESIS_HASH;
  private _sequenceId: number = 0;
  private _maxSizeBytes: number = 0;
  private _writeQueue: Promise<void> = Promise.resolve();

  constructor(logFilePath: string = 'warden_audit.jsonl', options?: { maxSizeBytes?: number }) {
    this._logFilePath = logFilePath;
    if (options?.maxSizeBytes) {
      this._maxSizeBytes = options.maxSizeBytes;
    } else if (process.env.WARDEN_AUDIT_MAX_BYTES) {
      const parsed = parseInt(process.env.WARDEN_AUDIT_MAX_BYTES, 10);
      if (Number.isFinite(parsed) && parsed > 0) this._maxSizeBytes = parsed;
    }
  }

  public setMaxSizeBytes(maxBytes: number): void {
    this._maxSizeBytes = maxBytes;
  }

  public async rotate(): Promise<string> {
    return new Promise((resolve, reject) => {
      this._writeQueue = this._writeQueue.then(async () => {
        try {
          const res = await this._rotateLocked();
          resolve(res);
        } catch (err) {
          reject(err);
        }
      });
    });
  }

  private async _rotateLocked(): Promise<string> {
    try {
      const stat = await fs.stat(this._logFilePath);
      if (stat.size === 0) return '';
    } catch {
      return '';
    }

    const nextSeq = this._sequenceId + 1;
    const now = Date.now();
    const payload = {
      checkpoint_type: 'ROTATION',
      timestamp: now,
      total_entries: this._sequenceId,
      head_hash: this._lastHash,
      decision: 'ALLOWED' as const
    };

    const canonicalPayload = canonicalizeJson({
      sequence_id: nextSeq,
      timestamp: now,
      prev_entry_hash: this._lastHash,
      event_type: 'ROTATION_CHECKPOINT',
      lease_id: 'system',
      payload
    });
    const entryHash = computeSha256(canonicalPayload);

    const entry: AuditLogEntry = {
      sequence_id: nextSeq,
      timestamp: now,
      prev_entry_hash: this._lastHash,
      event_type: 'ROTATION_CHECKPOINT',
      lease_id: 'system',
      payload,
      entry_hash: entryHash
    };

    await fs.appendFile(this._logFilePath, JSON.stringify(entry) + '\n', 'utf-8');
    this._sequenceId = nextSeq;
    this._lastHash = entryHash;

    const rotatedPath = `${this._logFilePath}.${now}.rotated`;
    await fs.rename(this._logFilePath, rotatedPath);
    return rotatedPath;
  }

  public get lastHash(): string {
    return this._lastHash;
  }

  public get sequenceId(): number {
    return this._sequenceId;
  }

  public async init(): Promise<void> {
    try {
      const data = await fs.readFile(this._logFilePath, 'utf-8');
      const lines = data.trim().split('\n').filter(Boolean);
      if (lines.length > 0) {
        const lastEntry = JSON.parse(lines[lines.length - 1]) as AuditLogEntry;
        if (!lastEntry || typeof lastEntry.entry_hash !== 'string' || typeof lastEntry.sequence_id !== 'number') {
          throw new Error('Malformed last audit entry in existing log');
        }
        this._lastHash = lastEntry.entry_hash;
        this._sequenceId = lastEntry.sequence_id;
      }
    } catch (err: unknown) {
      const isNotFound = err && typeof err === 'object' && 'code' in err && (err as { code: string }).code === 'ENOENT';
      if (isNotFound) {
        // File doesn't exist yet, starts at genesis
        this._lastHash = GENESIS_HASH;
        this._sequenceId = 0;
      } else {
        throw new Error(`Audit log initialization failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  public logEvent(
    eventType: AuditLogEntry['event_type'],
    leaseId: string,
    payload: AuditLogEntry['payload']
  ): Promise<AuditLogEntry> {
    // Serialize writes through a promise chain to prevent hash forks
    return new Promise((resolve, reject) => {
      this._writeQueue = this._writeQueue.then(async () => {
        try {
          // O(1) tail read: Re-sync with disk in case another process appended an entry
          try {
            const stat = await fs.stat(this._logFilePath);
            if (this._maxSizeBytes > 0 && stat.size >= this._maxSizeBytes) {
              await this._rotateLocked();
            } else if (stat.size > 0) {
              const readSize = Math.min(stat.size, 4096);
              const handle = await fs.open(this._logFilePath, 'r');
              try {
                const buffer = Buffer.alloc(readSize);
                await handle.read(buffer, 0, readSize, stat.size - readSize);
                const chunk = buffer.toString('utf-8').trimEnd();
                const lastNewline = chunk.lastIndexOf('\n');
                const lastLine = lastNewline >= 0 ? chunk.slice(lastNewline + 1) : chunk;
                if (lastLine.trim()) {
                  const lastDiskEntry = JSON.parse(lastLine) as AuditLogEntry;
                  if (lastDiskEntry && lastDiskEntry.sequence_id >= this._sequenceId) {
                    this._sequenceId = lastDiskEntry.sequence_id;
                    this._lastHash = lastDiskEntry.entry_hash;
                  }
                }
              } finally {
                await handle.close();
              }
            }
          } catch {}

          const nextSeq = this._sequenceId + 1;
          const prevHash = this._lastHash;
          const timestamp = Date.now();

          const canonicalPayload = canonicalizeJson({
            sequence_id: nextSeq,
            timestamp,
            prev_entry_hash: prevHash,
            event_type: eventType,
            lease_id: leaseId,
            payload
          });

          const entryHash = computeSha256(canonicalPayload);

          const entry: AuditLogEntry = {
            sequence_id: nextSeq,
            timestamp,
            prev_entry_hash: prevHash,
            event_type: eventType,
            lease_id: leaseId,
            payload,
            entry_hash: entryHash
          };

          await fs.appendFile(this._logFilePath, JSON.stringify(entry) + '\n', 'utf-8');
          // Only commit sequenceId and lastHash after successful disk write
          this._sequenceId = nextSeq;
          this._lastHash = entryHash;
          resolve(entry);
        } catch (err) {
          reject(err);
        }
      });
    });
  }
}

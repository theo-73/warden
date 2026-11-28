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
  private _writeQueue: Promise<void> = Promise.resolve();

  constructor(logFilePath: string = 'warden_audit.jsonl') {
    this._logFilePath = logFilePath;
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
        this._lastHash = lastEntry.entry_hash;
        this._sequenceId = lastEntry.sequence_id;
      }
    } catch {
      // File doesn't exist yet, starts at genesis
      this._lastHash = GENESIS_HASH;
      this._sequenceId = 0;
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
          this._sequenceId++;
          const prevHash = this._lastHash;
          const timestamp = Date.now();

          const canonicalPayload = canonicalizeJson({
            sequence_id: this._sequenceId,
            timestamp,
            prev_entry_hash: prevHash,
            event_type: eventType,
            lease_id: leaseId,
            payload
          });

          const entryHash = computeSha256(canonicalPayload);

          const entry: AuditLogEntry = {
            sequence_id: this._sequenceId,
            timestamp,
            prev_entry_hash: prevHash,
            event_type: eventType,
            lease_id: leaseId,
            payload,
            entry_hash: entryHash
          };

          await fs.appendFile(this._logFilePath, JSON.stringify(entry) + '\n', 'utf-8');
          this._lastHash = entryHash;
          resolve(entry);
        } catch (err) {
          reject(err);
        }
      });
    });
  }
}

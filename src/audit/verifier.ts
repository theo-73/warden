import { promises as fs } from 'node:fs';
import { computeSha256, canonicalizeJson } from '../lease/crypto.js';
import { GENESIS_HASH } from './logger.js';
import type { AuditLogEntry } from '../types.js';

export interface VerificationResult {
  valid: boolean;
  total_entries: number;
  corrupted_sequence_id?: number;
  reason?: string;
  head_hash?: string;
}

/**
 * Validates the cryptographic chain of an audit log file
 */
export async function verifyAuditChain(logFilePath: string): Promise<VerificationResult> {
  try {
    const data = await fs.readFile(logFilePath, 'utf-8');
    const lines = data.trim().split('\n').filter(Boolean);

    if (lines.length === 0) {
      return { valid: true, total_entries: 0, head_hash: GENESIS_HASH };
    }

    let expectedPrevHash = '';
    let expectedSeq = 0;

    for (let i = 0; i < lines.length; i++) {
      const entry = JSON.parse(lines[i]) as AuditLogEntry;

      if (i === 0) {
        expectedSeq = entry.sequence_id;
        if (entry.sequence_id === 1 && entry.prev_entry_hash !== GENESIS_HASH) {
          return {
            valid: false,
            total_entries: lines.length,
            corrupted_sequence_id: 1,
            reason: `Broken genesis hash: expected ${GENESIS_HASH}, found ${entry.prev_entry_hash}`
          };
        }
        expectedPrevHash = entry.prev_entry_hash;
      } else {
        expectedSeq++;
        if (entry.sequence_id !== expectedSeq) {
          return {
            valid: false,
            total_entries: lines.length,
            corrupted_sequence_id: entry.sequence_id,
            reason: `Broken sequence ID: expected ${expectedSeq}, found ${entry.sequence_id}`
          };
        }
        if (entry.prev_entry_hash !== expectedPrevHash) {
          return {
            valid: false,
            total_entries: lines.length,
            corrupted_sequence_id: entry.sequence_id,
            reason: `Hash link mismatch at sequence ${entry.sequence_id}: expected ${expectedPrevHash}, found ${entry.prev_entry_hash}`
          };
        }
      }

      // Recompute entry hash
      const canonicalPayload = canonicalizeJson({
        sequence_id: entry.sequence_id,
        timestamp: entry.timestamp,
        prev_entry_hash: entry.prev_entry_hash,
        event_type: entry.event_type,
        lease_id: entry.lease_id,
        payload: entry.payload
      });

      const recalculatedHash = computeSha256(canonicalPayload);
      if (recalculatedHash !== entry.entry_hash) {
        return {
          valid: false,
          total_entries: lines.length,
          corrupted_sequence_id: entry.sequence_id,
          reason: `Tampered payload at sequence ${entry.sequence_id}: hash recomputation mismatch`
        };
      }

      expectedPrevHash = entry.entry_hash;
    }

    return {
      valid: true,
      total_entries: lines.length,
      head_hash: expectedPrevHash
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      total_entries: 0,
      reason: `Verification failed: ${msg}`
    };
  }
}

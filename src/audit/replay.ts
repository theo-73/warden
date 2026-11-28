import { promises as fs } from 'node:fs';
import type { AuditLogEntry } from '../types.js';

/**
 * Replays an audit log step-by-step for human forensic inspection
 */
export async function replayAuditLog(
  logFilePath: string,
  onStep?: (entry: AuditLogEntry) => void
): Promise<AuditLogEntry[]> {
  const data = await fs.readFile(logFilePath, 'utf-8');
  const lines = data.trim().split('\n').filter(Boolean);
  const entries: AuditLogEntry[] = [];

  for (const line of lines) {
    const entry = JSON.parse(line) as AuditLogEntry;
    entries.push(entry);
    if (onStep) {
      onStep(entry);
    }
  }

  return entries;
}

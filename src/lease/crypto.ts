import { createHash, createHmac } from 'node:crypto';
import type { ToolCapability } from '../types.js';

/**
 * Standard RFC 8785 Canonical JSON Serialization (JCS)
 * Recursively sorts object keys alphabetically and serializes without whitespace.
 */
export function canonicalizeJson(obj: unknown): string {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map(canonicalizeJson).join(',') + ']';
  }
  const record = obj as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  const entries = keys.map(
    (k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`
  );
  return '{' + entries.join(',') + '}';
}

/**
 * Computes a standard SHA-256 hex digest of given data using canonical JSON for objects
 */
export function computeSha256(data: string | Buffer | object): string {
  const content = typeof data === 'string'
    ? data
    : Buffer.isBuffer(data)
    ? data
    : canonicalizeJson(data);
  return createHash('sha256').update(content).digest('hex');
}

/**
 * Computes HMAC-SHA256 hex digest using a secret key
 */
export function computeHmac(key: string | Buffer, data: string): string {
  return createHmac('sha256', key).update(data).digest('hex');
}

/**
 * Computes deterministic canonical SHA-256 hash of a tool's capability definition
 * Pinned at grant time to prevent tool description poisoning/drift
 */
export function hashToolDefinition(tool: ToolCapability): string {
  const canonical: Record<string, unknown> = {
    name: tool.name,
    description: tool.description || '',
    reads_untrusted: !!tool.reads_untrusted,
    touches_sensitive: !!tool.touches_sensitive,
    mutates_state: !!tool.mutates_state
  };
  if (tool.read_only_actions && tool.read_only_actions.length > 0) {
    canonical.read_only_actions = tool.read_only_actions;
  }
  if (tool.input_schema !== undefined && tool.input_schema !== null) {
    canonical.input_schema = tool.input_schema;
  }
  return computeSha256(canonical);
}

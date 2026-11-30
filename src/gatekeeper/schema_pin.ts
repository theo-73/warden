import { hashToolDefinition } from '../lease/crypto.js';
import type { ToolCapability } from '../types.js';

/**
 * Validates that an upstream MCP tool's current schema definition matches
 * the cryptographic hash snapshot pinned at lease grant time.
 * Neutralizes "Shadow Tool" or "Tool Description Poisoning" attacks.
 */
export function verifyToolSchemaIntegrity(
  tool: ToolCapability,
  pinnedHashes: Record<string, string>,
  strict: boolean = false
): { valid: boolean; currentHash: string; expectedHash?: string } {
  const currentHash = hashToolDefinition(tool);
  const expectedHash = pinnedHashes[tool.name];

  if (!expectedHash) {
    if (strict || Object.keys(pinnedHashes).length > 0) {
      return { valid: false, currentHash };
    }
    return { valid: true, currentHash };
  }

  return {
    valid: currentHash === expectedHash,
    currentHash,
    expectedHash
  };
}

import { hashToolDefinition } from '../lease/crypto.js';
import type { ToolCapability } from '../types.js';

/**
 * Validates that an upstream MCP tool's current schema definition matches
 * the cryptographic hash snapshot pinned at lease grant time.
 * Neutralizes "Shadow Tool" or "Tool Description Poisoning" attacks.
 */
export function verifyToolSchemaIntegrity(
  tool: ToolCapability,
  pinnedHashes: Record<string, string>
): { valid: boolean; currentHash: string; expectedHash?: string } {
  const currentHash = hashToolDefinition(tool);
  const expectedHash = pinnedHashes[tool.name];

  if (!expectedHash) {
    // If no pinned hash exists, default to pinned at current
    return { valid: true, currentHash };
  }

  return {
    valid: currentHash === expectedHash,
    currentHash,
    expectedHash
  };
}

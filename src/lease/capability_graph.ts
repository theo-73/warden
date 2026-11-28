import type { ToolCapability } from '../types.js';

export interface CapabilityViolation {
  violates_rule_of_two: boolean;
  blast_radius_score: number; // 0 to 100
  reason?: string;
  contributing_tools: string[];
}

/**
 * Enforces the Chromium "Rule of Two" adapted for autonomous AI agents:
 * No untrusted input + sensitive data access + external state mutation in a single untrusted boundary.
 * If all three properties exist across the permitted toolset, it trips a high blast-radius flag.
 */
export function analyzeCapabilityGraph(
  tools: ToolCapability[]
): CapabilityViolation {
  let hasUntrustedInput = false;
  let hasSensitiveAccess = false;
  let hasStateMutation = false;
  const contributing: string[] = [];

  for (const tool of tools) {
    if (tool.reads_untrusted) {
      hasUntrustedInput = true;
      contributing.push(`${tool.name} [reads_untrusted]`);
    }
    if (tool.touches_sensitive) {
      hasSensitiveAccess = true;
      contributing.push(`${tool.name} [touches_sensitive]`);
    }
    if (tool.mutates_state) {
      hasStateMutation = true;
      contributing.push(`${tool.name} [mutates_state]`);
    }
  }

  const violation = hasUntrustedInput && hasSensitiveAccess && hasStateMutation;

  let score = 0;
  if (hasUntrustedInput) score += 30;
  if (hasSensitiveAccess) score += 35;
  if (hasStateMutation) score += 35;

  return {
    violates_rule_of_two: violation,
    blast_radius_score: score,
    reason: violation
      ? 'Rule-of-Two Violation: toolset simultaneously reads untrusted input, touches sensitive data, and mutates external state.'
      : undefined,
    contributing_tools: contributing
  };
}

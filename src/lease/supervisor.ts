import type { LeaseToken, SupervisorDecision } from '../types.js';
import type { StateMachine } from '../state/machine.js';
import { appendCaveat, getEffectivePermissions } from './token.js';

export interface SupervisorExecutionResult {
  success: boolean;
  action: SupervisorDecision['action'];
  updatedToken?: LeaseToken;
  rationale: string;
}

/**
 * Executes a verified supervisor decision against the active session and lease token.
 * Follows fail-closed semantics:
 * - HALT: Trips breaker on the state machine into LOCKED state.
 * - FREEZE_TOOL: Appends RESTRICT_TOOLS caveat excluding the targeted tool.
 * - REDUCE_BUDGET: Appends LOWER_BUDGET caveat with the reduced budget amount.
 * - SHORTEN_EXPIRY: Appends SHORTEN_EXPIRY caveat with the reduced TTL.
 */
export function applySupervisorDecision(
  stateMachine: StateMachine,
  currentLease: LeaseToken,
  decision: SupervisorDecision
): SupervisorExecutionResult {
  switch (decision.action) {
    case 'HALT': {
      stateMachine.tripBreaker('SUPERVISOR_ACTION' as any, decision.rationale || 'Supervisor emergency halt');
      return {
        success: true,
        action: 'HALT',
        updatedToken: currentLease,
        rationale: decision.rationale
      };
    }

    case 'FREEZE_TOOL': {
      if (!decision.target_tool) {
        throw new Error('Supervisor FREEZE_TOOL requires target_tool');
      }
      const effective = getEffectivePermissions(currentLease);
      const remainingTools = Array.from(effective.allowed_tools).filter(
        t => t !== decision.target_tool
      );
      const updatedToken = appendCaveat(currentLease, {
        type: 'RESTRICT_TOOLS',
        value: remainingTools,
        applied_at: Date.now(),
        applied_by: 'SUPERVISOR'
      });
      return {
        success: true,
        action: 'FREEZE_TOOL',
        updatedToken,
        rationale: decision.rationale
      };
    }

    case 'REDUCE_BUDGET': {
      if (decision.reduced_budget_cents === undefined) {
        throw new Error('Supervisor REDUCE_BUDGET requires reduced_budget_cents');
      }
      const updatedToken = appendCaveat(currentLease, {
        type: 'LOWER_BUDGET',
        value: decision.reduced_budget_cents,
        applied_at: Date.now(),
        applied_by: 'SUPERVISOR'
      });
      return {
        success: true,
        action: 'REDUCE_BUDGET',
        updatedToken,
        rationale: decision.rationale
      };
    }

    case 'SHORTEN_EXPIRY': {
      if (decision.reduced_ttl_seconds === undefined) {
        throw new Error('Supervisor SHORTEN_EXPIRY requires reduced_ttl_seconds');
      }
      const updatedToken = appendCaveat(currentLease, {
        type: 'SHORTEN_EXPIRY',
        value: decision.reduced_ttl_seconds,
        applied_at: Date.now(),
        applied_by: 'SUPERVISOR'
      });
      return {
        success: true,
        action: 'SHORTEN_EXPIRY',
        updatedToken,
        rationale: decision.rationale
      };
    }

    default:
      throw new Error(`Unsupported supervisor action: ${(decision as any).action}`);
  }
}

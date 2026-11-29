package lease

import (
	"fmt"
	"time"

	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

/**
 * ApplySupervisorDecision executes a verified supervisor decision against the active session and lease token.
 * Follows fail-closed semantics:
 * - HALT: Trips breaker on the state machine into LOCKED state.
 * - FREEZE_TOOL: Appends RESTRICT_TOOLS caveat excluding the targeted tool.
 * - REDUCE_BUDGET: Appends LOWER_BUDGET caveat with the reduced budget amount.
 * - SHORTEN_EXPIRY: Appends SHORTEN_EXPIRY caveat with the reduced TTL.
 */
func ApplySupervisorDecision(
	sm *state.StateMachine,
	currentLease *types.LeaseToken,
	decision types.SupervisorDecision,
) (*types.SupervisorExecutionResult, error) {
	switch decision.Action {
	case types.ActionHalt:
		rationale := decision.Rationale
		if rationale == "" {
			rationale = "Supervisor emergency halt"
		}
		sm.TripBreaker("SUPERVISOR_ACTION", rationale)
		return &types.SupervisorExecutionResult{
			Success:      true,
			Action:       types.ActionHalt,
			UpdatedToken: currentLease,
			Rationale:    rationale,
		}, nil

	case types.ActionFreezeTool:
		if decision.TargetTool == "" {
			return nil, fmt.Errorf("supervisor FREEZE_TOOL requires target_tool")
		}
		effective := GetEffectivePermissions(currentLease)
		var remainingTools []string
		for tool := range effective.AllowedTools {
			if tool != decision.TargetTool {
				remainingTools = append(remainingTools, tool)
			}
		}
		updatedToken, err := AppendCaveat(currentLease, types.Caveat{
			Type:      types.CaveatRestrictTools,
			Value:     remainingTools,
			AppliedAt: time.Now().UnixMilli(),
			AppliedBy: "SUPERVISOR",
		})
		if err != nil {
			return nil, err
		}
		return &types.SupervisorExecutionResult{
			Success:      true,
			Action:       types.ActionFreezeTool,
			UpdatedToken: updatedToken,
			Rationale:    decision.Rationale,
		}, nil

	case types.ActionReduceBudget:
		if decision.ReducedBudgetCents <= 0 {
			return nil, fmt.Errorf("supervisor REDUCE_BUDGET requires positive reduced_budget_cents")
		}
		updatedToken, err := AppendCaveat(currentLease, types.Caveat{
			Type:      types.CaveatLowerBudget,
			Value:     decision.ReducedBudgetCents,
			AppliedAt: time.Now().UnixMilli(),
			AppliedBy: "SUPERVISOR",
		})
		if err != nil {
			return nil, err
		}
		return &types.SupervisorExecutionResult{
			Success:      true,
			Action:       types.ActionReduceBudget,
			UpdatedToken: updatedToken,
			Rationale:    decision.Rationale,
		}, nil

	case types.ActionShortenExpiry:
		if decision.ReducedTTLSeconds <= 0 {
			return nil, fmt.Errorf("supervisor SHORTEN_EXPIRY requires positive reduced_ttl_seconds")
		}
		updatedToken, err := AppendCaveat(currentLease, types.Caveat{
			Type:      types.CaveatShortenExpiry,
			Value:     decision.ReducedTTLSeconds,
			AppliedAt: time.Now().UnixMilli(),
			AppliedBy: "SUPERVISOR",
		})
		if err != nil {
			return nil, err
		}
		return &types.SupervisorExecutionResult{
			Success:      true,
			Action:       types.ActionShortenExpiry,
			UpdatedToken: updatedToken,
			Rationale:    decision.Rationale,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported supervisor action: %s", decision.Action)
	}
}

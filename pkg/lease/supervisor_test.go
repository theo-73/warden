package lease

import (
	"testing"

	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

func TestSupervisorDecisionExecution(t *testing.T) {
	secret := "test_supervisor_secret_999"
	sm := state.NewStateMachine(300)
	token, err := IssueLease(secret, []string{"tool_a", "tool_b", "tool_c"}, 1000, 600, nil)
	if err != nil {
		t.Fatalf("failed to issue lease: %v", err)
	}

	// 1. Freeze tool_b
	freezeRes, err := ApplySupervisorDecision(sm, token, types.SupervisorDecision{
		Action:     types.ActionFreezeTool,
		TargetTool: "tool_b",
		Rationale:  "suspicious activity on tool_b",
		Confidence: 0.95,
	})
	if err != nil {
		t.Fatalf("FreezeTool failed: %v", err)
	}
	if !freezeRes.Success || freezeRes.UpdatedToken == nil {
		t.Fatalf("expected successful freeze result")
	}
	eff := GetEffectivePermissions(freezeRes.UpdatedToken)
	if eff.AllowedTools["tool_b"] {
		t.Errorf("expected tool_b to be frozen, but was allowed")
	}
	if !eff.AllowedTools["tool_a"] || !eff.AllowedTools["tool_c"] {
		t.Errorf("expected tool_a and tool_c to remain allowed")
	}

	// 2. Reduce budget to 300 cents
	budgetRes, err := ApplySupervisorDecision(sm, freezeRes.UpdatedToken, types.SupervisorDecision{
		Action:             types.ActionReduceBudget,
		ReducedBudgetCents: 300,
		Rationale:          "throttling budget",
		Confidence:         0.9,
	})
	if err != nil {
		t.Fatalf("ReduceBudget failed: %v", err)
	}
	effBudget := GetEffectivePermissions(budgetRes.UpdatedToken)
	if effBudget.SpendLimitCents != 300 {
		t.Errorf("expected budget 300, got %d", effBudget.SpendLimitCents)
	}

	// 3. Halt session
	haltRes, err := ApplySupervisorDecision(sm, budgetRes.UpdatedToken, types.SupervisorDecision{
		Action:    types.ActionHalt,
		Rationale: "critical security trip",
	})
	if err != nil {
		t.Fatalf("Halt failed: %v", err)
	}
	if sm.GetState() != types.StateLocked {
		t.Errorf("expected state to be LOCKED after HALT, got %v", sm.GetState())
	}
	if haltRes.Action != types.ActionHalt {
		t.Errorf("expected action HALT, got %s", haltRes.Action)
	}
}

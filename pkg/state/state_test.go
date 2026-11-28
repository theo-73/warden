package state

import (
	"testing"

	"github.com/hackathon-raptors/warden/pkg/types"
)

func TestStateMachineLifecycle(t *testing.T) {
	sm := NewStateMachine(300)
	defer sm.Destroy()

	if sm.GetState() != types.StateActive {
		t.Fatalf("Expected ACTIVE initial state, got %v", sm.GetState())
	}
	if !sm.CanExecuteRead() || !sm.CanExecuteMutate() {
		t.Fatalf("Expected both read and mutate permitted in ACTIVE")
	}

	// Trip breaker -> LOCKED
	sm.TripBreaker("SPEND", "Budget cap hit")
	if sm.GetState() != types.StateLocked {
		t.Fatalf("Expected LOCKED state, got %v", sm.GetState())
	}
	if sm.CanExecuteRead() || sm.CanExecuteMutate() {
		t.Fatalf("Expected neither read nor mutate in LOCKED state")
	}

	// Owner resume -> ACTIVE
	sm.OwnerResume("Operator approved")
	if sm.GetState() != types.StateActive {
		t.Fatalf("Expected ACTIVE state after owner resume, got %v", sm.GetState())
	}

	// Kill -> KILLED (Terminal)
	sm.Kill("Emergency stop")
	if sm.GetState() != types.StateKilled {
		t.Fatalf("Expected KILLED state, got %v", sm.GetState())
	}

	// Verify terminal: cannot resume from KILLED
	sm.OwnerResume("Attempted revival")
	if sm.GetState() != types.StateKilled {
		t.Fatalf("KILLED state must remain terminal")
	}
}

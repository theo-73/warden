package lease

import (
	"testing"

	"github.com/hackathon-raptors/warden/pkg/types"
)

func TestLeaseLifecycleAndTightening(t *testing.T) {
	masterSecret := "test_master_secret_go_123"

	token, err := IssueLease(masterSecret, []string{"read_file", "write_file", "send_email"}, 1000, 300, nil)
	if err != nil {
		t.Fatalf("Failed to issue lease: %v", err)
	}

	valid, reason, effective := VerifyLease(token, masterSecret)
	if !valid {
		t.Fatalf("Expected valid lease, got invalid: %s", reason)
	}
	if len(effective.AllowedTools) != 3 {
		t.Fatalf("Expected 3 allowed tools, got %d", len(effective.AllowedTools))
	}

	// Append tighten-only caveat
	caveat := types.Caveat{
		Type:      types.CaveatRestrictTools,
		Value:     []string{"read_file"},
		AppliedAt: 1234567,
		AppliedBy: "SUPERVISOR",
	}

	restricted, err := AppendCaveat(token, caveat)
	if err != nil {
		t.Fatalf("Failed to append valid caveat: %v", err)
	}

	valid, _, eff2 := VerifyLease(restricted, masterSecret)
	if !valid {
		t.Fatalf("Expected restricted lease to be cryptographically valid")
	}
	if len(eff2.AllowedTools) != 1 || !eff2.AllowedTools["read_file"] {
		t.Fatalf("Expected effective tools to be restricted to read_file")
	}

	// Attempt illegal widening
	illegalCaveat := types.Caveat{
		Type:      types.CaveatRestrictTools,
		Value:     []string{"read_file", "root_shell"},
		AppliedAt: 1234567,
		AppliedBy: "SUPERVISOR",
	}
	_, err = AppendCaveat(restricted, illegalCaveat)
	if err == nil {
		t.Fatalf("Expected error when attempting to widen permissions, got nil")
	}
}

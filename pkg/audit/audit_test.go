package audit

import (
	"os"
	"testing"

	"github.com/hackathon-raptors/warden/pkg/types"
)

func TestHashChainedAuditLoggerAndVerifier(t *testing.T) {
	testLog := "test_audit_go_temp.jsonl"
	_ = os.Remove(testLog)
	defer os.Remove(testLog)

	logger, err := NewAuditLogger(testLog)
	if err != nil {
		t.Fatalf("Failed to initialize audit logger: %v", err)
	}

	e1, err := logger.LogEvent("LEASE_GRANT", "lease-1", map[string]interface{}{"status": "granted"})
	if err != nil || e1.SequenceID != 1 {
		t.Fatalf("Failed to log event 1: %v", err)
	}

	e2, err := logger.LogEvent("TOOL_CALL", "lease-1", map[string]interface{}{"tool": "read_inbox"})
	if err != nil || e2.SequenceID != 2 {
		t.Fatalf("Failed to log event 2: %v", err)
	}

	if e2.PrevEntryHash != e1.EntryHash {
		t.Fatalf("Hash chain broken: e2.PrevEntryHash != e1.EntryHash")
	}

	// Verify valid chain
	res := VerifyAuditChain(testLog)
	if !res.Valid || res.TotalEntries != 2 {
		t.Fatalf("Expected valid audit chain with 2 entries, got: %+v", res)
	}

	// Test Replay
	var replayed []types.AuditLogEntry
	entries, err := ReplayAuditLog(testLog, func(e types.AuditLogEntry) {
		replayed = append(replayed, e)
	})
	if err != nil || len(entries) != 2 || len(replayed) != 2 {
		t.Fatalf("Replay failed: expected 2 entries, got %d", len(entries))
	}
}

func TestAuditLoggerRotation(t *testing.T) {
	testLog := "test_audit_rotate_temp.jsonl"
	_ = os.Remove(testLog)
	defer os.Remove(testLog)

	logger, err := NewAuditLogger(testLog)
	if err != nil {
		t.Fatalf("Failed to initialize audit logger: %v", err)
	}

	_, _ = logger.LogEvent("STEP_1", "lease-1", map[string]interface{}{"data": "first"})
	_, _ = logger.LogEvent("STEP_2", "lease-1", map[string]interface{}{"data": "second"})

	// Trigger rotation
	rotatedPath, err := logger.Rotate()
	if err != nil {
		t.Fatalf("Failed to rotate log: %v", err)
	}
	defer os.Remove(rotatedPath)

	// Verify rotated file has 3 entries (STEP_1, STEP_2, ROTATION_CHECKPOINT)
	resRotated := VerifyAuditChain(rotatedPath)
	if !resRotated.Valid || resRotated.TotalEntries != 3 {
		t.Fatalf("Expected valid rotated chain with 3 entries, got: %+v", resRotated)
	}

	// Continue logging to new file
	e4, err := logger.LogEvent("STEP_3", "lease-1", map[string]interface{}{"data": "third"})
	if err != nil || e4.SequenceID != 4 {
		t.Fatalf("Expected sequence ID 4 on rotated continuation, got %d, err: %v", e4.SequenceID, err)
	}

	// Verify that e4's PrevEntryHash matches the head hash of the rotated file!
	if e4.PrevEntryHash != resRotated.HeadHash {
		t.Fatalf("Rotated continuity broken: e4.PrevEntryHash != resRotated.HeadHash (%s != %s)", e4.PrevEntryHash, resRotated.HeadHash)
	}

	// Verify the new active file
	resNew := VerifyAuditChain(testLog)
	if !resNew.Valid || resNew.TotalEntries != 1 {
		t.Fatalf("Expected valid new chain segment with 1 entry, got: %+v", resNew)
	}
}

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

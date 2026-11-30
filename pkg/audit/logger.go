package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/types"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type HashChainedAuditLogger struct {
	mu           sync.Mutex
	filePath     string
	lastHash     string
	sequenceID   int64
	MaxSizeBytes int64
	SyncOnWrite  bool
}

func NewAuditLogger(filePath string) (*HashChainedAuditLogger, error) {
	logger := &HashChainedAuditLogger{
		filePath:    filePath,
		lastHash:    GenesisHash,
		SyncOnWrite: true,
	}

	// Read existing file if present and verify integrity before appending
	if _, err := os.Stat(filePath); err == nil {
		res := VerifyAuditChain(filePath)
		if !res.Valid && res.TotalEntries > 0 {
			return nil, fmt.Errorf("refusing to append to corrupted audit chain: %s", res.Reason)
		}
		if res.Valid && res.TotalEntries > 0 {
			logger.lastHash = res.HeadHash
			logger.sequenceID = res.TotalEntries
		}
	}

	return logger, nil
}
func (l *HashChainedAuditLogger) SetMaxSizeBytes(maxBytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.MaxSizeBytes = maxBytes
}

func (l *HashChainedAuditLogger) Rotate() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateLocked()
}

func (l *HashChainedAuditLogger) rotateLocked() (string, error) {
	stat, err := os.Stat(l.filePath)
	if err != nil || stat.Size() == 0 {
		return "", nil
	}

	nextSeq := l.sequenceID + 1
	now := time.Now().UnixMilli()
	payload := map[string]interface{}{
		"checkpoint_type": "ROTATION",
		"timestamp":       now,
		"total_entries":   l.sequenceID,
		"head_hash":       l.lastHash,
	}

	canonical := map[string]interface{}{
		"sequence_id":     nextSeq,
		"timestamp":       now,
		"prev_entry_hash": l.lastHash,
		"event_type":      "ROTATION_CHECKPOINT",
		"lease_id":        "system",
		"payload":         payload,
	}
	b, err := lease.CanonicalizeJSON(canonical)
	if err != nil {
		b, _ = json.Marshal(canonical)
	}
	entryHash := lease.ComputeSHA256(b)

	entry := &types.AuditLogEntry{
		SequenceID:    nextSeq,
		Timestamp:     now,
		PrevEntryHash: l.lastHash,
		EventType:     "ROTATION_CHECKPOINT",
		LeaseID:       "system",
		Payload:       payload,
		EntryHash:     entryHash,
	}

	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return "", err
	}
	entryJSON, _ := json.Marshal(entry)
	_, writeErr := f.Write(append(entryJSON, '\n'))
	_ = f.Close()
	if writeErr != nil {
		return "", writeErr
	}

	l.sequenceID = nextSeq
	l.lastHash = entryHash

	rotatedPath := fmt.Sprintf("%s.%d.rotated", l.filePath, now)
	if err := os.Rename(l.filePath, rotatedPath); err != nil {
		return "", err
	}

	return rotatedPath, nil
}


func (l *HashChainedAuditLogger) syncLastEntryFromDisk() {
	f, err := os.Open(l.filePath)
	if err != nil {
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil || stat.Size() == 0 {
		return
	}

	readSize := int64(4096)
	if stat.Size() < readSize {
		readSize = stat.Size()
	}

	buf := make([]byte, readSize)
	_, err = f.ReadAt(buf, stat.Size()-readSize)
	if err != nil && err != io.EOF {
		return
	}

	trimmed := strings.TrimRight(string(buf), "\r\n")
	idx := strings.LastIndexByte(trimmed, '\n')
	var lastLine string
	if idx >= 0 {
		lastLine = trimmed[idx+1:]
	} else {
		lastLine = trimmed
	}

	if lastLine != "" {
		var lastEntry types.AuditLogEntry
		if err := json.Unmarshal([]byte(lastLine), &lastEntry); err == nil {
			if lastEntry.SequenceID >= l.sequenceID {
				l.sequenceID = lastEntry.SequenceID
				l.lastHash = lastEntry.EntryHash
			}
		}
	}
}

func (l *HashChainedAuditLogger) LogEvent(
	eventType string,
	leaseID string,
	payload map[string]interface{},
) (*types.AuditLogEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// O(1) tail read: Re-sync with disk state in case another process appended an entry
	l.syncLastEntryFromDisk()

	if l.MaxSizeBytes > 0 {
		if stat, err := os.Stat(l.filePath); err == nil && stat.Size() >= l.MaxSizeBytes {
			_, _ = l.rotateLocked()
		}
	}

	nextSeq := l.sequenceID + 1
	now := time.Now().UnixMilli()

	canonical := map[string]interface{}{
		"sequence_id":     nextSeq,
		"timestamp":       now,
		"prev_entry_hash": l.lastHash,
		"event_type":      eventType,
		"lease_id":        leaseID,
		"payload":         payload,
	}

	b, err := lease.CanonicalizeJSON(canonical)
	if err != nil {
		return nil, err
	}

	entryHash := lease.ComputeSHA256(b)

	entry := &types.AuditLogEntry{
		SequenceID:    nextSeq,
		Timestamp:     now,
		PrevEntryHash: l.lastHash,
		EventType:     eventType,
		LeaseID:       leaseID,
		Payload:       payload,
		EntryHash:     entryHash,
	}

	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entryJSON, _ := json.Marshal(entry)
	if _, err := f.Write(append(entryJSON, '\n')); err != nil {
		return nil, err
	}
	if l.SyncOnWrite {
		if syncErr := f.Sync(); syncErr != nil {
			return nil, fmt.Errorf("audit fsync failed: %w", syncErr)
		}
	}

	l.sequenceID = nextSeq
	l.lastHash = entryHash
	return entry, nil
}

type VerificationResult struct {
	Valid               bool   `json:"valid"`
	TotalEntries        int64  `json:"total_entries"`
	CorruptedSequenceID int64  `json:"corrupted_sequence_id,omitempty"`
	Reason              string `json:"reason,omitempty"`
	HeadHash            string `json:"head_hash,omitempty"`
}

func VerifyAuditChain(filePath string) VerificationResult {
	f, err := os.Open(filePath)
	if err != nil {
		return VerificationResult{Valid: false, Reason: fmt.Sprintf("cannot open log file: %v", err)}
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)
	var expectedPrev = ""
	var expectedSeq int64 = 0
	var count int64 = 0

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		count++
		var entry types.AuditLogEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return VerificationResult{Valid: false, CorruptedSequenceID: count, Reason: "corrupted JSON line"}
		}

		if count == 1 {
			expectedSeq = entry.SequenceID
			if entry.SequenceID == 1 {
				if entry.PrevEntryHash != GenesisHash {
					return VerificationResult{Valid: false, CorruptedSequenceID: entry.SequenceID, Reason: fmt.Sprintf("invalid genesis hash: expected %s, got %s", GenesisHash, entry.PrevEntryHash)}
				}
			}
			expectedPrev = entry.PrevEntryHash
		} else {
			expectedSeq++
			if entry.SequenceID != expectedSeq {
				return VerificationResult{Valid: false, CorruptedSequenceID: entry.SequenceID, Reason: fmt.Sprintf("sequence ID gap: expected %d, got %d", expectedSeq, entry.SequenceID)}
			}
			if entry.PrevEntryHash != expectedPrev {
				return VerificationResult{Valid: false, CorruptedSequenceID: entry.SequenceID, Reason: fmt.Sprintf("hash link mismatch at sequence %d", entry.SequenceID)}
			}
		}

		canonical := map[string]interface{}{
			"sequence_id":     entry.SequenceID,
			"timestamp":       entry.Timestamp,
			"prev_entry_hash": entry.PrevEntryHash,
			"event_type":      entry.EventType,
			"lease_id":        entry.LeaseID,
			"payload":         entry.Payload,
		}
		b, cErr := lease.CanonicalizeJSON(canonical)
		if cErr != nil {
			b, _ = json.Marshal(canonical)
		}
		recalculated := lease.ComputeSHA256(b)
		if recalculated != entry.EntryHash {
			return VerificationResult{Valid: false, CorruptedSequenceID: count, Reason: fmt.Sprintf("tampered payload detected at sequence %d", count)}
		}

		expectedPrev = entry.EntryHash
	}

	if err := scanner.Err(); err != nil {
		return VerificationResult{Valid: false, CorruptedSequenceID: count, Reason: fmt.Sprintf("scanner read error: %v", err)}
	}

	return VerificationResult{
		Valid:        true,
		TotalEntries: count,
		HeadHash:     expectedPrev,
	}
}

func ReplayAuditLog(filePath string, onStep func(entry types.AuditLogEntry)) ([]types.AuditLogEntry, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	var entries []types.AuditLogEntry

	for scanner.Scan() {
		var entry types.AuditLogEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err == nil {
			entries = append(entries, entry)
			if onStep != nil {
				onStep(entry)
			}
		}
	}

	return entries, nil
}

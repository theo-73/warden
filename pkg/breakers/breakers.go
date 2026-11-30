package breakers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

type SpendBreaker struct {
	mu           sync.RWMutex
	budgetLimit  int64
	currentSpend int64
	reserved     int64
}

func NewSpendBreaker(budgetLimitCents int64) *SpendBreaker {
	return &SpendBreaker{
		budgetLimit: budgetLimitCents,
	}
}

func (sb *SpendBreaker) CanSpend(costCents int64) bool {
	if costCents < 0 {
		return false
	}
	sb.mu.RLock()
	defer sb.mu.RUnlock()
	return (sb.currentSpend + sb.reserved + costCents) <= sb.budgetLimit
}

func (sb *SpendBreaker) Reserve(costCents int64) bool {
	if costCents < 0 {
		return false
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if (sb.currentSpend + sb.reserved + costCents) > sb.budgetLimit {
		return false
	}
	sb.reserved += costCents
	return true
}

func (sb *SpendBreaker) Commit(costCents int64) (bool, int64) {
	if costCents < 0 {
		sb.mu.Lock()
		defer sb.mu.Unlock()
		return true, sb.budgetLimit - sb.currentSpend
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.reserved >= costCents {
		sb.reserved -= costCents
	} else {
		sb.reserved = 0
	}
	sb.currentSpend += costCents
	tripped := sb.currentSpend >= sb.budgetLimit
	remaining := sb.budgetLimit - sb.currentSpend
	if remaining < 0 {
		remaining = 0
	}
	return tripped, remaining
}

func (sb *SpendBreaker) Release(costCents int64) {
	if costCents < 0 {
		return
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.reserved >= costCents {
		sb.reserved -= costCents
	} else {
		sb.reserved = 0
	}
}

func (sb *SpendBreaker) RecordSpend(costCents int64) (bool, int64) {
	return sb.Commit(costCents)
}

func (sb *SpendBreaker) GetRemaining() int64 {
	sb.mu.RLock()
	defer sb.mu.RUnlock()
	rem := sb.budgetLimit - sb.currentSpend - sb.reserved
	if rem < 0 {
		return 0
	}
	return rem
}

func (sb *SpendBreaker) GetCurrentSpend() int64 {
	sb.mu.RLock()
	defer sb.mu.RUnlock()
	return sb.currentSpend
}

func (sb *SpendBreaker) GetLimit() int64 {
	sb.mu.RLock()
	defer sb.mu.RUnlock()
	return sb.budgetLimit
}

func (sb *SpendBreaker) LowerBudget(newLimitCents int64) {
	if newLimitCents < 0 {
		return
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if newLimitCents < sb.budgetLimit {
		sb.budgetLimit = newLimitCents
	}
}

type CallRecord struct {
	ToolName      string
	ArgumentsHash string
}

type RepetitionBreaker struct {
	mu        sync.Mutex
	threshold int
	history   []CallRecord
}

func NewRepetitionBreaker(threshold int) *RepetitionBreaker {
	return &RepetitionBreaker{
		threshold: threshold,
		history:   make([]CallRecord, 0),
	}
}

func (rb *RepetitionBreaker) RecordCall(toolName string, args map[string]interface{}) (bool, int) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	b, _ := json.Marshal(args)
	h := sha256.Sum256(b)
	argsHash := hex.EncodeToString(h[:])

	record := CallRecord{
		ToolName:      toolName,
		ArgumentsHash: argsHash,
	}

	rb.history = append(rb.history, record)
	if len(rb.history) > 15 {
		rb.history = rb.history[1:]
	}

	// 1. Period p=1 check (identical consecutive calls)
	consecutive := 1
	for i := len(rb.history) - 2; i >= 0; i-- {
		prev := rb.history[i]
		if prev.ToolName == record.ToolName && prev.ArgumentsHash == record.ArgumentsHash {
			consecutive++
		} else {
			break
		}
	}

	if consecutive >= rb.threshold {
		return true, consecutive
	}

	// 2. Multi-period n-gram cycle check (p=2 for AB-AB-AB, p=3 for ABC-ABC-ABC)
	for period := 2; period <= 3; period++ {
		reqLen := period * rb.threshold
		if len(rb.history) >= reqLen {
			isCycle := true
			startIdx := len(rb.history) - reqLen
			for i := 0; i < reqLen-period; i++ {
				a := rb.history[startIdx+i]
				b := rb.history[startIdx+i+period]
				if a.ToolName != b.ToolName || a.ArgumentsHash != b.ArgumentsHash {
					isCycle = false
					break
				}
			}
			if isCycle {
				return true, rb.threshold
			}
		}
	}

	return false, consecutive
}

type ErrorBurstBreaker struct {
	mu         sync.Mutex
	threshold  int
	window     time.Duration
	timestamps []time.Time
}

func NewErrorBurstBreaker(threshold int, windowSeconds int) *ErrorBurstBreaker {
	return &ErrorBurstBreaker{
		threshold: threshold,
		window:    time.Duration(windowSeconds) * time.Second,
	}
}

func (eb *ErrorBurstBreaker) RecordError() bool {
	eb.mu.Lock()
	defer eb.mu.Unlock()

	now := time.Now()
	eb.timestamps = append(eb.timestamps, now)

	cutoff := now.Add(-eb.window)
	var active []time.Time
	for _, t := range eb.timestamps {
		if t.After(cutoff) {
			active = append(active, t)
		}
	}
	eb.timestamps = active
	return len(eb.timestamps) >= eb.threshold
}

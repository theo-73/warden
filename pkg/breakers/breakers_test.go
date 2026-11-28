package breakers

import (
	"testing"
	"time"
)

func TestSpendBreakerTwoPhaseCommit(t *testing.T) {
	sb := NewSpendBreaker(500) // 500 cents

	if !sb.CanSpend(300) {
		t.Fatalf("Expected CanSpend(300) to be true")
	}

	// 1. Reserve 300 cents
	if !sb.Reserve(300) {
		t.Fatalf("Expected Reserve(300) to succeed")
	}
	if sb.GetRemaining() != 200 {
		t.Fatalf("Expected 200c remaining after 300c reservation, got %d", sb.GetRemaining())
	}

	// 2. Parallel attempt to reserve 250c exceeds remaining 200c
	if sb.Reserve(250) {
		t.Fatalf("Expected Reserve(250) to fail when only 200c remaining")
	}

	// 3. Commit the 300c reservation
	tripped, remaining := sb.Commit(300)
	if tripped {
		t.Fatalf("Expected not tripped after 300c spend on 500c budget")
	}
	if remaining != 200 {
		t.Fatalf("Expected 200c remaining, got %d", remaining)
	}

	// 4. Reserve remaining 200c
	if !sb.Reserve(200) {
		t.Fatalf("Expected Reserve(200) to succeed")
	}
	tripped, remaining = sb.Commit(200)
	if !tripped {
		t.Fatalf("Expected tripped when budget hits exact limit")
	}
	if remaining != 0 {
		t.Fatalf("Expected 0c remaining, got %d", remaining)
	}
}

func TestSpendBreakerRelease(t *testing.T) {
	sb := NewSpendBreaker(500)

	// Reserve 300c, then release it (e.g. tool execution failed)
	if !sb.Reserve(300) {
		t.Fatalf("Expected Reserve(300) to succeed")
	}
	sb.Release(300)

	if sb.GetRemaining() != 500 {
		t.Fatalf("Expected full 500c remaining after release, got %d", sb.GetRemaining())
	}
}

func TestRepetitionBreaker(t *testing.T) {
	rb := NewRepetitionBreaker(3)

	args := map[string]interface{}{"q": "query1"}

	// Turn 1
	tripped, count := rb.RecordCall("read_tool", args)
	if tripped || count != 1 {
		t.Fatalf("Expected count 1, untripped")
	}

	// Turn 2
	tripped, count = rb.RecordCall("read_tool", args)
	if tripped || count != 2 {
		t.Fatalf("Expected count 2, untripped")
	}

	// Turn 3: Identical tool and arguments -> Tripped!
	tripped, count = rb.RecordCall("read_tool", args)
	if !tripped || count != 3 {
		t.Fatalf("Expected repetition breaker to trip on turn 3")
	}

	// Changing arguments resets consecutive count
	diffArgs := map[string]interface{}{"q": "query2"}
	tripped, count = rb.RecordCall("read_tool", diffArgs)
	if tripped || count != 1 {
		t.Fatalf("Expected count 1 with different arguments")
	}
}

func TestErrorBurstBreaker(t *testing.T) {
	eb := NewErrorBurstBreaker(3, 10) // 3 errors in 10s

	if eb.RecordError() {
		t.Fatalf("Unexpected trip on error 1")
	}
	if eb.RecordError() {
		t.Fatalf("Unexpected trip on error 2")
	}
	// 3rd error trips breaker
	if !eb.RecordError() {
		t.Fatalf("Expected error burst breaker to trip on error 3")
	}

	_ = time.Now()
}

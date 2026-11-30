package state

import (
	"fmt"
	"sync"
	"time"

	"github.com/hackathon-raptors/warden/pkg/types"
)

type StateChangeEvent struct {
	From      types.WardenState      `json:"from"`
	To        types.WardenState      `json:"to"`
	Reason    string                 `json:"reason"`
	Timestamp int64                  `json:"timestamp"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

type StateMachine struct {
	mu            sync.RWMutex
	current       types.WardenState
	heartbeatTTL  time.Duration
	lastHeartbeat time.Time
	listeners     []func(StateChangeEvent)
	stopWatcher   chan struct{}
}

func NewStateMachine(heartbeatTTLSeconds int) *StateMachine {
	sm := &StateMachine{
		current:       types.StateActive,
		heartbeatTTL:  time.Duration(heartbeatTTLSeconds) * time.Second,
		lastHeartbeat: time.Now(),
		stopWatcher:   make(chan struct{}),
	}
	go sm.startHeartbeatWatcher()
	return sm
}

func (sm *StateMachine) GetState() types.WardenState {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.current
}

func (sm *StateMachine) CanExecuteRead() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.current == types.StateActive || sm.current == types.StateStale
}

func (sm *StateMachine) CanExecuteMutate() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.current == types.StateActive
}

func (sm *StateMachine) OnChange(listener func(StateChangeEvent)) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.listeners = append(sm.listeners, listener)
}

func (sm *StateMachine) RecordHeartbeat() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.current == types.StateKilled {
		return
	}
	sm.lastHeartbeat = time.Now()
}

func (sm *StateMachine) SupervisorHeartbeat() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.current == types.StateKilled {
		return
	}
	sm.lastHeartbeat = time.Now()
	if sm.current == types.StateStale {
		sm.transitionLocked(types.StateActive, "Heartbeat refreshed by supervisor", nil)
	}
}

func (sm *StateMachine) TransitionTo(next types.WardenState, reason string, metadata map[string]interface{}) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.transitionLocked(next, reason, metadata)
}

func (sm *StateMachine) transitionLocked(next types.WardenState, reason string, metadata map[string]interface{}) {
	if sm.current == next || sm.current == types.StateKilled {
		return
	}
	prev := sm.current
	sm.current = next

	evt := StateChangeEvent{
		From:      prev,
		To:        next,
		Reason:    reason,
		Timestamp: time.Now().UnixMilli(),
		Metadata:  metadata,
	}

	for _, listener := range sm.listeners {
		go listener(evt)
	}
}

func (sm *StateMachine) TripBreaker(breakerType string, message string) {
	sm.TransitionTo(types.StateLocked, "Breaker tripped: ["+breakerType+"] "+message, map[string]interface{}{
		"breaker_type": breakerType,
	})
}

func (sm *StateMachine) Kill(reason string) {
	sm.TransitionTo(types.StateKilled, reason, nil)
}

func (sm *StateMachine) OwnerResume(reason string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.current == types.StateKilled {
		return fmt.Errorf("cannot resume session in terminal KILLED state")
	}
	sm.lastHeartbeat = time.Now()
	sm.transitionLocked(types.StateActive, reason, nil)
	return nil
}

func (sm *StateMachine) startHeartbeatWatcher() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sm.stopWatcher:
			return
		case <-ticker.C:
			sm.mu.Lock()
			if sm.current == types.StateActive && time.Since(sm.lastHeartbeat) > sm.heartbeatTTL {
				sm.transitionLocked(types.StateStale, "Heartbeat expired (fail-closed downgrade)", nil)
			}
			sm.mu.Unlock()
		}
	}
}

func (sm *StateMachine) Destroy() {
	select {
	case <-sm.stopWatcher:
	default:
		close(sm.stopWatcher)
	}
}

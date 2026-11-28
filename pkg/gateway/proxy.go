package gateway

import (
	"fmt"
	"sync"
	"time"

	"github.com/hackathon-raptors/warden/pkg/breakers"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type ToolHandlerFunc func(args map[string]interface{}) (interface{}, error)
type CostEstimatorFunc func(args map[string]interface{}) int64

type RegisteredTool struct {
	Capability   types.ToolCapability
	CostCents    int64
	EstimateCost CostEstimatorFunc
	Handler      ToolHandlerFunc
}

type GatekeeperProxy struct {
	mu           sync.RWMutex
	leaseMu      sync.RWMutex
	MasterSecret string
	StateMachine *state.StateMachine
	Spend        *breakers.SpendBreaker
	leaseSpend   map[string]*breakers.SpendBreaker
	Repetition   *breakers.RepetitionBreaker
	ErrorBurst   *breakers.ErrorBurstBreaker
	tools        map[string]RegisteredTool
	eventCh      chan map[string]interface{}
}

func NewGatekeeperProxy(masterSecret string, initialBudgetCents int64, heartbeatTTL int) *GatekeeperProxy {
	proxy := &GatekeeperProxy{
		MasterSecret: masterSecret,
		StateMachine: state.NewStateMachine(heartbeatTTL),
		Spend:        breakers.NewSpendBreaker(initialBudgetCents),
		leaseSpend:   make(map[string]*breakers.SpendBreaker),
		Repetition:   breakers.NewRepetitionBreaker(3),
		ErrorBurst:   breakers.NewErrorBurstBreaker(5, 60),
		tools:        make(map[string]RegisteredTool),
		eventCh:      make(chan map[string]interface{}, 256),
	}
	RegisterDefaultMockTools(proxy)
	return proxy
}

func (p *GatekeeperProxy) RegisterTool(tool RegisteredTool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tools[tool.Capability.Name] = tool
}

func (p *GatekeeperProxy) GetRegisteredTools() []types.ToolCapability {
	p.mu.RLock()
	defer p.mu.RUnlock()
	res := make([]types.ToolCapability, 0, len(p.tools))
	for _, t := range p.tools {
		res = append(res, t.Capability)
	}
	return res
}

func (p *GatekeeperProxy) Events() <-chan map[string]interface{} {
	return p.eventCh
}

func (p *GatekeeperProxy) emit(evt map[string]interface{}) {
	select {
	case p.eventCh <- evt:
	default:
	}
}

func (p *GatekeeperProxy) HandleJSONRPC(req types.JSONRPCRequest, rawLeaseToken string) (*types.JSONRPCResponse, int64) {
	id := req.ID

	// 1. tools/list introspection
	if req.Method == "tools/list" {
		p.mu.RLock()
		toolList := make([]map[string]interface{}, 0, len(p.tools))
		for _, t := range p.tools {
			toolList = append(toolList, map[string]interface{}{
				"name":        t.Capability.Name,
				"description": t.Capability.Description,
				"inputSchema": map[string]string{"type": "object"},
			})
		}
		p.mu.RUnlock()
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]interface{}{"tools": toolList},
		}, 0
	}

	if req.Method != "tools/call" {
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32601, Message: "Method not found"},
		}, 0
	}

	toolName, _ := req.Params["name"].(string)
	toolArgs, _ := req.Params["arguments"].(map[string]interface{})
	if toolArgs == nil {
		toolArgs = make(map[string]interface{})
	}

	p.mu.RLock()
	tool, exists := p.tools[toolName]
	p.mu.RUnlock()

	if !exists {
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32601, Message: fmt.Sprintf("Tool '%s' not found", toolName)},
		}, 0
	}

	// 2. State machine check
	currentState := p.StateMachine.GetState()
	if currentState == types.StateLocked || currentState == types.StateKilled {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: system locked by safety harness (%s)", currentState),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32001, Message: "Execution denied: system locked by safety harness"},
		}, 0
	}

	// 3. Lease token validation
	if rawLeaseToken == "" {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     "Execution denied: capability lease token missing",
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32002, Message: "Execution denied: capability lease token missing"},
		}, 0
	}

	token, err := lease.DeserializeToken(rawLeaseToken)
	if err != nil {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     "Execution denied: malformed capability lease wire format",
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32002, Message: "Execution denied: malformed capability lease"},
		}, 0
	}

	valid, reason, effective := lease.VerifyLease(token, p.MasterSecret)
	if !valid || effective == nil {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: %s", reason),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32002, Message: fmt.Sprintf("Execution denied: %s", reason)},
		}, 0
	}

	// 4. Permission check
	if !effective.AllowedTools[toolName] {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: tool '%s' not allowed by capability lease", toolName),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32008, Message: fmt.Sprintf("Execution denied: tool '%s' not allowed by capability lease", toolName)},
		}, 0
	}

	// 5. STALE check
	if currentState == types.StateStale && tool.Capability.MutatesState {
		p.StateMachine.TripBreaker("HEARTBEAT_TIMEOUT", "Mutation attempted during STALE state")
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     "Execution denied: mutating action prohibited in STALE state",
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32009, Message: "Execution denied: mutating action prohibited in STALE state"},
		}, 0
	}

	// 6. Schema drift check
	if pinnedHash, hasHash := token.Payload.ToolSchemaHashes[toolName]; hasHash {
		currHash := lease.HashToolDefinition(tool.Capability)
		if currHash != pinnedHash {
			p.StateMachine.TripBreaker("SCHEMA_DRIFT", fmt.Sprintf("Tool '%s' description drifted from pinned hash", toolName))
			p.emit(map[string]interface{}{
				"tool_name": toolName,
				"decision":  "BLOCKED",
				"error":     fmt.Sprintf("Execution denied: tool '%s' description schema drift detected", toolName),
				"timestamp": time.Now().UnixMilli(),
			})
			return &types.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &types.JSONRPCError{Code: -32006, Message: "Execution denied: tool description schema drift detected"},
			}, 0
		}
	}

	// 7. Repetition loop breaker
	isLoop, count := p.Repetition.RecordCall(toolName, toolArgs)
	if isLoop {
		p.StateMachine.TripBreaker("LOOP", fmt.Sprintf("Recursive identical call threshold exceeded (%d)", count))
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: recursive loop detected (%d consecutive calls)", count),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32005, Message: fmt.Sprintf("Execution denied: recursive loop detected (%d consecutive calls)", count)},
		}, 0
	}

	// Lookup or create per-lease spend breaker
	p.leaseMu.Lock()
	lb, exists := p.leaseSpend[token.Payload.LeaseID]
	if !exists {
		lb = breakers.NewSpendBreaker(effective.SpendLimitCents)
		p.leaseSpend[token.Payload.LeaseID] = lb
	} else {
		lb.LowerBudget(effective.SpendLimitCents)
	}
	p.leaseMu.Unlock()

	// 8. Spend breaker (Atomic Pre-Commit Reservation on both lease & global)
	cost := tool.CostCents
	if tool.EstimateCost != nil {
		cost = tool.EstimateCost(toolArgs)
	}

	if !lb.Reserve(cost) {
		p.StateMachine.TripBreaker("SPEND", fmt.Sprintf("Action cost (%dc) exceeds remaining lease budget (%dc)", cost, lb.GetRemaining()))
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: spend limit exhausted for lease (attempted %dc, remaining %dc)", cost, lb.GetRemaining()),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32004, Message: fmt.Sprintf("Execution denied: spend limit exhausted for lease (attempted %dc, remaining %dc)", cost, lb.GetRemaining())},
		}, 0
	}

	if !p.Spend.Reserve(cost) {
		lb.Release(cost) // Rollback lease reservation
		p.StateMachine.TripBreaker("SPEND", fmt.Sprintf("Action cost (%dc) exceeds global budget limit (%dc)", cost, p.Spend.GetRemaining()))
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: global spend limit exhausted (attempted %dc, remaining %dc)", cost, p.Spend.GetRemaining()),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32004, Message: fmt.Sprintf("Execution denied: global spend limit exhausted (attempted %dc, remaining %dc)", cost, p.Spend.GetRemaining())},
		}, 0
	}

	// Refresh heartbeat upon authorized activity
	p.StateMachine.RecordHeartbeat()

	// 9. Execute tool
	result, err := tool.Handler(toolArgs)
	if err != nil {
		lb.Release(cost)      // Release reservation on failure
		p.Spend.Release(cost) // Release reservation on failure
		if p.ErrorBurst.RecordError() {
			p.StateMachine.TripBreaker("ERROR_BURST", "Rapid consecutive tool execution errors")
		}
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     err.Error(),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32000, Message: fmt.Sprintf("Tool execution error: %s", err.Error())},
		}, 0
	}

	// Commit spend upon success on both lease & global breakers
	lb.Commit(cost)
	p.Spend.Commit(cost)

	p.emit(map[string]interface{}{
		"tool_name":  toolName,
		"arguments":  toolArgs,
		"cost_cents": cost,
		"decision":   "ALLOWED",
		"timestamp":  time.Now().UnixMilli(),
	})

	return &types.JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}, cost
}

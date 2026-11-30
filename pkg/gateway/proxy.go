package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/hackathon-raptors/warden/pkg/breakers"
	"github.com/hackathon-raptors/warden/pkg/lease"
	"github.com/hackathon-raptors/warden/pkg/state"
	"github.com/hackathon-raptors/warden/pkg/types"
)

type ToolHandlerFunc func(args map[string]interface{}) (interface{}, error)
type CostEstimatorFunc func(args map[string]interface{}) int64

type RegisteredTool struct {
	Capability     types.ToolCapability
	CostCents      int64
	EstimateCost   CostEstimatorFunc
	Handler        ToolHandlerFunc
	compiledSchema *jsonschema.Schema
}

type GatekeeperProxy struct {
	mu                  sync.RWMutex
	leaseMu             sync.RWMutex
	MasterSecret        string
	StrictSchemaPinning bool
	StateMachine        *state.StateMachine
	Spend               *breakers.SpendBreaker
	leaseSpend          map[string]*breakers.SpendBreaker
	leaseRepetition     map[string]*breakers.RepetitionBreaker
	leaseErrorBurst     map[string]*breakers.ErrorBurstBreaker
	sessionCaps         map[string][]types.ToolCapability
	Repetition          *breakers.RepetitionBreaker
	ErrorBurst          *breakers.ErrorBurstBreaker
	repetitionThreshold int
	tools               map[string]RegisteredTool
	eventCh             chan map[string]interface{}
}

func compileToolInputSchema(rawSchema interface{}) *jsonschema.Schema {
	if rawSchema == nil {
		return nil
	}
	b, err := json.Marshal(rawSchema)
	if err != nil {
		return nil
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("tool-schema.json", doc); err != nil {
		return nil
	}
	sch, err := c.Compile("tool-schema.json")
	if err != nil {
		return nil
	}
	return sch
}

func NewGatekeeperProxy(masterSecret string, initialBudgetCents int64, heartbeatTTL int) *GatekeeperProxy {
	proxy := &GatekeeperProxy{
		MasterSecret:        masterSecret,
		StateMachine:        state.NewStateMachine(heartbeatTTL),
		Spend:               breakers.NewSpendBreaker(initialBudgetCents),
		leaseSpend:          make(map[string]*breakers.SpendBreaker),
		leaseRepetition:     make(map[string]*breakers.RepetitionBreaker),
		leaseErrorBurst:     make(map[string]*breakers.ErrorBurstBreaker),
		sessionCaps:         make(map[string][]types.ToolCapability),
		Repetition:          breakers.NewRepetitionBreaker(3),
		ErrorBurst:          breakers.NewErrorBurstBreaker(5, 60),
		repetitionThreshold: 3,
		tools:               make(map[string]RegisteredTool),
		eventCh:             make(chan map[string]interface{}, 4096),
	}
	RegisterDefaultMockTools(proxy)
	return proxy
}

func (p *GatekeeperProxy) RegisterTool(tool RegisteredTool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if tool.compiledSchema == nil && tool.Capability.InputSchema != nil {
		tool.compiledSchema = compileToolInputSchema(tool.Capability.InputSchema)
	}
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
		// Block with timeout to prevent silent drop and corrupting audit chain
		select {
		case p.eventCh <- evt:
		case <-time.After(2 * time.Second):
			p.StateMachine.TripBreaker("AUDIT_BACKPRESSURE", "Audit log channel backpressure: cannot queue event without dropping")
		}
	}
}

func (p *GatekeeperProxy) HandleJSONRPC(req types.JSONRPCRequest, rawLeaseToken string) (*types.JSONRPCResponse, int64) {
	id := req.ID

	// 1. MCP Protocol Handshake methods
	switch req.Method {
	case "initialize":
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"tools": map[string]interface{}{},
				},
				"serverInfo": map[string]interface{}{
					"name":    "warden-native-gateway",
					"version": "1.0.0",
				},
			},
		}, 0

	case "notifications/initialized":
		return nil, 0

	case "ping":
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]interface{}{},
		}, 0

	case "tools/list":
		p.mu.RLock()
		toolList := make([]map[string]interface{}, 0, len(p.tools))
		for _, t := range p.tools {
			var schema interface{} = t.Capability.InputSchema
			if schema == nil {
				schema = map[string]interface{}{"type": "object", "additionalProperties": false}
			}
			toolList = append(toolList, map[string]interface{}{
				"name":        t.Capability.Name,
				"description": t.Capability.Description,
				"inputSchema": schema,
			})
		}
		p.mu.RUnlock()
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]interface{}{"tools": toolList},
		}, 0

	case "tools/call":
		// Proceed to tool execution below

	default:
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32601, Message: fmt.Sprintf("Method '%s' not found", req.Method)},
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

	// 5. Rule-of-Two Runtime Blast Radius Enforcement
	leaseID := token.Payload.LeaseID
	p.leaseMu.Lock()
	sessionCaps := p.sessionCaps[leaseID]
	p.leaseMu.Unlock()

	actionStr, _ := toolArgs["action"].(string)
	if actionStr == "" {
		if mode, ok := toolArgs["mode"].(string); ok {
			actionStr = mode
		} else if op, ok := toolArgs["operation"].(string); ok {
			actionStr = op
		} else if sub, ok := toolArgs["subcommand"].(string); ok {
			actionStr = sub
		}
	}

	isMutation := tool.Capability.MutatesState
	if isMutation && actionStr != "" {
		isStandardRead := strings.EqualFold(actionStr, "read") || strings.EqualFold(actionStr, "list") ||
			strings.EqualFold(actionStr, "get") || strings.EqualFold(actionStr, "describe") ||
			strings.EqualFold(actionStr, "show") || strings.EqualFold(actionStr, "search") ||
			strings.EqualFold(actionStr, "status") || strings.EqualFold(actionStr, "inspect") ||
			strings.EqualFold(actionStr, "ping")
		isCustomRead := false
		for _, ro := range tool.Capability.ReadOnlyActions {
			if strings.EqualFold(actionStr, ro) {
				isCustomRead = true
				break
			}
		}
		if isStandardRead || isCustomRead {
			isMutation = false
		}
	}

	invocationCap := tool.Capability
	invocationCap.MutatesState = isMutation

	projectedCaps := append(append([]types.ToolCapability{}, sessionCaps...), invocationCap)
	ruleCheck := lease.AnalyzeCapabilityGraph(projectedCaps)

	if ruleCheck.ViolatesRuleOfTwo {
		p.StateMachine.TripBreaker("RULE_OF_TWO_VIOLATION", ruleCheck.Reason)
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: %s", ruleCheck.Reason),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32007, Message: ruleCheck.Reason},
		}, 0
	}

	// 6. STALE check
	if currentState == types.StateStale && isMutation {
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

	// Read-only caveat check
	if effective.IsReadOnly && isMutation {
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     "Execution denied: lease is constrained to read-only",
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32001, Message: "Execution denied: lease is constrained to read-only"},
		}, 0
	}

	// 7. Schema drift check (fail closed when hashes are pinned or StrictSchemaPinning is enabled)
	pinnedHash, hasHash := token.Payload.ToolSchemaHashes[toolName]
	if !hasHash && (p.StrictSchemaPinning || len(token.Payload.ToolSchemaHashes) > 0) {
		p.StateMachine.TripBreaker("SCHEMA_DRIFT", fmt.Sprintf("Tool '%s' missing pinned schema hash in lease", toolName))
		p.emit(map[string]interface{}{
			"tool_name": toolName,
			"decision":  "BLOCKED",
			"error":     fmt.Sprintf("Execution denied: tool '%s' missing pinned schema digest", toolName),
			"timestamp": time.Now().UnixMilli(),
		})
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32006, Message: "Execution denied: missing pinned schema digest"},
		}, 0
	}
	if hasHash {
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

	// 7b. Strict JSON Schema argument validation before execution
	if tool.compiledSchema != nil {
		argBytes, _ := json.Marshal(toolArgs)
		normArgs, normErr := jsonschema.UnmarshalJSON(bytes.NewReader(argBytes))
		if normErr != nil {
			return &types.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &types.JSONRPCError{Code: -32602, Message: "Invalid tool arguments encoding"},
			}, 0
		}
		if valErr := tool.compiledSchema.Validate(normArgs); valErr != nil {
			p.emit(map[string]interface{}{
				"tool_name": toolName,
				"decision":  "BLOCKED",
				"error":     fmt.Sprintf("Argument schema validation failed: %v", valErr),
				"timestamp": time.Now().UnixMilli(),
			})
			return &types.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &types.JSONRPCError{Code: -32602, Message: fmt.Sprintf("Invalid arguments for %s: %v", toolName, valErr)},
			}, 0
		}
	}

	// 8. Per-lease repetition loop breaker
	p.leaseMu.Lock()
	lRep, repExists := p.leaseRepetition[leaseID]
	if !repExists {
		lRep = breakers.NewRepetitionBreaker(p.repetitionThreshold)
		p.leaseRepetition[leaseID] = lRep
	}
	lErrBurst, errExists := p.leaseErrorBurst[leaseID]
	if !errExists {
		lErrBurst = breakers.NewErrorBurstBreaker(5, 60)
		p.leaseErrorBurst[leaseID] = lErrBurst
	}
	lb, exists := p.leaseSpend[token.Payload.LeaseID]
	if !exists {
		lb = breakers.NewSpendBreaker(effective.SpendLimitCents)
		p.leaseSpend[token.Payload.LeaseID] = lb
	} else {
		lb.LowerBudget(effective.SpendLimitCents)
	}
	p.leaseMu.Unlock()

	isLoop, count := lRep.RecordCall(toolName, toolArgs)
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

	// 9. Spend breaker (Atomic Pre-Commit Reservation on both lease & global)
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

	// 10. Execute tool
	result, err := tool.Handler(toolArgs)
	if err != nil {
		lb.Release(cost)      // Release reservation on failure
		p.Spend.Release(cost) // Release reservation on failure
		if lErrBurst.RecordError() {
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

	// Record capability in session history upon successful execution
	p.leaseMu.Lock()
	existingCaps := p.sessionCaps[leaseID]
	alreadyRecorded := false
	for _, c := range existingCaps {
		if c.Name == toolName && c.MutatesState == isMutation {
			alreadyRecorded = true
			break
		}
	}
	if !alreadyRecorded {
		p.sessionCaps[leaseID] = append(existingCaps, invocationCap)
	}
	p.leaseMu.Unlock()

	// Dynamic actual cost reconciliation (atomic delta reservation & fail-closed on invalid/overrun cost)
	actualCost := cost
	if resultMap, ok := result.(map[string]interface{}); ok {
		var rawCost interface{}
		var exists bool
		if rawCost, exists = resultMap["_actual_cost_cents"]; !exists {
			rawCost, exists = resultMap["actual_cost_cents"]
		}
		if exists {
			switch v := rawCost.(type) {
			case int64:
				actualCost = v
			case float64:
				if v != v || v < 0 || v > 1e12 {
					actualCost = -1
				} else {
					actualCost = int64(v)
				}
			case int:
				actualCost = int64(v)
			default:
				actualCost = -1
			}
		}
	}

	if actualCost < 0 {
		lb.Release(cost)
		p.Spend.Release(cost)
		p.StateMachine.TripBreaker("SPEND", fmt.Sprintf("Invalid negative or malformed dynamic cost reported by %s", toolName))
		return &types.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &types.JSONRPCError{Code: -32004, Message: "Execution halted: invalid negative/malformed dynamic cost reported"},
		}, 0
	}

	if actualCost > cost {
		delta := actualCost - cost
		if !lb.Reserve(delta) {
			lb.Release(cost)
			p.Spend.Release(cost)
			p.StateMachine.TripBreaker("SPEND", fmt.Sprintf("Action dynamic cost (%dc) exceeded remaining lease budget", actualCost))
			p.emit(map[string]interface{}{
				"tool_name": toolName,
				"decision":  "BLOCKED",
				"error":     fmt.Sprintf("Dynamic cost (%dc) exceeded remaining lease budget", actualCost),
				"timestamp": time.Now().UnixMilli(),
			})
			return &types.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &types.JSONRPCError{Code: -32004, Message: "Execution halted: dynamic cost exceeded lease budget"},
			}, 0
		}
		if !p.Spend.Reserve(delta) {
			lb.Release(actualCost)
			p.Spend.Release(cost)
			p.StateMachine.TripBreaker("SPEND", fmt.Sprintf("Action dynamic cost (%dc) exceeded remaining global budget", actualCost))
			p.emit(map[string]interface{}{
				"tool_name": toolName,
				"decision":  "BLOCKED",
				"error":     fmt.Sprintf("Dynamic cost (%dc) exceeded remaining global budget", actualCost),
				"timestamp": time.Now().UnixMilli(),
			})
			return &types.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &types.JSONRPCError{Code: -32004, Message: "Execution halted: dynamic cost exceeded global budget"},
			}, 0
		}
	} else if actualCost < cost {
		diff := cost - actualCost
		lb.Release(diff)
		p.Spend.Release(diff)
	}

	// Commit spend upon success on both lease & global breakers
	lb.Commit(actualCost)
	p.Spend.Commit(actualCost)

	p.emit(map[string]interface{}{
		"tool_name":  toolName,
		"arguments":  toolArgs,
		"cost_cents": actualCost,
		"decision":   "ALLOWED",
		"timestamp":  time.Now().UnixMilli(),
	})

	return &types.JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}, actualCost
}

func (p *GatekeeperProxy) GetActiveSessionsCount() int {
	p.leaseMu.Lock()
	defer p.leaseMu.Unlock()
	return len(p.sessionCaps)
}

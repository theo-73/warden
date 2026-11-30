package types

type WardenState string

const (
	StateActive WardenState = "ACTIVE"
	StateStale  WardenState = "STALE"
	StateLocked WardenState = "LOCKED"
	StateKilled WardenState = "KILLED"
)

type CaveatType string

const (
	CaveatRestrictTools CaveatType = "RESTRICT_TOOLS"
	CaveatLowerBudget   CaveatType = "LOWER_BUDGET"
	CaveatShortenExpiry CaveatType = "SHORTEN_EXPIRY"
	CaveatSetReadOnly   CaveatType = "SET_READ_ONLY"
)

type Caveat struct {
	Type      CaveatType  `json:"type"`
	Value     interface{} `json:"value"`
	AppliedAt int64       `json:"applied_at"` // Unix ms
	AppliedBy string      `json:"applied_by"` // OWNER or SUPERVISOR
}

type ToolCapability struct {
	Name             string      `json:"name"`
	Description      string      `json:"description"`
	ReadsUntrusted   bool        `json:"reads_untrusted"`
	TouchesSensitive bool        `json:"touches_sensitive"`
	MutatesState     bool        `json:"mutates_state"`
	ReadOnlyActions  []string    `json:"read_only_actions,omitempty"`
	SchemaHash       string      `json:"schema_hash,omitempty"`
	InputSchema      interface{} `json:"input_schema,omitempty"`
}

type LeaseTokenPayload struct {
	LeaseID          string            `json:"lease_id"`
	OwnerPubkeyHash  string            `json:"owner_pubkey_hash"`
	CreatedAt        int64             `json:"created_at"` // Unix ms
	TTLSeconds       int64             `json:"ttl_seconds"`
	SpendLimitCents  int64             `json:"spend_limit_cents"`
	AllowedTools     []string          `json:"allowed_tools"`
	ToolSchemaHashes map[string]string `json:"tool_schema_hashes"`
	Caveats          []Caveat          `json:"caveats"`
}

type LeaseToken struct {
	Payload   LeaseTokenPayload `json:"payload"`
	HMACChain string            `json:"hmac_chain"`
	Raw       string            `json:"raw"`
}

type EffectivePermissions struct {
	AllowedTools      map[string]bool
	SpendLimitCents   int64
	ExpiryTimestampMs int64
	IsReadOnly        bool
}

type JSONRPCRequest struct {
	JSONRPC string                 `json:"jsonrpc"`
	ID      interface{}            `json:"id"`
	Method  string                 `json:"method"`
	Params  map[string]interface{} `json:"params,omitempty"`
}

type JSONRPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      interface{}   `json:"id"`
	Result  interface{}   `json:"result,omitempty"`
	Error   *JSONRPCError `json:"error,omitempty"`
}

type AuditLogEntry struct {
	SequenceID    int64                  `json:"sequence_id"`
	Timestamp     int64                  `json:"timestamp"`
	PrevEntryHash string                 `json:"prev_entry_hash"`
	EventType     string                 `json:"event_type"`
	LeaseID       string                 `json:"lease_id"`
	Payload       map[string]interface{} `json:"payload"`
	EntryHash     string                 `json:"entry_hash"`
}

type SupervisorAction string

const (
	ActionHalt          SupervisorAction = "HALT"
	ActionFreezeTool    SupervisorAction = "FREEZE_TOOL"
	ActionReduceBudget  SupervisorAction = "REDUCE_BUDGET"
	ActionShortenExpiry SupervisorAction = "SHORTEN_EXPIRY"
)

type SupervisorDecision struct {
	Action             SupervisorAction `json:"action"`
	TargetTool         string           `json:"target_tool,omitempty"`
	ReducedBudgetCents int64            `json:"reduced_budget_cents,omitempty"`
	ReducedTTLSeconds  int64            `json:"reduced_ttl_seconds,omitempty"`
	Rationale          string           `json:"rationale"`
	Confidence         float64          `json:"confidence"`
}

type SupervisorExecutionResult struct {
	Success      bool             `json:"success"`
	Action       SupervisorAction `json:"action"`
	UpdatedToken *LeaseToken      `json:"updated_token,omitempty"`
	Rationale    string           `json:"rationale"`
}

/**
 * Warden - Core Type Definitions
 * Fail-closed safety harness & capability lifecycle gatekeeper for unattended AI agents
 */

export type WardenState = 'ACTIVE' | 'STALE' | 'LOCKED' | 'KILLED';

export type CaveatType =
  | 'RESTRICT_TOOLS'
  | 'LOWER_BUDGET'
  | 'SHORTEN_EXPIRY'
  | 'SET_READ_ONLY';

export interface Caveat {
  type: CaveatType;
  value: string | number | string[];
  applied_at: number; // Unix timestamp ms
  applied_by: 'OWNER' | 'SUPERVISOR';
}

export interface ToolCapability {
  name: string;
  reads_untrusted: boolean;   // e.g., web scraping, untrusted email content
  touches_sensitive: boolean; // e.g., private keys, database credentials, PII
  mutates_state: boolean;     // e.g., send_email, charge_card, delete_file
  read_only_actions?: string[]; // e.g., ['get_balance', 'search', 'status']
  description?: string;
  schema_hash?: string;       // SHA-256 of tool definition
  input_schema?: unknown;     // JSON schema of tool arguments
}

export interface LeaseTokenPayload {
  lease_id: string;                         // UUIDv4
  owner_pubkey_hash: string;                // SHA-256 of owner master secret/pubkey
  created_at: number;                       // Unix timestamp ms
  ttl_seconds: number;                      // Expiry duration in seconds
  spend_limit_cents: number;                // Maximum spend in cents
  allowed_tools: string[];                  // List of permitted tool names
  tool_schema_hashes: Record<string, string>; // tool_name -> SHA-256
  caveats: Caveat[];                        // Chained restrictions (tighten-only)
}

export interface LeaseToken {
  payload: LeaseTokenPayload;
  hmac_chain: string;                       // Chained HMAC-SHA256 signature
  raw: string;                              // Wire format: base64(payload).base64(hmac)
}

export interface CircuitBreakerConfig {
  max_spend_cents: number;
  repetition_threshold: number;             // e.g., 3 identical consecutive calls
  repetition_window_size: number;           // e.g., check across last 5 calls
  error_burst_threshold: number;            // e.g., 5 errors in 60s
  error_burst_window_ms: number;
}

export type BreakerTripType =
  | 'SPEND'
  | 'LOOP'
  | 'ERROR_BURST'
  | 'SCHEMA_DRIFT'
  | 'HEARTBEAT_TIMEOUT'
  | 'RULE_OF_TWO_VIOLATION';

export interface BreakerTripEvent {
  type: BreakerTripType;
  message: string;
  timestamp: number;
  details?: Record<string, unknown>;
}

export interface JSONRPCRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: string;
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    [key: string]: unknown;
  };
}

export interface JSONRPCResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export type SupervisorAction =
  | 'HALT'
  | 'FREEZE_TOOL'
  | 'REDUCE_BUDGET'
  | 'SHORTEN_EXPIRY';

export interface SupervisorDecision {
  action: SupervisorAction;
  target_tool?: string;
  reduced_budget_cents?: number;
  reduced_ttl_seconds?: number;
  rationale: string;
  confidence: number;
}

export interface AuditLogEntry {
  sequence_id: number;
  timestamp: number;
  prev_entry_hash: string;
  event_type:
    | 'LEASE_GRANT'
    | 'TOOL_CALL'
    | 'BREAKER_TRIP'
    | 'STATE_TRANSITION'
    | 'SUPERVISOR_ACTION'
    | 'KILL_TRIGGERED'
    | 'OWNER_RESUME'
    | 'ROTATION_CHECKPOINT'
    | (string & {});
  lease_id: string;
  payload: {
    tool_name?: string;
    arguments_hash?: string;
    cost_cents?: number;
    state_from?: WardenState;
    state_to?: WardenState;
    decision?: 'ALLOWED' | 'BLOCKED' | 'HALTED';
    rationale?: string;
    breaker_type?: BreakerTripType;
    details?: Record<string, unknown>;
    [key: string]: unknown;
  };
  entry_hash: string;
}

export interface KillSwitchResult {
  status: 'TERMINATION_CONFIRMED' | 'TERMINATION_UNCONFIRMED' | 'KILLED';
  termination_confirmed?: boolean;
  latency_ms: number;
  terminated_pids: number[];
  timestamp: number;
}

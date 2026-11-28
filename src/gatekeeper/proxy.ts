import { EventEmitter } from 'node:events';
import { WardenStateMachine } from '../state/machine.js';
import { SpendBreaker } from '../breakers/spend.js';
import { RepetitionBreaker } from '../breakers/repetition.js';
import { ErrorBurstBreaker } from '../breakers/error_burst.js';
import { verifyLease, deserializeToken } from '../lease/token.js';
import { verifyToolSchemaIntegrity } from './schema_pin.js';
import { WARDEN_ERRORS, makeJsonRpcError, makeJsonRpcSuccess } from './errors.js';
import type {
  JSONRPCRequest,
  JSONRPCResponse,
  ToolCapability,
  LeaseToken,
  WardenState
} from '../types.js';

export interface ToolHandler {
  capability: ToolCapability;
  cost_cents?: number;
  estimate_cost?: (args: Record<string, unknown>) => number;
  handler: (args: Record<string, unknown>, signal?: AbortSignal) => Promise<unknown>;
}

export interface GatekeeperOptions {
  masterSecret: string;
  heartbeatTtlSeconds?: number;
  initialBudgetLimitCents?: number;
  repetitionThreshold?: number;
}

export interface InterceptResult {
  allowed: boolean;
  response: JSONRPCResponse;
  cost_cents: number;
  state_after: WardenState;
}

/**
 * Gatekeeper MCP Proxy
 * Deterministic, fail-closed policy enforcement proxy intercepting tool calls in plain code.
 */
export class GatekeeperProxy extends EventEmitter {
  public readonly stateMachine: WardenStateMachine;
  public readonly spendBreaker: SpendBreaker;
  public readonly repetitionBreaker: RepetitionBreaker;
  public readonly errorBreaker: ErrorBurstBreaker;

  private _masterSecret: string;
  private _tools: Map<string, ToolHandler> = new Map();
  private _activeAbortControllers: Map<string | number, AbortController> = new Map();

  public get masterSecret(): string {
    return this._masterSecret;
  }

  public get tools(): Map<string, ToolHandler> {
    return this._tools;
  }

  constructor(options: GatekeeperOptions) {
    super();
    this._masterSecret = options.masterSecret;
    this.stateMachine = new WardenStateMachine(options.heartbeatTtlSeconds ?? 300);
    this.spendBreaker = new SpendBreaker(options.initialBudgetLimitCents ?? 1000);
    this.repetitionBreaker = new RepetitionBreaker(options.repetitionThreshold ?? 3);
    this.errorBreaker = new ErrorBurstBreaker(5, 60000);

    // Forward state changes
    this.stateMachine.on('change', (evt) => this.emit('state_change', evt));
  }

  public registerTool(handler: ToolHandler): void {
    this._tools.set(handler.capability.name, handler);
  }

  public getRegisteredTools(): ToolCapability[] {
    return Array.from(this._tools.values()).map(t => t.capability);
  }

  /**
   * Main Interception Pipeline for MCP JSON-RPC calls
   */
  public async handleRequest(
    request: JSONRPCRequest,
    rawLeaseToken?: string
  ): Promise<InterceptResult> {
    const id = request.id;

    // 1. Handle tools/list (Read-only introspection)
    if (request.method === 'tools/list') {
      const toolList = this.getRegisteredTools().map(t => ({
        name: t.name,
        description: t.description,
        inputSchema: { type: 'object' }
      }));
      return {
        allowed: true,
        response: makeJsonRpcSuccess(id, { tools: toolList }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 2. We only intercept tools/call
    if (request.method !== 'tools/call') {
      return {
        allowed: false,
        response: makeJsonRpcError(id, { code: -32601, message: 'Method not found' }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    const toolName = request.params?.name;
    const toolArgs = request.params?.arguments || {};

    if (!toolName) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, { code: -32602, message: 'Missing tool name' }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    const toolHandler = this._tools.get(toolName);
    if (!toolHandler) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, { code: -32601, message: `Tool '${toolName}' not found` }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 3. State check: LOCKED or KILLED fail closed immediately
    if (this.stateMachine.state === 'LOCKED' || this.stateMachine.state === 'KILLED') {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_STATE_LOCKED, {
          state: this.stateMachine.state
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 4. Validate Lease Token
    if (!rawLeaseToken) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_LEASE_INVALID, {
          reason: 'No capability lease token provided'
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    let leaseToken: LeaseToken;
    try {
      leaseToken = deserializeToken(rawLeaseToken);
    } catch {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_LEASE_INVALID, {
          reason: 'Malformed capability lease wire format'
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    const verification = verifyLease(leaseToken, this._masterSecret);
    if (!verification.valid || !verification.effective) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_LEASE_INVALID, {
          reason: verification.reason
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    const effective = verification.effective;

    // 5. Tool Permission check against attenuated lease
    if (!effective.allowed_tools.has(toolName)) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_TOOL_NOT_ALLOWED, {
          tool: toolName,
          allowed_tools: Array.from(effective.allowed_tools)
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 6. STALE state check (mutations prohibited during stale heartbeat)
    if (this.stateMachine.state === 'STALE' && toolHandler.capability.mutates_state) {
      this.stateMachine.tripBreaker('HEARTBEAT_TIMEOUT', 'Mutation attempted during STALE heartbeat state');
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_MUTATION_IN_STALE_STATE),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // Read-only caveat check
    if (effective.is_read_only && toolHandler.capability.mutates_state) {
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_STATE_LOCKED, {
          reason: 'Lease is constrained to read-only'
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 7. Tool Definition Schema Drift Check
    const schemaCheck = verifyToolSchemaIntegrity(
      toolHandler.capability,
      leaseToken.payload.tool_schema_hashes
    );
    if (!schemaCheck.valid) {
      this.stateMachine.tripBreaker('SCHEMA_DRIFT', `Tool '${toolName}' description drifted from pinned grant hash`);
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_SCHEMA_DRIFT, {
          tool: toolName,
          current_hash: schemaCheck.currentHash,
          expected_hash: schemaCheck.expectedHash
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 8. Circuit Breaker: Repetition / Loop Detection
    const loopCheck = this.repetitionBreaker.recordCall(toolName, toolArgs);
    if (loopCheck.isLoop) {
      this.stateMachine.tripBreaker('LOOP', `Identical consecutive calls to '${toolName}' threshold exceeded (${loopCheck.consecutiveCount})`);
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_LOOP_DETECTED, {
          tool: toolName,
          consecutive_count: loopCheck.consecutiveCount
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 9. Circuit Breaker: Spend Budget Check (Atomic Pre-Commit Reservation)
    const cost = toolHandler.estimate_cost
      ? toolHandler.estimate_cost(toolArgs)
      : (toolHandler.cost_cents || 0);

    if (cost > effective.spend_limit_cents || !this.spendBreaker.reserve(cost)) {
      this.stateMachine.tripBreaker('SPEND', `Action cost (${cost}c) exceeds remaining spend limit (${this.spendBreaker.remainingBudgetCents}c)`);
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_BUDGET_EXCEEDED, {
          attempted_cost: cost,
          remaining_budget: this.spendBreaker.remainingBudgetCents
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // Refresh heartbeat upon authorized activity
    this.stateMachine.recordHeartbeat();

    // 10. Forward to Tool Execution with In-Flight AbortController
    const abortCtrl = new AbortController();
    this._activeAbortControllers.set(id, abortCtrl);

    try {
      const result = await toolHandler.handler(toolArgs, abortCtrl.signal);
      this._activeAbortControllers.delete(id);

      // Commit spend upon successful execution
      this.spendBreaker.commit(cost);

      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: cost,
        decision: 'ALLOWED',
        timestamp: Date.now()
      });

      return {
        allowed: true,
        response: makeJsonRpcSuccess(id, result),
        cost_cents: cost,
        state_after: this.stateMachine.state
      };
    } catch (err: unknown) {
      this._activeAbortControllers.delete(id);
      this.spendBreaker.release(cost); // Release reservation on failure
      const errMsg = err instanceof Error ? err.message : String(err);

      // Record error for error burst breaker
      const errCheck = this.errorBreaker.recordError();
      if (errCheck.tripped) {
        this.stateMachine.tripBreaker('ERROR_BURST', `Error burst threshold exceeded (${errCheck.errorCount} errors in window)`);
      }

      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: errMsg,
        timestamp: Date.now()
      });

      return {
        allowed: false,
        response: makeJsonRpcError(id, { code: -32000, message: `Tool execution failed: ${errMsg}` }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }
  }

  /**
   * Cancels in-flight tool calls immediately via AbortSignal
   */
  public abortInFlight(): number {
    let abortedCount = 0;
    for (const [id, ctrl] of this._activeAbortControllers.entries()) {
      ctrl.abort('Cancelled by Warden Gatekeeper abortInFlight');
      this._activeAbortControllers.delete(id);
      abortedCount++;
    }
    return abortedCount;
  }
}

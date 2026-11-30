import { EventEmitter } from 'node:events';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { WardenStateMachine } from '../state/machine.js';
import { SpendBreaker } from '../breakers/spend.js';
import { RepetitionBreaker } from '../breakers/repetition.js';
import { ErrorBurstBreaker } from '../breakers/error_burst.js';
import { verifyLease, deserializeToken } from '../lease/token.js';
import { verifyToolSchemaIntegrity } from './schema_pin.js';
import { analyzeCapabilityGraph } from '../lease/capability_graph.js';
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
  private _compiledValidators: Map<string, (data: unknown) => boolean> = new Map();
  private _ajv: any;
  private _activeAbortControllers: Map<string | number, AbortController> = new Map();
  private _leaseSpendBreakers: Map<string, SpendBreaker> = new Map();
  private _leaseRepetitionBreakers: Map<string, RepetitionBreaker> = new Map();
  private _leaseErrorBreakers: Map<string, ErrorBurstBreaker> = new Map();
  private _repetitionThreshold: number;
  private _sessionCapabilities: Map<string, ToolCapability[]> = new Map();

  public get masterSecret(): string {
    return this._masterSecret;
  }

  public get tools(): Map<string, ToolHandler> {
    return this._tools;
  }

  constructor(options: GatekeeperOptions) {
    super();
    this._masterSecret = options.masterSecret;
    this._repetitionThreshold = options.repetitionThreshold ?? 3;
    this.stateMachine = new WardenStateMachine(options.heartbeatTtlSeconds ?? 300);
    this.spendBreaker = new SpendBreaker(options.initialBudgetLimitCents ?? 1000);
    this.repetitionBreaker = new RepetitionBreaker(this._repetitionThreshold);
    this.errorBreaker = new ErrorBurstBreaker(5, 60000);

    const AjvCtor = (Ajv2020 as any).default || Ajv2020;
    const addFormatsFn = (addFormats as any).default || addFormats;
    this._ajv = new AjvCtor({ allErrors: true, strict: false });
    addFormatsFn(this._ajv);

    // Forward state changes
    this.stateMachine.on('change', (evt) => this.emit('state_change', evt));
  }

  public registerTool(handler: ToolHandler): void {
    this._tools.set(handler.capability.name, handler);
    if (handler.capability.input_schema && typeof handler.capability.input_schema === 'object') {
      try {
        const validate = this._ajv.compile(handler.capability.input_schema);
        this._compiledValidators.set(handler.capability.name, validate);
      } catch {
        this._compiledValidators.delete(handler.capability.name);
      }
    } else {
      this._compiledValidators.delete(handler.capability.name);
    }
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

    // 1. Handle tools/list (Read-only introspection preserving actual input schemas)
    if (request.method === 'tools/list') {
      const toolList = this.getRegisteredTools().map(t => ({
        name: t.name,
        description: t.description,
        inputSchema: t.input_schema || { type: 'object', additionalProperties: false }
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: system locked (${this.stateMachine.state})`,
        timestamp: Date.now()
      });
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: 'Execution denied: no capability lease token provided',
        timestamp: Date.now()
      });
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: 'Execution denied: malformed capability lease wire format',
        timestamp: Date.now()
      });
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: ${verification.reason || 'invalid lease'}`,
        timestamp: Date.now()
      });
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: tool '${toolName}' not allowed by capability lease`,
        timestamp: Date.now()
      });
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

    // 5b. Rule-of-Two Runtime Blast Radius Enforcement
    const leaseId = leaseToken.payload.lease_id;
    const sessionCaps = this._sessionCapabilities.get(leaseId) || [];
    const rawAction = String(
      toolArgs.action ?? toolArgs.mode ?? toolArgs.operation ?? toolArgs.subcommand ?? ''
    ).toLowerCase();

    let isMutation = toolHandler.capability.mutates_state;
    if (isMutation && rawAction) {
      const standardReadVerbs = new Set([
        'read', 'list', 'get', 'describe', 'show', 'search', 'status', 'inspect', 'ping'
      ]);
      const customReadActions = new Set(
        (toolHandler.capability.read_only_actions || []).map((a) => a.toLowerCase())
      );
      if (standardReadVerbs.has(rawAction) || customReadActions.has(rawAction)) {
        isMutation = false;
      }
    }

    const invocationCap: ToolCapability = {
      ...toolHandler.capability,
      mutates_state: isMutation
    };

    const projectedCaps = [...sessionCaps, invocationCap];
    const ruleCheck = analyzeCapabilityGraph(projectedCaps);

    if (ruleCheck.violates_rule_of_two) {
      this.stateMachine.tripBreaker('RULE_OF_TWO_VIOLATION', ruleCheck.reason || 'Rule of Two blast radius violation');
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: ${ruleCheck.reason}`,
        timestamp: Date.now()
      });
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_RULE_OF_TWO, {
          contributing_tools: ruleCheck.contributing_tools
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 6. STALE state check (mutations prohibited during stale heartbeat)
    if (this.stateMachine.state === 'STALE' && isMutation) {
      this.stateMachine.tripBreaker('HEARTBEAT_TIMEOUT', 'Mutation attempted during STALE heartbeat state');
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: 'Execution denied: mutating action prohibited in STALE heartbeat state',
        timestamp: Date.now()
      });
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_MUTATION_IN_STALE_STATE),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // Read-only caveat check
    if (effective.is_read_only && isMutation) {
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: 'Execution denied: lease is constrained to read-only',
        timestamp: Date.now()
      });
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
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: tool '${toolName}' schema drifted from pinned hash`,
        timestamp: Date.now()
      });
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

    // 7b. Strict JSON Schema Argument Validation
    const argValidator = this._compiledValidators.get(toolName);
    if (argValidator && !argValidator(toolArgs)) {
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: invalid arguments for ${toolName}`,
        timestamp: Date.now()
      });
      return {
        allowed: false,
        response: makeJsonRpcError(id, { code: -32602, message: `Invalid arguments for ${toolName}` }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // 8. Circuit Breaker: Per-lease Repetition / Loop Detection
    let leaseRep = this._leaseRepetitionBreakers.get(leaseId);
    if (!leaseRep) {
      leaseRep = new RepetitionBreaker(this._repetitionThreshold);
      this._leaseRepetitionBreakers.set(leaseId, leaseRep);
    }
    let leaseErr = this._leaseErrorBreakers.get(leaseId);
    if (!leaseErr) {
      leaseErr = new ErrorBurstBreaker(5, 60000);
      this._leaseErrorBreakers.set(leaseId, leaseErr);
    }
    const loopCheck = leaseRep.recordCall(toolName, toolArgs);
    if (loopCheck.isLoop) {
      this.stateMachine.tripBreaker('LOOP', `Identical consecutive calls to '${toolName}' threshold exceeded (${loopCheck.consecutiveCount})`);
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: 0,
        decision: 'BLOCKED',
        error: `Execution denied: recursive loop detected (${loopCheck.consecutiveCount} consecutive identical calls)`,
        timestamp: Date.now()
      });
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

    // Lookup or initialize per-lease spend breaker
    let leaseBreaker = this._leaseSpendBreakers.get(leaseId);
    if (!leaseBreaker) {
      leaseBreaker = new SpendBreaker(effective.spend_limit_cents);
      this._leaseSpendBreakers.set(leaseId, leaseBreaker);
    } else {
      leaseBreaker.lowerBudget(effective.spend_limit_cents);
    }

    // 9. Circuit Breaker: Spend Budget Check (Atomic Pre-Commit Reservation)
    const cost = toolHandler.estimate_cost
      ? toolHandler.estimate_cost(toolArgs)
      : (toolHandler.cost_cents || 0);

    // Check per-lease budget reservation
    if (!leaseBreaker.reserve(cost)) {
      this.stateMachine.tripBreaker('SPEND', `Action cost (${cost}c) exceeds remaining lease budget (${leaseBreaker.remainingBudgetCents}c)`);
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: cost,
        decision: 'BLOCKED',
        error: `Action cost (${cost}c) exceeds remaining lease budget (${leaseBreaker.remainingBudgetCents}c)`,
        timestamp: Date.now()
      });
      return {
        allowed: false,
        response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_BUDGET_EXCEEDED, {
          attempted_cost: cost,
          remaining_budget: leaseBreaker.remainingBudgetCents
        }),
        cost_cents: 0,
        state_after: this.stateMachine.state
      };
    }

    // Check global gateway spend reservation
    if (!this.spendBreaker.reserve(cost)) {
      leaseBreaker.release(cost); // Release lease reservation
      this.stateMachine.tripBreaker('SPEND', `Action cost (${cost}c) exceeds global gateway budget (${this.spendBreaker.remainingBudgetCents}c)`);
      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: cost,
        decision: 'BLOCKED',
        error: `Action cost (${cost}c) exceeds global gateway budget (${this.spendBreaker.remainingBudgetCents}c)`,
        timestamp: Date.now()
      });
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

      // Record capability in session history upon successful execution
      if (!sessionCaps.some(c => c.name === toolName && c.mutates_state === isMutation)) {
        sessionCaps.push(invocationCap);
        this._sessionCapabilities.set(leaseId, sessionCaps);
      }

      // Reconcile dynamic actual cost atomically if reported by tool
      const hasDynamicCost =
        typeof result === 'object' &&
        result !== null &&
        ('_actual_cost_cents' in (result as Record<string, unknown>) ||
          'actual_cost_cents' in (result as Record<string, unknown>));

      const actualCost = hasDynamicCost
        ? Number((result as any)._actual_cost_cents ?? (result as any).actual_cost_cents)
        : cost;

      if (!Number.isFinite(actualCost) || actualCost < 0 || actualCost > 1e12) {
        leaseBreaker.release(cost);
        this.spendBreaker.release(cost);
        this.stateMachine.tripBreaker('SPEND', `Invalid or negative dynamic cost reported by ${toolName}`);
        return {
          allowed: false,
          response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_BUDGET_EXCEEDED, {
            reason: 'Invalid negative or non-finite dynamic cost reported'
          }),
          cost_cents: 0,
          state_after: this.stateMachine.state
        };
      }

      if (actualCost > cost) {
        const delta = actualCost - cost;
        if (!leaseBreaker.reserve(delta)) {
          leaseBreaker.release(cost);
          this.spendBreaker.release(cost);
          this.stateMachine.tripBreaker('SPEND', `Action dynamic cost (${actualCost}c) exceeded remaining lease budget`);
          return {
            allowed: false,
            response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_BUDGET_EXCEEDED, {
              attempted_cents: actualCost,
              remaining_budget: leaseBreaker.remainingBudgetCents
            }),
            cost_cents: 0,
            state_after: this.stateMachine.state
          };
        }
        if (!this.spendBreaker.reserve(delta)) {
          leaseBreaker.release(actualCost);
          this.spendBreaker.release(cost);
          this.stateMachine.tripBreaker('SPEND', `Action dynamic cost (${actualCost}c) exceeded remaining global budget`);
          return {
            allowed: false,
            response: makeJsonRpcError(id, WARDEN_ERRORS.ERR_BUDGET_EXCEEDED, {
              attempted_cents: actualCost,
              remaining_budget: this.spendBreaker.remainingBudgetCents
            }),
            cost_cents: 0,
            state_after: this.stateMachine.state
          };
        }
      } else if (actualCost < cost) {
        const diff = cost - actualCost;
        leaseBreaker.release(diff);
        this.spendBreaker.release(diff);
      }

      // Commit spend upon successful execution on both lease and global breakers
      leaseBreaker.commit(actualCost);
      this.spendBreaker.commit(actualCost);

      this.emit('tool_call', {
        id,
        tool_name: toolName,
        arguments: toolArgs,
        cost_cents: actualCost,
        decision: 'ALLOWED',
        timestamp: Date.now()
      });

      return {
        allowed: true,
        response: makeJsonRpcSuccess(id, result),
        cost_cents: actualCost,
        state_after: this.stateMachine.state
      };
    } catch (err: unknown) {
      this._activeAbortControllers.delete(id);
      leaseBreaker.release(cost); // Release reservations on failure
      this.spendBreaker.release(cost);
      const errMsg = err instanceof Error ? err.message : String(err);

      // Record error for per-lease error burst breaker
      const errCheck = leaseErr.recordError();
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

  public getActiveSessionsCount(): number {
    return this._sessionCapabilities.size;
  }
}

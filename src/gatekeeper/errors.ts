import type { JSONRPCResponse } from '../types.js';

export const WARDEN_ERRORS = {
  ERR_STATE_LOCKED: {
    code: -32001,
    message: 'Execution denied: system locked by safety harness'
  },
  ERR_LEASE_INVALID: {
    code: -32002,
    message: 'Execution denied: capability lease signature invalid or tampered'
  },
  ERR_LEASE_EXPIRED: {
    code: -32003,
    message: 'Execution denied: capability lease expired (fail-closed)'
  },
  ERR_BUDGET_EXCEEDED: {
    code: -32004,
    message: 'Execution denied: monetary or token spend limit exhausted'
  },
  ERR_LOOP_DETECTED: {
    code: -32005,
    message: 'Execution denied: recursive execution loop detected'
  },
  ERR_SCHEMA_DRIFT: {
    code: -32006,
    message: 'Execution denied: security hash mismatch on tool definition (schema drift/poisoning detected)'
  },
  ERR_RULE_OF_TWO: {
    code: -32007,
    message: 'Execution denied: Rule-of-Two blast radius violation'
  },
  ERR_TOOL_NOT_ALLOWED: {
    code: -32008,
    message: 'Execution denied: tool not included in granted capability lease'
  },
  ERR_MUTATION_IN_STALE_STATE: {
    code: -32009,
    message: 'Execution denied: mutating action attempted in STALE state (heartbeat expired)'
  }
} as const;

export function makeJsonRpcError(
  id: string | number | null,
  errorDef: { code: number; message: string },
  data?: unknown
): JSONRPCResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code: errorDef.code,
      message: errorDef.message,
      data
    }
  };
}

export function makeJsonRpcSuccess(
  id: string | number,
  result: unknown
): JSONRPCResponse {
  return {
    jsonrpc: '2.0',
    id,
    result
  };
}

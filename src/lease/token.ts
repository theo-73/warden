import { randomUUID, timingSafeEqual } from 'node:crypto';
import { computeHmac, computeSha256, canonicalizeJson } from './crypto.js';
import type { Caveat, LeaseToken, LeaseTokenPayload } from '../types.js';

export interface EffectivePermissions {
  allowed_tools: Set<string>;
  spend_limit_cents: number;
  expiry_timestamp_ms: number;
  is_read_only: boolean;
  has_owner_override?: boolean;
}

/**
 * Signs and issues an initial root capability lease
 */
export function issueLease(
  masterSecret: string,
  params: {
    allowed_tools: string[];
    budget_cents: number;
    ttl_seconds: number;
    tool_schema_hashes?: Record<string, string>;
  }
): LeaseToken {
  const now = Date.now();
  const leaseId = randomUUID();
  const ownerHash = computeSha256(masterSecret);

  const payload: LeaseTokenPayload = {
    lease_id: leaseId,
    owner_pubkey_hash: ownerHash,
    created_at: now,
    ttl_seconds: params.ttl_seconds,
    spend_limit_cents: params.budget_cents,
    allowed_tools: [...params.allowed_tools].sort(),
    tool_schema_hashes: params.tool_schema_hashes || {},
    caveats: []
  };

  // Base HMAC chain starts with root payload using canonical JSON
  const rootPayloadString = canonicalizeJson({
    allowed_tools: payload.allowed_tools,
    created_at: payload.created_at,
    lease_id: payload.lease_id,
    owner_pubkey_hash: payload.owner_pubkey_hash,
    spend_limit_cents: payload.spend_limit_cents,
    tool_schema_hashes: payload.tool_schema_hashes,
    ttl_seconds: payload.ttl_seconds
  });

  const rootHmac = computeHmac(masterSecret, rootPayloadString);

  return {
    payload,
    hmac_chain: rootHmac,
    raw: serializeToken(payload, rootHmac)
  };
}

/**
 * Appends a restrictive caveat to an existing lease token.
 * ENFORCES THE TIGHTEN-ONLY RULE:
 * - Can only SUBSET allowed tools (never expand)
 * - Can only LOWER budget (never increase)
 * - Can only SHORTEN expiry TTL (never lengthen)
 * - Can only SET read-only (never revoke read-only)
 */
export function appendCaveat(
  existingToken: LeaseToken,
  caveat: Caveat
): LeaseToken {
  const current = getEffectivePermissions(existingToken);

  // Validate that caveat only tightens
  if (caveat.type === 'RESTRICT_TOOLS') {
    const requested = Array.isArray(caveat.value) ? caveat.value : [caveat.value as string];
    for (const tool of requested) {
      if (!current.allowed_tools.has(tool)) {
        throw new Error(
          `Tighten-only violation: cannot grant access to tool '${tool}' not present in parent lease.`
        );
      }
    }
  } else if (caveat.type === 'LOWER_BUDGET') {
    const newBudget = Number(caveat.value);
    if (newBudget > current.spend_limit_cents) {
      throw new Error(
        `Tighten-only violation: cannot raise budget from ${current.spend_limit_cents}c to ${newBudget}c.`
      );
    }
  } else if (caveat.type === 'SHORTEN_EXPIRY') {
    const newTtlSec = Number(caveat.value);
    const newExpiry = existingToken.payload.created_at + newTtlSec * 1000;
    if (newExpiry > current.expiry_timestamp_ms) {
      throw new Error(
        `Tighten-only violation: cannot extend lease expiry.`
      );
    }
  }

  // Cryptographic chaining: H_i = HMAC(H_{i-1}, caveat_payload)
  const caveatDigest = computeHmac(
    existingToken.hmac_chain,
    canonicalizeJson(caveat)
  );

  const updatedPayload: LeaseTokenPayload = {
    ...existingToken.payload,
    caveats: [...existingToken.payload.caveats, caveat]
  };

  return {
    payload: updatedPayload,
    hmac_chain: caveatDigest,
    raw: serializeToken(updatedPayload, caveatDigest)
  };
}

/**
 * Computes effective active permissions by resolving root lease + all chained caveats
 */
export function getEffectivePermissions(token: LeaseToken): EffectivePermissions {
  const p = token.payload;
  let allowedTools = new Set<string>(p.allowed_tools);
  let spendLimit = p.spend_limit_cents;
  let expiryMs = p.created_at + p.ttl_seconds * 1000;
  let isReadOnly = false;

  for (const c of p.caveats) {
    if (c.type === 'RESTRICT_TOOLS') {
      const allowedSubset = new Set<string>(Array.isArray(c.value) ? c.value : [c.value as string]);
      allowedTools = new Set([...allowedTools].filter(t => allowedSubset.has(t)));
    } else if (c.type === 'LOWER_BUDGET') {
      spendLimit = Math.min(spendLimit, Number(c.value));
    } else if (c.type === 'SHORTEN_EXPIRY') {
      const caveatExpiry = p.created_at + Number(c.value) * 1000;
      expiryMs = Math.min(expiryMs, caveatExpiry);
    } else if (c.type === 'SET_READ_ONLY') {
      isReadOnly = true;
    }
  }

  return {
    allowed_tools: allowedTools,
    spend_limit_cents: spendLimit,
    expiry_timestamp_ms: expiryMs,
    is_read_only: isReadOnly
  };
}

/**
 * Cryptographically verifies a lease token from the root secret down the caveat chain
 */
export function verifyLease(
  token: LeaseToken,
  masterSecret: string
): { valid: boolean; reason?: string; effective?: EffectivePermissions } {
  try {
    const p = token.payload;

    // Verify owner master hash
    const expectedOwnerHash = computeSha256(masterSecret);
    if (p.owner_pubkey_hash !== expectedOwnerHash) {
      return { valid: false, reason: 'Owner signature does not match master secret.' };
    }

    // Reconstruct root HMAC using canonical JSON
    const rootPayloadString = canonicalizeJson({
      allowed_tools: p.allowed_tools,
      created_at: p.created_at,
      lease_id: p.lease_id,
      owner_pubkey_hash: p.owner_pubkey_hash,
      spend_limit_cents: p.spend_limit_cents,
      tool_schema_hashes: p.tool_schema_hashes,
      ttl_seconds: p.ttl_seconds
    });

    let rollingHmac = computeHmac(masterSecret, rootPayloadString);

    // Verify each caveat in sequence
    for (const caveat of p.caveats) {
      rollingHmac = computeHmac(rollingHmac, canonicalizeJson(caveat));
    }

    // Compare with token HMAC chain using constant-time comparison
    const bufA = Buffer.from(rollingHmac, 'utf-8');
    const bufB = Buffer.from(token.hmac_chain, 'utf-8');
    if (bufA.length !== bufB.length || !timingSafeEqual(bufA, bufB)) {
      return { valid: false, reason: 'HMAC caveat chain verification failed (tampering detected).' };
    }

    const effective = getEffectivePermissions(token);

    // Verify expiration
    if (Date.now() > effective.expiry_timestamp_ms) {
      return { valid: false, reason: 'Lease token has expired.', effective };
    }

    return { valid: true, effective };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return { valid: false, reason: `Verification exception: ${message}` };
  }
}

/**
 * Serializes lease token to base64url wire format
 */
export function serializeToken(payload: LeaseTokenPayload, hmac_chain: string): string {
  const pB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const hB64 = Buffer.from(hmac_chain).toString('base64url');
  return `${pB64}.${hB64}`;
}

/**
 * Deserializes wire string into structured LeaseToken
 */
export function deserializeToken(raw: string): LeaseToken {
  const parts = raw.split('.');
  if (parts.length !== 2) {
    throw new Error('Invalid wire format for LeaseToken');
  }
  const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf-8')) as LeaseTokenPayload;
  if (!payload.lease_id || payload.ttl_seconds <= 0 || payload.spend_limit_cents < 0 || payload.created_at <= 0) {
    throw new Error('Invalid lease token: payload parameters out of bounds');
  }
  const hmac_chain = Buffer.from(parts[1], 'base64url').toString('utf-8');

  return {
    payload,
    hmac_chain,
    raw
  };
}

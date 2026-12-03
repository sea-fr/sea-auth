import { sha256Hex } from 'sea-auth';
import type { AuditChainVerificationResult, AuditLogEntry } from './types';

export const AUDIT_GENESIS_HASH = 'GENESIS';

const SENSITIVE_KEY_PATTERN =
  /(password|secret|token|apikey|api_key|keyhash|key_hash|privatekey|private_key|authorization|cookie|codeverifier|code_verifier|backupcode|backup_codes|hash)/i;

function sanitizeValue(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = sanitizeValue(val, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

/**
 * Recursively redacts sensitive credential fields before persisting or dispatching audit metadata.
 */
export function sanitizeAuditMetadata(
  metadata: Readonly<Record<string, unknown>> | undefined
): Readonly<Record<string, unknown>> {
  if (!metadata || typeof metadata !== 'object') {
    return Object.freeze({});
  }
  const clean = sanitizeValue(metadata, 0);
  if (!clean || typeof clean !== 'object' || Array.isArray(clean)) {
    return Object.freeze({});
  }
  return Object.freeze(clean as Record<string, unknown>);
}

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    if (record[key] !== undefined) {
      sorted[key] = canonicalize(record[key]);
    }
  }
  return sorted;
}

/**
 * Computes deterministic SHA-256 integrity hash over an audit record and its predecessor hash.
 */
export function computeAuditEntryHash(entry: Omit<AuditLogEntry, 'integrityHash'>): string {
  const payload = JSON.stringify(
    canonicalize({
      id: entry.id,
      sequence: entry.sequence,
      previousHash: entry.previousHash,
      event: entry.event,
      category: entry.category,
      severity: entry.severity,
      outcome: entry.outcome,
      timestamp: entry.timestamp,
      isoTimestamp: entry.isoTimestamp,
      actorId: entry.actorId ?? null,
      targetId: entry.targetId ?? null,
      organizationId: entry.organizationId ?? null,
      ipAddress: entry.ipAddress ?? null,
      metadata: entry.metadata,
    })
  );
  return sha256Hex(payload);
}

/**
 * Verifies sequence continuity, predecessor linkage, and SHA-256 integrity hashes
 * across ordered audit log entries to detect tampering or deletions.
 */
export function verifyAuditChain(
  entries: readonly AuditLogEntry[]
): AuditChainVerificationResult {
  if (entries.length === 0) {
    return { valid: true, checkedCount: 0 };
  }

  let expectedPrevHash = AUDIT_GENESIS_HASH;
  let expectedSequence = 1;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    if (entry.sequence !== expectedSequence) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Expected sequence ${expectedSequence}, found ${entry.sequence}.`,
      };
    }

    if (entry.previousHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Previous hash linkage mismatch at sequence ${entry.sequence}.`,
      };
    }

    const { integrityHash, ...withoutHash } = entry;
    const recomputed = computeAuditEntryHash(withoutHash);
    if (recomputed !== integrityHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Integrity digest mismatch at sequence ${entry.sequence}.`,
      };
    }

    expectedPrevHash = integrityHash;
    expectedSequence += 1;
  }

  return { valid: true, checkedCount: entries.length };
}

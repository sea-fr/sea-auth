import type { AuditChainVerificationResult, AuditLogEntry } from './types';
export declare const AUDIT_GENESIS_HASH = "GENESIS";
/**
 * Recursively redacts sensitive credential fields before persisting or dispatching audit metadata.
 */
export declare function sanitizeAuditMetadata(metadata: Readonly<Record<string, unknown>> | undefined): Readonly<Record<string, unknown>>;
/**
 * Computes deterministic SHA-256 integrity hash over an audit record and its predecessor hash.
 */
export declare function computeAuditEntryHash(entry: Omit<AuditLogEntry, 'integrityHash'>): string;
/**
 * Verifies sequence continuity, predecessor linkage, and SHA-256 integrity hashes
 * across ordered audit log entries to detect tampering or deletions.
 */
export declare function verifyAuditChain(entries: readonly AuditLogEntry[]): AuditChainVerificationResult;
//# sourceMappingURL=chain.d.ts.map
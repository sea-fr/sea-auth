import { type SeaAuthPlugin } from 'sea-auth';
import type { AuditExtension, AuditPluginOptions } from './types';
export { AUDIT_GENESIS_HASH, computeAuditEntryHash, sanitizeAuditMetadata, verifyAuditChain, } from './chain';
export { createMemoryAuditStore, createSqlAuditStore, generateAuditSqlDdl, type AuditSqlDialect, } from './store';
export { assertSafeWebhookUrl, createWebhookAuditSink, verifyAuditWebhookSignature, } from './webhook';
export type { AuditCategory, AuditChainVerificationResult, AuditExtension, AuditLogEntry, AuditOutcome, AuditPluginOptions, AuditQueryFilter, AuditSeverity, AuditSink, AuditSpanLike, AuditStore, AuditTracerLike, RecordAuditInput, SqlAuditExecutor, WebhookAuditSinkOptions, } from './types';
/**
 * Official Structured Security Audit Log & Observability plugin for Sea Auth.
 */
export declare function auditPlugin(options?: AuditPluginOptions): SeaAuthPlugin<'audit', AuditPluginOptions, AuditExtension>;
//# sourceMappingURL=index.d.ts.map
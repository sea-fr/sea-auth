import type { MaybePromise } from 'sea-auth';
export type AuditCategory = 'auth' | 'session' | 'security' | 'api_key' | 'jwt' | 'rbac' | 'saml' | 'scim' | 'admin' | 'custom';
export type AuditSeverity = 'info' | 'warn' | 'critical';
export type AuditOutcome = 'success' | 'failure' | 'blocked';
export interface AuditLogEntry {
    readonly id: string;
    readonly sequence: number;
    readonly previousHash: string;
    readonly integrityHash: string;
    readonly event: string;
    readonly category: AuditCategory;
    readonly severity: AuditSeverity;
    readonly outcome: AuditOutcome;
    readonly timestamp: number;
    readonly isoTimestamp: string;
    readonly actorId?: string;
    readonly targetId?: string;
    readonly organizationId?: string;
    readonly ipAddress?: string;
    readonly metadata: Readonly<Record<string, unknown>>;
}
export interface RecordAuditInput {
    readonly event: string;
    readonly category?: AuditCategory;
    readonly severity?: AuditSeverity;
    readonly outcome?: AuditOutcome;
    readonly timestamp?: number;
    readonly actorId?: string;
    readonly targetId?: string;
    readonly organizationId?: string;
    readonly ipAddress?: string;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
export interface AuditQueryFilter {
    readonly event?: string;
    readonly category?: AuditCategory;
    readonly severity?: AuditSeverity;
    readonly outcome?: AuditOutcome;
    readonly actorId?: string;
    readonly organizationId?: string;
    readonly fromTimestamp?: number;
    readonly toTimestamp?: number;
    readonly limit?: number;
    readonly offset?: number;
}
export interface AuditChainVerificationResult {
    readonly valid: boolean;
    readonly checkedCount: number;
    readonly brokenAtSequence?: number;
    readonly reason?: string;
}
export interface AuditStore {
    append(entry: AuditLogEntry): MaybePromise<void>;
    getLastEntry(): MaybePromise<AuditLogEntry | null>;
    query(filter?: AuditQueryFilter): MaybePromise<readonly AuditLogEntry[]>;
    count(filter?: AuditQueryFilter): MaybePromise<number>;
}
export interface AuditSink {
    readonly name: string;
    write(entry: AuditLogEntry): MaybePromise<void>;
}
export interface AuditSpanLike {
    setAttribute?(key: string, value: string | number | boolean): unknown;
    setAttributes?(attributes: Readonly<Record<string, string | number | boolean>>): unknown;
    setStatus?(status: {
        readonly code: number;
        readonly message?: string;
    }): unknown;
    recordException?(error: unknown): unknown;
    end(): void;
}
export interface AuditTracerLike {
    startSpan(name: string, options?: {
        readonly attributes?: Readonly<Record<string, string | number | boolean>>;
    }): AuditSpanLike;
}
export interface WebhookAuditSinkOptions {
    readonly url: string;
    readonly signingSecret: string;
    readonly events?: readonly string[];
    readonly minSeverity?: AuditSeverity;
    readonly timeoutMs?: number;
    readonly maxRetries?: number;
    readonly fetchImpl?: typeof fetch;
    readonly allowLocalhost?: boolean;
    readonly onDeliveryError?: (error: unknown, entry: AuditLogEntry) => void;
}
export interface SqlAuditExecutor {
    query<T = Record<string, unknown>>(sql: string, params?: readonly unknown[]): MaybePromise<readonly T[]>;
    execute(sql: string, params?: readonly unknown[]): MaybePromise<unknown>;
}
export interface AuditPluginOptions {
    /** Primary persistence store for hash-chained audit records. Defaults to in-memory store. */
    readonly store?: AuditStore;
    /** Additional non-blocking sinks (e.g. webhook dispatcher, stdout JSON sink). */
    readonly sinks?: readonly AuditSink[];
    /** Optional OpenTelemetry-compatible tracer (`startSpan`). */
    readonly tracer?: AuditTracerLike;
    /** Optional callback invoked when a security audit span completes. */
    readonly onSpan?: (event: AuditLogEntry) => MaybePromise<void>;
    /** Subscribe to extra custom `SeaAuthEventBus` event names. */
    readonly extraEvents?: readonly string[];
    /** Exclude specific noisy events (e.g. `session:refreshed`) from persistence. */
    readonly excludeEvents?: readonly string[];
    /** Optional callback invoked if any non-critical sink fails during delivery. */
    readonly onSinkError?: (sinkName: string, error: unknown, entry: AuditLogEntry) => void;
    /**
     * Optional authorization check for HTTP `GET /audit/logs`.
     * Defaults to checking `@sea-auth/rbac` `'audit:read'` or matching `actorId === user.id`.
     */
    readonly authorizeQuery?: (ctx: {
        readonly userId: string;
        readonly organizationId?: string;
        readonly requestedActorId?: string;
    }) => MaybePromise<boolean>;
    /** Whether to mount `GET /audit/logs`. Default: `true`. */
    readonly enableRoutes?: boolean;
}
export type AuditExtension = {
    record(input: RecordAuditInput): Promise<AuditLogEntry>;
    query(filter?: AuditQueryFilter): Promise<readonly AuditLogEntry[]>;
    count(filter?: AuditQueryFilter): Promise<number>;
    verifyIntegrity(): Promise<AuditChainVerificationResult>;
};
//# sourceMappingURL=types.d.ts.map
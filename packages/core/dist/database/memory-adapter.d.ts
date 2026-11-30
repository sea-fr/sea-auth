import type { CoreDatabaseAdapter } from './adapter';
/**
 * In-memory `CoreDatabaseAdapter` for local development, unit/security testing, and browser sandboxes.
 * Not intended for persistent multi-instance production deployments (use Phase 3 SQL/NoSQL/ORM adapters).
 */
export declare function createMemoryAdapter(): CoreDatabaseAdapter;
//# sourceMappingURL=memory-adapter.d.ts.map
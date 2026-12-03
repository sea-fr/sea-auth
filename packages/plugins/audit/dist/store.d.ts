import type { AuditStore, SqlAuditExecutor } from './types';
/**
 * Append-only in-memory audit log repository preserving insertion order and chain linkage.
 */
export declare function createMemoryAuditStore(): AuditStore;
export type AuditSqlDialect = 'postgres' | 'sqlite' | 'mysql';
/**
 * Generates SQL DDL for persisting tamper-evident hash-chained Sea Auth audit logs.
 */
export declare function generateAuditSqlDdl(dialect: AuditSqlDialect, tableName?: string): string;
/**
 * Parameterized SQL database sink implementing `AuditStore` for PostgreSQL, SQLite, D1, libSQL, or MySQL.
 */
export declare function createSqlAuditStore(executor: SqlAuditExecutor, dialect?: AuditSqlDialect, tableName?: string): AuditStore;
//# sourceMappingURL=store.d.ts.map
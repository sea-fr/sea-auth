import { SqlMigrationRunner, type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export interface SqliteRunResult {
    readonly changes: number | bigint;
}
export interface SqliteStatementLike {
    run(...params: unknown[]): SqliteRunResult;
    get(...params: unknown[]): Record<string, unknown> | undefined;
    all(...params: unknown[]): Record<string, unknown>[];
}
/**
 * Minimal synchronous SQLite driver interface satisfied natively by
 * Node.js `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`.
 */
export interface SqliteDatabaseLike {
    exec(sql: string): void;
    prepare(sql: string): SqliteStatementLike;
    close?(): void;
}
export interface SqliteAdapterOptions extends TableNameOptions {
    /** Automatically enable `PRAGMA foreign_keys = ON`. Default: true. */
    readonly enableForeignKeys?: boolean;
    /** Automatically run pending migrations during `connect()`. Default: false. */
    readonly autoMigrate?: boolean;
}
export interface SqliteDatabaseAdapter extends CoreDatabaseAdapter {
    readonly migrations: SqlMigrationRunner;
}
/**
 * Creates a production-grade SQLite `CoreDatabaseAdapter` with parameterized prepared statements,
 * cascading foreign keys, atomic token consumption, transactions, and built-in migrations.
 */
export declare function createSqliteAdapter(db: SqliteDatabaseLike, options?: SqliteAdapterOptions): SqliteDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map
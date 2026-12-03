import { SqlMigrationRunner, type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export type LibSqlTransactionMode = 'write' | 'read' | 'deferred';
export type LibSqlStatement = string | {
    readonly sql: string;
    readonly args?: readonly unknown[];
};
export interface LibSqlResultSet {
    readonly columns: readonly string[];
    readonly rows: readonly Readonly<Record<string, unknown>>[];
    readonly rowsAffected: number;
    readonly lastInsertRowid?: bigint | undefined;
}
export interface LibSqlExecutorLike {
    execute(stmt: LibSqlStatement): Promise<LibSqlResultSet>;
    batch?(stmts: readonly LibSqlStatement[], mode?: LibSqlTransactionMode): Promise<readonly LibSqlResultSet[]>;
}
export interface LibSqlTransactionLike extends LibSqlExecutorLike {
    commit(): Promise<void>;
    rollback(): Promise<void>;
    close(): void;
    readonly closed?: boolean;
}
/**
 * Minimal Turso / `@libsql/client` contract satisfied by HTTP, WebSocket,
 * local file, and embedded replica clients (`@libsql/client` and `@libsql/client/web`).
 */
export interface LibSqlClientLike extends LibSqlExecutorLike {
    transaction?(mode?: LibSqlTransactionMode): Promise<LibSqlTransactionLike>;
    executeMultiple?(sql: string): Promise<void>;
    sync?(): Promise<unknown>;
    close?(): void;
}
export interface LibSqlAdapterOptions extends TableNameOptions {
    /** Automatically enable `PRAGMA foreign_keys = ON`. Default: true. */
    readonly enableForeignKeys?: boolean;
    /** Automatically run pending migrations during `connect()`. Default: false. */
    readonly autoMigrate?: boolean;
}
export interface LibSqlDatabaseAdapter extends CoreDatabaseAdapter {
    readonly migrations: SqlMigrationRunner;
    /** Synchronizes an embedded Turso replica with the primary remote database if supported. */
    sync(): Promise<void>;
}
/**
 * Creates a Turso / libSQL `CoreDatabaseAdapter` supporting HTTP (`@libsql/client/web`),
 * WebSocket, local SQLite, interactive write transactions, and embedded replicas.
 */
export declare function createLibSqlAdapter(client: LibSqlClientLike, options?: LibSqlAdapterOptions): LibSqlDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map
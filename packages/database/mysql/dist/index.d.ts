import { SqlMigrationRunner, type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export interface MySqlResultSetHeader {
    readonly affectedRows: number;
}
/**
 * Minimal MySQL connection interface satisfied natively by `mysql2/promise` Connection & PoolConnection.
 */
export interface MySqlConnectionLike {
    execute<TResult = Record<string, unknown>[] | MySqlResultSetHeader>(sql: string, values?: readonly unknown[]): Promise<[TResult, unknown?]>;
    beginTransaction?(): Promise<void>;
    commit?(): Promise<void>;
    rollback?(): Promise<void>;
    release?(): void;
}
/**
 * Minimal MySQL pool interface satisfied natively by `mysql2/promise` Pool.
 */
export interface MySqlPoolLike extends MySqlConnectionLike {
    getConnection?(): Promise<MySqlConnectionLike>;
    end?(): Promise<void>;
}
export interface MySqlAdapterOptions extends TableNameOptions {
    readonly autoMigrate?: boolean;
}
export interface MySqlDatabaseAdapter extends CoreDatabaseAdapter {
    readonly migrations: SqlMigrationRunner;
}
/**
 * Creates a production-grade MySQL / MariaDB `CoreDatabaseAdapter` compatible with `mysql2/promise`.
 */
export declare function createMySqlAdapter(pool: MySqlPoolLike, options?: MySqlAdapterOptions): MySqlDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map
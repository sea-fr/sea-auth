import { SqlMigrationRunner, type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export interface D1Meta {
    readonly duration?: number;
    readonly changes?: number;
    readonly last_row_id?: number;
    readonly rows_read?: number;
    readonly rows_written?: number;
    readonly [key: string]: unknown;
}
export interface D1Result<TRow = Record<string, unknown>> {
    readonly results?: readonly TRow[];
    readonly success: boolean;
    readonly meta?: D1Meta;
    readonly error?: string;
}
export interface D1ExecResult {
    readonly count: number;
    readonly duration: number;
}
/**
 * Structural Cloudflare D1 `D1PreparedStatement` interface.
 * Matches `@cloudflare/workers-types` natively with zero ambient global dependency.
 */
export interface D1PreparedStatementLike {
    bind(...values: unknown[]): D1PreparedStatementLike;
    first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
    all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
    run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}
/**
 * Minimal Cloudflare D1 binding interface (`env.DB`).
 */
export interface D1DatabaseLike {
    prepare(query: string): D1PreparedStatementLike;
    batch<T = Record<string, unknown>>(statements: readonly D1PreparedStatementLike[]): Promise<readonly D1Result<T>[]>;
    exec?(query: string): Promise<D1ExecResult>;
}
export interface D1AdapterOptions extends TableNameOptions {
    /** Automatically run pending migrations during `connect()`. Default: false. */
    readonly autoMigrate?: boolean;
}
export interface D1DatabaseAdapter extends CoreDatabaseAdapter {
    readonly migrations: SqlMigrationRunner;
    /** Executes multiple prepared statements atomically via Cloudflare D1 `db.batch()`. */
    batch<T = Record<string, unknown>>(statements: readonly D1PreparedStatementLike[]): Promise<readonly D1Result<T>[]>;
}
/**
 * Creates a Cloudflare D1 `CoreDatabaseAdapter` using native Web Standard `D1Database`
 * prepared statements, parameterized `?` bindings, atomic token consumption, and versioned migrations.
 */
export declare function createD1Adapter(db: D1DatabaseLike, options?: D1AdapterOptions): D1DatabaseAdapter;
//# sourceMappingURL=index.d.ts.map
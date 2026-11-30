import { SqlMigrationRunner, type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export interface PgQueryResult<TRow = Record<string, unknown>> {
    readonly rows: readonly TRow[];
    readonly rowCount: number | null;
}
/**
 * Minimal PostgreSQL client contract satisfied natively by `pg` (`Client`, `PoolClient`),
 * `@neondatabase/serverless`, and PGlite.
 */
export interface PgClientLike {
    query<TRow = Record<string, unknown>>(text: string, values?: readonly unknown[]): Promise<PgQueryResult<TRow>>;
    release?(): void;
}
/**
 * Minimal PostgreSQL pool contract satisfied natively by `pg.Pool`.
 */
export interface PgPoolLike extends PgClientLike {
    connect?(): Promise<PgClientLike>;
    end?(): Promise<void>;
}
export interface PostgresAdapterOptions extends TableNameOptions {
    /** Automatically run pending migrations during `connect()`. Default: false. */
    readonly autoMigrate?: boolean;
}
export interface PostgresDatabaseAdapter extends CoreDatabaseAdapter {
    readonly migrations: SqlMigrationRunner;
}
/**
 * Creates a production-grade PostgreSQL `CoreDatabaseAdapter` with `$1..$N` parameterized queries,
 * atomic `RETURNING *` token consumption, connection-scoped transactions, and versioned migrations.
 */
export declare function createPostgresAdapter(pool: PgPoolLike, options?: PostgresAdapterOptions): PostgresDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map
import type { MaybePromise } from 'sea-auth';
import { type SqlDialect, type TableNameOptions } from './schema';
import { type MigrationDefinition } from './sql-generator';
export interface AppliedMigrationRecord {
    readonly version: string;
    readonly name: string;
    readonly appliedAt: Date;
}
export interface MigrationExecutor {
    readonly dialect: SqlDialect;
    execute(sql: string, params?: readonly unknown[]): MaybePromise<void>;
    query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]): MaybePromise<readonly TRow[]>;
}
export interface MigrationStatus {
    readonly applied: readonly AppliedMigrationRecord[];
    readonly pending: readonly MigrationDefinition[];
}
/**
 * Dialect-agnostic SQL migration runner supporting idempotent `up()`, rollback `down()`, and `status()`.
 */
export declare class SqlMigrationRunner {
    private readonly executor;
    private readonly migrationsTable;
    private readonly migrations;
    constructor(executor: MigrationExecutor, options?: TableNameOptions & {
        readonly migrations?: readonly MigrationDefinition[];
    });
    private quote;
    private placeholder;
    ensureMigrationsTable(): Promise<void>;
    getAppliedMigrations(): Promise<readonly AppliedMigrationRecord[]>;
    status(): Promise<MigrationStatus>;
    /**
     * Executes all pending migrations in ascending version order.
     * Returns the list of newly applied migration versions.
     */
    up(): Promise<readonly string[]>;
    /**
     * Rolls back the last `steps` applied migrations (default: 1).
     */
    down(steps?: number): Promise<readonly string[]>;
}
//# sourceMappingURL=migration-runner.d.ts.map
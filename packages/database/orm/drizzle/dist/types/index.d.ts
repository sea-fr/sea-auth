import type { OrmFieldMappingOptions } from '@sea-auth/adapters';
import type { AccountRepository, CoreDatabaseAdapter } from 'sea-auth';
export type DrizzleProvider = 'postgres' | 'mysql' | 'sqlite';
/**
 * Structural representation of any Drizzle table object (`pgTable`, `mysqlTable`, `sqliteTable`).
 */
export type DrizzleTableLike = object;
/**
 * Minimal Drizzle query-builder surface satisfied natively by Drizzle PostgreSQL,
 * MySQL, and SQLite database & transaction instances (`PgDatabase`, `MySqlDatabase`, `BaseSQLiteDatabase`).
 */
export interface DrizzleDbLike {
    select(...args: never[]): unknown;
    insert(...args: never[]): unknown;
    update(...args: never[]): unknown;
    delete(...args: never[]): unknown;
    transaction?: (...args: never[]) => unknown;
    execute?: (...args: never[]) => unknown;
    run?: (...args: never[]) => unknown;
    $client?: {
        end?: () => Promise<void> | void;
        close?: () => Promise<void> | void;
    };
}
export interface DrizzleTablesMapping<TUser extends DrizzleTableLike = DrizzleTableLike, TSession extends DrizzleTableLike = DrizzleTableLike, TAccount extends DrizzleTableLike = DrizzleTableLike, TVerification extends DrizzleTableLike = DrizzleTableLike> {
    readonly user?: TUser;
    readonly session?: TSession;
    readonly account?: TAccount;
    readonly verification?: TVerification;
    readonly [pluginModel: string]: DrizzleTableLike | undefined;
}
export interface DrizzleAdapterOptions<TSchema extends Record<string, unknown> = Record<string, unknown>, TUser extends DrizzleTableLike = DrizzleTableLike, TSession extends DrizzleTableLike = DrizzleTableLike, TAccount extends DrizzleTableLike = DrizzleTableLike, TVerification extends DrizzleTableLike = DrizzleTableLike> {
    readonly provider: DrizzleProvider;
    /** Optional Drizzle schema namespace for automatic table discovery (e.g. `import * as schema from './schema'`). */
    readonly schema?: TSchema;
    /** Explicit table mappings overriding auto-discovery. */
    readonly tables?: DrizzleTablesMapping<TUser, TSession, TAccount, TVerification>;
    /** Custom JS property/column name mappings per model. */
    readonly fields?: OrmFieldMappingOptions;
    /** Optional hook invoked during `adapter.disconnect()` if caller owns pool lifecycle separately. */
    readonly onDisconnect?: () => Promise<void> | void;
}
export interface DrizzleDatabaseAdapter extends CoreDatabaseAdapter {
    readonly provider: DrizzleProvider;
    readonly accounts?: AccountRepository;
    readonly tables: {
        readonly user: DrizzleTableLike;
        readonly session: DrizzleTableLike;
        readonly verification: DrizzleTableLike;
        readonly account?: DrizzleTableLike;
        readonly custom: Readonly<Record<string, DrizzleTableLike>>;
    };
}
//# sourceMappingURL=index.d.ts.map
import type { DrizzleAdapterOptions, DrizzleDatabaseAdapter, DrizzleDbLike, DrizzleTableLike } from './types/index';
/**
 * Creates a production-grade Drizzle ORM `CoreDatabaseAdapter` reusing the application's
 * existing Drizzle database instance across PostgreSQL, MySQL, and SQLite.
 */
export declare function drizzleAdapter<TDb extends DrizzleDbLike, TSchema extends Record<string, unknown> = Record<string, unknown>, TUser extends DrizzleTableLike = DrizzleTableLike, TSession extends DrizzleTableLike = DrizzleTableLike, TAccount extends DrizzleTableLike = DrizzleTableLike, TVerification extends DrizzleTableLike = DrizzleTableLike>(db: TDb, options: DrizzleAdapterOptions<TSchema, TUser, TSession, TAccount, TVerification>): DrizzleDatabaseAdapter;
//# sourceMappingURL=adapter.d.ts.map
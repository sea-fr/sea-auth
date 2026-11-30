import { type CoreDatabaseAdapter } from 'sea-auth';
import type { DrizzleDbLike, DrizzleProvider } from '../types/index';
/**
 * Executes a transactional callback using Drizzle's native `db.transaction()`.
 * Never silently falls back to non-transactional execution when atomic execution is requested.
 */
export declare function executeDrizzleTransaction<T>(db: DrizzleDbLike, provider: DrizzleProvider, createTxAdapter: (txDb: DrizzleDbLike) => CoreDatabaseAdapter, fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T>;
//# sourceMappingURL=index.d.ts.map
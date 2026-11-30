import { SeaAuthDatabaseError, SeaAuthError, type CoreDatabaseAdapter } from 'sea-auth';
import type { DrizzleDbLike, DrizzleProvider } from '../types/index';

/**
 * Executes a transactional callback using Drizzle's native `db.transaction()`.
 * Never silently falls back to non-transactional execution when atomic execution is requested.
 */
export async function executeDrizzleTransaction<T>(
  db: DrizzleDbLike,
  provider: DrizzleProvider,
  createTxAdapter: (txDb: DrizzleDbLike) => CoreDatabaseAdapter,
  fn: (tx: CoreDatabaseAdapter) => Promise<T>
): Promise<T> {
  if (typeof db.transaction !== 'function') {
    throw new SeaAuthDatabaseError(
      'DATABASE_TRANSACTION_FAILED',
      `Drizzle ${provider} instance does not expose a native transaction() method. Refusing non-transactional fallback.`
    );
  }

  const runTx = db.transaction as unknown as (
    callback: (tx: DrizzleDbLike) => Promise<T>
  ) => Promise<T>;

  try {
    return await runTx.call(db, async (txDb) => {
      const txAdapter = createTxAdapter(txDb);
      return await fn(txAdapter);
    });
  } catch (err) {
    if (err instanceof SeaAuthError) {
      throw err;
    }

    const msg = err instanceof Error ? err.message : String(err);
    if (provider === 'sqlite' && /cannot return a promise|async/i.test(msg)) {
      throw new SeaAuthDatabaseError(
        'DATABASE_TRANSACTION_FAILED',
        'Synchronous Drizzle SQLite drivers do not allow async callbacks inside db.transaction(). Use an async SQLite driver (sqlite-proxy / libsql) for async transactions.',
        { cause: err }
      );
    }

    throw err;
  }
}

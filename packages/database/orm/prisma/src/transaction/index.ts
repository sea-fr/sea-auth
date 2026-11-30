import { SeaAuthDatabaseError, SeaAuthError, type CoreDatabaseAdapter } from 'sea-auth';
import { wrapPrismaError } from '../errors/index';
import type { PrismaClientLike, PrismaProvider } from '../types/index';

/**
 * Executes an interactive Prisma transaction (`prisma.$transaction(async (tx) => ...)`).
 * Refuses silent non-transactional fallback when `$transaction` is unavailable.
 */
export async function executePrismaTransaction<T>(
  prisma: PrismaClientLike,
  provider: PrismaProvider,
  createTxAdapter: (txClient: PrismaClientLike) => CoreDatabaseAdapter,
  fn: (tx: CoreDatabaseAdapter) => Promise<T>,
  txOptions?: { readonly maxWait?: number; readonly timeout?: number }
): Promise<T> {
  if (typeof prisma.$transaction !== 'function') {
    throw new SeaAuthDatabaseError(
      'DATABASE_TRANSACTION_FAILED',
      `PrismaClient (${provider}) does not expose interactive $transaction(). Refusing non-transactional fallback.`
    );
  }

  let callbackError: unknown;
  let hasCallbackError = false;

  try {
    return await prisma.$transaction(
      async (txClient) => {
        const txAdapter = createTxAdapter(txClient);
        try {
          return await fn(txAdapter);
        } catch (err) {
          hasCallbackError = true;
          callbackError = err;
          throw err;
        }
      },
      txOptions
    );
  } catch (err) {
    if (hasCallbackError) {
      throw callbackError;
    }
    if (err instanceof SeaAuthError) {
      throw err;
    }
    wrapPrismaError(err, provider, 'transaction');
  }
}

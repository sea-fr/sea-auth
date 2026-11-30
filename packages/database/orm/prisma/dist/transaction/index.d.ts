import { type CoreDatabaseAdapter } from 'sea-auth';
import type { PrismaClientLike, PrismaProvider } from '../types/index';
/**
 * Executes an interactive Prisma transaction (`prisma.$transaction(async (tx) => ...)`).
 * Refuses silent non-transactional fallback when `$transaction` is unavailable.
 */
export declare function executePrismaTransaction<T>(prisma: PrismaClientLike, provider: PrismaProvider, createTxAdapter: (txClient: PrismaClientLike) => CoreDatabaseAdapter, fn: (tx: CoreDatabaseAdapter) => Promise<T>, txOptions?: {
    readonly maxWait?: number;
    readonly timeout?: number;
}): Promise<T>;
//# sourceMappingURL=index.d.ts.map
import type { PrismaProvider } from '../types/index';
export declare function isPrismaUniqueConstraintError(err: unknown): boolean;
/**
 * Prisma throws `P2025` when `update()` or `delete()` targets a non-existent record,
 * whereas Sea Auth DAL returns `null` / `false`.
 */
export declare function isPrismaNotFoundError(err: unknown): boolean;
export declare function isPrismaTransactionError(err: unknown): boolean;
export declare function wrapPrismaError(err: unknown, provider: PrismaProvider, context: string): never;
//# sourceMappingURL=index.d.ts.map
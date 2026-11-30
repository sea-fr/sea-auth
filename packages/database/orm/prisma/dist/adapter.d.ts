import type { PrismaAdapterOptions, PrismaClientLike, PrismaDatabaseAdapter } from './types/index';
/**
 * Creates a production-grade Prisma ORM `CoreDatabaseAdapter` reusing the application's
 * existing `PrismaClient` instance across PostgreSQL, MySQL, SQLite, and MongoDB.
 */
export declare function prismaAdapter(prisma: PrismaClientLike, options: PrismaAdapterOptions): PrismaDatabaseAdapter;
//# sourceMappingURL=adapter.d.ts.map
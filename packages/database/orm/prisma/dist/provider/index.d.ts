import type { PrismaProvider } from '../types/index';
export interface PrismaProviderCapabilities {
    readonly provider: PrismaProvider;
    /** SQLite in Prisma stores JSON fields as String; PG/MySQL/MongoDB support native Json objects. */
    readonly nativeJson: boolean;
    /** PostgreSQL, MySQL, and SQLite support Prisma Migrate; MongoDB uses `prisma db push`. */
    readonly supportsPrismaMigrate: boolean;
    /** MongoDB interactive transactions require a replica set. */
    readonly requiresReplicaSetForTransactions: boolean;
    encodeJson(value: unknown): unknown;
}
export declare function getPrismaProviderCapabilities(provider: PrismaProvider): PrismaProviderCapabilities;
//# sourceMappingURL=index.d.ts.map
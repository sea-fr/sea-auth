import type { OrmFieldMappingOptions } from '@sea-auth/adapters';
import type { AccountRepository, CoreDatabaseAdapter } from 'sea-auth';
export type PrismaProvider = 'postgres' | 'mysql' | 'sqlite' | 'mongodb';
export interface PrismaBatchPayload {
    readonly count: number;
}
/**
 * Minimal generated Prisma model delegate contract compatible with Prisma Client v5 & v6.
 */
export interface PrismaModelDelegateLike {
    create(args: {
        data: Record<string, unknown>;
    }): Promise<Record<string, unknown>>;
    findFirst(args: {
        where?: Record<string, unknown>;
        orderBy?: Record<string, 'asc' | 'desc'>;
    }): Promise<Record<string, unknown> | null>;
    findUnique?(args: {
        where: Record<string, unknown>;
    }): Promise<Record<string, unknown> | null>;
    findMany(args?: {
        where?: Record<string, unknown>;
        orderBy?: Record<string, 'asc' | 'desc'>;
        take?: number;
        skip?: number;
    }): Promise<Record<string, unknown>[]>;
    update(args: {
        where: Record<string, unknown>;
        data: Record<string, unknown>;
    }): Promise<Record<string, unknown>>;
    updateMany(args: {
        where?: Record<string, unknown>;
        data: Record<string, unknown>;
    }): Promise<PrismaBatchPayload>;
    delete(args: {
        where: Record<string, unknown>;
    }): Promise<Record<string, unknown>>;
    deleteMany(args?: {
        where?: Record<string, unknown>;
    }): Promise<PrismaBatchPayload>;
}
/**
 * Minimal PrismaClient structural contract satisfied natively by generated `@prisma/client` (v5 & v6)
 * without forcing PrismaClient runtime dependency into Sea Auth Core.
 */
export interface PrismaClientLike {
    $transaction?: <T>(fn: (tx: PrismaClientLike) => Promise<T>, options?: {
        maxWait?: number;
        timeout?: number;
    }) => Promise<T>;
    $connect?: () => Promise<void>;
    $disconnect?: () => Promise<void>;
    $queryRawUnsafe?: (query: string, ...values: unknown[]) => Promise<unknown>;
    $runCommandRaw?: (command: Record<string, unknown>) => Promise<unknown>;
    readonly [delegateName: string]: unknown;
}
export interface PrismaModelsMapping {
    readonly user?: string;
    readonly session?: string;
    readonly account?: string;
    readonly verification?: string;
    readonly [pluginModel: string]: string | undefined;
}
export interface PrismaAdapterOptions {
    readonly provider: PrismaProvider;
    /** Custom PrismaClient delegate names (camelCase). Defaults: user, session, account, verification. */
    readonly models?: PrismaModelsMapping;
    /** Custom Prisma model field names per model. */
    readonly fields?: OrmFieldMappingOptions;
    /** Interactive transaction timeout/maxWait options forwarded to `prisma.$transaction`. */
    readonly transactionOptions?: {
        readonly maxWait?: number;
        readonly timeout?: number;
    };
    /**
     * When true, `adapter.connect()` / `adapter.disconnect()` call `prisma.$connect()` / `$disconnect()`.
     * Default: false so shared application PrismaClient lifecycles remain owned by the host app.
     */
    readonly manageLifecycle?: boolean;
}
export interface PrismaDatabaseAdapter extends CoreDatabaseAdapter {
    readonly provider: PrismaProvider;
    readonly accounts?: AccountRepository;
    readonly models: {
        readonly user: string;
        readonly session: string;
        readonly verification: string;
        readonly account?: string;
        readonly custom: Readonly<Record<string, string>>;
    };
}
//# sourceMappingURL=index.d.ts.map
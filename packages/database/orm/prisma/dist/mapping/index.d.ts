import { type ResolvedOrmFieldMaps } from '@sea-auth/adapters';
import type { PrismaAdapterOptions, PrismaClientLike, PrismaModelDelegateLike } from '../types/index';
export interface ResolvedPrismaModels {
    readonly user: string;
    readonly session: string;
    readonly verification: string;
    readonly account?: string;
    readonly custom: Readonly<Record<string, string>>;
}
export interface ResolvedPrismaMapping {
    readonly models: ResolvedPrismaModels;
    readonly fields: ResolvedOrmFieldMaps;
}
export declare function isPrismaDelegate(value: unknown): value is PrismaModelDelegateLike;
export declare function getPrismaDelegate(client: PrismaClientLike, delegateName: string, modelRole: string): PrismaModelDelegateLike;
export declare function resolvePrismaMapping(client: PrismaClientLike, options: PrismaAdapterOptions): ResolvedPrismaMapping;
//# sourceMappingURL=index.d.ts.map
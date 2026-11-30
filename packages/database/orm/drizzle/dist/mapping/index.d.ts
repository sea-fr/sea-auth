import { type ResolvedOrmFieldMaps } from '@sea-auth/adapters';
import type { Column } from 'drizzle-orm';
import type { DrizzleAdapterOptions, DrizzleTableLike } from '../types/index';
export interface ResolvedDrizzleTables {
    readonly user: DrizzleTableLike;
    readonly session: DrizzleTableLike;
    readonly verification: DrizzleTableLike;
    readonly account?: DrizzleTableLike;
    readonly custom: Readonly<Record<string, DrizzleTableLike>>;
}
export interface ResolvedDrizzleMapping {
    readonly tables: ResolvedDrizzleTables;
    readonly fields: ResolvedOrmFieldMaps;
}
export declare function getDrizzleColumn(table: DrizzleTableLike, fieldName: string, modelName: string): Column;
export declare function resolveDrizzleMapping(options: DrizzleAdapterOptions): ResolvedDrizzleMapping;
//# sourceMappingURL=index.d.ts.map
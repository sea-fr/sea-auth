import type { DrizzleProvider } from '../types/index';
export interface DrizzleDialectCapabilities {
    readonly provider: DrizzleProvider;
    /** PostgreSQL and SQLite support native RETURNING clauses; MySQL does not. */
    readonly supportsReturning: boolean;
    /** Extracts affected row count from non-RETURNING update/delete results. */
    extractAffectedRows(result: unknown): number;
}
export declare function getDrizzleDialectCapabilities(provider: DrizzleProvider): DrizzleDialectCapabilities;
//# sourceMappingURL=index.d.ts.map
import { type OrmFieldMappingOptions } from '../field-mapping';
import { type SchemaTableDefinition, type SqlDialect } from '../schema';
export type DrizzleSchemaProvider = SqlDialect;
export interface DrizzleSchemaGeneratorOptions {
    readonly provider: DrizzleSchemaProvider;
    /** Optional SQL table prefix (default: "sea_auth_"). Pass "" for unprefixed tables. */
    readonly tablePrefix?: string;
    /** Custom TypeScript export names for generated Drizzle table constants. */
    readonly exportNames?: {
        readonly user?: string;
        readonly session?: string;
        readonly account?: string;
        readonly verification?: string;
    };
    /** Custom JS property/field mappings. */
    readonly fields?: OrmFieldMappingOptions;
    /** Optional additional plugin-defined tables to include deterministically. */
    readonly pluginTables?: readonly SchemaTableDefinition[];
}
export interface SchemaMergeOptions extends DrizzleSchemaGeneratorOptions {
    /** Merge behavior when target file already has tables. Default: "safe-append". */
    readonly mode?: 'safe-append' | 'strict' | 'overwrite';
    /** Must be explicitly true when mode === "overwrite". */
    readonly confirmOverwrite?: boolean;
}
export interface GeneratedSchemaResult {
    readonly orm: 'drizzle';
    readonly provider: DrizzleSchemaProvider;
    readonly code: string;
    readonly models: readonly string[];
    readonly warnings: readonly string[];
    readonly conflicts: readonly string[];
    readonly skippedModels: readonly string[];
}
/**
 * Generates a deterministic, valid Drizzle ORM TypeScript schema for PostgreSQL, MySQL, or SQLite.
 */
export declare function generateDrizzleSchema(options: DrizzleSchemaGeneratorOptions): GeneratedSchemaResult;
/**
 * Merge-safe Drizzle schema generator. Detects existing exports/tables, preserves user-defined fields,
 * reports conflicts, and refuses destructive overwrites unless `confirmOverwrite: true` is passed.
 */
export declare function mergeDrizzleSchema(existingSource: string, options: SchemaMergeOptions): GeneratedSchemaResult;
//# sourceMappingURL=drizzle-generator.d.ts.map
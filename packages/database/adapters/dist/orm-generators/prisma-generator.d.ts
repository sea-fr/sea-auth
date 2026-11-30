import { type OrmFieldMappingOptions } from '../field-mapping';
import { type SchemaTableDefinition } from '../schema';
export type PrismaSchemaProvider = 'postgres' | 'mysql' | 'sqlite' | 'mongodb';
export interface PrismaSchemaGeneratorOptions {
    readonly provider: PrismaSchemaProvider;
    /** Include datasource and generator client blocks. Default: false (models only for easy append). */
    readonly includeHeader?: boolean;
    /** Optional SQL table prefix used in `@@map(...)` directives. */
    readonly tablePrefix?: string;
    /** Custom PascalCase Prisma model names. */
    readonly modelNames?: {
        readonly user?: string;
        readonly session?: string;
        readonly account?: string;
        readonly verification?: string;
    };
    /** Custom Prisma model field names. */
    readonly fields?: OrmFieldMappingOptions;
    /** Optional plugin-defined tables to emit as Prisma models. */
    readonly pluginTables?: readonly SchemaTableDefinition[];
}
export interface PrismaSchemaMergeOptions extends PrismaSchemaGeneratorOptions {
    readonly mode?: 'safe-append' | 'strict' | 'overwrite';
    readonly confirmOverwrite?: boolean;
}
export interface GeneratedPrismaSchemaResult {
    readonly orm: 'prisma';
    readonly provider: PrismaSchemaProvider;
    readonly code: string;
    readonly models: readonly string[];
    readonly warnings: readonly string[];
    readonly conflicts: readonly string[];
    readonly skippedModels: readonly string[];
}
/**
 * Performs structural validation on generated Prisma schema output (balanced braces & key invariants).
 */
export declare function validatePrismaSchemaSyntax(schema: string): {
    readonly valid: boolean;
    readonly errors: readonly string[];
};
/**
 * Generates deterministic Prisma schema models for PostgreSQL, MySQL, SQLite, or MongoDB.
 */
export declare function generatePrismaSchema(options: PrismaSchemaGeneratorOptions): GeneratedPrismaSchemaResult;
/**
 * Merge-safe Prisma schema generator. Parses existing `model <Name> { ... }` blocks,
 * detects conflicts, preserves user-defined models & custom fields, and refuses overwrites
 * unless `confirmOverwrite: true` is explicitly passed.
 */
export declare function mergePrismaSchema(existingSource: string, options: PrismaSchemaMergeOptions): GeneratedPrismaSchemaResult;
//# sourceMappingURL=prisma-generator.d.ts.map
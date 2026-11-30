import { type ResolvedTableNames, type SchemaTableDefinition, type SqlDialect, type TableNameOptions } from './schema';
export interface MigrationDefinition {
    readonly version: string;
    readonly name: string;
    readonly up: readonly string[];
    readonly down: readonly string[];
}
/**
 * Generates CREATE TABLE + CREATE INDEX statements for a single table definition.
 */
export declare function generateCreateTableSql(dialect: SqlDialect, table: SchemaTableDefinition, tables: ResolvedTableNames): readonly string[];
/**
 * Generates the SQL statement to initialize the `schema_migrations` tracking table.
 */
export declare function generateMigrationsTableSql(dialect: SqlDialect, tables: ResolvedTableNames): string;
/**
 * Generates ordered, versioned core SQL migrations for PostgreSQL, SQLite, or MySQL.
 */
export declare function generateCoreSqlMigrations(dialect: SqlDialect, options?: TableNameOptions, extraTables?: readonly SchemaTableDefinition[]): readonly MigrationDefinition[];
//# sourceMappingURL=sql-generator.d.ts.map
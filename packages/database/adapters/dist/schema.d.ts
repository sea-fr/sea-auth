export type SqlDialect = 'postgres' | 'sqlite' | 'mysql';
export type SchemaColumnType = 'id' | 'string' | 'text' | 'boolean' | 'timestamp' | 'json' | 'integer';
export interface SchemaColumnDefinition {
    readonly name: string;
    readonly type: SchemaColumnType;
    readonly primaryKey?: boolean;
    readonly nullable?: boolean;
    readonly unique?: boolean;
    readonly defaultValue?: string | number | boolean;
    readonly references?: {
        readonly table: 'users' | 'sessions';
        readonly column: string;
        readonly onDelete?: 'CASCADE' | 'SET NULL' | 'RESTRICT';
    };
}
export interface SchemaIndexDefinition {
    readonly name: string;
    readonly columns: readonly string[];
    readonly unique?: boolean;
}
export interface SchemaTableDefinition {
    readonly key: 'users' | 'sessions' | 'verificationTokens' | 'migrations' | string;
    readonly defaultName: string;
    readonly columns: readonly SchemaColumnDefinition[];
    readonly indexes?: readonly SchemaIndexDefinition[];
}
export interface TableNameOptions {
    /** Optional prefix prepended to every Sea Auth table (e.g., "sa_"). Must match /^[a-z_][a-z0-9_]*$/. */
    readonly tablePrefix?: string;
    readonly tableNames?: {
        readonly users?: string;
        readonly sessions?: string;
        readonly verificationTokens?: string;
        readonly migrations?: string;
    };
}
export interface ResolvedTableNames {
    readonly users: string;
    readonly sessions: string;
    readonly verificationTokens: string;
    readonly migrations: string;
}
/**
 * Strictly validates SQL table/prefix identifiers to prevent identifier-based SQL injection.
 */
export declare function assertSafeSqlIdentifier(value: string, label: string): string;
/**
 * Resolves and validates canonical SQL/NoSQL collection & table names.
 */
export declare function resolveTableNames(options?: TableNameOptions): ResolvedTableNames;
/**
 * Canonical Sea Auth Core schema definition (version 001).
 * Plugins in Phase 5+ can append additional `SchemaTableDefinition` records cleanly.
 */
export declare const CORE_TABLES: readonly SchemaTableDefinition[];
//# sourceMappingURL=schema.d.ts.map
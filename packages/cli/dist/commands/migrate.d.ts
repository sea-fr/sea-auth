import { type SqlDialect } from '@sea-auth/adapters';
export type MigrateAction = 'plan' | 'sql' | 'up' | 'down' | 'status';
export interface MigrateCommandOptions {
    readonly dialect: SqlDialect;
    readonly action?: MigrateAction;
    readonly tablePrefix?: string;
    readonly out?: string;
    readonly sqlitePath?: string;
    readonly force?: boolean;
    readonly cwd?: string;
}
export interface MigrateCommandResult {
    readonly dialect: SqlDialect;
    readonly action: MigrateAction;
    readonly migrations: readonly string[];
    readonly applied: readonly string[];
    readonly pending: readonly string[];
    readonly reverted: string | null;
    readonly sql: string;
    readonly outputPath: string | null;
    readonly wroteFile: boolean;
}
export declare function parseMigrateArgs(argv: readonly string[]): MigrateCommandOptions;
/**
 * Generates deterministic SQL migrations or executes SQLite migrations via `SqlMigrationRunner`.
 */
export declare function runMigrateCommand(options: MigrateCommandOptions): Promise<MigrateCommandResult>;
//# sourceMappingURL=migrate.d.ts.map
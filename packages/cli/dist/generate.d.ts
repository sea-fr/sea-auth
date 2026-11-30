import { type PrismaSchemaProvider } from '@sea-auth/adapters';
export type CliOrmTarget = 'drizzle' | 'prisma';
export type CliMergeMode = 'safe-append' | 'strict' | 'overwrite';
export interface GenerateCommandOptions {
    readonly orm: CliOrmTarget;
    readonly provider: PrismaSchemaProvider;
    readonly out?: string;
    readonly tablePrefix?: string;
    readonly mode?: CliMergeMode;
    readonly force?: boolean;
    readonly includeHeader?: boolean;
    readonly cwd?: string;
}
export interface GenerateCommandResult {
    readonly orm: CliOrmTarget;
    readonly provider: PrismaSchemaProvider;
    readonly code: string;
    readonly outputPath: string | null;
    readonly wroteFile: boolean;
    readonly mergedExisting: boolean;
    readonly models: readonly string[];
    readonly warnings: readonly string[];
    readonly conflicts: readonly string[];
    readonly skippedModels: readonly string[];
}
export declare function formatCliHelp(): string;
/**
 * Parses CLI argv tokens (after `sea-auth` or `sea-auth generate`) into typed generate options.
 */
export declare function parseGenerateArgs(argv: readonly string[]): GenerateCommandOptions;
/**
 * Executes merge-safe ORM schema generation for Drizzle or Prisma.
 * Never overwrites an existing file unless `mode: 'overwrite'` AND `force: true` are passed.
 */
export declare function runGenerateCommand(options: GenerateCommandOptions): Promise<GenerateCommandResult>;
//# sourceMappingURL=generate.d.ts.map
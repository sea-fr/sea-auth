export type InitFramework = 'seakit' | 'express' | 'hono' | 'fastify' | 'elysia' | 'nextjs' | 'nuxt' | 'sveltekit' | 'standalone';
export type InitDatabase = 'sqlite' | 'postgres' | 'mysql' | 'mongodb' | 'drizzle' | 'prisma';
export type InitPluginName = 'oauth' | 'magic-link' | 'otp' | 'two-factor' | 'passkey' | 'rbac';
export interface InitCommandOptions {
    readonly framework?: InitFramework;
    readonly database?: InitDatabase;
    readonly plugins?: readonly InitPluginName[];
    readonly out?: string;
    readonly clientOut?: string;
    readonly includeClient?: boolean;
    readonly force?: boolean;
    readonly cwd?: string;
}
export interface InitCommandResult {
    readonly framework: InitFramework;
    readonly database: InitDatabase;
    readonly plugins: readonly InitPluginName[];
    readonly createdFiles: readonly string[];
    readonly updatedFiles: readonly string[];
    readonly skippedFiles: readonly string[];
    readonly nextSteps: readonly string[];
}
export declare function parseInitArgs(argv: readonly string[]): InitCommandOptions;
/**
 * Scaffolds a clean, secret-safe Sea Auth configuration, optional client SDK setup, and `.env.example` placeholders.
 */
export declare function runInitCommand(options?: InitCommandOptions): Promise<InitCommandResult>;
//# sourceMappingURL=init.d.ts.map
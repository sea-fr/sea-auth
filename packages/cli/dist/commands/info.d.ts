export interface InfoCommandOptions {
    readonly cwd?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly json?: boolean;
}
export interface InfoReport {
    readonly seaAuthCoreVersion: string;
    readonly cliVersion: string;
    readonly runtime: {
        readonly node: string;
        readonly platform: string;
        readonly arch: string;
    };
    readonly installedPackages: Readonly<Record<string, string>>;
    readonly detectedFrameworks: readonly string[];
    readonly detectedDatabases: readonly string[];
    readonly detectedFiles: readonly string[];
    readonly redactedEnvironment: Readonly<Record<string, string>>;
}
export declare function parseInfoArgs(argv: readonly string[]): InfoCommandOptions;
/**
 * Inspects the local project and environment, returning a strictly redacted summary.
 */
export declare function runInfoCommand(options?: InfoCommandOptions): Promise<InfoReport>;
export declare function formatInfoReport(report: InfoReport): string;
//# sourceMappingURL=info.d.ts.map
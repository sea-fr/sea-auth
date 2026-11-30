export interface CliIo {
    readonly stdout: (chunk: string) => void;
    readonly stderr: (chunk: string) => void;
    readonly cwd?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
}
export interface CliRunResult {
    readonly exitCode: number;
}
/**
 * Executes the Sea Auth CLI programmatically (`init | generate | migrate | doctor | info`).
 */
export declare function runCli(argv: readonly string[], io?: CliIo): Promise<CliRunResult>;
//# sourceMappingURL=runner.d.ts.map
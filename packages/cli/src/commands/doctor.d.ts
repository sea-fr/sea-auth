export type DoctorCheckStatus = 'pass' | 'warn' | 'fail';
export interface DoctorCheck {
    readonly id: string;
    readonly category: 'runtime' | 'packages' | 'security' | 'database' | 'config';
    readonly status: DoctorCheckStatus;
    readonly title: string;
    readonly message: string;
    readonly remediation?: string;
}
export interface DoctorCommandOptions {
    readonly cwd?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly json?: boolean;
}
export interface DoctorReport {
    readonly ok: boolean;
    readonly passed: number;
    readonly warnings: number;
    readonly failures: number;
    readonly checks: readonly DoctorCheck[];
}
export declare function parseDoctorArgs(argv: readonly string[]): DoctorCommandOptions;
/**
 * Runs security, runtime, and configuration diagnostics with strict secret redaction.
 * Raw secret values are NEVER echoed in check messages or reports.
 */
export declare function runDoctorCommand(options?: DoctorCommandOptions): Promise<DoctorReport>;
export declare function formatDoctorReport(report: DoctorReport): string;
//# sourceMappingURL=doctor.d.ts.map
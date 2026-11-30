import { SEA_AUTH_VERSION } from 'sea-auth';
import { formatDoctorReport, parseDoctorArgs, runDoctorCommand } from './commands/doctor';
import { formatInfoReport, parseInfoArgs, runInfoCommand } from './commands/info';
import { parseInitArgs, runInitCommand } from './commands/init';
import { parseMigrateArgs, runMigrateCommand } from './commands/migrate';
import { formatCliHelp, parseGenerateArgs, runGenerateCommand } from './generate';
const DEFAULT_IO = {
    stdout: (chunk) => {
        process.stdout.write(chunk);
    },
    stderr: (chunk) => {
        process.stderr.write(chunk);
    },
};
/**
 * Executes the Sea Auth CLI programmatically (`init | generate | migrate | doctor | info`).
 */
export async function runCli(argv, io = DEFAULT_IO) {
    const command = argv[0];
    if (!command || command === '--help' || command === '-h' || command === 'help') {
        io.stdout(`${formatCliHelp()}\n`);
        return { exitCode: 0 };
    }
    if (command === '--version' || command === '-v' || command === 'version') {
        io.stdout(`sea-auth v${SEA_AUTH_VERSION}\n`);
        return { exitCode: 0 };
    }
    if (argv.includes('--help') || argv.includes('-h')) {
        io.stdout(`${formatCliHelp()}\n`);
        return { exitCode: 0 };
    }
    try {
        switch (command) {
            case 'init': {
                const parsed = parseInitArgs(argv);
                const result = await runInitCommand({
                    ...parsed,
                    ...(io.cwd !== undefined ? { cwd: io.cwd } : {}),
                });
                io.stdout(`[sea-auth] Initialized Sea Auth (${result.framework} · ${result.database})\n`);
                if (result.createdFiles.length > 0) {
                    io.stdout(`[sea-auth] Created: ${result.createdFiles.join(', ')}\n`);
                }
                if (result.updatedFiles.length > 0) {
                    io.stdout(`[sea-auth] Updated: ${result.updatedFiles.join(', ')}\n`);
                }
                if (result.skippedFiles.length > 0) {
                    io.stdout(`[sea-auth] Skipped existing: ${result.skippedFiles.join(', ')}\n`);
                }
                for (const step of result.nextSteps) {
                    io.stdout(`  -> ${step}\n`);
                }
                return { exitCode: 0 };
            }
            case 'generate': {
                const parsed = parseGenerateArgs(argv);
                const result = await runGenerateCommand({
                    ...parsed,
                    ...(io.cwd !== undefined ? { cwd: io.cwd } : {}),
                });
                if (!result.wroteFile) {
                    io.stdout(result.code);
                    return { exitCode: 0 };
                }
                const action = result.mergedExisting ? 'Merged' : 'Generated';
                io.stdout(`[sea-auth] ${action} ${result.orm} (${result.provider}) schema at ${result.outputPath}\n`);
                if (result.models.length > 0) {
                    io.stdout(`[sea-auth] Models emitted: ${result.models.join(', ')}\n`);
                }
                if (result.skippedModels.length > 0) {
                    io.stdout(`[sea-auth] Preserved existing models (skipped): ${result.skippedModels.join(', ')}\n`);
                }
                for (const warning of result.warnings) {
                    io.stderr(`[sea-auth] Warning: ${warning}\n`);
                }
                return { exitCode: 0 };
            }
            case 'migrate': {
                const parsed = parseMigrateArgs(argv);
                const result = await runMigrateCommand({
                    ...parsed,
                    ...(io.cwd !== undefined ? { cwd: io.cwd } : {}),
                });
                if (result.action === 'sql' && !result.wroteFile) {
                    io.stdout(result.sql);
                    return { exitCode: 0 };
                }
                io.stdout(`[sea-auth] Migrate (${result.dialect} · action=${result.action}): ${result.migrations.length} migration(s) defined\n`);
                if (result.applied.length > 0) {
                    io.stdout(`[sea-auth] Applied: ${result.applied.join(', ')}\n`);
                }
                if (result.pending.length > 0) {
                    io.stdout(`[sea-auth] Pending: ${result.pending.join(', ')}\n`);
                }
                if (result.reverted) {
                    io.stdout(`[sea-auth] Reverted: ${result.reverted}\n`);
                }
                if (result.wroteFile && result.outputPath) {
                    io.stdout(`[sea-auth] Wrote SQL migration bundle to ${result.outputPath}\n`);
                }
                return { exitCode: 0 };
            }
            case 'doctor': {
                const parsed = parseDoctorArgs(argv);
                const report = await runDoctorCommand({
                    ...parsed,
                    ...(io.cwd !== undefined ? { cwd: io.cwd } : {}),
                    ...(io.env !== undefined ? { env: io.env } : {}),
                });
                io.stdout(parsed.json ? `${JSON.stringify(report, null, 2)}\n` : `${formatDoctorReport(report)}\n`);
                return { exitCode: report.ok ? 0 : 1 };
            }
            case 'info': {
                const parsed = parseInfoArgs(argv);
                const report = await runInfoCommand({
                    ...parsed,
                    ...(io.cwd !== undefined ? { cwd: io.cwd } : {}),
                    ...(io.env !== undefined ? { env: io.env } : {}),
                });
                io.stdout(parsed.json ? `${JSON.stringify(report, null, 2)}\n` : `${formatInfoReport(report)}\n`);
                return { exitCode: 0 };
            }
            default: {
                io.stderr(`Unknown command "${command}".\n\n${formatCliHelp()}\n`);
                return { exitCode: 1 };
            }
        }
    }
    catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        io.stderr(`[sea-auth] Error: ${message}\n`);
        return { exitCode: 1 };
    }
}
//# sourceMappingURL=runner.js.map
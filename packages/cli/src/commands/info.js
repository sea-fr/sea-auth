import fs from 'node:fs/promises';
import path from 'node:path';
import { SEA_AUTH_VERSION, SeaAuthConfigError } from 'sea-auth';
import { parseEnvFile, redactEnvSummary } from '../redaction';
export function parseInfoArgs(argv) {
    const args = argv[0] === 'info' ? argv.slice(1) : [...argv];
    let json = false;
    for (const token of args) {
        if (token === '--json') {
            json = true;
        }
        else {
            throw new SeaAuthConfigError('CONFIG_INVALID', `Unknown info argument: "${token}".`);
        }
    }
    return { json };
}
async function readTextIfExists(filePath) {
    try {
        return await fs.readFile(filePath, 'utf8');
    }
    catch {
        return null;
    }
}
/**
 * Inspects the local project and environment, returning a strictly redacted summary.
 */
export async function runInfoCommand(options = {}) {
    const cwd = path.resolve(options.cwd ?? process.cwd());
    const installedPackages = {};
    const detectedFrameworks = [];
    const detectedDatabases = [];
    const pkgRaw = await readTextIfExists(path.join(cwd, 'package.json'));
    if (pkgRaw !== null) {
        try {
            const pkg = JSON.parse(pkgRaw);
            const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
            for (const [name, version] of Object.entries(allDeps).sort(([a], [b]) => a.localeCompare(b))) {
                if (name === 'sea-auth' || name.startsWith('@sea-auth/')) {
                    installedPackages[name] = version;
                }
            }
            const frameworkChecks = [
                ['@sea/kit', 'Seakit'],
                ['@sea-auth/seakit', 'Seakit'],
                ['express', 'Express'],
                ['hono', 'Hono'],
                ['fastify', 'Fastify'],
                ['elysia', 'Elysia'],
                ['next', 'Next.js'],
                ['nuxt', 'Nuxt'],
                ['@sveltejs/kit', 'SvelteKit'],
            ];
            for (const [dep, label] of frameworkChecks) {
                if (allDeps[dep] && !detectedFrameworks.includes(label)) {
                    detectedFrameworks.push(label);
                }
            }
            const dbChecks = [
                ['drizzle-orm', 'Drizzle ORM'],
                ['@prisma/client', 'Prisma ORM'],
                ['pg', 'PostgreSQL'],
                ['mysql2', 'MySQL'],
                ['mongodb', 'MongoDB'],
                ['better-sqlite3', 'SQLite'],
                ['ioredis', 'Redis'],
                ['@sea-auth/sqlite', 'SQLite'],
                ['@sea-auth/postgres', 'PostgreSQL'],
                ['@sea-auth/mysql', 'MySQL'],
                ['@sea-auth/mongodb', 'MongoDB'],
                ['@sea-auth/redis', 'Redis'],
            ];
            for (const [dep, label] of dbChecks) {
                if (allDeps[dep] && !detectedDatabases.includes(label)) {
                    detectedDatabases.push(label);
                }
            }
        }
        catch {
            // Ignore malformed package.json in info output; `doctor` reports it explicitly.
        }
    }
    const candidateFiles = [
        'src/auth.ts',
        'src/auth-client.ts',
        'src/lib/auth.ts',
        'prisma/schema.prisma',
        'src/db/auth-schema.ts',
        '.env.example',
    ];
    const detectedFiles = [];
    for (const rel of candidateFiles) {
        if ((await readTextIfExists(path.join(cwd, rel))) !== null) {
            detectedFiles.push(rel);
        }
    }
    const mergedEnv = {};
    const dotEnv = await readTextIfExists(path.join(cwd, '.env'));
    if (dotEnv !== null) {
        Object.assign(mergedEnv, parseEnvFile(dotEnv));
    }
    const runtimeEnv = options.env ?? process.env;
    for (const [k, v] of Object.entries(runtimeEnv)) {
        if (v !== undefined) {
            mergedEnv[k] = v;
        }
    }
    const redactedEnvironment = redactEnvSummary(mergedEnv);
    return {
        seaAuthCoreVersion: SEA_AUTH_VERSION,
        cliVersion: '0.1.0',
        runtime: {
            node: process.versions.node,
            platform: process.platform,
            arch: process.arch,
        },
        installedPackages: Object.freeze(installedPackages),
        detectedFrameworks,
        detectedDatabases,
        detectedFiles,
        redactedEnvironment,
    };
}
export function formatInfoReport(report) {
    const pkgEntries = Object.entries(report.installedPackages);
    const envEntries = Object.entries(report.redactedEnvironment);
    return [
        'Sea Auth Environment & Workspace Info',
        '',
        `Core Version : ${report.seaAuthCoreVersion}`,
        `CLI Version  : ${report.cliVersion}`,
        `Runtime      : Node.js v${report.runtime.node} (${report.runtime.platform}/${report.runtime.arch})`,
        `Frameworks   : ${report.detectedFrameworks.length > 0 ? report.detectedFrameworks.join(', ') : 'none detected'}`,
        `Databases    : ${report.detectedDatabases.length > 0 ? report.detectedDatabases.join(', ') : 'none detected'}`,
        `Files        : ${report.detectedFiles.length > 0 ? report.detectedFiles.join(', ') : 'none detected'}`,
        '',
        'Installed Sea Auth Packages:',
        ...(pkgEntries.length > 0
            ? pkgEntries.map(([name, ver]) => `  - ${name}: ${ver}`)
            : ['  (none declared in package.json)']),
        '',
        'Environment (Strictly Redacted):',
        ...(envEntries.length > 0
            ? envEntries.map(([k, v]) => `  - ${k}=${v}`)
            : ['  (no SEA_AUTH_* or database variables configured)']),
    ].join('\n');
}
//# sourceMappingURL=info.js.map
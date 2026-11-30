import fs from 'node:fs/promises';
import path from 'node:path';
import { SeaAuthConfigError } from 'sea-auth';
import { isWeakOrPlaceholderSecret, parseEnvFile } from '../redaction';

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

export function parseDoctorArgs(argv: readonly string[]): DoctorCommandOptions {
  const args = argv[0] === 'doctor' ? argv.slice(1) : [...argv];
  let json = false;
  for (const token of args) {
    if (token === '--json') {
      json = true;
    } else {
      throw new SeaAuthConfigError('CONFIG_INVALID', `Unknown doctor argument: "${token}".`);
    }
  }
  return { json };
}

async function readTextIfExists(filePath: string): Promise<string | null> {
  try {
    return await fs.readFile(filePath, 'utf8');
  } catch {
    return null;
  }
}

async function readMergedEnv(
  cwd: string,
  overrideEnv?: Readonly<Record<string, string | undefined>>
): Promise<Record<string, string | undefined>> {
  const merged: Record<string, string | undefined> = {};
  const dotEnv = await readTextIfExists(path.join(cwd, '.env'));
  if (dotEnv !== null) {
    Object.assign(merged, parseEnvFile(dotEnv));
  }
  const dotEnvLocal = await readTextIfExists(path.join(cwd, '.env.local'));
  if (dotEnvLocal !== null) {
    Object.assign(merged, parseEnvFile(dotEnvLocal));
  }
  const runtimeEnv = overrideEnv ?? process.env;
  for (const [k, v] of Object.entries(runtimeEnv)) {
    if (v !== undefined) {
      merged[k] = v;
    }
  }
  return merged;
}

/**
 * Runs security, runtime, and configuration diagnostics with strict secret redaction.
 * Raw secret values are NEVER echoed in check messages or reports.
 */
export async function runDoctorCommand(
  options: DoctorCommandOptions = {}
): Promise<DoctorReport> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const env = await readMergedEnv(cwd, options.env);
  const checks: DoctorCheck[] = [];

  // 1. Node.js runtime version check
  const majorNode = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  checks.push({
    id: 'runtime-node-version',
    category: 'runtime',
    status: majorNode >= 20 ? 'pass' : 'fail',
    title: 'Node.js Runtime Version',
    message:
      majorNode >= 20
        ? `Node.js v${process.versions.node} satisfies Sea Auth >=20.0.0 requirement.`
        : `Node.js v${process.versions.node} is unsupported; Sea Auth requires Node.js >=20.0.0.`,
    ...(majorNode < 20 ? { remediation: 'Upgrade Node.js to LTS v20 or v22.' } : {}),
  });

  // 2. Installed Sea Auth packages check
  const pkgRaw = await readTextIfExists(path.join(cwd, 'package.json'));
  if (pkgRaw !== null) {
    try {
      const pkg = JSON.parse(pkgRaw) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
      const seaPkgs = Object.keys(allDeps).filter(
        (name) => name === 'sea-auth' || name.startsWith('@sea-auth/')
      );
      checks.push({
        id: 'packages-installed',
        category: 'packages',
        status: seaPkgs.length > 0 ? 'pass' : 'warn',
        title: 'Sea Auth Package Dependencies',
        message:
          seaPkgs.length > 0
            ? `Detected ${seaPkgs.length} Sea Auth package(s): ${seaPkgs.sort().join(', ')}.`
            : 'No `sea-auth` or `@sea-auth/*` dependencies declared in package.json.',
        ...(seaPkgs.length === 0
          ? { remediation: 'Install `sea-auth` and your database/framework adapter.' }
          : {}),
      });
    } catch {
      checks.push({
        id: 'packages-installed',
        category: 'packages',
        status: 'fail',
        title: 'package.json Validity',
        message: 'Could not parse package.json as valid JSON.',
        remediation: 'Fix syntax errors in package.json.',
      });
    }
  } else {
    checks.push({
      id: 'packages-installed',
      category: 'packages',
      status: 'warn',
      title: 'package.json Discovery',
      message: 'No package.json found in the current working directory.',
      remediation: 'Run `sea-auth doctor` from your project root.',
    });
  }

  // 3. SEA_AUTH_SECRET entropy check (STRICTLY REDACTED — never prints secret value)
  const secret = env['SEA_AUTH_SECRET'];
  if (!secret || secret.trim().length === 0) {
    checks.push({
      id: 'security-secret-strength',
      category: 'security',
      status: 'fail',
      title: 'SEA_AUTH_SECRET Configuration',
      message: 'SEA_AUTH_SECRET is not set ([UNSET]).',
      remediation: 'Set SEA_AUTH_SECRET to a cryptographically random value (>= 32 characters).',
    });
  } else if (isWeakOrPlaceholderSecret(secret)) {
    checks.push({
      id: 'security-secret-strength',
      category: 'security',
      status: 'fail',
      title: 'SEA_AUTH_SECRET Configuration',
      message: `SEA_AUTH_SECRET is too weak or looks like a placeholder (len=${secret.length}, value redacted).`,
      remediation: 'Replace SEA_AUTH_SECRET with >= 32 bytes of CSPRNG entropy (e.g. `openssl rand -base64 32`).',
    });
  } else {
    checks.push({
      id: 'security-secret-strength',
      category: 'security',
      status: 'pass',
      title: 'SEA_AUTH_SECRET Configuration',
      message: `SEA_AUTH_SECRET is configured with sufficient entropy (len=${secret.length}, [REDACTED]).`,
    });
  }

  // 4. Client-bundle secret exposure check
  const leakedClientVars = Object.keys(env).filter(
    (key) =>
      /^(VITE_|NEXT_PUBLIC_|PUBLIC_|NUXT_PUBLIC_)/i.test(key) &&
      /(SEA_AUTH_SECRET|CLIENT_SECRET|DATABASE_URL|PRIVATE_KEY)/i.test(key) &&
      Boolean(env[key])
  );
  checks.push({
    id: 'security-client-env-leak',
    category: 'security',
    status: leakedClientVars.length === 0 ? 'pass' : 'fail',
    title: 'Client-Exposed Secret Guard',
    message:
      leakedClientVars.length === 0
        ? 'No server-only auth secrets are prefixed with public browser env prefixes.'
        : `Server-only secret variable(s) exposed with public browser prefix: ${leakedClientVars.join(', ')} (values redacted).`,
    ...(leakedClientVars.length > 0
      ? {
          remediation:
            'Remove public prefixes (VITE_/NEXT_PUBLIC_/PUBLIC_) from secret keys and rotate exposed credentials.',
        }
      : {}),
  });

  // 5. Production HTTPS URL check
  const nodeEnv = (env['NODE_ENV'] ?? 'development').toLowerCase();
  const appUrl = env['SEA_AUTH_BASE_URL'] ?? env['APP_URL'];
  if (nodeEnv === 'production') {
    const isHttps = typeof appUrl === 'string' && appUrl.trim().toLowerCase().startsWith('https://');
    checks.push({
      id: 'security-production-https',
      category: 'security',
      status: isHttps ? 'pass' : 'fail',
      title: 'Production HTTPS Enforcement',
      message: isHttps
        ? 'Production APP_URL / SEA_AUTH_BASE_URL uses HTTPS.'
        : 'Production mode detected without an https:// APP_URL or SEA_AUTH_BASE_URL.',
      ...(!isHttps
        ? { remediation: 'Set APP_URL to your https:// origin so Secure cookies and CSRF checks work properly.' }
        : {}),
    });
  } else {
    checks.push({
      id: 'security-production-https',
      category: 'security',
      status: 'pass',
      title: 'Runtime Environment Mode',
      message: `Running in "${nodeEnv}" mode.`,
    });
  }

  // 6. .gitignore secret protection check
  const gitignore = await readTextIfExists(path.join(cwd, '.gitignore'));
  const ignoresEnv =
    gitignore !== null && /(^|\n)\s*\.env(\.local|\*)?\s*($|\n)/m.test(gitignore);
  checks.push({
    id: 'security-gitignore-env',
    category: 'security',
    status: ignoresEnv ? 'pass' : 'warn',
    title: '.gitignore Environment File Protection',
    message: ignoresEnv
      ? '.gitignore excludes .env files from version control.'
      : '.gitignore does not explicitly exclude .env / .env.local files.',
    ...(!ignoresEnv
      ? { remediation: 'Add `.env` and `.env.local` to your project `.gitignore`.' }
      : {}),
  });

  // 7. Database & Auth config discovery
  const candidateConfigs = [
    'src/auth.ts',
    'src/lib/auth.ts',
    'src/server/auth.ts',
    'auth.ts',
  ];
  const foundConfigs: string[] = [];
  for (const rel of candidateConfigs) {
    if ((await readTextIfExists(path.join(cwd, rel))) !== null) {
      foundConfigs.push(rel);
    }
  }
  checks.push({
    id: 'config-auth-entry',
    category: 'config',
    status: foundConfigs.length > 0 ? 'pass' : 'warn',
    title: 'Sea Auth Configuration File',
    message:
      foundConfigs.length > 0
        ? `Found Sea Auth entrypoint(s): ${foundConfigs.join(', ')}.`
        : 'No standard Sea Auth entrypoint (e.g. src/auth.ts) detected.',
    ...(foundConfigs.length === 0
      ? { remediation: 'Run `sea-auth init` to scaffold src/auth.ts and .env.example.' }
      : {}),
  });

  const passed = checks.filter((c) => c.status === 'pass').length;
  const warnings = checks.filter((c) => c.status === 'warn').length;
  const failures = checks.filter((c) => c.status === 'fail').length;

  return {
    ok: failures === 0,
    passed,
    warnings,
    failures,
    checks,
  };
}

export function formatDoctorReport(report: DoctorReport): string {
  const lines: string[] = [
    'Sea Auth Doctor — Project & Security Diagnostics',
    '',
  ];
  for (const check of report.checks) {
    const tag = check.status === 'pass' ? '[PASS]' : check.status === 'warn' ? '[WARN]' : '[FAIL]';
    lines.push(`${tag} ${check.title}`);
    lines.push(`       ${check.message}`);
    if (check.remediation) {
      lines.push(`       Fix: ${check.remediation}`);
    }
  }
  lines.push('');
  lines.push(
    `Summary: ${report.passed} passed, ${report.warnings} warning(s), ${report.failures} failure(s)`
  );
  return lines.join('\n');
}

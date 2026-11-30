import fs from 'node:fs/promises';
import path from 'node:path';
import { SeaAuthConfigError } from 'sea-auth';
import { resolveSafeOutputPath } from '../redaction';

export type InitFramework =
  | 'seakit'
  | 'express'
  | 'hono'
  | 'fastify'
  | 'elysia'
  | 'nextjs'
  | 'nuxt'
  | 'sveltekit'
  | 'standalone';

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

const VALID_FRAMEWORKS = new Set<string>([
  'seakit',
  'express',
  'hono',
  'fastify',
  'elysia',
  'nextjs',
  'nuxt',
  'sveltekit',
  'standalone',
]);

const VALID_DATABASES = new Set<string>([
  'sqlite',
  'postgres',
  'mysql',
  'mongodb',
  'drizzle',
  'prisma',
]);

const VALID_PLUGINS = new Set<string>([
  'oauth',
  'magic-link',
  'otp',
  'two-factor',
  'passkey',
  'rbac',
]);

export function parseInitArgs(argv: readonly string[]): InitCommandOptions {
  const args = argv[0] === 'init' ? argv.slice(1) : [...argv];
  let framework: InitFramework = 'seakit';
  let database: InitDatabase = 'sqlite';
  let plugins: InitPluginName[] = [];
  let out: string | undefined;
  let clientOut: string | undefined;
  let includeClient = true;
  let force = false;

  const takeValue = (index: number, flag: string): string => {
    const val = args[index + 1];
    if (val === undefined || val.startsWith('--')) {
      throw new SeaAuthConfigError('CONFIG_INVALID', `Flag ${flag} requires a value.`);
    }
    return val;
  };

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!token) continue;

    if (token === '--framework' || token.startsWith('--framework=')) {
      const val = (token === '--framework' ? takeValue(i, '--framework') : token.slice('--framework='.length))
        .trim()
        .toLowerCase();
      if (token === '--framework') i += 1;
      if (!VALID_FRAMEWORKS.has(val)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Unsupported --framework "${val}". Expected one of: ${[...VALID_FRAMEWORKS].join(', ')}.`
        );
      }
      framework = val as InitFramework;
    } else if (token === '--db' || token.startsWith('--db=') || token === '--database' || token.startsWith('--database=')) {
      const rawFlag = token.startsWith('--database') ? '--database' : '--db';
      const val = (
        token === rawFlag ? takeValue(i, rawFlag) : token.slice(`${rawFlag}=`.length)
      )
        .trim()
        .toLowerCase();
      if (token === rawFlag) i += 1;
      const normalized = val === 'pg' || val === 'postgresql' ? 'postgres' : val;
      if (!VALID_DATABASES.has(normalized)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Unsupported ${rawFlag} "${val}". Expected one of: ${[...VALID_DATABASES].join(', ')}.`
        );
      }
      database = normalized as InitDatabase;
    } else if (token === '--plugins' || token.startsWith('--plugins=')) {
      const raw = token === '--plugins' ? takeValue(i, '--plugins') : token.slice('--plugins='.length);
      if (token === '--plugins') i += 1;
      const parsed = raw
        .split(',')
        .map((p) => p.trim().toLowerCase())
        .filter(Boolean);
      for (const p of parsed) {
        if (!VALID_PLUGINS.has(p)) {
          throw new SeaAuthConfigError(
            'CONFIG_INVALID',
            `Unsupported plugin "${p}". Expected one of: ${[...VALID_PLUGINS].join(', ')}.`
          );
        }
      }
      plugins = [...new Set(parsed)] as InitPluginName[];
    } else if (token === '--out' || token.startsWith('--out=')) {
      out = token === '--out' ? takeValue(i, '--out') : token.slice('--out='.length);
      if (token === '--out') i += 1;
    } else if (token === '--client-out' || token.startsWith('--client-out=')) {
      clientOut =
        token === '--client-out' ? takeValue(i, '--client-out') : token.slice('--client-out='.length);
      if (token === '--client-out') i += 1;
    } else if (token === '--no-client') {
      includeClient = false;
    } else if (token === '--force') {
      force = true;
    } else {
      throw new SeaAuthConfigError('CONFIG_INVALID', `Unknown init argument: "${token}".`);
    }
  }

  return {
    framework,
    database,
    plugins,
    ...(out !== undefined ? { out } : {}),
    ...(clientOut !== undefined ? { clientOut } : {}),
    includeClient,
    force,
  };
}

function buildAuthConfigTemplate(
  framework: InitFramework,
  database: InitDatabase,
  plugins: readonly InitPluginName[]
): string {
  const imports: string[] = ["import { SeaAuth, createMemoryAdapter } from 'sea-auth';"];

  if (database === 'sqlite') {
    imports.push("// import { createSqliteAdapter } from '@sea-auth/sqlite';");
  } else if (database === 'postgres') {
    imports.push("// import { createPostgresAdapter } from '@sea-auth/postgres';");
  } else if (database === 'mysql') {
    imports.push("// import { createMysqlAdapter } from '@sea-auth/mysql';");
  } else if (database === 'mongodb') {
    imports.push("// import { createMongoAdapter } from '@sea-auth/mongodb';");
  } else if (database === 'drizzle') {
    imports.push("// import { createDrizzleAdapter } from '@sea-auth/drizzle';");
  } else if (database === 'prisma') {
    imports.push("// import { createPrismaAdapter } from '@sea-auth/prisma';");
  }

  if (framework === 'seakit') {
    imports.push("// import { createSeaAuthHandle } from '@sea-auth/seakit';");
  } else if (framework !== 'standalone') {
    imports.push(`// Official adapter: @sea-auth/${framework}`);
  }

  const pluginComments =
    plugins.length > 0
      ? plugins.map((p) => `    // Configure @sea-auth/${p} plugin here`).join('\n')
      : '    // Add plugins such as @sea-auth/oauth, @sea-auth/two-factor, @sea-auth/passkey, or @sea-auth/rbac';

  return [
    ...imports,
    '',
    'const secret = process.env.SEA_AUTH_SECRET;',
    'if (!secret || secret.length < 32) {',
    "  throw new Error('SEA_AUTH_SECRET must be set to a cryptographically random string (>= 32 chars).');",
    '}',
    '',
    'export const auth = SeaAuth({',
    '  secret,',
    "  basePath: '/api/auth',",
    "  trustedOrigins: [process.env.APP_URL ?? 'http://localhost:3000'],",
    '  database: createMemoryAdapter(), // Replace with your configured database adapter in production',
    '  plugins: [',
    pluginComments,
    '  ],',
    '});',
    '',
  ].join('\n');
}

function buildClientTemplate(): string {
  return [
    "import { createAuthClient } from '@sea-auth/client';",
    '',
    'export const authClient = createAuthClient({',
    "  basePath: '/api/auth',",
    "  credentials: 'include',",
    '});',
    '',
  ].join('\n');
}

function buildEnvExampleEntries(
  database: InitDatabase,
  plugins: readonly InitPluginName[]
): ReadonlyArray<readonly [string, string]> {
  const entries: Array<readonly [string, string]> = [
    ['SEA_AUTH_SECRET', ''],
    ['APP_URL', 'http://localhost:3000'],
  ];

  if (database !== 'sqlite') {
    entries.push(['DATABASE_URL', '']);
  }
  if (plugins.includes('oauth')) {
    entries.push(['GOOGLE_CLIENT_ID', '']);
    entries.push(['GOOGLE_CLIENT_SECRET', '']);
  }

  return entries;
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Scaffolds a clean, secret-safe Sea Auth configuration, optional client SDK setup, and `.env.example` placeholders.
 */
export async function runInitCommand(options: InitCommandOptions = {}): Promise<InitCommandResult> {
  const cwd = options.cwd ?? process.cwd();
  const framework: InitFramework = options.framework ?? 'seakit';
  const database: InitDatabase = options.database ?? 'sqlite';
  const plugins: readonly InitPluginName[] = options.plugins ?? [];
  const includeClient = options.includeClient !== false;
  const force = options.force === true;

  const authPath = resolveSafeOutputPath(cwd, options.out ?? 'src/auth.ts');
  const clientPath = resolveSafeOutputPath(cwd, options.clientOut ?? 'src/auth-client.ts');
  const envExamplePath = resolveSafeOutputPath(cwd, '.env.example');

  const createdFiles: string[] = [];
  const updatedFiles: string[] = [];
  const skippedFiles: string[] = [];

  // 1. Scaffold server auth config
  if ((await fileExists(authPath)) && !force) {
    skippedFiles.push(path.relative(cwd, authPath));
  } else {
    await fs.mkdir(path.dirname(authPath), { recursive: true });
    await fs.writeFile(authPath, buildAuthConfigTemplate(framework, database, plugins), 'utf8');
    createdFiles.push(path.relative(cwd, authPath));
  }

  // 2. Scaffold client SDK helper
  if (includeClient) {
    if ((await fileExists(clientPath)) && !force) {
      skippedFiles.push(path.relative(cwd, clientPath));
    } else {
      await fs.mkdir(path.dirname(clientPath), { recursive: true });
      await fs.writeFile(clientPath, buildClientTemplate(), 'utf8');
      createdFiles.push(path.relative(cwd, clientPath));
    }
  }

  // 3. Merge-safe .env.example placeholders (never writes real secrets)
  const requiredEnv = buildEnvExampleEntries(database, plugins);
  if (await fileExists(envExamplePath)) {
    const existing = await fs.readFile(envExamplePath, 'utf8');
    const missingLines: string[] = [];
    for (const [key, defaultVal] of requiredEnv) {
      const keyRegex = new RegExp(`^\\s*${key}\\s*=`, 'm');
      if (!keyRegex.test(existing)) {
        missingLines.push(`${key}=${defaultVal}`);
      }
    }
    if (missingLines.length > 0) {
      const separator = existing.endsWith('\n') ? '\n' : '\n\n';
      const addition = `# Sea Auth environment variables\n${missingLines.join('\n')}\n`;
      await fs.writeFile(envExamplePath, `${existing}${separator}${addition}`, 'utf8');
      updatedFiles.push(path.relative(cwd, envExamplePath));
    } else {
      skippedFiles.push(path.relative(cwd, envExamplePath));
    }
  } else {
    const content = [
      '# Sea Auth environment variables (fill in locally; never commit real secrets)',
      ...requiredEnv.map(([key, val]) => `${key}=${val}`),
      '',
    ].join('\n');
    await fs.writeFile(envExamplePath, content, 'utf8');
    createdFiles.push(path.relative(cwd, envExamplePath));
  }

  const nextSteps: string[] = [
    'Generate a 32+ byte random SEA_AUTH_SECRET and place it in your local environment or secret manager.',
    database === 'drizzle' || database === 'prisma'
      ? `Run \`sea-auth generate --orm ${database} --provider postgres --out ...\` to emit your ORM schema.`
      : `Run \`sea-auth migrate --dialect ${database === 'mongodb' ? 'postgres' : database} --action plan\` to inspect SQL migrations.`,
    'Run `sea-auth doctor` to verify security posture and configuration before deployment.',
  ];

  return {
    framework,
    database,
    plugins,
    createdFiles,
    updatedFiles,
    skippedFiles,
    nextSteps,
  };
}

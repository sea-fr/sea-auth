import fs from 'node:fs/promises';
import path from 'node:path';
import {
  generateDrizzleSchema,
  generatePrismaSchema,
  mergeDrizzleSchema,
  mergePrismaSchema,
  type DrizzleSchemaProvider,
  type PrismaSchemaProvider,
} from '@sea-auth/adapters';
import { SeaAuthConfigError } from 'sea-auth';
import { resolveSafeOutputPath } from './redaction';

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

const VALID_ORMS = new Set<string>(['drizzle', 'prisma']);
const VALID_DRIZZLE_PROVIDERS = new Set<string>(['postgres', 'mysql', 'sqlite']);
const VALID_PRISMA_PROVIDERS = new Set<string>(['postgres', 'mysql', 'sqlite', 'mongodb']);
const VALID_MODES = new Set<string>(['safe-append', 'strict', 'overwrite']);

export function formatCliHelp(): string {
  return [
    'Sea Auth CLI — Developer Tooling, Schema Generation & Diagnostics',
    '',
    'Usage:',
    '  sea-auth <command> [options]',
    '',
    'Commands:',
    '  init       Scaffold src/auth.ts, src/auth-client.ts, and secret-free .env.example',
    '  generate   Generate or safely merge Drizzle ORM / Prisma ORM schemas',
    '  migrate    Inspect, export, or apply Sea Auth Core SQL migrations',
    '  doctor     Run security posture, secret entropy, and project diagnostics (redacted)',
    '  info       Display Sea Auth workspace, runtime, and strictly redacted env info',
    '',
    'Examples:',
    '  sea-auth init --framework seakit --db sqlite --plugins oauth,rbac',
    '  sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts',
    '  sea-auth generate --orm prisma --provider mongodb --out prisma/schema.prisma',
    '  sea-auth migrate --dialect postgres --action sql --out migrations/0001_sea_auth.sql',
    '  sea-auth migrate --sqlite ./data/auth.db --action up',
    '  sea-auth doctor [--json]',
    '  sea-auth info [--json]',
    '',
    'Global Options:',
    '  --help, -h       Show this help message',
    '  --version, -v    Print Sea Auth version',
  ].join('\n');
}

function normalizeProvider(raw: string): PrismaSchemaProvider {
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'postgresql' || lowered === 'pg') return 'postgres';
  if (lowered === 'postgres' || lowered === 'mysql' || lowered === 'sqlite' || lowered === 'mongodb') {
    return lowered;
  }
  throw new SeaAuthConfigError(
    'CONFIG_INVALID',
    `Unsupported provider "${raw}". Expected one of: postgres, mysql, sqlite, mongodb.`
  );
}

/**
 * Parses CLI argv tokens (after `sea-auth` or `sea-auth generate`) into typed generate options.
 */
export function parseGenerateArgs(argv: readonly string[]): GenerateCommandOptions {
  const args = argv[0] === 'generate' ? argv.slice(1) : [...argv];
  let orm: string | undefined;
  let providerRaw: string | undefined;
  let out: string | undefined;
  let tablePrefix: string | undefined;
  let mode: CliMergeMode | undefined;
  let force = false;
  let includeHeader = false;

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

    if (token === '--orm') {
      orm = takeValue(i, '--orm').trim().toLowerCase();
      i += 1;
    } else if (token.startsWith('--orm=')) {
      orm = token.slice('--orm='.length).trim().toLowerCase();
    } else if (token === '--provider') {
      providerRaw = takeValue(i, '--provider');
      i += 1;
    } else if (token.startsWith('--provider=')) {
      providerRaw = token.slice('--provider='.length);
    } else if (token === '--out') {
      out = takeValue(i, '--out');
      i += 1;
    } else if (token.startsWith('--out=')) {
      out = token.slice('--out='.length);
    } else if (token === '--prefix') {
      tablePrefix = takeValue(i, '--prefix');
      i += 1;
    } else if (token.startsWith('--prefix=')) {
      tablePrefix = token.slice('--prefix='.length);
    } else if (token === '--mode') {
      const m = takeValue(i, '--mode').trim().toLowerCase();
      if (!VALID_MODES.has(m)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Invalid --mode "${m}". Expected safe-append, strict, or overwrite.`
        );
      }
      mode = m as CliMergeMode;
      i += 1;
    } else if (token.startsWith('--mode=')) {
      const m = token.slice('--mode='.length).trim().toLowerCase();
      if (!VALID_MODES.has(m)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Invalid --mode "${m}". Expected safe-append, strict, or overwrite.`
        );
      }
      mode = m as CliMergeMode;
    } else if (token === '--force') {
      force = true;
    } else if (token === '--include-header') {
      includeHeader = true;
    } else {
      throw new SeaAuthConfigError('CONFIG_INVALID', `Unknown CLI argument: "${token}".`);
    }
  }

  if (!orm || !VALID_ORMS.has(orm)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Missing or invalid --orm flag. Expected --orm drizzle or --orm prisma.'
    );
  }

  if (!providerRaw) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Missing required --provider flag (postgres, mysql, sqlite, or mongodb for Prisma).'
    );
  }

  const provider = normalizeProvider(providerRaw);

  if (orm === 'drizzle' && !VALID_DRIZZLE_PROVIDERS.has(provider)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Drizzle ORM does not support provider "${provider}". Use postgres, mysql, or sqlite.`
    );
  }

  if (orm === 'prisma' && !VALID_PRISMA_PROVIDERS.has(provider)) {
    throw new SeaAuthConfigError('CONFIG_INVALID', `Prisma does not support provider "${provider}".`);
  }

  return {
    orm: orm as CliOrmTarget,
    provider,
    ...(out !== undefined ? { out } : {}),
    ...(tablePrefix !== undefined ? { tablePrefix } : {}),
    ...(mode !== undefined ? { mode } : {}),
    force,
    includeHeader,
  };
}

/**
 * Executes merge-safe ORM schema generation for Drizzle or Prisma.
 * Never overwrites an existing file unless `mode: 'overwrite'` AND `force: true` are passed.
 */
export async function runGenerateCommand(
  options: GenerateCommandOptions
): Promise<GenerateCommandResult> {
  const cwd = options.cwd ?? process.cwd();
  const mode: CliMergeMode = options.mode ?? 'safe-append';

  if (options.orm === 'drizzle' && !VALID_DRIZZLE_PROVIDERS.has(options.provider)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Drizzle ORM supports postgres, mysql, and sqlite (received "${options.provider}").`
    );
  }

  let outputPath: string | null = null;
  let existingContent: string | null = null;

  if (options.out !== undefined) {
    outputPath = resolveSafeOutputPath(cwd, options.out);
    try {
      existingContent = await fs.readFile(outputPath, 'utf8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        throw err;
      }
      existingContent = null;
    }
  }

  const mergedExisting = existingContent !== null;

  const generated =
    options.orm === 'drizzle'
      ? mergedExisting
        ? mergeDrizzleSchema(existingContent!, {
            provider: options.provider as DrizzleSchemaProvider,
            ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
            mode,
            confirmOverwrite: options.force === true,
          })
        : generateDrizzleSchema({
            provider: options.provider as DrizzleSchemaProvider,
            ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
          })
      : mergedExisting
        ? mergePrismaSchema(existingContent!, {
            provider: options.provider,
            ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
            ...(options.includeHeader !== undefined ? { includeHeader: options.includeHeader } : {}),
            mode,
            confirmOverwrite: options.force === true,
          })
        : generatePrismaSchema({
            provider: options.provider,
            ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
            includeHeader: options.includeHeader === true,
          });

  if (outputPath !== null) {
    await fs.mkdir(path.dirname(outputPath), { recursive: true });
    await fs.writeFile(outputPath, generated.code, 'utf8');
  }

  return {
    orm: options.orm,
    provider: options.provider,
    code: generated.code,
    outputPath,
    wroteFile: outputPath !== null,
    mergedExisting,
    models: generated.models,
    warnings: generated.warnings,
    conflicts: generated.conflicts,
    skippedModels: generated.skippedModels,
  };
}

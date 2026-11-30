import fs from 'node:fs/promises';
import path from 'node:path';
import {
  SqlMigrationRunner,
  generateCoreSqlMigrations,
  type MigrationDefinition,
  type MigrationExecutor,
  type SqlDialect,
} from '@sea-auth/adapters';
import { SeaAuthConfigError } from 'sea-auth';
import { resolveSafeOutputPath } from '../redaction';

export type MigrateAction = 'plan' | 'sql' | 'up' | 'down' | 'status';

export interface MigrateCommandOptions {
  readonly dialect: SqlDialect;
  readonly action?: MigrateAction;
  readonly tablePrefix?: string;
  readonly out?: string;
  readonly sqlitePath?: string;
  readonly force?: boolean;
  readonly cwd?: string;
}

export interface MigrateCommandResult {
  readonly dialect: SqlDialect;
  readonly action: MigrateAction;
  readonly migrations: readonly string[];
  readonly applied: readonly string[];
  readonly pending: readonly string[];
  readonly reverted: string | null;
  readonly sql: string;
  readonly outputPath: string | null;
  readonly wroteFile: boolean;
}

const VALID_DIALECTS = new Set<string>(['postgres', 'sqlite', 'mysql']);
const VALID_ACTIONS = new Set<string>(['plan', 'sql', 'up', 'down', 'status']);

export function parseMigrateArgs(argv: readonly string[]): MigrateCommandOptions {
  const args = argv[0] === 'migrate' ? argv.slice(1) : [...argv];
  let dialect: SqlDialect = 'postgres';
  let action: MigrateAction = 'plan';
  let tablePrefix: string | undefined;
  let out: string | undefined;
  let sqlitePath: string | undefined;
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

    if (token === '--dialect' || token.startsWith('--dialect=')) {
      const raw = (token === '--dialect' ? takeValue(i, '--dialect') : token.slice('--dialect='.length))
        .trim()
        .toLowerCase();
      if (token === '--dialect') i += 1;
      const normalized = raw === 'pg' || raw === 'postgresql' ? 'postgres' : raw;
      if (!VALID_DIALECTS.has(normalized)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Unsupported --dialect "${raw}". Expected postgres, sqlite, or mysql.`
        );
      }
      dialect = normalized as SqlDialect;
    } else if (token === '--action' || token.startsWith('--action=')) {
      const raw = (token === '--action' ? takeValue(i, '--action') : token.slice('--action='.length))
        .trim()
        .toLowerCase();
      if (token === '--action') i += 1;
      if (!VALID_ACTIONS.has(raw)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          `Unsupported --action "${raw}". Expected plan, sql, up, down, or status.`
        );
      }
      action = raw as MigrateAction;
    } else if (token === '--prefix' || token.startsWith('--prefix=')) {
      tablePrefix = token === '--prefix' ? takeValue(i, '--prefix') : token.slice('--prefix='.length);
      if (token === '--prefix') i += 1;
    } else if (token === '--out' || token.startsWith('--out=')) {
      out = token === '--out' ? takeValue(i, '--out') : token.slice('--out='.length);
      if (token === '--out') i += 1;
    } else if (token === '--sqlite' || token.startsWith('--sqlite=')) {
      sqlitePath = token === '--sqlite' ? takeValue(i, '--sqlite') : token.slice('--sqlite='.length);
      if (token === '--sqlite') i += 1;
      dialect = 'sqlite';
    } else if (token === '--force') {
      force = true;
    } else {
      throw new SeaAuthConfigError('CONFIG_INVALID', `Unknown migrate argument: "${token}".`);
    }
  }

  return {
    dialect,
    action,
    ...(tablePrefix !== undefined ? { tablePrefix } : {}),
    ...(out !== undefined ? { out } : {}),
    ...(sqlitePath !== undefined ? { sqlitePath } : {}),
    force,
  };
}

function renderSqlBundle(
  dialect: SqlDialect,
  migrations: readonly MigrationDefinition[]
): string {
  const sections: string[] = [
    `-- Sea Auth Core SQL Migrations (${dialect})`,
    '-- Generated deterministically by @sea-auth/cli',
    '',
  ];

  for (const mig of migrations) {
    sections.push(`-- Migration ${mig.version}: ${mig.name}`);
    for (const stmt of mig.up) {
      sections.push(`${stmt.trim().replace(/;+$/, '')};`);
    }
    sections.push('');
  }

  return sections.join('\n');
}

interface NodeSqliteStatement {
  all(...params: unknown[]): Record<string, unknown>[];
  run(...params: unknown[]): unknown;
}

interface NodeSqliteDb {
  exec(sql: string): void;
  prepare(sql: string): NodeSqliteStatement;
  close(): void;
}

async function createNodeSqliteExecutor(dbFilePath: string): Promise<{
  executor: MigrationExecutor;
  close: () => void;
}> {
  const sqliteModule = (await import('node:sqlite')) as unknown as {
    DatabaseSync: new (location: string) => NodeSqliteDb;
  };
  if (dbFilePath !== ':memory:') {
    await fs.mkdir(path.dirname(dbFilePath), { recursive: true });
  }
  const db = new sqliteModule.DatabaseSync(dbFilePath);
  db.exec('PRAGMA foreign_keys = ON;');

  const executor: MigrationExecutor = {
    dialect: 'sqlite',
    async execute(sql: string, params?: readonly unknown[]): Promise<void> {
      if (params && params.length > 0) {
        db.prepare(sql).run(...params);
      } else {
        db.exec(sql);
      }
    },
    async query<TRow extends Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[]
    ): Promise<readonly TRow[]> {
      const stmt = db.prepare(sql);
      const rows = params && params.length > 0 ? stmt.all(...params) : stmt.all();
      return rows as unknown as readonly TRow[];
    },
  };

  return {
    executor,
    close: () => db.close(),
  };
}

/**
 * Generates deterministic SQL migrations or executes SQLite migrations via `SqlMigrationRunner`.
 */
export async function runMigrateCommand(
  options: MigrateCommandOptions
): Promise<MigrateCommandResult> {
  const cwd = options.cwd ?? process.cwd();
  const action: MigrateAction = options.action ?? 'plan';
  const tableOptions =
    options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {};
  const migrations = generateCoreSqlMigrations(options.dialect, tableOptions);
  const sql = renderSqlBundle(options.dialect, migrations);

  let outputPath: string | null = null;
  let wroteFile = false;

  if (options.out !== undefined) {
    outputPath = resolveSafeOutputPath(cwd, options.out);
    let exists = false;
    try {
      await fs.access(outputPath);
      exists = true;
    } catch {
      exists = false;
    }
    if (exists && !options.force) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        `Migration file "${options.out}" already exists. Pass --force to overwrite.`
      );
    }
    await fs.mkdir(path.dirname(outputPath), { recursive: true });
    await fs.writeFile(outputPath, sql, 'utf8');
    wroteFile = true;
  }

  let applied: readonly string[] = [];
  let pending: readonly string[] = migrations.map((m) => m.version);
  let reverted: string | null = null;

  if (action === 'up' || action === 'down' || action === 'status') {
    if (options.dialect !== 'sqlite' || !options.sqlitePath) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        `Live \`migrate --action ${action}\` requires \`--sqlite <path-inside-cwd>\` (or use \`--action sql --out ...\` for Postgres/MySQL).`
      );
    }

    const dbLocation =
      options.sqlitePath === ':memory:'
        ? ':memory:'
        : resolveSafeOutputPath(cwd, options.sqlitePath);

    const { executor, close } = await createNodeSqliteExecutor(dbLocation);
    try {
      const runner = new SqlMigrationRunner(executor, {
        ...tableOptions,
        migrations,
      });

      if (action === 'up') {
        await runner.up();
      } else if (action === 'down') {
        const revertedVersions = await runner.down(1);
        reverted = revertedVersions[0] ?? null;
      }

      const status = await runner.status();
      applied = status.applied.map((a) => a.version);
      pending = status.pending.map((p) => p.version);
    } finally {
      close();
    }
  }

  return {
    dialect: options.dialect,
    action,
    migrations: migrations.map((m) => m.version),
    applied,
    pending,
    reverted,
    sql,
    outputPath,
    wroteFile,
  };
}

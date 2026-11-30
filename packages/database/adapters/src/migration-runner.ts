import type { MaybePromise } from 'sea-auth';
import { resolveTableNames, type SqlDialect, type TableNameOptions } from './schema';
import {
  generateCoreSqlMigrations,
  generateMigrationsTableSql,
  type MigrationDefinition,
} from './sql-generator';

export interface AppliedMigrationRecord {
  readonly version: string;
  readonly name: string;
  readonly appliedAt: Date;
}

export interface MigrationExecutor {
  readonly dialect: SqlDialect;
  execute(sql: string, params?: readonly unknown[]): MaybePromise<void>;
  query<TRow extends Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[]
  ): MaybePromise<readonly TRow[]>;
}

export interface MigrationStatus {
  readonly applied: readonly AppliedMigrationRecord[];
  readonly pending: readonly MigrationDefinition[];
}

/**
 * Dialect-agnostic SQL migration runner supporting idempotent `up()`, rollback `down()`, and `status()`.
 */
export class SqlMigrationRunner {
  private readonly executor: MigrationExecutor;
  private readonly migrationsTable: string;
  private readonly migrations: readonly MigrationDefinition[];

  public constructor(
    executor: MigrationExecutor,
    options: TableNameOptions & { readonly migrations?: readonly MigrationDefinition[] } = {}
  ) {
    this.executor = executor;
    const tables = resolveTableNames(options);
    this.migrationsTable = tables.migrations;
    this.migrations =
      options.migrations ?? generateCoreSqlMigrations(executor.dialect, options);
  }

  private quote(id: string): string {
    return this.executor.dialect === 'mysql' ? `\`${id}\`` : `"${id}"`;
  }

  private placeholder(index: number): string {
    return this.executor.dialect === 'postgres' ? `$${index}` : '?';
  }

  public async ensureMigrationsTable(): Promise<void> {
    const ddl = generateMigrationsTableSql(this.executor.dialect, {
      users: 'sea_auth_users',
      sessions: 'sea_auth_sessions',
      verificationTokens: 'sea_auth_verification_tokens',
      migrations: this.migrationsTable,
    });
    await this.executor.execute(ddl);
  }

  public async getAppliedMigrations(): Promise<readonly AppliedMigrationRecord[]> {
    await this.ensureMigrationsTable();
    const rows = await this.executor.query<{
      version: string;
      name: string;
      applied_at: string | Date;
    }>(
      `SELECT ${this.quote('version')}, ${this.quote('name')}, ${this.quote('applied_at')} FROM ${this.quote(this.migrationsTable)} ORDER BY ${this.quote('version')} ASC`
    );

    return rows.map((row) => ({
      version: String(row.version),
      name: String(row.name),
      appliedAt: row.applied_at instanceof Date ? row.applied_at : new Date(String(row.applied_at)),
    }));
  }

  public async status(): Promise<MigrationStatus> {
    const applied = await this.getAppliedMigrations();
    const appliedSet = new Set(applied.map((m) => m.version));
    const pending = this.migrations.filter((m) => !appliedSet.has(m.version));
    return { applied, pending };
  }

  /**
   * Executes all pending migrations in ascending version order.
   * Returns the list of newly applied migration versions.
   */
  public async up(): Promise<readonly string[]> {
    const { pending } = await this.status();
    const newlyApplied: string[] = [];

    for (const migration of pending) {
      for (const stmt of migration.up) {
        await this.executor.execute(stmt);
      }

      const nowValue =
        this.executor.dialect === 'sqlite' ? new Date().toISOString() : new Date();
      await this.executor.execute(
        `INSERT INTO ${this.quote(this.migrationsTable)} (${this.quote('version')}, ${this.quote('name')}, ${this.quote('applied_at')}) VALUES (${this.placeholder(1)}, ${this.placeholder(2)}, ${this.placeholder(3)})`,
        [migration.version, migration.name, nowValue]
      );
      newlyApplied.push(migration.version);
    }

    return newlyApplied;
  }

  /**
   * Rolls back the last `steps` applied migrations (default: 1).
   */
  public async down(steps = 1): Promise<readonly string[]> {
    const applied = await this.getAppliedMigrations();
    const toRevert = [...applied].reverse().slice(0, Math.max(0, steps));
    const reverted: string[] = [];

    for (const record of toRevert) {
      const def = this.migrations.find((m) => m.version === record.version);
      if (!def) continue;

      for (const stmt of def.down) {
        await this.executor.execute(stmt);
      }

      await this.executor.execute(
        `DELETE FROM ${this.quote(this.migrationsTable)} WHERE ${this.quote('version')} = ${this.placeholder(1)}`,
        [record.version]
      );
      reverted.push(record.version);
    }

    return reverted;
  }
}

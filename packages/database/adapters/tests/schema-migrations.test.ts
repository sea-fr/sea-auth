import { describe, expect, it } from 'vitest';
import {
  CORE_TABLES,
  SqlMigrationRunner,
  assertSafeSqlIdentifier,
  assertStrictString,
  generateCoreSqlMigrations,
  resolveTableNames,
  type MigrationExecutor,
} from '@sea-auth/adapters';
import { SeaAuthConfigError, SeaAuthValidationError } from 'sea-auth';

describe('@sea-auth/adapters — schema, DDL generator & migration runner', () => {
  it('validates SQL identifiers and rejects SQL injection attempts', () => {
    expect(assertSafeSqlIdentifier('sea_auth_users', 'table')).toBe('sea_auth_users');
    expect(assertSafeSqlIdentifier('tenant_01_sessions', 'table')).toBe('tenant_01_sessions');

    const malicious = [
      'users; DROP TABLE users;--',
      'users" OR 1=1--',
      '123_invalid_start',
      'bad-hyphen',
      'space name',
      '',
      'a'.repeat(65),
    ];

    for (const bad of malicious) {
      expect(() => assertSafeSqlIdentifier(bad, 'tablePrefix')).toThrow(SeaAuthConfigError);
    }
  });

  it('resolves table names with custom prefix or explicit overrides safely', () => {
    const defaults = resolveTableNames();
    expect(defaults).toEqual({
      users: 'sea_auth_users',
      sessions: 'sea_auth_sessions',
      verificationTokens: 'sea_auth_verification_tokens',
      migrations: 'sea_auth_migrations',
    });

    const prefixed = resolveTableNames({ tablePrefix: 'app_' });
    expect(prefixed.users).toBe('app_users');
    expect(prefixed.sessions).toBe('app_sessions');
    expect(prefixed.verificationTokens).toBe('app_verification_tokens');
    expect(prefixed.migrations).toBe('app_migrations');

    const overridden = resolveTableNames({
      tableNames: { users: 'custom_accounts', sessions: 'custom_sessions' },
    });
    expect(overridden.users).toBe('custom_accounts');
    expect(overridden.sessions).toBe('custom_sessions');

    expect(() => resolveTableNames({ tablePrefix: 'bad; DROP TABLE x;' })).toThrow(
      SeaAuthConfigError
    );
  });

  it('blocks non-string values via assertStrictString (NoSQL operator injection defense)', () => {
    expect(assertStrictString('alice@example.com', 'email')).toBe('alice@example.com');
    expect(() => assertStrictString({ $gt: '' }, 'email')).toThrow(SeaAuthValidationError);
    expect(() => assertStrictString({ $ne: null }, 'id')).toThrow(SeaAuthValidationError);
    expect(() => assertStrictString(12345, 'id')).toThrow(SeaAuthValidationError);
    expect(() => assertStrictString(null, 'tokenHash')).toThrow(SeaAuthValidationError);
  });

  it('generates dialect-specific core SQL migrations for PostgreSQL, SQLite, and MySQL', () => {
    expect(CORE_TABLES.map((t) => t.key)).toEqual(['users', 'sessions', 'verificationTokens']);

    const pg = generateCoreSqlMigrations('postgres');
    expect(pg).toHaveLength(1);
    const pgUp = pg[0]!.up.join('\n');
    expect(pgUp).toContain('TIMESTAMPTZ');
    expect(pgUp).toContain('JSONB');
    expect(pgUp).toContain('ON DELETE CASCADE');
    expect(pgUp).toContain('CREATE TABLE IF NOT EXISTS "sea_auth_users"');
    expect(pg[0]!.down[0]).toContain('DROP TABLE IF EXISTS "sea_auth_verification_tokens"');

    const sqlite = generateCoreSqlMigrations('sqlite');
    const sqliteUp = sqlite[0]!.up.join('\n');
    expect(sqliteUp).toContain('CREATE TABLE IF NOT EXISTS "sea_auth_sessions"');
    expect(sqliteUp).toContain('ON DELETE CASCADE');
    expect(sqliteUp).not.toContain('JSONB');

    const mysql = generateCoreSqlMigrations('mysql');
    const mysqlUp = mysql[0]!.up.join('\n');
    expect(mysqlUp).toContain('ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
    expect(mysqlUp).toContain('DATETIME(3)');
    expect(mysqlUp).toContain('TINYINT(1)');
    expect(mysqlUp).toContain('CONSTRAINT `fk_sea_auth_sessions_user_id` FOREIGN KEY');
  });

  it('tracks applied/pending state idempotently across up(), status(), and down()', async () => {
    const appliedRows: Array<{ version: string; name: string; applied_at: string }> = [];
    const executedSql: string[] = [];

    const executor: MigrationExecutor = {
      dialect: 'postgres',
      execute(sql, params) {
        executedSql.push(sql);
        if (sql.startsWith('INSERT INTO "sea_auth_migrations"') && params) {
          appliedRows.push({
            version: String(params[0]),
            name: String(params[1]),
            applied_at: params[2] instanceof Date ? params[2].toISOString() : String(params[2]),
          });
        } else if (sql.startsWith('DELETE FROM "sea_auth_migrations"') && params) {
          const idx = appliedRows.findIndex((r) => r.version === String(params[0]));
          if (idx >= 0) appliedRows.splice(idx, 1);
        }
      },
      query<TRow extends Record<string, unknown>>() {
        return appliedRows as unknown as TRow[];
      },
    };

    const runner = new SqlMigrationRunner(executor);

    const before = await runner.status();
    expect(before.applied).toHaveLength(0);
    expect(before.pending).toHaveLength(1);

    const firstUp = await runner.up();
    expect(firstUp).toEqual(['001_initial_core_auth']);

    // Idempotent second run applies zero migrations
    const secondUp = await runner.up();
    expect(secondUp).toEqual([]);

    const mid = await runner.status();
    expect(mid.applied).toHaveLength(1);
    expect(mid.pending).toHaveLength(0);

    const reverted = await runner.down(1);
    expect(reverted).toEqual(['001_initial_core_auth']);

    const after = await runner.status();
    expect(after.applied).toHaveLength(0);
    expect(after.pending).toHaveLength(1);
    expect(executedSql.some((s) => s.includes('DROP TABLE IF EXISTS "sea_auth_users"'))).toBe(true);
  });
});

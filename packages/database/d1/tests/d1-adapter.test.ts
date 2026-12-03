import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createD1Adapter,
  type D1DatabaseLike,
  type D1ExecResult,
  type D1PreparedStatementLike,
  type D1Result,
} from '@sea-auth/d1';
import { SeaAuth, SeaAuthDatabaseError, SeaAuthValidationError } from 'sea-auth';

function createNodeSqliteD1Harness(sqlite: DatabaseSync): D1DatabaseLike {
  sqlite.exec('PRAGMA foreign_keys = ON;');

  const createStatement = (sql: string, boundParams: readonly unknown[] = []): D1PreparedStatementLike => ({
    bind(...values: unknown[]) {
      return createStatement(sql, values);
    },
    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const stmt = sqlite.prepare(sql);
      const row = stmt.get(...(boundParams as SQLInputValue[])) as Record<string, unknown> | undefined;
      if (!row) return null;
      if (colName !== undefined) {
        return (row[colName] ?? null) as T | null;
      }
      return row as T;
    },
    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const stmt = sqlite.prepare(sql);
      const rows = stmt.all(...(boundParams as SQLInputValue[])) as T[];
      return {
        results: rows,
        success: true,
        meta: { rows_read: rows.length },
      };
    },
    async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const stmt = sqlite.prepare(sql);
      const info = stmt.run(...(boundParams as SQLInputValue[]));
      const changes = typeof info.changes === 'bigint' ? Number(info.changes) : info.changes;
      const lastRowId =
        typeof info.lastInsertRowid === 'bigint' ? Number(info.lastInsertRowid) : info.lastInsertRowid;
      return {
        results: [],
        success: true,
        meta: {
          changes,
          last_row_id: lastRowId,
          rows_written: changes,
        },
      };
    },
  });

  return {
    prepare(query: string) {
      return createStatement(query);
    },
    async batch<T = Record<string, unknown>>(
      statements: readonly D1PreparedStatementLike[]
    ): Promise<readonly D1Result<T>[]> {
      sqlite.exec('BEGIN IMMEDIATE;');
      try {
        const results: D1Result<T>[] = [];
        for (const stmt of statements) {
          results.push(await stmt.run<T>());
        }
        sqlite.exec('COMMIT;');
        return results;
      } catch (err) {
        try {
          sqlite.exec('ROLLBACK;');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      }
    },
    async exec(query: string): Promise<D1ExecResult> {
      const started = Date.now();
      sqlite.exec(query);
      return { count: 1, duration: Date.now() - started };
    },
  };
}

const openDbs: DatabaseSync[] = [];

afterEach(() => {
  while (openDbs.length > 0) {
    try {
      openDbs.pop()?.close();
    } catch {
      // Ignore already-closed db
    }
  }
});

describe('@sea-auth/d1 — Cloudflare D1 adapter integration', () => {
  it('supports idempotent SqlMigrationRunner up/status/down and atomic D1 batch execution', async () => {
    const sqlite = new DatabaseSync(':memory:');
    openDbs.push(sqlite);
    const d1 = createNodeSqliteD1Harness(sqlite);
    const adapter = createD1Adapter(d1, { tablePrefix: 'cf_d1_' });

    const health = await adapter.healthCheck!();
    expect(health.ok).toBe(true);

    expect(await adapter.migrations.up()).toEqual(['001_initial_core_auth']);
    expect(await adapter.migrations.up()).toEqual([]);

    const now = new Date().toISOString();
    const results = await adapter.batch([
      d1
        .prepare(
          `INSERT INTO "cf_d1_users" ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`
        )
        .bind('usr_b1', 'batch1@example.com', 1, 'Batch One', now, now),
      d1
        .prepare(
          `INSERT INTO "cf_d1_users" ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`
        )
        .bind('usr_b2', 'batch2@example.com', 0, 'Batch Two', now, now),
    ]);
    expect(results).toHaveLength(2);
    expect((await adapter.users.findByEmail('batch1@example.com'))?.id).toBe('usr_b1');
    expect((await adapter.users.findByEmail('batch2@example.com'))?.id).toBe('usr_b2');

    // Batch failure rolls back all statements atomically
    await expect(
      adapter.batch([
        d1
          .prepare(
            `INSERT INTO "cf_d1_users" ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`
          )
          .bind('usr_b3', 'batch3@example.com', 1, 'Batch Three', now, now),
        d1
          .prepare(
            `INSERT INTO "cf_d1_users" ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`
          )
          .bind('usr_b4', 'batch1@example.com', 1, 'Duplicate Email', now, now),
      ])
    ).rejects.toThrow();

    expect(await adapter.users.findById('usr_b3')).toBeNull();

    // Rollback & re-apply migrations cleanly
    expect(await adapter.migrations.down(1)).toEqual(['001_initial_core_auth']);
    expect(await adapter.migrations.up()).toEqual(['001_initial_core_auth']);
  });

  it('normalizes unique constraint errors, rejects non-string filters, and runs full SeaAuth lifecycle', async () => {
    const sqlite = new DatabaseSync(':memory:');
    openDbs.push(sqlite);
    const adapter = createD1Adapter(createNodeSqliteD1Harness(sqlite), { autoMigrate: true });

    const auth = SeaAuth({
      secret: 'd1_adapter_unit_test_secret_32_bytes_minimum',
      database: adapter,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });

    await auth.init();

    const up = await auth.signUp({
      email: 'd1-user@example.com',
      password: 'StrongD1Password!2026',
      name: 'Cloudflare User',
    });
    expect(up.user.email).toBe('d1-user@example.com');

    await expect(
      adapter.users.create({
        id: 'usr_dup',
        email: 'd1-user@example.com',
        emailVerified: false,
        name: 'Dup',
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );

    await expect(adapter.users.findByEmail({ $ne: '' } as unknown as string)).rejects.toThrow(
      SeaAuthValidationError
    );
  });
});

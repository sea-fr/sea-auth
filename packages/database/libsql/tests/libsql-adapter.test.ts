import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createLibSqlAdapter,
  type LibSqlClientLike,
  type LibSqlResultSet,
  type LibSqlStatement,
  type LibSqlTransactionLike,
} from '@sea-auth/libsql';
import { SeaAuth, SeaAuthDatabaseError, SeaAuthValidationError } from 'sea-auth';

function normalizeStatement(stmt: LibSqlStatement): { sql: string; args: readonly unknown[] } {
  if (typeof stmt === 'string') {
    return { sql: stmt, args: [] };
  }
  return { sql: stmt.sql, args: stmt.args ?? [] };
}

function createNodeSqliteLibSqlHarness(
  sqlite: DatabaseSync,
  options: { readonly onSync?: () => void } = {}
): LibSqlClientLike {
  sqlite.exec('PRAGMA foreign_keys = ON;');

  const execSql = (stmt: LibSqlStatement): LibSqlResultSet => {
    const { sql, args } = normalizeStatement(stmt);
    const trimmed = sql.trim();
    const isSelect = /^(SELECT|PRAGMA|WITH)\b/i.test(trimmed);

    const prepared = sqlite.prepare(sql);
    if (isSelect) {
      const rows = prepared.all(...(args as SQLInputValue[])) as Record<string, unknown>[];
      const columns = rows[0] ? Object.keys(rows[0]) : [];
      return {
        columns,
        rows,
        rowsAffected: 0,
      };
    }

    const info = prepared.run(...(args as SQLInputValue[]));
    const changes = typeof info.changes === 'bigint' ? Number(info.changes) : info.changes;
    const lastInsertRowid =
      typeof info.lastInsertRowid === 'bigint'
        ? info.lastInsertRowid
        : BigInt(info.lastInsertRowid);
    return {
      columns: [],
      rows: [],
      rowsAffected: changes,
      lastInsertRowid,
    };
  };

  return {
    async execute(stmt) {
      return execSql(stmt);
    },
    async batch(stmts) {
      sqlite.exec('BEGIN IMMEDIATE;');
      try {
        const results = stmts.map((s) => execSql(s));
        sqlite.exec('COMMIT;');
        return results;
      } catch (err) {
        sqlite.exec('ROLLBACK;');
        throw err;
      }
    },
    async transaction(mode = 'write'): Promise<LibSqlTransactionLike> {
      sqlite.exec(mode === 'read' ? 'BEGIN;' : 'BEGIN IMMEDIATE;');
      let isClosed = false;
      const tx: LibSqlTransactionLike = {
        get closed() {
          return isClosed;
        },
        async execute(stmt) {
          if (isClosed) throw new Error('Transaction already closed');
          return execSql(stmt);
        },
        async commit() {
          if (isClosed) return;
          sqlite.exec('COMMIT;');
          isClosed = true;
        },
        async rollback() {
          if (isClosed) return;
          sqlite.exec('ROLLBACK;');
          isClosed = true;
        },
        close() {
          if (!isClosed) {
            try {
              sqlite.exec('ROLLBACK;');
            } catch {
              // Ignore if already committed
            }
            isClosed = true;
          }
        },
      };
      return tx;
    },
    async sync() {
      options.onSync?.();
      return { frame_no: 1 };
    },
    close() {
      sqlite.close();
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

describe('@sea-auth/libsql — Embedded replica sync, transactions & migration lifecycle', () => {
  it('invokes client.sync() for embedded replicas and runs idempotent migrations', async () => {
    const sqlite = new DatabaseSync(':memory:');
    openDbs.push(sqlite);
    let syncCount = 0;
    const client = createNodeSqliteLibSqlHarness(sqlite, {
      onSync: () => {
        syncCount += 1;
      },
    });

    const adapter = createLibSqlAdapter(client, { tablePrefix: 'turso_' });
    await adapter.connect?.();
    expect(await adapter.migrations.up()).toEqual(['001_initial_core_auth']);
    expect(await adapter.migrations.up()).toEqual([]);

    await adapter.sync();
    expect(syncCount).toBe(1);

    expect(await adapter.migrations.down(1)).toEqual(['001_initial_core_auth']);
    expect(await adapter.migrations.up()).toEqual(['001_initial_core_auth']);
  });

  it('commits and rolls back interactive transactions, maps conflicts, and runs SeaAuth lifecycle', async () => {
    const sqlite = new DatabaseSync(':memory:');
    openDbs.push(sqlite);
    const adapter = createLibSqlAdapter(createNodeSqliteLibSqlHarness(sqlite), { autoMigrate: true });

    const auth = SeaAuth({
      secret: 'libsql_adapter_unit_test_secret_32_bytes_ok',
      database: adapter,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });

    await auth.init();

    const up = await auth.signUp({
      email: 'turso@example.com',
      password: 'TursoStrongPassword!2026',
      name: 'Turso User',
    });
    expect(up.user.email).toBe('turso@example.com');

    await expect(
      adapter.users.create({
        id: 'usr_dup',
        email: 'turso@example.com',
        emailVerified: false,
        name: 'Dup',
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );

    await expect(
      adapter.transaction!(async (tx) => {
        await tx.users.create({
          id: 'usr_rb',
          email: 'rb@example.com',
          emailVerified: false,
          name: null,
          passwordHash: null,
          passwordUpdatedAt: null,
        });
        throw new Error('rollback turso tx');
      })
    ).rejects.toThrow('rollback turso tx');

    expect(await adapter.users.findById('usr_rb')).toBeNull();

    await expect(adapter.users.findByEmail({ $gt: '' } as unknown as string)).rejects.toThrow(
      SeaAuthValidationError
    );
  });
});

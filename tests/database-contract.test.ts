import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { createMemoryAdapter } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import {
  createD1Adapter,
  type D1DatabaseLike,
  type D1PreparedStatementLike,
  type D1Result,
} from '@sea-auth/d1';
import {
  createLibSqlAdapter,
  type LibSqlClientLike,
  type LibSqlResultSet,
  type LibSqlStatement,
  type LibSqlTransactionLike,
} from '@sea-auth/libsql';
import { runSharedDalContractSuite } from './shared-dal-contract';

runSharedDalContractSuite({
  suiteName: 'Core Memory Adapter',
  createAdapter: () => createMemoryAdapter(),
  expectAccounts: true,
  expectTransactions: true,
});

let nativeDb: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: 'Native @sea-auth/sqlite (real node:sqlite)',
  async createAdapter() {
    nativeDb = new DatabaseSync(':memory:');
    const adapter = createSqliteAdapter(nativeDb);
    await adapter.migrations.up();
    return adapter;
  },
  cleanup() {
    nativeDb = undefined;
  },
  expectAccounts: false,
  expectTransactions: true,
});

function createD1Harness(sqlite: DatabaseSync): D1DatabaseLike {
  sqlite.exec('PRAGMA foreign_keys = ON;');
  const makeStmt = (sql: string, params: readonly unknown[] = []): D1PreparedStatementLike => ({
    bind: (...values: unknown[]) => makeStmt(sql, values),
    first: async <T = Record<string, unknown>>(col?: string) => {
      const row = sqlite.prepare(sql).get(...(params as SQLInputValue[])) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      return (col !== undefined ? (row[col] ?? null) : row) as T | null;
    },
    all: async <T = Record<string, unknown>>(): Promise<D1Result<T>> => ({
      results: sqlite.prepare(sql).all(...(params as SQLInputValue[])) as T[],
      success: true,
    }),
    run: async <T = Record<string, unknown>>(): Promise<D1Result<T>> => {
      const info = sqlite.prepare(sql).run(...(params as SQLInputValue[]));
      const changes = typeof info.changes === 'bigint' ? Number(info.changes) : info.changes;
      return { results: [], success: true, meta: { changes } };
    },
  });
  return {
    prepare: (q) => makeStmt(q),
    batch: async <T = Record<string, unknown>>(stmts: readonly D1PreparedStatementLike[]) => {
      const results: D1Result<T>[] = [];
      for (const s of stmts) results.push(await s.run<T>());
      return results;
    },
  };
}

let d1Sqlite: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: 'Edge @sea-auth/d1 (Cloudflare D1)',
  async createAdapter() {
    d1Sqlite = new DatabaseSync(':memory:');
    const adapter = createD1Adapter(createD1Harness(d1Sqlite), { autoMigrate: true });
    await adapter.connect?.();
    return adapter;
  },
  cleanup() {
    try {
      d1Sqlite?.close();
    } catch {
      // Ignore already-closed db
    }
    d1Sqlite = undefined;
  },
  expectAccounts: false,
  expectTransactions: false,
});

function createLibSqlHarness(sqlite: DatabaseSync): LibSqlClientLike {
  sqlite.exec('PRAGMA foreign_keys = ON;');
  const execSql = (stmt: LibSqlStatement): LibSqlResultSet => {
    const { sql, args } = typeof stmt === 'string' ? { sql: stmt, args: [] } : { sql: stmt.sql, args: stmt.args ?? [] };
    const isSelect = /^(SELECT|PRAGMA|WITH)\b/i.test(sql.trim());
    const prepared = sqlite.prepare(sql);
    if (isSelect) {
      const rows = prepared.all(...(args as SQLInputValue[])) as Record<string, unknown>[];
      return { columns: rows[0] ? Object.keys(rows[0]) : [], rows, rowsAffected: 0 };
    }
    const info = prepared.run(...(args as SQLInputValue[]));
    const changes = typeof info.changes === 'bigint' ? Number(info.changes) : info.changes;
    return { columns: [], rows: [], rowsAffected: changes };
  };
  return {
    execute: async (stmt) => execSql(stmt),
    transaction: async (mode = 'write'): Promise<LibSqlTransactionLike> => {
      sqlite.exec(mode === 'read' ? 'BEGIN;' : 'BEGIN IMMEDIATE;');
      let closed = false;
      return {
        get closed() {
          return closed;
        },
        execute: async (stmt) => execSql(stmt),
        commit: async () => {
          if (!closed) {
            sqlite.exec('COMMIT;');
            closed = true;
          }
        },
        rollback: async () => {
          if (!closed) {
            sqlite.exec('ROLLBACK;');
            closed = true;
          }
        },
        close: () => {
          if (!closed) {
            try {
              sqlite.exec('ROLLBACK;');
            } catch {
              // Ignore
            }
            closed = true;
          }
        },
      };
    },
    close: () => sqlite.close(),
  };
}

let libsqlDb: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: 'Edge @sea-auth/libsql (Turso / libSQL)',
  async createAdapter() {
    libsqlDb = new DatabaseSync(':memory:');
    const adapter = createLibSqlAdapter(createLibSqlHarness(libsqlDb), { autoMigrate: true });
    await adapter.connect?.();
    return adapter;
  },
  cleanup() {
    libsqlDb = undefined;
  },
  expectAccounts: false,
  expectTransactions: true,
});


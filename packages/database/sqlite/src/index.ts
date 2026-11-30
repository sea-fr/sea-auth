import {
  SqlMigrationRunner,
  assertStrictString,
  mapSessionRow,
  mapUserRow,
  mapVerificationTokenRow,
  resolveTableNames,
  serializeJsonColumn,
  type TableNameOptions,
} from '@sea-auth/adapters';
import {
  SeaAuthDatabaseError,
  SeaAuthError,
  type CoreDatabaseAdapter,
  type CreateSessionInput,
  type CreateUserInput,
  type CreateVerificationTokenInput,
  type SessionRecord,
  type UpdateSessionInput,
  type UpdateUserInput,
  type UserRecord,
  type VerificationTokenPurpose,
  type VerificationTokenRecord,
} from 'sea-auth';

export interface SqliteRunResult {
  readonly changes: number | bigint;
}

export interface SqliteStatementLike {
  run(...params: unknown[]): SqliteRunResult;
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Record<string, unknown>[];
}

/**
 * Minimal synchronous SQLite driver interface satisfied natively by
 * Node.js `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`.
 */
export interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close?(): void;
}

export interface SqliteAdapterOptions extends TableNameOptions {
  /** Automatically enable `PRAGMA foreign_keys = ON`. Default: true. */
  readonly enableForeignKeys?: boolean;
  /** Automatically run pending migrations during `connect()`. Default: false. */
  readonly autoMigrate?: boolean;
}

export interface SqliteDatabaseAdapter extends CoreDatabaseAdapter {
  readonly migrations: SqlMigrationRunner;
}

function isUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const candidate = err as { code?: string; errcode?: number; message?: string };
  if (candidate.code === 'SQLITE_CONSTRAINT_UNIQUE' || candidate.errcode === 2067) {
    return true;
  }
  const msg = candidate.message ?? '';
  return /UNIQUE constraint failed/i.test(msg);
}

function wrapSqliteError(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isUniqueConstraintError(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: unique constraint violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function changesCount(res: SqliteRunResult): number {
  return typeof res.changes === 'bigint' ? Number(res.changes) : res.changes;
}

/**
 * Creates a production-grade SQLite `CoreDatabaseAdapter` with parameterized prepared statements,
 * cascading foreign keys, atomic token consumption, transactions, and built-in migrations.
 */
export function createSqliteAdapter(
  db: SqliteDatabaseLike,
  options: SqliteAdapterOptions = {}
): SqliteDatabaseAdapter {
  const tables = resolveTableNames(options);
  const enableForeignKeys = options.enableForeignKeys ?? true;
  const q = (id: string) => `"${id}"`;
  let txDepth = 0;

  if (enableForeignKeys) {
    db.exec('PRAGMA foreign_keys = ON;');
  }

  const migrations = new SqlMigrationRunner(
    {
      dialect: 'sqlite',
      execute(sql, params) {
        if (params && params.length > 0) {
          db.prepare(sql).run(...params);
        } else {
          db.exec(sql);
        }
      },
      query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        const stmt = db.prepare(sql);
        return (params && params.length > 0 ? stmt.all(...params) : stmt.all()) as TRow[];
      },
    },
    options
  );

  const adapter: SqliteDatabaseAdapter = {
    name: '@sea-auth/sqlite',
    dialect: 'sqlite',
    supportsTransactions: true,
    migrations,

    async connect() {
      if (enableForeignKeys) {
        db.exec('PRAGMA foreign_keys = ON;');
      }
      if (options.autoMigrate) {
        await migrations.up();
      }
    },

    disconnect() {
      db.close?.();
    },

    healthCheck() {
      const started = Date.now();
      try {
        db.prepare('SELECT 1 AS ok').get();
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      const savepointName = `sp_sea_auth_${txDepth + 1}`;
      const isOuter = txDepth === 0;
      txDepth += 1;

      try {
        db.exec(isOuter ? 'BEGIN IMMEDIATE;' : `SAVEPOINT ${savepointName};`);
        const result = await fn(adapter);
        db.exec(isOuter ? 'COMMIT;' : `RELEASE SAVEPOINT ${savepointName};`);
        return result;
      } catch (err) {
        try {
          db.exec(isOuter ? 'ROLLBACK;' : `ROLLBACK TO SAVEPOINT ${savepointName};`);
        } catch {
          // Preserve original error if rollback itself fails
        }
        throw err;
      } finally {
        txDepth -= 1;
      }
    },

    users: {
      create(input: CreateUserInput): UserRecord {
        const nowIso = new Date().toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            assertStrictString(input.id, 'id'),
            assertStrictString(input.email, 'email'),
            input.emailVerified ? 1 : 0,
            input.name,
            input.passwordHash,
            input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
            serializeJsonColumn(input.metadata),
            nowIso,
            nowIso
          );
          const row = db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`)
            .get(input.id);
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted user row could not be read.');
          }
          return mapUserRow(row);
        } catch (err) {
          wrapSqliteError(err, 'users.create');
        }
      },

      findById(id: string): UserRecord | null {
        try {
          const row = db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`)
            .get(assertStrictString(id, 'id'));
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'users.findById');
        }
      },

      findByEmail(normalizedEmail: string): UserRecord | null {
        try {
          const row = db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "email" = ?`)
            .get(assertStrictString(normalizedEmail, 'email'));
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'users.findByEmail');
        }
      },

      update(id: string, data: UpdateUserInput): UserRecord | null {
        const sets: string[] = [];
        const params: unknown[] = [];

        if (data.email !== undefined) {
          sets.push('"email" = ?');
          params.push(assertStrictString(data.email, 'email'));
        }
        if (data.emailVerified !== undefined) {
          sets.push('"email_verified" = ?');
          params.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== undefined) {
          sets.push('"name" = ?');
          params.push(data.name);
        }
        if (data.passwordHash !== undefined) {
          sets.push('"password_hash" = ?');
          params.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== undefined) {
          sets.push('"password_updated_at" = ?');
          params.push(data.passwordUpdatedAt ? data.passwordUpdatedAt.toISOString() : null);
        }
        if (data.metadata !== undefined) {
          sets.push('"metadata" = ?');
          params.push(serializeJsonColumn(data.metadata));
        }

        sets.push('"updated_at" = ?');
        params.push(new Date().toISOString());
        params.push(assertStrictString(id, 'id'));

        try {
          const res = db
            .prepare(`UPDATE ${q(tables.users)} SET ${sets.join(', ')} WHERE "id" = ?`)
            .run(...params);
          if (changesCount(res) === 0) return null;
          const row = db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`).get(id);
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'users.update');
        }
      },

      delete(id: string): boolean {
        try {
          const res = db
            .prepare(`DELETE FROM ${q(tables.users)} WHERE "id" = ?`)
            .run(assertStrictString(id, 'id'));
          return changesCount(res) > 0;
        } catch (err) {
          wrapSqliteError(err, 'users.delete');
        }
      },
    },

    sessions: {
      create(input: CreateSessionInput): SessionRecord {
        const nowIso = new Date().toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
          ).run(
            assertStrictString(input.id, 'id'),
            assertStrictString(input.userId, 'userId'),
            assertStrictString(input.tokenHash, 'tokenHash'),
            input.expiresAt.toISOString(),
            input.absoluteExpiresAt.toISOString(),
            nowIso,
            nowIso,
            input.ipAddress ?? null,
            input.userAgent ?? null,
            serializeJsonColumn(input.device),
            serializeJsonColumn(input.metadata)
          );
          const row = db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`)
            .get(input.id);
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted session row could not be read.');
          }
          return mapSessionRow(row);
        } catch (err) {
          wrapSqliteError(err, 'sessions.create');
        }
      },

      findById(id: string): SessionRecord | null {
        try {
          const row = db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`)
            .get(assertStrictString(id, 'id'));
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'sessions.findById');
        }
      },

      findByTokenHash(tokenHash: string): SessionRecord | null {
        try {
          const row = db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ?`)
            .get(assertStrictString(tokenHash, 'tokenHash'));
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'sessions.findByTokenHash');
        }
      },

      findByUserId(userId: string): readonly SessionRecord[] {
        try {
          const rows = db
            .prepare(
              `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`
            )
            .all(assertStrictString(userId, 'userId'));
          return rows.map(mapSessionRow);
        } catch (err) {
          wrapSqliteError(err, 'sessions.findByUserId');
        }
      },

      update(id: string, data: UpdateSessionInput): SessionRecord | null {
        const sets: string[] = [];
        const params: unknown[] = [];

        if (data.tokenHash !== undefined) {
          sets.push('"token_hash" = ?');
          params.push(assertStrictString(data.tokenHash, 'tokenHash'));
        }
        if (data.expiresAt !== undefined) {
          sets.push('"expires_at" = ?');
          params.push(data.expiresAt.toISOString());
        }
        if (data.lastActiveAt !== undefined) {
          sets.push('"last_active_at" = ?');
          params.push(data.lastActiveAt.toISOString());
        }
        if (data.ipAddress !== undefined) {
          sets.push('"ip_address" = ?');
          params.push(data.ipAddress);
        }
        if (data.userAgent !== undefined) {
          sets.push('"user_agent" = ?');
          params.push(data.userAgent);
        }
        if (data.device !== undefined) {
          sets.push('"device" = ?');
          params.push(serializeJsonColumn(data.device));
        }
        if (data.revokedAt !== undefined) {
          sets.push('"revoked_at" = ?');
          params.push(data.revokedAt ? data.revokedAt.toISOString() : null);
        }

        if (sets.length === 0) {
          return adapter.sessions.findById(id) as SessionRecord | null;
        }

        params.push(assertStrictString(id, 'id'));
        try {
          const res = db
            .prepare(`UPDATE ${q(tables.sessions)} SET ${sets.join(', ')} WHERE "id" = ?`)
            .run(...params);
          if (changesCount(res) === 0) return null;
          const row = db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`).get(id);
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'sessions.update');
        }
      },

      delete(id: string): boolean {
        try {
          const res = db
            .prepare(`DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`)
            .run(assertStrictString(id, 'id'));
          return changesCount(res) > 0;
        } catch (err) {
          wrapSqliteError(err, 'sessions.delete');
        }
      },

      deleteByUserId(userId: string, exceptSessionId?: string): number {
        try {
          if (exceptSessionId !== undefined) {
            const res = db
              .prepare(
                `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`
              )
              .run(
                assertStrictString(userId, 'userId'),
                assertStrictString(exceptSessionId, 'exceptSessionId')
              );
            return changesCount(res);
          }
          const res = db
            .prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`)
            .run(assertStrictString(userId, 'userId'));
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, 'sessions.deleteByUserId');
        }
      },

      deleteExpired(now: Date): number {
        const nowIso = now.toISOString();
        try {
          const res = db
            .prepare(
              `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`
            )
            .run(nowIso, nowIso);
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, 'sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      create(input: CreateVerificationTokenInput): VerificationTokenRecord {
        const nowIso = new Date().toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
          ).run(
            assertStrictString(input.id, 'id'),
            assertStrictString(input.userId, 'userId'),
            assertStrictString(input.identifier, 'identifier'),
            assertStrictString(input.purpose, 'purpose'),
            assertStrictString(input.tokenHash, 'tokenHash'),
            input.expiresAt.toISOString(),
            nowIso
          );
          const row = db
            .prepare(`SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ?`)
            .get(input.id);
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted token row could not be read.');
          }
          return mapVerificationTokenRow(row);
        } catch (err) {
          wrapSqliteError(err, 'verificationTokens.create');
        }
      },

      findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): VerificationTokenRecord | null {
        try {
          const row = db
            .prepare(
              `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ?`
            )
            .get(assertStrictString(tokenHash, 'tokenHash'), assertStrictString(purpose, 'purpose'));
          return row ? mapVerificationTokenRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'verificationTokens.findByTokenHash');
        }
      },

      consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): VerificationTokenRecord | null {
        const nowIso = now.toISOString();
        const safeHash = assertStrictString(tokenHash, 'tokenHash');
        const safePurpose = assertStrictString(purpose, 'purpose');

        try {
          const res = db
            .prepare(
              `UPDATE ${q(tables.verificationTokens)}
               SET "consumed_at" = ?
               WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`
            )
            .run(nowIso, safeHash, safePurpose, nowIso);
          if (changesCount(res) !== 1) return null;

          const row = db
            .prepare(
              `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ?`
            )
            .get(safeHash, safePurpose);
          return row ? mapVerificationTokenRow(row) : null;
        } catch (err) {
          wrapSqliteError(err, 'verificationTokens.consumeByTokenHash');
        }
      },

      deleteByUserAndPurpose(userId: string, purpose: VerificationTokenPurpose): number {
        try {
          const res = db
            .prepare(
              `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`
            )
            .run(assertStrictString(userId, 'userId'), assertStrictString(purpose, 'purpose'));
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, 'verificationTokens.deleteByUserAndPurpose');
        }
      },

      deleteExpired(now: Date): number {
        const nowIso = now.toISOString();
        try {
          const res = db
            .prepare(
              `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`
            )
            .run(nowIso);
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, 'verificationTokens.deleteExpired');
        }
      },
    },
  };

  return adapter;
}

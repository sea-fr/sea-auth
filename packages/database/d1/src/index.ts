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

export interface D1Meta {
  readonly duration?: number;
  readonly changes?: number;
  readonly last_row_id?: number;
  readonly rows_read?: number;
  readonly rows_written?: number;
  readonly [key: string]: unknown;
}

export interface D1Result<TRow = Record<string, unknown>> {
  readonly results?: readonly TRow[];
  readonly success: boolean;
  readonly meta?: D1Meta;
  readonly error?: string;
}

export interface D1ExecResult {
  readonly count: number;
  readonly duration: number;
}

/**
 * Structural Cloudflare D1 `D1PreparedStatement` interface.
 * Matches `@cloudflare/workers-types` natively with zero ambient global dependency.
 */
export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

/**
 * Minimal Cloudflare D1 binding interface (`env.DB`).
 */
export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = Record<string, unknown>>(
    statements: readonly D1PreparedStatementLike[]
  ): Promise<readonly D1Result<T>[]>;
  exec?(query: string): Promise<D1ExecResult>;
}

export interface D1AdapterOptions extends TableNameOptions {
  /** Automatically run pending migrations during `connect()`. Default: false. */
  readonly autoMigrate?: boolean;
}

export interface D1DatabaseAdapter extends CoreDatabaseAdapter {
  readonly migrations: SqlMigrationRunner;
  /** Executes multiple prepared statements atomically via Cloudflare D1 `db.batch()`. */
  batch<T = Record<string, unknown>>(
    statements: readonly D1PreparedStatementLike[]
  ): Promise<readonly D1Result<T>[]>;
}

function isD1UniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const candidate = err as {
    code?: unknown;
    errcode?: unknown;
    message?: unknown;
    cause?: unknown;
  };
  if (candidate.code === 'SQLITE_CONSTRAINT_UNIQUE' || candidate.errcode === 2067) {
    return true;
  }
  if (typeof candidate.message === 'string' && /UNIQUE constraint failed/i.test(candidate.message)) {
    return true;
  }
  if (candidate.cause) {
    return isD1UniqueConstraintError(candidate.cause);
  }
  return false;
}

function wrapD1Error(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isD1UniqueConstraintError(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: unique constraint violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function d1ChangesCount(result: D1Result<unknown>): number {
  const changes = result.meta?.changes;
  return typeof changes === 'number' ? changes : 0;
}

/**
 * Creates a Cloudflare D1 `CoreDatabaseAdapter` using native Web Standard `D1Database`
 * prepared statements, parameterized `?` bindings, atomic token consumption, and versioned migrations.
 */
export function createD1Adapter(
  db: D1DatabaseLike,
  options: D1AdapterOptions = {}
): D1DatabaseAdapter {
  const tables = resolveTableNames(options);
  const q = (id: string) => `"${id}"`;

  const migrations = new SqlMigrationRunner(
    {
      dialect: 'sqlite',
      async execute(sql, params) {
        if (params && params.length > 0) {
          await db.prepare(sql).bind(...params).run();
          return;
        }
        try {
          await db.prepare(sql).run();
        } catch (err) {
          if (db.exec) {
            await db.exec(sql);
            return;
          }
          throw err;
        }
      },
      async query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        const stmt = params && params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);
        const res = await stmt.all<TRow>();
        return res.results ?? [];
      },
    },
    options
  );

  const adapter: D1DatabaseAdapter = {
    name: '@sea-auth/d1',
    dialect: 'sqlite',
    supportsTransactions: false,
    migrations,

    batch<T = Record<string, unknown>>(statements: readonly D1PreparedStatementLike[]) {
      return db.batch<T>(statements);
    },

    async connect() {
      if (options.autoMigrate) {
        await migrations.up();
      }
    },

    async disconnect() {
      // Cloudflare D1 bindings are request-scoped runtime handles; no explicit close required.
    },

    async healthCheck() {
      const started = Date.now();
      try {
        await db.prepare('SELECT 1 AS ok').first();
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await db
            .prepare(
              `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
            )
            .bind(
              safeId,
              assertStrictString(input.email, 'email'),
              input.emailVerified ? 1 : 0,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
              serializeJsonColumn(input.metadata),
              nowIso,
              nowIso
            )
            .run();

          const row = await db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`)
            .bind(safeId)
            .first();
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'D1 INSERT completed but user row could not be read.'
            );
          }
          return mapUserRow(row);
        } catch (err) {
          wrapD1Error(err, 'd1.users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`)
            .bind(assertStrictString(id, 'id'))
            .first();
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "email" = ? LIMIT 1`)
            .bind(assertStrictString(normalizedEmail, 'email'))
            .first();
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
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

        const safeId = assertStrictString(id, 'id');
        sets.push('"updated_at" = ?');
        params.push(new Date().toISOString());
        params.push(safeId);

        try {
          const res = await db
            .prepare(`UPDATE ${q(tables.users)} SET ${sets.join(', ')} WHERE "id" = ?`)
            .bind(...params)
            .run();
          if (d1ChangesCount(res) === 0) return null;
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`)
            .bind(safeId)
            .first();
          return row ? mapUserRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await db
            .prepare(`DELETE FROM ${q(tables.users)} WHERE "id" = ?`)
            .bind(assertStrictString(id, 'id'))
            .run();
          return d1ChangesCount(res) > 0;
        } catch (err) {
          wrapD1Error(err, 'd1.users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await db
            .prepare(
              `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
            )
            .bind(
              safeId,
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
            )
            .run();

          const row = await db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`)
            .bind(safeId)
            .first();
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'D1 INSERT completed but session row could not be read.'
            );
          }
          return mapSessionRow(row);
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`)
            .bind(assertStrictString(id, 'id'))
            .first();
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ? LIMIT 1`)
            .bind(assertStrictString(tokenHash, 'tokenHash'))
            .first();
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const res = await db
            .prepare(
              `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`
            )
            .bind(assertStrictString(userId, 'userId'))
            .all();
          return (res.results ?? []).map(mapSessionRow);
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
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

        const safeId = assertStrictString(id, 'id');
        if (sets.length === 0) {
          return adapter.sessions.findById(safeId);
        }

        params.push(safeId);
        try {
          const res = await db
            .prepare(`UPDATE ${q(tables.sessions)} SET ${sets.join(', ')} WHERE "id" = ?`)
            .bind(...params)
            .run();
          if (d1ChangesCount(res) === 0) return null;
          const row = await db
            .prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`)
            .bind(safeId)
            .first();
          return row ? mapSessionRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await db
            .prepare(`DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`)
            .bind(assertStrictString(id, 'id'))
            .run();
          return d1ChangesCount(res) > 0;
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          if (exceptSessionId !== undefined) {
            const res = await db
              .prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`)
              .bind(
                assertStrictString(userId, 'userId'),
                assertStrictString(exceptSessionId, 'exceptSessionId')
              )
              .run();
            return d1ChangesCount(res);
          }
          const res = await db
            .prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`)
            .bind(assertStrictString(userId, 'userId'))
            .run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        const nowIso = now.toISOString();
        try {
          const res = await db
            .prepare(
              `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`
            )
            .bind(nowIso, nowIso)
            .run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, 'd1.sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await db
            .prepare(
              `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
            )
            .bind(
              safeId,
              assertStrictString(input.userId, 'userId'),
              assertStrictString(input.identifier, 'identifier'),
              assertStrictString(input.purpose, 'purpose'),
              assertStrictString(input.tokenHash, 'tokenHash'),
              input.expiresAt.toISOString(),
              nowIso
            )
            .run();

          const row = await db
            .prepare(`SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ? LIMIT 1`)
            .bind(safeId)
            .first();
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'D1 INSERT completed but verification token row could not be read.'
            );
          }
          return mapVerificationTokenRow(row);
        } catch (err) {
          wrapD1Error(err, 'd1.verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const row = await db
            .prepare(
              `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`
            )
            .bind(assertStrictString(tokenHash, 'tokenHash'), assertStrictString(purpose, 'purpose'))
            .first();
          return row ? mapVerificationTokenRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.verificationTokens.findByTokenHash');
        }
      },

      async consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): Promise<VerificationTokenRecord | null> {
        const nowIso = now.toISOString();
        const safeHash = assertStrictString(tokenHash, 'tokenHash');
        const safePurpose = assertStrictString(purpose, 'purpose');

        try {
          const res = await db
            .prepare(
              `UPDATE ${q(tables.verificationTokens)}
               SET "consumed_at" = ?
               WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`
            )
            .bind(nowIso, safeHash, safePurpose, nowIso)
            .run();
          if (d1ChangesCount(res) !== 1) return null;

          const row = await db
            .prepare(
              `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`
            )
            .bind(safeHash, safePurpose)
            .first();
          return row ? mapVerificationTokenRow(row) : null;
        } catch (err) {
          wrapD1Error(err, 'd1.verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const res = await db
            .prepare(
              `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`
            )
            .bind(assertStrictString(userId, 'userId'), assertStrictString(purpose, 'purpose'))
            .run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, 'd1.verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        const nowIso = now.toISOString();
        try {
          const res = await db
            .prepare(
              `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`
            )
            .bind(nowIso)
            .run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, 'd1.verificationTokens.deleteExpired');
        }
      },
    },
  };

  return adapter;
}

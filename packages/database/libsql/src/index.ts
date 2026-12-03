import {
  SqlMigrationRunner,
  assertStrictString,
  mapSessionRow,
  mapUserRow,
  mapVerificationTokenRow,
  resolveTableNames,
  serializeJsonColumn,
  type ResolvedTableNames,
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

export type LibSqlTransactionMode = 'write' | 'read' | 'deferred';

export type LibSqlStatement =
  | string
  | {
      readonly sql: string;
      readonly args?: readonly unknown[];
    };

export interface LibSqlResultSet {
  readonly columns: readonly string[];
  readonly rows: readonly Readonly<Record<string, unknown>>[];
  readonly rowsAffected: number;
  readonly lastInsertRowid?: bigint | undefined;
}

export interface LibSqlExecutorLike {
  execute(stmt: LibSqlStatement): Promise<LibSqlResultSet>;
  batch?(
    stmts: readonly LibSqlStatement[],
    mode?: LibSqlTransactionMode
  ): Promise<readonly LibSqlResultSet[]>;
}

export interface LibSqlTransactionLike extends LibSqlExecutorLike {
  commit(): Promise<void>;
  rollback(): Promise<void>;
  close(): void;
  readonly closed?: boolean;
}

/**
 * Minimal Turso / `@libsql/client` contract satisfied by HTTP, WebSocket,
 * local file, and embedded replica clients (`@libsql/client` and `@libsql/client/web`).
 */
export interface LibSqlClientLike extends LibSqlExecutorLike {
  transaction?(mode?: LibSqlTransactionMode): Promise<LibSqlTransactionLike>;
  executeMultiple?(sql: string): Promise<void>;
  sync?(): Promise<unknown>;
  close?(): void;
}

export interface LibSqlAdapterOptions extends TableNameOptions {
  /** Automatically enable `PRAGMA foreign_keys = ON`. Default: true. */
  readonly enableForeignKeys?: boolean;
  /** Automatically run pending migrations during `connect()`. Default: false. */
  readonly autoMigrate?: boolean;
}

export interface LibSqlDatabaseAdapter extends CoreDatabaseAdapter {
  readonly migrations: SqlMigrationRunner;
  /** Synchronizes an embedded Turso replica with the primary remote database if supported. */
  sync(): Promise<void>;
}

function isLibSqlUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const candidate = err as {
    code?: unknown;
    errcode?: unknown;
    message?: unknown;
    cause?: unknown;
  };
  if (
    candidate.code === 'SQLITE_CONSTRAINT_UNIQUE' ||
    candidate.code === 'SQLITE_CONSTRAINT' ||
    candidate.errcode === 2067
  ) {
    return true;
  }
  if (
    typeof candidate.message === 'string' &&
    /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE/i.test(candidate.message)
  ) {
    return true;
  }
  if (candidate.cause) {
    return isLibSqlUniqueConstraintError(candidate.cause);
  }
  return false;
}

function wrapLibSqlError(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isLibSqlUniqueConstraintError(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: unique constraint violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function createRepositories(
  executor: LibSqlExecutorLike,
  tables: ResolvedTableNames
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> {
  const q = (id: string) => `"${id}"`;

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            args: [
              safeId,
              assertStrictString(input.email, 'email'),
              input.emailVerified ? 1 : 0,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
              serializeJsonColumn(input.metadata),
              nowIso,
              nowIso,
            ],
          });

          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'libSQL INSERT completed but user row could not be read.'
            );
          }
          return mapUserRow(row);
        } catch (err) {
          wrapLibSqlError(err, 'libsql.users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [assertStrictString(id, 'id')],
          });
          return res.rows[0] ? mapUserRow(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "email" = ? LIMIT 1`,
            args: [assertStrictString(normalizedEmail, 'email')],
          });
          return res.rows[0] ? mapUserRow(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
        const sets: string[] = [];
        const args: unknown[] = [];

        if (data.email !== undefined) {
          sets.push('"email" = ?');
          args.push(assertStrictString(data.email, 'email'));
        }
        if (data.emailVerified !== undefined) {
          sets.push('"email_verified" = ?');
          args.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== undefined) {
          sets.push('"name" = ?');
          args.push(data.name);
        }
        if (data.passwordHash !== undefined) {
          sets.push('"password_hash" = ?');
          args.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== undefined) {
          sets.push('"password_updated_at" = ?');
          args.push(data.passwordUpdatedAt ? data.passwordUpdatedAt.toISOString() : null);
        }
        if (data.metadata !== undefined) {
          sets.push('"metadata" = ?');
          args.push(serializeJsonColumn(data.metadata));
        }

        const safeId = assertStrictString(id, 'id');
        sets.push('"updated_at" = ?');
        args.push(new Date().toISOString());
        args.push(safeId);

        try {
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.users)} SET ${sets.join(', ')} WHERE "id" = ?`,
            args,
          });
          if (res.rowsAffected === 0) return null;

          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          return lookup.rows[0] ? mapUserRow(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.users)} WHERE "id" = ?`,
            args: [assertStrictString(id, 'id')],
          });
          return res.rowsAffected > 0;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
            args: [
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
              serializeJsonColumn(input.metadata),
            ],
          });

          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'libSQL INSERT completed but session row could not be read.'
            );
          }
          return mapSessionRow(row);
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [assertStrictString(id, 'id')],
          });
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ? LIMIT 1`,
            args: [assertStrictString(tokenHash, 'tokenHash')],
          });
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`,
            args: [assertStrictString(userId, 'userId')],
          });
          return res.rows.map(mapSessionRow);
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
        const sets: string[] = [];
        const args: unknown[] = [];

        if (data.tokenHash !== undefined) {
          sets.push('"token_hash" = ?');
          args.push(assertStrictString(data.tokenHash, 'tokenHash'));
        }
        if (data.expiresAt !== undefined) {
          sets.push('"expires_at" = ?');
          args.push(data.expiresAt.toISOString());
        }
        if (data.lastActiveAt !== undefined) {
          sets.push('"last_active_at" = ?');
          args.push(data.lastActiveAt.toISOString());
        }
        if (data.ipAddress !== undefined) {
          sets.push('"ip_address" = ?');
          args.push(data.ipAddress);
        }
        if (data.userAgent !== undefined) {
          sets.push('"user_agent" = ?');
          args.push(data.userAgent);
        }
        if (data.device !== undefined) {
          sets.push('"device" = ?');
          args.push(serializeJsonColumn(data.device));
        }
        if (data.revokedAt !== undefined) {
          sets.push('"revoked_at" = ?');
          args.push(data.revokedAt ? data.revokedAt.toISOString() : null);
        }

        const safeId = assertStrictString(id, 'id');
        if (sets.length === 0) {
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          return lookup.rows[0] ? mapSessionRow(lookup.rows[0]) : null;
        }

        args.push(safeId);
        try {
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.sessions)} SET ${sets.join(', ')} WHERE "id" = ?`,
            args,
          });
          if (res.rowsAffected === 0) return null;
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          return lookup.rows[0] ? mapSessionRow(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`,
            args: [assertStrictString(id, 'id')],
          });
          return res.rowsAffected > 0;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          if (exceptSessionId !== undefined) {
            const res = await executor.execute({
              sql: `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`,
              args: [
                assertStrictString(userId, 'userId'),
                assertStrictString(exceptSessionId, 'exceptSessionId'),
              ],
            });
            return res.rowsAffected;
          }
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`,
            args: [assertStrictString(userId, 'userId')],
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        const nowIso = now.toISOString();
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`,
            args: [nowIso, nowIso],
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const nowIso = new Date().toISOString();
        const safeId = assertStrictString(input.id, 'id');
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
            args: [
              safeId,
              assertStrictString(input.userId, 'userId'),
              assertStrictString(input.identifier, 'identifier'),
              assertStrictString(input.purpose, 'purpose'),
              assertStrictString(input.tokenHash, 'tokenHash'),
              input.expiresAt.toISOString(),
              nowIso,
            ],
          });

          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ? LIMIT 1`,
            args: [safeId],
          });
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'libSQL INSERT completed but verification token row could not be read.'
            );
          }
          return mapVerificationTokenRow(row);
        } catch (err) {
          wrapLibSqlError(err, 'libsql.verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`,
            args: [
              assertStrictString(tokenHash, 'tokenHash'),
              assertStrictString(purpose, 'purpose'),
            ],
          });
          return res.rows[0] ? mapVerificationTokenRow(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.verificationTokens.findByTokenHash');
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
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.verificationTokens)}
                  SET "consumed_at" = ?
                  WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`,
            args: [nowIso, safeHash, safePurpose, nowIso],
          });
          if (res.rowsAffected !== 1) return null;

          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`,
            args: [safeHash, safePurpose],
          });
          return lookup.rows[0] ? mapVerificationTokenRow(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`,
            args: [assertStrictString(userId, 'userId'), assertStrictString(purpose, 'purpose')],
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        const nowIso = now.toISOString();
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`,
            args: [nowIso],
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, 'libsql.verificationTokens.deleteExpired');
        }
      },
    },
  };
}

/**
 * Creates a Turso / libSQL `CoreDatabaseAdapter` supporting HTTP (`@libsql/client/web`),
 * WebSocket, local SQLite, interactive write transactions, and embedded replicas.
 */
export function createLibSqlAdapter(
  client: LibSqlClientLike,
  options: LibSqlAdapterOptions = {}
): LibSqlDatabaseAdapter {
  const tables = resolveTableNames(options);
  const enableForeignKeys = options.enableForeignKeys ?? true;
  const repos = createRepositories(client, tables);

  const migrations = new SqlMigrationRunner(
    {
      dialect: 'sqlite',
      async execute(sql, params) {
        if (params && params.length > 0) {
          await client.execute({ sql, args: params });
          return;
        }
        await client.execute(sql);
      },
      async query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        const res = await client.execute(
          params && params.length > 0 ? { sql, args: params } : sql
        );
        return res.rows as readonly TRow[];
      },
    },
    options
  );

  const supportsTransactions = typeof client.transaction === 'function';

  const adapter: LibSqlDatabaseAdapter = {
    name: '@sea-auth/libsql',
    dialect: 'sqlite',
    supportsTransactions,
    migrations,
    ...repos,

    async sync() {
      if (typeof client.sync === 'function') {
        await client.sync();
      }
    },

    async connect() {
      if (enableForeignKeys) {
        try {
          await client.execute('PRAGMA foreign_keys = ON;');
        } catch {
          // Remote Turso HTTP endpoints already enforce foreign keys or may restrict PRAGMA
        }
      }
      if (options.autoMigrate) {
        await migrations.up();
      }
    },

    disconnect() {
      client.close?.();
    },

    async healthCheck() {
      const started = Date.now();
      try {
        await client.execute('SELECT 1 AS ok');
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      if (typeof client.transaction !== 'function') {
        throw new SeaAuthDatabaseError(
          'DATABASE_QUERY_FAILED',
          'Configured libSQL client does not support interactive transactions.'
        );
      }

      const tx = await client.transaction('write');
      const txRepos = createRepositories(tx, tables);
      const txAdapter: CoreDatabaseAdapter = {
        ...adapter,
        ...txRepos,
      };

      try {
        const result = await fn(txAdapter);
        await tx.commit();
        return result;
      } catch (err) {
        try {
          if (!tx.closed) {
            await tx.rollback();
          }
        } catch {
          // Preserve original error if rollback fails
        }
        throw err;
      } finally {
        tx.close();
      }
    },
  };

  return adapter;
}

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

export interface PgQueryResult<TRow = Record<string, unknown>> {
  readonly rows: readonly TRow[];
  readonly rowCount: number | null;
}

/**
 * Minimal PostgreSQL client contract satisfied natively by `pg` (`Client`, `PoolClient`),
 * `@neondatabase/serverless`, and PGlite.
 */
export interface PgClientLike {
  query<TRow = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[]
  ): Promise<PgQueryResult<TRow>>;
  release?(): void;
}

/**
 * Minimal PostgreSQL pool contract satisfied natively by `pg.Pool`.
 */
export interface PgPoolLike extends PgClientLike {
  connect?(): Promise<PgClientLike>;
  end?(): Promise<void>;
}

export interface PostgresAdapterOptions extends TableNameOptions {
  /** Automatically run pending migrations during `connect()`. Default: false. */
  readonly autoMigrate?: boolean;
}

export interface PostgresDatabaseAdapter extends CoreDatabaseAdapter {
  readonly migrations: SqlMigrationRunner;
}

function isPgUniqueViolation(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return (err as { code?: string }).code === '23505';
}

function wrapPgError(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isPgUniqueViolation(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: unique constraint violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function createRepositories(
  client: PgClientLike,
  tables: ResolvedTableNames
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> {
  const q = (id: string) => `"${id}"`;

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const now = new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
             RETURNING *`,
            [
              assertStrictString(input.id, 'id'),
              assertStrictString(input.email, 'email'),
              input.emailVerified,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt,
              serializeJsonColumn(input.metadata),
              now,
              now,
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'PostgreSQL INSERT returned no user row.');
          }
          return mapUserRow(row);
        } catch (err) {
          wrapPgError(err, 'postgres.users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.users)} WHERE "id" = $1 LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return res.rows[0] ? mapUserRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.users)} WHERE "email" = $1 LIMIT 1`,
            [assertStrictString(normalizedEmail, 'email')]
          );
          return res.rows[0] ? mapUserRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
        const sets: string[] = [];
        const params: unknown[] = [];
        const add = (col: string, val: unknown, cast = '') => {
          params.push(val);
          sets.push(`"${col}" = $${params.length}${cast}`);
        };

        if (data.email !== undefined) add('email', assertStrictString(data.email, 'email'));
        if (data.emailVerified !== undefined) add('email_verified', data.emailVerified);
        if (data.name !== undefined) add('name', data.name);
        if (data.passwordHash !== undefined) add('password_hash', data.passwordHash);
        if (data.passwordUpdatedAt !== undefined) add('password_updated_at', data.passwordUpdatedAt);
        if (data.metadata !== undefined) add('metadata', serializeJsonColumn(data.metadata), '::jsonb');

        add('updated_at', new Date());
        params.push(assertStrictString(id, 'id'));
        const idPlaceholder = `$${params.length}`;

        try {
          const res = await client.query(
            `UPDATE ${q(tables.users)} SET ${sets.join(', ')} WHERE "id" = ${idPlaceholder} RETURNING *`,
            params
          );
          return res.rows[0] ? mapUserRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.users)} WHERE "id" = $1`,
            [assertStrictString(id, 'id')]
          );
          return (res.rowCount ?? 0) > 0;
        } catch (err) {
          wrapPgError(err, 'postgres.users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const now = new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, NULL)
             RETURNING *`,
            [
              assertStrictString(input.id, 'id'),
              assertStrictString(input.userId, 'userId'),
              assertStrictString(input.tokenHash, 'tokenHash'),
              input.expiresAt,
              input.absoluteExpiresAt,
              now,
              now,
              input.ipAddress ?? null,
              input.userAgent ?? null,
              serializeJsonColumn(input.device),
              serializeJsonColumn(input.metadata),
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'PostgreSQL INSERT returned no session row.');
          }
          return mapSessionRow(row);
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "id" = $1 LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = $1 LIMIT 1`,
            [assertStrictString(tokenHash, 'tokenHash')]
          );
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = $1 AND "revoked_at" IS NULL ORDER BY "created_at" ASC`,
            [assertStrictString(userId, 'userId')]
          );
          return res.rows.map(mapSessionRow);
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
        const sets: string[] = [];
        const params: unknown[] = [];
        const add = (col: string, val: unknown, cast = '') => {
          params.push(val);
          sets.push(`"${col}" = $${params.length}${cast}`);
        };

        if (data.tokenHash !== undefined) add('token_hash', assertStrictString(data.tokenHash, 'tokenHash'));
        if (data.expiresAt !== undefined) add('expires_at', data.expiresAt);
        if (data.lastActiveAt !== undefined) add('last_active_at', data.lastActiveAt);
        if (data.ipAddress !== undefined) add('ip_address', data.ipAddress);
        if (data.userAgent !== undefined) add('user_agent', data.userAgent);
        if (data.device !== undefined) add('device', serializeJsonColumn(data.device), '::jsonb');
        if (data.revokedAt !== undefined) add('revoked_at', data.revokedAt);

        if (sets.length === 0) {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "id" = $1 LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        }

        params.push(assertStrictString(id, 'id'));
        const idPlaceholder = `$${params.length}`;
        try {
          const res = await client.query(
            `UPDATE ${q(tables.sessions)} SET ${sets.join(', ')} WHERE "id" = ${idPlaceholder} RETURNING *`,
            params
          );
          return res.rows[0] ? mapSessionRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "id" = $1`,
            [assertStrictString(id, 'id')]
          );
          return (res.rowCount ?? 0) > 0;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          if (exceptSessionId !== undefined) {
            const res = await client.query(
              `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = $1 AND "id" <> $2`,
              [
                assertStrictString(userId, 'userId'),
                assertStrictString(exceptSessionId, 'exceptSessionId'),
              ]
            );
            return res.rowCount ?? 0;
          }
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = $1`,
            [assertStrictString(userId, 'userId')]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= $1 OR "absolute_expires_at" <= $1`,
            [now]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, 'postgres.sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const now = new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)
             RETURNING *`,
            [
              assertStrictString(input.id, 'id'),
              assertStrictString(input.userId, 'userId'),
              assertStrictString(input.identifier, 'identifier'),
              assertStrictString(input.purpose, 'purpose'),
              assertStrictString(input.tokenHash, 'tokenHash'),
              input.expiresAt,
              now,
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'PostgreSQL INSERT returned no token row.');
          }
          return mapVerificationTokenRow(row);
        } catch (err) {
          wrapPgError(err, 'postgres.verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = $1 AND "purpose" = $2 LIMIT 1`,
            [assertStrictString(tokenHash, 'tokenHash'), assertStrictString(purpose, 'purpose')]
          );
          return res.rows[0] ? mapVerificationTokenRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.verificationTokens.findByTokenHash');
        }
      },

      async consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): Promise<VerificationTokenRecord | null> {
        try {
          const res = await client.query(
            `UPDATE ${q(tables.verificationTokens)}
             SET "consumed_at" = $1
             WHERE "token_hash" = $2 AND "purpose" = $3 AND "consumed_at" IS NULL AND "expires_at" > $1
             RETURNING *`,
            [
              now,
              assertStrictString(tokenHash, 'tokenHash'),
              assertStrictString(purpose, 'purpose'),
            ]
          );
          return res.rows[0] ? mapVerificationTokenRow(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, 'postgres.verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = $1 AND "purpose" = $2`,
            [assertStrictString(userId, 'userId'), assertStrictString(purpose, 'purpose')]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, 'postgres.verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= $1`,
            [now]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, 'postgres.verificationTokens.deleteExpired');
        }
      },
    },
  };
}

/**
 * Creates a production-grade PostgreSQL `CoreDatabaseAdapter` with `$1..$N` parameterized queries,
 * atomic `RETURNING *` token consumption, connection-scoped transactions, and versioned migrations.
 */
export function createPostgresAdapter(
  pool: PgPoolLike,
  options: PostgresAdapterOptions = {}
): PostgresDatabaseAdapter {
  const tables = resolveTableNames(options);
  const repos = createRepositories(pool, tables);

  const migrations = new SqlMigrationRunner(
    {
      dialect: 'postgres',
      async execute(sql, params) {
        await pool.query(sql, params);
      },
      async query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        const res = await pool.query<TRow>(sql, params);
        return res.rows;
      },
    },
    options
  );

  const adapter: PostgresDatabaseAdapter = {
    name: '@sea-auth/postgres',
    dialect: 'postgres',
    supportsTransactions: true,
    migrations,
    ...repos,

    async connect() {
      if (options.autoMigrate) {
        await migrations.up();
      }
    },

    async disconnect() {
      await pool.end?.();
    },

    async healthCheck() {
      const started = Date.now();
      try {
        await pool.query('SELECT 1 AS ok');
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      const txClient = pool.connect ? await pool.connect() : pool;
      const txRepos = createRepositories(txClient, tables);
      const txAdapter: CoreDatabaseAdapter = {
        ...adapter,
        ...txRepos,
      };

      try {
        await txClient.query('BEGIN');
        const result = await fn(txAdapter);
        await txClient.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await txClient.query('ROLLBACK');
        } catch {
          // Preserve original error
        }
        throw err;
      } finally {
        if (txClient !== pool) {
          txClient.release?.();
        }
      }
    },
  };

  return adapter;
}

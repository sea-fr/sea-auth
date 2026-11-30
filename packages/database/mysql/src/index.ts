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

export interface MySqlResultSetHeader {
  readonly affectedRows: number;
}

/**
 * Minimal MySQL connection interface satisfied natively by `mysql2/promise` Connection & PoolConnection.
 */
export interface MySqlConnectionLike {
  execute<TResult = Record<string, unknown>[] | MySqlResultSetHeader>(
    sql: string,
    values?: readonly unknown[]
  ): Promise<[TResult, unknown?]>;
  beginTransaction?(): Promise<void>;
  commit?(): Promise<void>;
  rollback?(): Promise<void>;
  release?(): void;
}

/**
 * Minimal MySQL pool interface satisfied natively by `mysql2/promise` Pool.
 */
export interface MySqlPoolLike extends MySqlConnectionLike {
  getConnection?(): Promise<MySqlConnectionLike>;
  end?(): Promise<void>;
}

export interface MySqlAdapterOptions extends TableNameOptions {
  readonly autoMigrate?: boolean;
}

export interface MySqlDatabaseAdapter extends CoreDatabaseAdapter {
  readonly migrations: SqlMigrationRunner;
}

function isMySqlDuplicateError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const candidate = err as { code?: string; errno?: number };
  return candidate.code === 'ER_DUP_ENTRY' || candidate.errno === 1062;
}

function wrapMySqlError(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isMySqlDuplicateError(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: duplicate entry violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function createRepositories(
  conn: MySqlConnectionLike,
  tables: ResolvedTableNames
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> {
  const q = (id: string) => `\`${id}\``;

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const now = new Date();
        try {
          await conn.execute<MySqlResultSetHeader>(
            `INSERT INTO ${q(tables.users)} (\`id\`, \`email\`, \`email_verified\`, \`name\`, \`password_hash\`, \`password_updated_at\`, \`metadata\`, \`created_at\`, \`updated_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              assertStrictString(input.id, 'id'),
              assertStrictString(input.email, 'email'),
              input.emailVerified ? 1 : 0,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt,
              serializeJsonColumn(input.metadata),
              now,
              now,
            ]
          );
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted MySQL user row could not be read.');
          }
          return mapUserRow(rows[0]);
        } catch (err) {
          wrapMySqlError(err, 'mysql.users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return rows[0] ? mapUserRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.users)} WHERE \`email\` = ? LIMIT 1`,
            [assertStrictString(normalizedEmail, 'email')]
          );
          return rows[0] ? mapUserRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
        const sets: string[] = [];
        const params: unknown[] = [];

        if (data.email !== undefined) {
          sets.push('`email` = ?');
          params.push(assertStrictString(data.email, 'email'));
        }
        if (data.emailVerified !== undefined) {
          sets.push('`email_verified` = ?');
          params.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== undefined) {
          sets.push('`name` = ?');
          params.push(data.name);
        }
        if (data.passwordHash !== undefined) {
          sets.push('`password_hash` = ?');
          params.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== undefined) {
          sets.push('`password_updated_at` = ?');
          params.push(data.passwordUpdatedAt);
        }
        if (data.metadata !== undefined) {
          sets.push('`metadata` = ?');
          params.push(serializeJsonColumn(data.metadata));
        }

        sets.push('`updated_at` = ?');
        params.push(new Date());
        params.push(assertStrictString(id, 'id'));

        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `UPDATE ${q(tables.users)} SET ${sets.join(', ')} WHERE \`id\` = ?`,
            params
          );
          if (header.affectedRows === 0) return null;
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [id]
          );
          return rows[0] ? mapUserRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.users)} WHERE \`id\` = ?`,
            [assertStrictString(id, 'id')]
          );
          return header.affectedRows > 0;
        } catch (err) {
          wrapMySqlError(err, 'mysql.users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const now = new Date();
        try {
          await conn.execute<MySqlResultSetHeader>(
            `INSERT INTO ${q(tables.sessions)} (\`id\`, \`user_id\`, \`token_hash\`, \`expires_at\`, \`absolute_expires_at\`, \`created_at\`, \`last_active_at\`, \`ip_address\`, \`user_agent\`, \`device\`, \`metadata\`, \`revoked_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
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
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted MySQL session row could not be read.');
          }
          return mapSessionRow(rows[0]);
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return rows[0] ? mapSessionRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`token_hash\` = ? LIMIT 1`,
            [assertStrictString(tokenHash, 'tokenHash')]
          );
          return rows[0] ? mapSessionRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`user_id\` = ? AND \`revoked_at\` IS NULL ORDER BY \`created_at\` ASC`,
            [assertStrictString(userId, 'userId')]
          );
          return rows.map(mapSessionRow);
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
        const sets: string[] = [];
        const params: unknown[] = [];

        if (data.tokenHash !== undefined) {
          sets.push('`token_hash` = ?');
          params.push(assertStrictString(data.tokenHash, 'tokenHash'));
        }
        if (data.expiresAt !== undefined) {
          sets.push('`expires_at` = ?');
          params.push(data.expiresAt);
        }
        if (data.lastActiveAt !== undefined) {
          sets.push('`last_active_at` = ?');
          params.push(data.lastActiveAt);
        }
        if (data.ipAddress !== undefined) {
          sets.push('`ip_address` = ?');
          params.push(data.ipAddress);
        }
        if (data.userAgent !== undefined) {
          sets.push('`user_agent` = ?');
          params.push(data.userAgent);
        }
        if (data.device !== undefined) {
          sets.push('`device` = ?');
          params.push(serializeJsonColumn(data.device));
        }
        if (data.revokedAt !== undefined) {
          sets.push('`revoked_at` = ?');
          params.push(data.revokedAt);
        }

        if (sets.length === 0) {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [assertStrictString(id, 'id')]
          );
          return rows[0] ? mapSessionRow(rows[0]) : null;
        }

        params.push(assertStrictString(id, 'id'));
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `UPDATE ${q(tables.sessions)} SET ${sets.join(', ')} WHERE \`id\` = ?`,
            params
          );
          if (header.affectedRows === 0) return null;
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [id]
          );
          return rows[0] ? mapSessionRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.sessions)} WHERE \`id\` = ?`,
            [assertStrictString(id, 'id')]
          );
          return header.affectedRows > 0;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          if (exceptSessionId !== undefined) {
            const [header] = await conn.execute<MySqlResultSetHeader>(
              `DELETE FROM ${q(tables.sessions)} WHERE \`user_id\` = ? AND \`id\` <> ?`,
              [
                assertStrictString(userId, 'userId'),
                assertStrictString(exceptSessionId, 'exceptSessionId'),
              ]
            );
            return header.affectedRows;
          }
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.sessions)} WHERE \`user_id\` = ?`,
            [assertStrictString(userId, 'userId')]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.sessions)} WHERE \`revoked_at\` IS NOT NULL OR \`expires_at\` <= ? OR \`absolute_expires_at\` <= ?`,
            [now, now]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, 'mysql.sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const now = new Date();
        try {
          await conn.execute<MySqlResultSetHeader>(
            `INSERT INTO ${q(tables.verificationTokens)} (\`id\`, \`user_id\`, \`identifier\`, \`purpose\`, \`token_hash\`, \`expires_at\`, \`created_at\`, \`consumed_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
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
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Inserted MySQL token row could not be read.');
          }
          return mapVerificationTokenRow(rows[0]);
        } catch (err) {
          wrapMySqlError(err, 'mysql.verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`token_hash\` = ? AND \`purpose\` = ? LIMIT 1`,
            [assertStrictString(tokenHash, 'tokenHash'), assertStrictString(purpose, 'purpose')]
          );
          return rows[0] ? mapVerificationTokenRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.verificationTokens.findByTokenHash');
        }
      },

      async consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): Promise<VerificationTokenRecord | null> {
        const safeHash = assertStrictString(tokenHash, 'tokenHash');
        const safePurpose = assertStrictString(purpose, 'purpose');
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `UPDATE ${q(tables.verificationTokens)}
             SET \`consumed_at\` = ?
             WHERE \`token_hash\` = ? AND \`purpose\` = ? AND \`consumed_at\` IS NULL AND \`expires_at\` > ?`,
            [now, safeHash, safePurpose, now]
          );
          if (header.affectedRows !== 1) return null;

          const [rows] = await conn.execute<Record<string, unknown>[]>(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`token_hash\` = ? AND \`purpose\` = ? LIMIT 1`,
            [safeHash, safePurpose]
          );
          return rows[0] ? mapVerificationTokenRow(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, 'mysql.verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE \`user_id\` = ? AND \`purpose\` = ?`,
            [assertStrictString(userId, 'userId'), assertStrictString(purpose, 'purpose')]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, 'mysql.verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const [header] = await conn.execute<MySqlResultSetHeader>(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE \`consumed_at\` IS NOT NULL OR \`expires_at\` <= ?`,
            [now]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, 'mysql.verificationTokens.deleteExpired');
        }
      },
    },
  };
}

/**
 * Creates a production-grade MySQL / MariaDB `CoreDatabaseAdapter` compatible with `mysql2/promise`.
 */
export function createMySqlAdapter(
  pool: MySqlPoolLike,
  options: MySqlAdapterOptions = {}
): MySqlDatabaseAdapter {
  const tables = resolveTableNames(options);
  const repos = createRepositories(pool, tables);

  const migrations = new SqlMigrationRunner(
    {
      dialect: 'mysql',
      async execute(sql, params) {
        await pool.execute(sql, params);
      },
      async query<TRow extends Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        const [rows] = await pool.execute<TRow[]>(sql, params);
        return rows;
      },
    },
    options
  );

  const adapter: MySqlDatabaseAdapter = {
    name: '@sea-auth/mysql',
    dialect: 'mysql',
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
        await pool.execute('SELECT 1 AS ok');
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      const conn = pool.getConnection ? await pool.getConnection() : pool;
      const txRepos = createRepositories(conn, tables);
      const txAdapter: CoreDatabaseAdapter = { ...adapter, ...txRepos };

      try {
        if (conn.beginTransaction) {
          await conn.beginTransaction();
        } else {
          await conn.execute('START TRANSACTION');
        }
        const result = await fn(txAdapter);
        if (conn.commit) {
          await conn.commit();
        } else {
          await conn.execute('COMMIT');
        }
        return result;
      } catch (err) {
        try {
          if (conn.rollback) {
            await conn.rollback();
          } else {
            await conn.execute('ROLLBACK');
          }
        } catch {
          // Preserve original error
        }
        throw err;
      } finally {
        if (conn !== pool) {
          conn.release?.();
        }
      }
    },
  };

  return adapter;
}

import {
  assertStrictString,
  mapCanonicalToExternal,
  mapExternalToAccount,
  mapExternalToSession,
  mapExternalToUser,
  mapExternalToVerification,
} from '@sea-auth/adapters';
import { and, asc, eq, gt, isNotNull, isNull, lte, ne, or, sql, type SQL } from 'drizzle-orm';
import {
  SeaAuthDatabaseError,
  type AccountRecord,
  type AccountRepository,
  type CoreDatabaseAdapter,
  type CreateAccountInput,
  type CreateSessionInput,
  type CreateUserInput,
  type CreateVerificationTokenInput,
  type SessionRecord,
  type UpdateAccountRecordInput,
  type UpdateSessionInput,
  type UpdateUserInput,
  type UserRecord,
  type VerificationTokenPurpose,
  type VerificationTokenRecord,
} from 'sea-auth';
import { getDrizzleDialectCapabilities, type DrizzleDialectCapabilities } from './dialect/index';
import { wrapDrizzleError } from './errors/index';
import {
  getDrizzleColumn,
  resolveDrizzleMapping,
  type ResolvedDrizzleMapping,
} from './mapping/index';
import { executeDrizzleTransaction } from './transaction/index';
import type {
  DrizzleAdapterOptions,
  DrizzleDatabaseAdapter,
  DrizzleDbLike,
  DrizzleTableLike,
} from './types/index';

interface ExecutableSelectWhere extends PromiseLike<Record<string, unknown>[]> {
  orderBy(...columns: unknown[]): ExecutableSelectWhere;
  limit(n: number): PromiseLike<Record<string, unknown>[]>;
}

interface ExecutableSelectFrom extends PromiseLike<Record<string, unknown>[]> {
  where(condition: SQL | undefined): ExecutableSelectWhere;
  orderBy(...columns: unknown[]): ExecutableSelectFrom;
  limit(n: number): PromiseLike<Record<string, unknown>[]>;
}

interface ExecutableDrizzleClient {
  select(): { from(table: unknown): ExecutableSelectFrom };
  insert(table: unknown): {
    values(row: Record<string, unknown>): PromiseLike<unknown> & {
      returning?(): PromiseLike<Record<string, unknown>[]>;
    };
  };
  update(table: unknown): {
    set(values: Record<string, unknown>): {
      where(condition: SQL | undefined): PromiseLike<unknown> & {
        returning?(): PromiseLike<Record<string, unknown>[]>;
      };
    };
  };
  delete(table: unknown): {
    where(condition: SQL | undefined): PromiseLike<unknown> & {
      returning?(): PromiseLike<Record<string, unknown>[]>;
    };
  };
  execute?(query: SQL): Promise<unknown>;
  run?(query: SQL): Promise<unknown> | unknown;
  $client?: {
    end?: () => Promise<void> | void;
    close?: () => Promise<void> | void;
  };
}

function asExecutable(db: DrizzleDbLike): ExecutableDrizzleClient {
  return db as unknown as ExecutableDrizzleClient;
}

function createRepositories(
  rawDb: DrizzleDbLike,
  mapping: ResolvedDrizzleMapping,
  dialect: DrizzleDialectCapabilities
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> & {
  readonly accounts?: AccountRepository;
} {
  const db = asExecutable(rawDb);
  const { tables, fields } = mapping;
  const provider = dialect.provider;

  const col = (table: DrizzleTableLike, fieldName: string, modelName: string) =>
    getDrizzleColumn(table, fieldName, modelName);

  const userCol = (k: keyof typeof fields.user) => col(tables.user, fields.user[k], 'user');
  const sessionCol = (k: keyof typeof fields.session) =>
    col(tables.session, fields.session[k], 'session');
  const tokenCol = (k: keyof typeof fields.verification) =>
    col(tables.verification, fields.verification[k], 'verification');

  const accountsRepo: AccountRepository | undefined = tables.account
    ? (() => {
        const accountTable = tables.account;
        const acctCol = (k: keyof typeof fields.account) =>
          col(accountTable, fields.account[k], 'account');

        return {
          async create(input: CreateAccountInput): Promise<AccountRecord> {
            const now = new Date();
            const safeId = assertStrictString(input.id, 'id');
            const payload = mapCanonicalToExternal(
              {
                id: safeId,
                userId: assertStrictString(input.userId, 'userId'),
                providerId: assertStrictString(input.providerId, 'providerId'),
                accountId: assertStrictString(input.accountId, 'accountId'),
                accessToken: input.accessToken ?? null,
                refreshToken: input.refreshToken ?? null,
                idToken: input.idToken ?? null,
                accessTokenExpiresAt: input.accessTokenExpiresAt ?? null,
                refreshTokenExpiresAt: input.refreshTokenExpiresAt ?? null,
                scope: input.scope ?? null,
                password: input.password ?? null,
                createdAt: now,
                updatedAt: now,
              },
              fields.account
            );

            try {
              const query = db.insert(accountTable).values(payload);
              if (dialect.supportsReturning && typeof query.returning === 'function') {
                const rows = await query.returning();
                const first = rows[0];
                if (!first) {
                  throw new SeaAuthDatabaseError(
                    'DATABASE_QUERY_FAILED',
                    'Drizzle account INSERT returned no row.'
                  );
                }
                return mapExternalToAccount(first, fields.account);
              }
              await query;
              const rows = await db
                .select()
                .from(accountTable)
                .where(eq(acctCol('id'), safeId))
                .limit(1);
              const first = rows[0];
              if (!first) {
                throw new SeaAuthDatabaseError(
                  'DATABASE_QUERY_FAILED',
                  'Inserted Drizzle account row could not be read.'
                );
              }
              return mapExternalToAccount(first, fields.account);
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.create');
            }
          },

          async findById(id: string): Promise<AccountRecord | null> {
            try {
              const rows = await db
                .select()
                .from(accountTable)
                .where(eq(acctCol('id'), assertStrictString(id, 'id')))
                .limit(1);
              return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.findById');
            }
          },

          async findByProviderAccount(
            providerId: string,
            accountId: string
          ): Promise<AccountRecord | null> {
            try {
              const rows = await db
                .select()
                .from(accountTable)
                .where(
                  and(
                    eq(acctCol('providerId'), assertStrictString(providerId, 'providerId')),
                    eq(acctCol('accountId'), assertStrictString(accountId, 'accountId'))
                  )
                )
                .limit(1);
              return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.findByProviderAccount');
            }
          },

          async findByUserId(userId: string): Promise<readonly AccountRecord[]> {
            try {
              const rows = await db
                .select()
                .from(accountTable)
                .where(eq(acctCol('userId'), assertStrictString(userId, 'userId')))
                .orderBy(asc(acctCol('createdAt')));
              return rows.map((row) => mapExternalToAccount(row, fields.account));
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.findByUserId');
            }
          },

          async update(id: string, data: UpdateAccountRecordInput): Promise<AccountRecord | null> {
            const safeId = assertStrictString(id, 'id');
            const patch = mapCanonicalToExternal(
              {
                accessToken: data.accessToken,
                refreshToken: data.refreshToken,
                idToken: data.idToken,
                accessTokenExpiresAt: data.accessTokenExpiresAt,
                refreshTokenExpiresAt: data.refreshTokenExpiresAt,
                scope: data.scope,
                password: data.password,
                updatedAt: new Date(),
              },
              fields.account
            );

            try {
              const query = db.update(accountTable).set(patch).where(eq(acctCol('id'), safeId));
              if (dialect.supportsReturning && typeof query.returning === 'function') {
                const rows = await query.returning();
                return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
              }
              const res = await query;
              if (dialect.extractAffectedRows(res) === 0) return null;
              const rows = await db
                .select()
                .from(accountTable)
                .where(eq(acctCol('id'), safeId))
                .limit(1);
              return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.update');
            }
          },

          async delete(id: string): Promise<boolean> {
            try {
              const query = db
                .delete(accountTable)
                .where(eq(acctCol('id'), assertStrictString(id, 'id')));
              if (dialect.supportsReturning && typeof query.returning === 'function') {
                const rows = await query.returning();
                return rows.length > 0;
              }
              const res = await query;
              return dialect.extractAffectedRows(res) > 0;
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.delete');
            }
          },

          async deleteByUserId(userId: string): Promise<number> {
            try {
              const query = db
                .delete(accountTable)
                .where(eq(acctCol('userId'), assertStrictString(userId, 'userId')));
              if (dialect.supportsReturning && typeof query.returning === 'function') {
                const rows = await query.returning();
                return rows.length;
              }
              const res = await query;
              return dialect.extractAffectedRows(res);
            } catch (err) {
              wrapDrizzleError(err, provider, 'accounts.deleteByUserId');
            }
          },
        };
      })()
    : undefined;

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const now = new Date();
        const safeId = assertStrictString(input.id, 'id');
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            email: assertStrictString(input.email, 'email'),
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: input.metadata ?? null,
            createdAt: now,
            updatedAt: now,
          },
          fields.user
        );

        try {
          const query = db.insert(tables.user).values(payload);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            const first = rows[0];
            if (!first) {
              throw new SeaAuthDatabaseError(
                'DATABASE_QUERY_FAILED',
                'Drizzle user INSERT returned no row.'
              );
            }
            return mapExternalToUser(first, fields.user);
          }

          await query;
          const rows = await db
            .select()
            .from(tables.user)
            .where(eq(userCol('id'), safeId))
            .limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'Inserted Drizzle user row could not be read.'
            );
          }
          return mapExternalToUser(first, fields.user);
        } catch (err) {
          wrapDrizzleError(err, provider, 'users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const rows = await db
            .select()
            .from(tables.user)
            .where(eq(userCol('id'), assertStrictString(id, 'id')))
            .limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const rows = await db
            .select()
            .from(tables.user)
            .where(eq(userCol('email'), assertStrictString(normalizedEmail, 'email')))
            .limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
        const safeId = assertStrictString(id, 'id');
        const patch = mapCanonicalToExternal(
          {
            email: data.email !== undefined ? assertStrictString(data.email, 'email') : undefined,
            emailVerified: data.emailVerified,
            name: data.name,
            passwordHash: data.passwordHash,
            passwordUpdatedAt: data.passwordUpdatedAt,
            metadata: data.metadata,
            updatedAt: new Date(),
          },
          fields.user
        );

        try {
          const query = db.update(tables.user).set(patch).where(eq(userCol('id'), safeId));
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db
            .select()
            .from(tables.user)
            .where(eq(userCol('id'), safeId))
            .limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const query = db
            .delete(tables.user)
            .where(eq(userCol('id'), assertStrictString(id, 'id')));
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length > 0;
          }
          const res = await query;
          return dialect.extractAffectedRows(res) > 0;
        } catch (err) {
          wrapDrizzleError(err, provider, 'users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const now = new Date();
        const safeId = assertStrictString(input.id, 'id');
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            userId: assertStrictString(input.userId, 'userId'),
            tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
            expiresAt: input.expiresAt,
            absoluteExpiresAt: input.absoluteExpiresAt,
            createdAt: now,
            lastActiveAt: now,
            ipAddress: input.ipAddress ?? null,
            userAgent: input.userAgent ?? null,
            device: input.device ?? null,
            metadata: input.metadata ?? null,
            revokedAt: null,
          },
          fields.session
        );

        try {
          const query = db.insert(tables.session).values(payload);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            const first = rows[0];
            if (!first) {
              throw new SeaAuthDatabaseError(
                'DATABASE_QUERY_FAILED',
                'Drizzle session INSERT returned no row.'
              );
            }
            return mapExternalToSession(first, fields.session);
          }

          await query;
          const rows = await db
            .select()
            .from(tables.session)
            .where(eq(sessionCol('id'), safeId))
            .limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'Inserted Drizzle session row could not be read.'
            );
          }
          return mapExternalToSession(first, fields.session);
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const rows = await db
            .select()
            .from(tables.session)
            .where(eq(sessionCol('id'), assertStrictString(id, 'id')))
            .limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const rows = await db
            .select()
            .from(tables.session)
            .where(eq(sessionCol('tokenHash'), assertStrictString(tokenHash, 'tokenHash')))
            .limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const rows = await db
            .select()
            .from(tables.session)
            .where(
              and(
                eq(sessionCol('userId'), assertStrictString(userId, 'userId')),
                isNull(sessionCol('revokedAt'))
              )
            )
            .orderBy(asc(sessionCol('createdAt')));
          return rows.map((row) => mapExternalToSession(row, fields.session));
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
        const safeId = assertStrictString(id, 'id');
        const patch = mapCanonicalToExternal(
          {
            tokenHash:
              data.tokenHash !== undefined
                ? assertStrictString(data.tokenHash, 'tokenHash')
                : undefined,
            expiresAt: data.expiresAt,
            lastActiveAt: data.lastActiveAt,
            ipAddress: data.ipAddress,
            userAgent: data.userAgent,
            device: data.device,
            revokedAt: data.revokedAt,
          },
          fields.session
        );

        if (Object.keys(patch).length === 0) {
          const rows = await db
            .select()
            .from(tables.session)
            .where(eq(sessionCol('id'), safeId))
            .limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        }

        try {
          const query = db.update(tables.session).set(patch).where(eq(sessionCol('id'), safeId));
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db
            .select()
            .from(tables.session)
            .where(eq(sessionCol('id'), safeId))
            .limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const query = db
            .delete(tables.session)
            .where(eq(sessionCol('id'), assertStrictString(id, 'id')));
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length > 0;
          }
          const res = await query;
          return dialect.extractAffectedRows(res) > 0;
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          const safeUserId = assertStrictString(userId, 'userId');
          const condition =
            exceptSessionId !== undefined
              ? and(
                  eq(sessionCol('userId'), safeUserId),
                  ne(sessionCol('id'), assertStrictString(exceptSessionId, 'exceptSessionId'))
                )
              : eq(sessionCol('userId'), safeUserId);

          const query = db.delete(tables.session).where(condition);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const condition = or(
            isNotNull(sessionCol('revokedAt')),
            lte(sessionCol('expiresAt'), now),
            lte(sessionCol('absoluteExpiresAt'), now)
          );
          const query = db.delete(tables.session).where(condition);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, 'sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const now = new Date();
        const safeId = assertStrictString(input.id, 'id');
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            userId: assertStrictString(input.userId, 'userId'),
            identifier: assertStrictString(input.identifier, 'identifier'),
            purpose: assertStrictString(input.purpose, 'purpose'),
            tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
            expiresAt: input.expiresAt,
            createdAt: now,
            consumedAt: null,
          },
          fields.verification
        );

        try {
          const query = db.insert(tables.verification).values(payload);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            const first = rows[0];
            if (!first) {
              throw new SeaAuthDatabaseError(
                'DATABASE_QUERY_FAILED',
                'Drizzle verification token INSERT returned no row.'
              );
            }
            return mapExternalToVerification(first, fields.verification);
          }

          await query;
          const rows = await db
            .select()
            .from(tables.verification)
            .where(eq(tokenCol('id'), safeId))
            .limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError(
              'DATABASE_QUERY_FAILED',
              'Inserted Drizzle verification token row could not be read.'
            );
          }
          return mapExternalToVerification(first, fields.verification);
        } catch (err) {
          wrapDrizzleError(err, provider, 'verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const rows = await db
            .select()
            .from(tables.verification)
            .where(
              and(
                eq(tokenCol('tokenHash'), assertStrictString(tokenHash, 'tokenHash')),
                eq(tokenCol('purpose'), assertStrictString(purpose, 'purpose'))
              )
            )
            .limit(1);
          return rows[0] ? mapExternalToVerification(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'verificationTokens.findByTokenHash');
        }
      },

      async consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): Promise<VerificationTokenRecord | null> {
        const safeHash = assertStrictString(tokenHash, 'tokenHash');
        const safePurpose = assertStrictString(purpose, 'purpose');
        const condition = and(
          eq(tokenCol('tokenHash'), safeHash),
          eq(tokenCol('purpose'), safePurpose),
          isNull(tokenCol('consumedAt')),
          gt(tokenCol('expiresAt'), now)
        );
        const patch = mapCanonicalToExternal({ consumedAt: now }, fields.verification);

        try {
          const query = db.update(tables.verification).set(patch).where(condition);
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows[0] ? mapExternalToVerification(rows[0], fields.verification) : null;
          }

          const res = await query;
          if (dialect.extractAffectedRows(res) !== 1) return null;

          const rows = await db
            .select()
            .from(tables.verification)
            .where(and(eq(tokenCol('tokenHash'), safeHash), eq(tokenCol('purpose'), safePurpose)))
            .limit(1);
          return rows[0] ? mapExternalToVerification(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, 'verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const query = db
            .delete(tables.verification)
            .where(
              and(
                eq(tokenCol('userId'), assertStrictString(userId, 'userId')),
                eq(tokenCol('purpose'), assertStrictString(purpose, 'purpose'))
              )
            );
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, 'verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const query = db
            .delete(tables.verification)
            .where(or(isNotNull(tokenCol('consumedAt')), lte(tokenCol('expiresAt'), now)));
          if (dialect.supportsReturning && typeof query.returning === 'function') {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, 'verificationTokens.deleteExpired');
        }
      },
    },

    ...(accountsRepo !== undefined ? { accounts: accountsRepo } : {}),
  };
}

/**
 * Creates a production-grade Drizzle ORM `CoreDatabaseAdapter` reusing the application's
 * existing Drizzle database instance across PostgreSQL, MySQL, and SQLite.
 */
export function drizzleAdapter<
  TDb extends DrizzleDbLike,
  TSchema extends Record<string, unknown> = Record<string, unknown>,
  TUser extends DrizzleTableLike = DrizzleTableLike,
  TSession extends DrizzleTableLike = DrizzleTableLike,
  TAccount extends DrizzleTableLike = DrizzleTableLike,
  TVerification extends DrizzleTableLike = DrizzleTableLike,
>(
  db: TDb,
  options: DrizzleAdapterOptions<TSchema, TUser, TSession, TAccount, TVerification>
): DrizzleDatabaseAdapter {
  const mapping = resolveDrizzleMapping(options);
  const dialect = getDrizzleDialectCapabilities(options.provider);
  const repos = createRepositories(db, mapping, dialect);
  const execDb = asExecutable(db);

  const adapter: DrizzleDatabaseAdapter = {
    name: `@sea-auth/drizzle:${options.provider}`,
    dialect: options.provider,
    provider: options.provider,
    supportsTransactions: typeof db.transaction === 'function',
    tables: mapping.tables,
    ...repos,

    async disconnect() {
      if (options.onDisconnect) {
        await options.onDisconnect();
      }
      // Do NOT force-close the user's shared Drizzle pool unless they opt in via onDisconnect.
    },

    async healthCheck() {
      const started = Date.now();
      try {
        if (typeof execDb.execute === 'function') {
          await execDb.execute(sql`SELECT 1`);
        } else if (typeof execDb.run === 'function') {
          await execDb.run(sql`SELECT 1`);
        } else {
          await execDb.select().from(mapping.tables.user).limit(1);
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      return executeDrizzleTransaction(
        db,
        options.provider,
        (txDb) => ({
          ...adapter,
          ...createRepositories(txDb, mapping, dialect),
        }),
        fn
      );
    },
  };

  return adapter;
}

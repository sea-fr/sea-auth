import {
  assertStrictString,
  mapCanonicalToExternal,
  mapExternalToAccount,
  mapExternalToSession,
  mapExternalToUser,
  mapExternalToVerification,
} from '@sea-auth/adapters';
import type {
  AccountRecord,
  AccountRepository,
  CoreDatabaseAdapter,
  CreateAccountInput,
  CreateSessionInput,
  CreateUserInput,
  CreateVerificationTokenInput,
  SessionRecord,
  UpdateAccountRecordInput,
  UpdateSessionInput,
  UpdateUserInput,
  UserRecord,
  VerificationTokenPurpose,
  VerificationTokenRecord,
} from 'sea-auth';
import { isPrismaNotFoundError, wrapPrismaError } from './errors/index';
import {
  getPrismaDelegate,
  resolvePrismaMapping,
  type ResolvedPrismaMapping,
} from './mapping/index';
import {
  getPrismaProviderCapabilities,
  type PrismaProviderCapabilities,
} from './provider/index';
import { executePrismaTransaction } from './transaction/index';
import type {
  PrismaAdapterOptions,
  PrismaClientLike,
  PrismaDatabaseAdapter,
} from './types/index';

function createPrismaRepositories(
  client: PrismaClientLike,
  mapping: ResolvedPrismaMapping,
  caps: PrismaProviderCapabilities
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> & {
  readonly accounts?: AccountRepository;
} {
  const { models, fields } = mapping;
  const provider = caps.provider;

  const userDelegate = getPrismaDelegate(client, models.user, 'user');
  const sessionDelegate = getPrismaDelegate(client, models.session, 'session');
  const verificationDelegate = getPrismaDelegate(client, models.verification, 'verification');
  const accountDelegate = models.account
    ? getPrismaDelegate(client, models.account, 'account')
    : undefined;

  const accountsRepo: AccountRepository | undefined = accountDelegate
    ? {
        async create(input: CreateAccountInput): Promise<AccountRecord> {
          const now = new Date();
          const data = mapCanonicalToExternal(
            {
              id: assertStrictString(input.id, 'id'),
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
            const row = await accountDelegate.create({ data });
            return mapExternalToAccount(row, fields.account);
          } catch (err) {
            wrapPrismaError(err, provider, 'accounts.create');
          }
        },

        async findById(id: string): Promise<AccountRecord | null> {
          try {
            const row = await accountDelegate.findFirst({
              where: { [fields.account.id]: assertStrictString(id, 'id') },
            });
            return row ? mapExternalToAccount(row, fields.account) : null;
          } catch (err) {
            wrapPrismaError(err, provider, 'accounts.findById');
          }
        },

        async findByProviderAccount(
          providerId: string,
          accountId: string
        ): Promise<AccountRecord | null> {
          try {
            const row = await accountDelegate.findFirst({
              where: {
                [fields.account.providerId]: assertStrictString(providerId, 'providerId'),
                [fields.account.accountId]: assertStrictString(accountId, 'accountId'),
              },
            });
            return row ? mapExternalToAccount(row, fields.account) : null;
          } catch (err) {
            wrapPrismaError(err, provider, 'accounts.findByProviderAccount');
          }
        },

        async findByUserId(userId: string): Promise<readonly AccountRecord[]> {
          try {
            const rows = await accountDelegate.findMany({
              where: { [fields.account.userId]: assertStrictString(userId, 'userId') },
              orderBy: { [fields.account.createdAt]: 'asc' },
            });
            return rows.map((row) => mapExternalToAccount(row, fields.account));
          } catch (err) {
            wrapPrismaError(err, provider, 'accounts.findByUserId');
          }
        },

        async update(id: string, input: UpdateAccountRecordInput): Promise<AccountRecord | null> {
          const safeId = assertStrictString(id, 'id');
          const data = mapCanonicalToExternal(
            {
              accessToken: input.accessToken,
              refreshToken: input.refreshToken,
              idToken: input.idToken,
              accessTokenExpiresAt: input.accessTokenExpiresAt,
              refreshTokenExpiresAt: input.refreshTokenExpiresAt,
              scope: input.scope,
              password: input.password,
              updatedAt: new Date(),
            },
            fields.account
          );

          try {
            const row = await accountDelegate.update({
              where: { [fields.account.id]: safeId },
              data,
            });
            return mapExternalToAccount(row, fields.account);
          } catch (err) {
            if (isPrismaNotFoundError(err)) return null;
            wrapPrismaError(err, provider, 'accounts.update');
          }
        },

        async delete(id: string): Promise<boolean> {
          try {
            await accountDelegate.delete({
              where: { [fields.account.id]: assertStrictString(id, 'id') },
            });
            return true;
          } catch (err) {
            if (isPrismaNotFoundError(err)) return false;
            wrapPrismaError(err, provider, 'accounts.delete');
          }
        },

        async deleteByUserId(userId: string): Promise<number> {
          try {
            const res = await accountDelegate.deleteMany({
              where: { [fields.account.userId]: assertStrictString(userId, 'userId') },
            });
            return res.count;
          } catch (err) {
            wrapPrismaError(err, provider, 'accounts.deleteByUserId');
          }
        },
      }
    : undefined;

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const now = new Date();
        const data = mapCanonicalToExternal(
          {
            id: assertStrictString(input.id, 'id'),
            email: assertStrictString(input.email, 'email'),
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: caps.encodeJson(input.metadata ?? null),
            createdAt: now,
            updatedAt: now,
          },
          fields.user
        );

        try {
          const row = await userDelegate.create({ data });
          return mapExternalToUser(row, fields.user);
        } catch (err) {
          wrapPrismaError(err, provider, 'users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const row = await userDelegate.findFirst({
            where: { [fields.user.id]: assertStrictString(id, 'id') },
          });
          return row ? mapExternalToUser(row, fields.user) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const row = await userDelegate.findFirst({
            where: { [fields.user.email]: assertStrictString(normalizedEmail, 'email') },
          });
          return row ? mapExternalToUser(row, fields.user) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'users.findByEmail');
        }
      },

      async update(id: string, input: UpdateUserInput): Promise<UserRecord | null> {
        const safeId = assertStrictString(id, 'id');
        const data = mapCanonicalToExternal(
          {
            email: input.email !== undefined ? assertStrictString(input.email, 'email') : undefined,
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: input.metadata !== undefined ? caps.encodeJson(input.metadata) : undefined,
            updatedAt: new Date(),
          },
          fields.user
        );

        try {
          const row = await userDelegate.update({
            where: { [fields.user.id]: safeId },
            data,
          });
          return mapExternalToUser(row, fields.user);
        } catch (err) {
          if (isPrismaNotFoundError(err)) return null;
          wrapPrismaError(err, provider, 'users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          await userDelegate.delete({
            where: { [fields.user.id]: assertStrictString(id, 'id') },
          });
          return true;
        } catch (err) {
          if (isPrismaNotFoundError(err)) return false;
          wrapPrismaError(err, provider, 'users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const now = new Date();
        const data = mapCanonicalToExternal(
          {
            id: assertStrictString(input.id, 'id'),
            userId: assertStrictString(input.userId, 'userId'),
            tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
            expiresAt: input.expiresAt,
            absoluteExpiresAt: input.absoluteExpiresAt,
            createdAt: now,
            lastActiveAt: now,
            ipAddress: input.ipAddress ?? null,
            userAgent: input.userAgent ?? null,
            device: caps.encodeJson(input.device ?? null),
            metadata: caps.encodeJson(input.metadata ?? null),
            revokedAt: null,
          },
          fields.session
        );

        try {
          const row = await sessionDelegate.create({ data });
          return mapExternalToSession(row, fields.session);
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const row = await sessionDelegate.findFirst({
            where: { [fields.session.id]: assertStrictString(id, 'id') },
          });
          return row ? mapExternalToSession(row, fields.session) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const row = await sessionDelegate.findFirst({
            where: { [fields.session.tokenHash]: assertStrictString(tokenHash, 'tokenHash') },
          });
          return row ? mapExternalToSession(row, fields.session) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const rows = await sessionDelegate.findMany({
            where: {
              [fields.session.userId]: assertStrictString(userId, 'userId'),
              [fields.session.revokedAt]: null,
            },
            orderBy: { [fields.session.createdAt]: 'asc' },
          });
          return rows.map((row) => mapExternalToSession(row, fields.session));
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.findByUserId');
        }
      },

      async update(id: string, input: UpdateSessionInput): Promise<SessionRecord | null> {
        const safeId = assertStrictString(id, 'id');
        const data = mapCanonicalToExternal(
          {
            tokenHash:
              input.tokenHash !== undefined
                ? assertStrictString(input.tokenHash, 'tokenHash')
                : undefined,
            expiresAt: input.expiresAt,
            lastActiveAt: input.lastActiveAt,
            ipAddress: input.ipAddress,
            userAgent: input.userAgent,
            device: input.device !== undefined ? caps.encodeJson(input.device) : undefined,
            revokedAt: input.revokedAt,
          },
          fields.session
        );

        if (Object.keys(data).length === 0) {
          try {
            const row = await sessionDelegate.findFirst({
              where: { [fields.session.id]: safeId },
            });
            return row ? mapExternalToSession(row, fields.session) : null;
          } catch (err) {
            wrapPrismaError(err, provider, 'sessions.update');
          }
        }

        try {
          const row = await sessionDelegate.update({
            where: { [fields.session.id]: safeId },
            data,
          });
          return mapExternalToSession(row, fields.session);
        } catch (err) {
          if (isPrismaNotFoundError(err)) return null;
          wrapPrismaError(err, provider, 'sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          await sessionDelegate.delete({
            where: { [fields.session.id]: assertStrictString(id, 'id') },
          });
          return true;
        } catch (err) {
          if (isPrismaNotFoundError(err)) return false;
          wrapPrismaError(err, provider, 'sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        try {
          const safeUserId = assertStrictString(userId, 'userId');
          const where =
            exceptSessionId !== undefined
              ? {
                  [fields.session.userId]: safeUserId,
                  [fields.session.id]: {
                    not: assertStrictString(exceptSessionId, 'exceptSessionId'),
                  },
                }
              : { [fields.session.userId]: safeUserId };

          const res = await sessionDelegate.deleteMany({ where });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await sessionDelegate.deleteMany({
            where: {
              OR: [
                { [fields.session.revokedAt]: { not: null } },
                { [fields.session.expiresAt]: { lte: now } },
                { [fields.session.absoluteExpiresAt]: { lte: now } },
              ],
            },
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, 'sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const now = new Date();
        const data = mapCanonicalToExternal(
          {
            id: assertStrictString(input.id, 'id'),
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
          const row = await verificationDelegate.create({ data });
          return mapExternalToVerification(row, fields.verification);
        } catch (err) {
          wrapPrismaError(err, provider, 'verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const row = await verificationDelegate.findFirst({
            where: {
              [fields.verification.tokenHash]: assertStrictString(tokenHash, 'tokenHash'),
              [fields.verification.purpose]: assertStrictString(purpose, 'purpose'),
            },
          });
          return row ? mapExternalToVerification(row, fields.verification) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'verificationTokens.findByTokenHash');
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
          // Conditional atomic UPDATE prevents concurrent token replay across all providers
          const updated = await verificationDelegate.updateMany({
            where: {
              [fields.verification.tokenHash]: safeHash,
              [fields.verification.purpose]: safePurpose,
              [fields.verification.consumedAt]: null,
              [fields.verification.expiresAt]: { gt: now },
            },
            data: {
              [fields.verification.consumedAt]: now,
            },
          });

          if (updated.count !== 1) return null;

          const row = await verificationDelegate.findFirst({
            where: {
              [fields.verification.tokenHash]: safeHash,
              [fields.verification.purpose]: safePurpose,
            },
          });
          return row ? mapExternalToVerification(row, fields.verification) : null;
        } catch (err) {
          wrapPrismaError(err, provider, 'verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const res = await verificationDelegate.deleteMany({
            where: {
              [fields.verification.userId]: assertStrictString(userId, 'userId'),
              [fields.verification.purpose]: assertStrictString(purpose, 'purpose'),
            },
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, 'verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await verificationDelegate.deleteMany({
            where: {
              OR: [
                { [fields.verification.consumedAt]: { not: null } },
                { [fields.verification.expiresAt]: { lte: now } },
              ],
            },
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, 'verificationTokens.deleteExpired');
        }
      },
    },

    ...(accountsRepo !== undefined ? { accounts: accountsRepo } : {}),
  };
}

/**
 * Creates a production-grade Prisma ORM `CoreDatabaseAdapter` reusing the application's
 * existing `PrismaClient` instance across PostgreSQL, MySQL, SQLite, and MongoDB.
 */
export function prismaAdapter(
  prisma: PrismaClientLike,
  options: PrismaAdapterOptions
): PrismaDatabaseAdapter {
  const mapping = resolvePrismaMapping(prisma, options);
  const caps = getPrismaProviderCapabilities(options.provider);
  const repos = createPrismaRepositories(prisma, mapping, caps);
  const manageLifecycle = options.manageLifecycle === true;

  const adapter: PrismaDatabaseAdapter = {
    name: `@sea-auth/prisma:${options.provider}`,
    dialect: options.provider,
    provider: options.provider,
    supportsTransactions: typeof prisma.$transaction === 'function',
    models: mapping.models,
    ...repos,

    async connect() {
      if (manageLifecycle && typeof prisma.$connect === 'function') {
        await prisma.$connect();
      }
    },

    async disconnect() {
      if (manageLifecycle && typeof prisma.$disconnect === 'function') {
        await prisma.$disconnect();
      }
    },

    async healthCheck() {
      const started = Date.now();
      try {
        if (options.provider === 'mongodb' && typeof prisma.$runCommandRaw === 'function') {
          await prisma.$runCommandRaw({ ping: 1 });
        } else if (options.provider !== 'mongodb' && typeof prisma.$queryRawUnsafe === 'function') {
          await prisma.$queryRawUnsafe('SELECT 1');
        } else {
          const userDelegate = getPrismaDelegate(prisma, mapping.models.user, 'user');
          await userDelegate.findFirst({ where: {} });
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      return executePrismaTransaction(
        prisma,
        options.provider,
        (txClient) => ({
          ...adapter,
          ...createPrismaRepositories(txClient, mapping, caps),
        }),
        fn,
        options.transactionOptions
      );
    },
  };

  return adapter;
}

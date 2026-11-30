import {
  assertStrictString,
  resolveTableNames,
  toDate,
  toNullableDate,
  type TableNameOptions,
} from '@sea-auth/adapters';
import {
  SeaAuthDatabaseError,
  SeaAuthError,
  type CoreDatabaseAdapter,
  type CreateSessionInput,
  type CreateUserInput,
  type CreateVerificationTokenInput,
  type DeviceInfo,
  type SessionRecord,
  type UpdateSessionInput,
  type UpdateUserInput,
  type UserRecord,
  type VerificationTokenPurpose,
  type VerificationTokenRecord,
} from 'sea-auth';

export interface MongoCursorLike<TDoc> {
  sort?(spec: Record<string, 1 | -1>): MongoCursorLike<TDoc>;
  toArray(): Promise<TDoc[]>;
}

export interface MongoCollectionLike<TDoc extends Record<string, unknown>> {
  insertOne(doc: TDoc, options?: { session?: unknown }): Promise<{ acknowledged?: boolean }>;
  findOne(filter: Record<string, unknown>, options?: { session?: unknown }): Promise<TDoc | null>;
  find(filter: Record<string, unknown>, options?: { session?: unknown }): MongoCursorLike<TDoc>;
  findOneAndUpdate(
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
    options?: { returnDocument?: 'before' | 'after'; session?: unknown }
  ): Promise<TDoc | { value?: TDoc | null } | null>;
  deleteOne(
    filter: Record<string, unknown>,
    options?: { session?: unknown }
  ): Promise<{ deletedCount: number }>;
  deleteMany(
    filter: Record<string, unknown>,
    options?: { session?: unknown }
  ): Promise<{ deletedCount: number }>;
  createIndex?(
    indexSpec: Record<string, 1 | -1>,
    options?: { unique?: boolean; expireAfterSeconds?: number; name?: string }
  ): Promise<string>;
}

export interface MongoClientSessionLike {
  withTransaction<T>(fn: () => Promise<T>): Promise<T>;
  endSession(): Promise<void>;
}

export interface MongoDbLike {
  collection<TDoc extends Record<string, unknown> = Record<string, unknown>>(
    name: string
  ): MongoCollectionLike<TDoc>;
  command?(command: Record<string, unknown>): Promise<Record<string, unknown>>;
}

export interface MongoAdapterOptions extends TableNameOptions {
  /** Optional MongoClient-like session factory to enable multi-document transactions. */
  readonly startSession?: () => MongoClientSessionLike;
  /** Automatically create unique and TTL indexes during `connect()`. Default: true. */
  readonly ensureIndexesOnConnect?: boolean;
}

export interface MongoDatabaseAdapter extends CoreDatabaseAdapter {
  ensureIndexes(): Promise<void>;
}

interface MongoUserDoc extends Record<string, unknown> {
  _id: string;
  email: string;
  emailVerified: boolean;
  name: string | null;
  passwordHash: string | null;
  passwordUpdatedAt: Date | null;
  metadata?: Readonly<Record<string, unknown>>;
  createdAt: Date;
  updatedAt: Date;
}

interface MongoSessionDoc extends Record<string, unknown> {
  _id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  absoluteExpiresAt: Date;
  createdAt: Date;
  lastActiveAt: Date;
  ipAddress: string | null;
  userAgent: string | null;
  device: DeviceInfo | null;
  metadata?: Readonly<Record<string, unknown>>;
  revokedAt: Date | null;
}

interface MongoTokenDoc extends Record<string, unknown> {
  _id: string;
  userId: string;
  identifier: string;
  purpose: VerificationTokenPurpose;
  tokenHash: string;
  expiresAt: Date;
  createdAt: Date;
  consumedAt: Date | null;
}

function unwrapFindOneAndUpdate<TDoc>(
  raw: TDoc | { value?: TDoc | null } | null
): TDoc | null {
  if (!raw) return null;
  if (typeof raw === 'object' && 'value' in raw && !('_id' in raw)) {
    return (raw as { value?: TDoc | null }).value ?? null;
  }
  return raw as TDoc;
}

function isMongoDuplicateKeyError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return (err as { code?: number }).code === 11000;
}

function wrapMongoError(err: unknown, context: string): never {
  if (err instanceof SeaAuthError) throw err;
  if (isMongoDuplicateKeyError(err)) {
    throw new SeaAuthDatabaseError('DATABASE_CONFLICT', `${context}: duplicate key violation.`, {
      cause: err,
    });
  }
  throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `${context} failed.`, {
    cause: err,
  });
}

function docToUser(doc: MongoUserDoc): UserRecord {
  return {
    id: String(doc._id),
    email: String(doc.email),
    emailVerified: Boolean(doc.emailVerified),
    name: doc.name ?? null,
    passwordHash: doc.passwordHash ?? null,
    passwordUpdatedAt: toNullableDate(doc.passwordUpdatedAt),
    createdAt: toDate(doc.createdAt),
    updatedAt: toDate(doc.updatedAt),
    ...(doc.metadata !== undefined ? { metadata: { ...doc.metadata } } : {}),
  };
}

function docToSession(doc: MongoSessionDoc): SessionRecord {
  return {
    id: String(doc._id),
    userId: String(doc.userId),
    tokenHash: String(doc.tokenHash),
    expiresAt: toDate(doc.expiresAt),
    absoluteExpiresAt: toDate(doc.absoluteExpiresAt),
    createdAt: toDate(doc.createdAt),
    lastActiveAt: toDate(doc.lastActiveAt),
    ipAddress: doc.ipAddress ?? null,
    userAgent: doc.userAgent ?? null,
    device: doc.device ? { ...doc.device } : null,
    revokedAt: toNullableDate(doc.revokedAt),
    ...(doc.metadata !== undefined ? { metadata: { ...doc.metadata } } : {}),
  };
}

function docToToken(doc: MongoTokenDoc): VerificationTokenRecord {
  return {
    id: String(doc._id),
    userId: String(doc.userId),
    identifier: String(doc.identifier),
    purpose: doc.purpose,
    tokenHash: String(doc.tokenHash),
    expiresAt: toDate(doc.expiresAt),
    createdAt: toDate(doc.createdAt),
    consumedAt: toNullableDate(doc.consumedAt),
  };
}

function createRepositories(
  db: MongoDbLike,
  names: { users: string; sessions: string; verificationTokens: string },
  sessionOpt?: { session?: unknown }
): Pick<CoreDatabaseAdapter, 'users' | 'sessions' | 'verificationTokens'> {
  const usersCol = db.collection<MongoUserDoc>(names.users);
  const sessionsCol = db.collection<MongoSessionDoc>(names.sessions);
  const tokensCol = db.collection<MongoTokenDoc>(names.verificationTokens);

  return {
    users: {
      async create(input: CreateUserInput): Promise<UserRecord> {
        const now = new Date();
        const doc: MongoUserDoc = {
          _id: assertStrictString(input.id, 'id'),
          email: assertStrictString(input.email, 'email'),
          emailVerified: input.emailVerified,
          name: input.name,
          passwordHash: input.passwordHash,
          passwordUpdatedAt: input.passwordUpdatedAt,
          createdAt: now,
          updatedAt: now,
          ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
        };
        try {
          await usersCol.insertOne(doc, sessionOpt);
          return docToUser(doc);
        } catch (err) {
          wrapMongoError(err, 'mongodb.users.create');
        }
      },

      async findById(id: string): Promise<UserRecord | null> {
        try {
          const doc = await usersCol.findOne(
            { _id: assertStrictString(id, 'id') },
            sessionOpt
          );
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.users.findById');
        }
      },

      async findByEmail(normalizedEmail: string): Promise<UserRecord | null> {
        try {
          const doc = await usersCol.findOne(
            { email: assertStrictString(normalizedEmail, 'email') },
            sessionOpt
          );
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.users.findByEmail');
        }
      },

      async update(id: string, data: UpdateUserInput): Promise<UserRecord | null> {
        const setFields: Record<string, unknown> = { updatedAt: new Date() };
        if (data.email !== undefined) setFields['email'] = assertStrictString(data.email, 'email');
        if (data.emailVerified !== undefined) setFields['emailVerified'] = data.emailVerified;
        if (data.name !== undefined) setFields['name'] = data.name;
        if (data.passwordHash !== undefined) setFields['passwordHash'] = data.passwordHash;
        if (data.passwordUpdatedAt !== undefined) setFields['passwordUpdatedAt'] = data.passwordUpdatedAt;
        if (data.metadata !== undefined) setFields['metadata'] = { ...data.metadata };

        try {
          const raw = await usersCol.findOneAndUpdate(
            { _id: assertStrictString(id, 'id') },
            { $set: setFields },
            { returnDocument: 'after', ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.users.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await usersCol.deleteOne(
            { _id: assertStrictString(id, 'id') },
            sessionOpt
          );
          return res.deletedCount > 0;
        } catch (err) {
          wrapMongoError(err, 'mongodb.users.delete');
        }
      },
    },

    sessions: {
      async create(input: CreateSessionInput): Promise<SessionRecord> {
        const now = new Date();
        const doc: MongoSessionDoc = {
          _id: assertStrictString(input.id, 'id'),
          userId: assertStrictString(input.userId, 'userId'),
          tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
          expiresAt: new Date(input.expiresAt.getTime()),
          absoluteExpiresAt: new Date(input.absoluteExpiresAt.getTime()),
          createdAt: now,
          lastActiveAt: now,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          device: input.device ? { ...input.device } : null,
          revokedAt: null,
          ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
        };
        try {
          await sessionsCol.insertOne(doc, sessionOpt);
          return docToSession(doc);
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.create');
        }
      },

      async findById(id: string): Promise<SessionRecord | null> {
        try {
          const doc = await sessionsCol.findOne(
            { _id: assertStrictString(id, 'id') },
            sessionOpt
          );
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.findById');
        }
      },

      async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
        try {
          const doc = await sessionsCol.findOne(
            { tokenHash: assertStrictString(tokenHash, 'tokenHash') },
            sessionOpt
          );
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.findByTokenHash');
        }
      },

      async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
        try {
          const cursor = sessionsCol.find(
            { userId: assertStrictString(userId, 'userId'), revokedAt: null },
            sessionOpt
          );
          const sorted = cursor.sort ? cursor.sort({ createdAt: 1 }) : cursor;
          const docs = await sorted.toArray();
          return docs.map(docToSession);
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.findByUserId');
        }
      },

      async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
        const setFields: Record<string, unknown> = {};
        if (data.tokenHash !== undefined) setFields['tokenHash'] = assertStrictString(data.tokenHash, 'tokenHash');
        if (data.expiresAt !== undefined) setFields['expiresAt'] = data.expiresAt;
        if (data.lastActiveAt !== undefined) setFields['lastActiveAt'] = data.lastActiveAt;
        if (data.ipAddress !== undefined) setFields['ipAddress'] = data.ipAddress;
        if (data.userAgent !== undefined) setFields['userAgent'] = data.userAgent;
        if (data.device !== undefined) setFields['device'] = data.device ? { ...data.device } : null;
        if (data.revokedAt !== undefined) setFields['revokedAt'] = data.revokedAt;

        if (Object.keys(setFields).length === 0) {
          const existing = await sessionsCol.findOne(
            { _id: assertStrictString(id, 'id') },
            sessionOpt
          );
          return existing ? docToSession(existing) : null;
        }

        try {
          const raw = await sessionsCol.findOneAndUpdate(
            { _id: assertStrictString(id, 'id') },
            { $set: setFields },
            { returnDocument: 'after', ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.update');
        }
      },

      async delete(id: string): Promise<boolean> {
        try {
          const res = await sessionsCol.deleteOne(
            { _id: assertStrictString(id, 'id') },
            sessionOpt
          );
          return res.deletedCount > 0;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.delete');
        }
      },

      async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
        const filter: Record<string, unknown> = {
          userId: assertStrictString(userId, 'userId'),
        };
        if (exceptSessionId !== undefined) {
          filter['_id'] = { $ne: assertStrictString(exceptSessionId, 'exceptSessionId') };
        }
        try {
          const res = await sessionsCol.deleteMany(filter, sessionOpt);
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.deleteByUserId');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await sessionsCol.deleteMany(
            {
              $or: [
                { revokedAt: { $ne: null } },
                { expiresAt: { $lte: now } },
                { absoluteExpiresAt: { $lte: now } },
              ],
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, 'mongodb.sessions.deleteExpired');
        }
      },
    },

    verificationTokens: {
      async create(input: CreateVerificationTokenInput): Promise<VerificationTokenRecord> {
        const doc: MongoTokenDoc = {
          _id: assertStrictString(input.id, 'id'),
          userId: assertStrictString(input.userId, 'userId'),
          identifier: assertStrictString(input.identifier, 'identifier'),
          purpose: assertStrictString(input.purpose, 'purpose') as VerificationTokenPurpose,
          tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
          expiresAt: new Date(input.expiresAt.getTime()),
          createdAt: new Date(),
          consumedAt: null,
        };
        try {
          await tokensCol.insertOne(doc, sessionOpt);
          return docToToken(doc);
        } catch (err) {
          wrapMongoError(err, 'mongodb.verificationTokens.create');
        }
      },

      async findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): Promise<VerificationTokenRecord | null> {
        try {
          const doc = await tokensCol.findOne(
            {
              tokenHash: assertStrictString(tokenHash, 'tokenHash'),
              purpose: assertStrictString(purpose, 'purpose'),
            },
            sessionOpt
          );
          return doc ? docToToken(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.verificationTokens.findByTokenHash');
        }
      },

      async consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): Promise<VerificationTokenRecord | null> {
        try {
          const raw = await tokensCol.findOneAndUpdate(
            {
              tokenHash: assertStrictString(tokenHash, 'tokenHash'),
              purpose: assertStrictString(purpose, 'purpose'),
              consumedAt: null,
              expiresAt: { $gt: now },
            },
            { $set: { consumedAt: now } },
            { returnDocument: 'after', ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToToken(doc) : null;
        } catch (err) {
          wrapMongoError(err, 'mongodb.verificationTokens.consumeByTokenHash');
        }
      },

      async deleteByUserAndPurpose(
        userId: string,
        purpose: VerificationTokenPurpose
      ): Promise<number> {
        try {
          const res = await tokensCol.deleteMany(
            {
              userId: assertStrictString(userId, 'userId'),
              purpose: assertStrictString(purpose, 'purpose'),
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, 'mongodb.verificationTokens.deleteByUserAndPurpose');
        }
      },

      async deleteExpired(now: Date): Promise<number> {
        try {
          const res = await tokensCol.deleteMany(
            {
              $or: [{ consumedAt: { $ne: null } }, { expiresAt: { $lte: now } }],
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, 'mongodb.verificationTokens.deleteExpired');
        }
      },
    },
  };
}

/**
 * Creates a production-grade MongoDB `CoreDatabaseAdapter` with NoSQL injection guards,
 * atomic token consumption, unique/TTL index management, and optional ClientSession transactions.
 */
export function createMongoAdapter(
  db: MongoDbLike,
  options: MongoAdapterOptions = {}
): MongoDatabaseAdapter {
  const names = resolveTableNames(options);
  const repos = createRepositories(db, names);
  const ensureIndexesOnConnect = options.ensureIndexesOnConnect ?? true;

  async function ensureIndexes(): Promise<void> {
    const usersCol = db.collection<MongoUserDoc>(names.users);
    const sessionsCol = db.collection<MongoSessionDoc>(names.sessions);
    const tokensCol = db.collection<MongoTokenDoc>(names.verificationTokens);

    await Promise.all([
      usersCol.createIndex?.({ email: 1 }, { unique: true, name: 'uniq_sea_auth_email' }),
      sessionsCol.createIndex?.({ tokenHash: 1 }, { unique: true, name: 'uniq_sea_auth_session_hash' }),
      sessionsCol.createIndex?.({ userId: 1 }, { name: 'idx_sea_auth_session_user' }),
      sessionsCol.createIndex?.(
        { expiresAt: 1 },
        { expireAfterSeconds: 0, name: 'ttl_sea_auth_session_expires' }
      ),
      tokensCol.createIndex?.({ tokenHash: 1 }, { unique: true, name: 'uniq_sea_auth_vtoken_hash' }),
      tokensCol.createIndex?.({ userId: 1, purpose: 1 }, { name: 'idx_sea_auth_vtoken_user' }),
      tokensCol.createIndex?.(
        { expiresAt: 1 },
        { expireAfterSeconds: 0, name: 'ttl_sea_auth_vtoken_expires' }
      ),
    ]);
  }

  const adapter: MongoDatabaseAdapter = {
    name: '@sea-auth/mongodb',
    dialect: 'mongodb',
    supportsTransactions: Boolean(options.startSession),
    ensureIndexes,
    ...repos,

    async connect() {
      if (ensureIndexesOnConnect) {
        await ensureIndexes();
      }
    },

    async healthCheck() {
      const started = Date.now();
      try {
        if (db.command) {
          await db.command({ ping: 1 });
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },

    ...(options.startSession
      ? {
          async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
            const clientSession = options.startSession!();
            const txRepos = createRepositories(db, names, { session: clientSession });
            const txAdapter: CoreDatabaseAdapter = { ...adapter, ...txRepos };
            try {
              return await clientSession.withTransaction(() => fn(txAdapter));
            } finally {
              await clientSession.endSession();
            }
          },
        }
      : {}),
  };

  return adapter;
}

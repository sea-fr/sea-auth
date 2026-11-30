import { describe, expect, it } from 'vitest';
import {
  createMongoAdapter,
  type MongoClientSessionLike,
  type MongoCollectionLike,
  type MongoDbLike,
} from '@sea-auth/mongodb';
import { SeaAuth, SeaAuthDatabaseError, SeaAuthValidationError } from 'sea-auth';

interface RecordedIndex {
  readonly collection: string;
  readonly spec: Record<string, 1 | -1>;
  readonly options?: { unique?: boolean; expireAfterSeconds?: number; name?: string };
}

function matchesFilter(doc: Record<string, unknown>, filter: Record<string, unknown>): boolean {
  for (const [key, expected] of Object.entries(filter)) {
    if (key === '$or' && Array.isArray(expected)) {
      const anyMatch = expected.some((sub) => matchesFilter(doc, sub as Record<string, unknown>));
      if (!anyMatch) return false;
      continue;
    }

    const actual = doc[key];
    if (expected !== null && typeof expected === 'object' && !(expected instanceof Date)) {
      const ops = expected as Record<string, unknown>;
      if ('$ne' in ops && actual === ops['$ne']) return false;
      if ('$gt' in ops) {
        const a = actual instanceof Date ? actual.getTime() : Number(actual);
        const b = ops['$gt'] instanceof Date ? ops['$gt'].getTime() : Number(ops['$gt']);
        if (!(a > b)) return false;
      }
      if ('$lte' in ops) {
        const a = actual instanceof Date ? actual.getTime() : Number(actual);
        const b = ops['$lte'] instanceof Date ? ops['$lte'].getTime() : Number(ops['$lte']);
        if (!(a <= b)) return false;
      }
      continue;
    }

    if (actual !== expected) return false;
  }
  return true;
}

function createInMemoryMongoDb() {
  const store = new Map<string, Map<string, Record<string, unknown>>>();
  const indexes: RecordedIndex[] = [];

  function getBucket(name: string): Map<string, Record<string, unknown>> {
    let bucket = store.get(name);
    if (!bucket) {
      bucket = new Map();
      store.set(name, bucket);
    }
    return bucket;
  }

  const db: MongoDbLike = {
    collection<TDoc extends Record<string, unknown>>(name: string): MongoCollectionLike<TDoc> {
      const bucket = getBucket(name);

      return {
        async insertOne(doc) {
          const id = String(doc['_id']);
          if (bucket.has(id)) {
            throw Object.assign(new Error('E11000 duplicate key'), { code: 11000 });
          }
          // Enforce unique email & tokenHash indexes
          if ('email' in doc) {
            for (const existing of bucket.values()) {
              if (existing['email'] === doc['email']) {
                throw Object.assign(new Error('E11000 duplicate key email'), { code: 11000 });
              }
            }
          }
          if ('tokenHash' in doc) {
            for (const existing of bucket.values()) {
              if (existing['tokenHash'] === doc['tokenHash']) {
                throw Object.assign(new Error('E11000 duplicate key tokenHash'), { code: 11000 });
              }
            }
          }
          bucket.set(id, { ...doc });
          return { acknowledged: true };
        },

        async findOne(filter) {
          for (const doc of bucket.values()) {
            if (matchesFilter(doc, filter)) {
              return { ...doc } as TDoc;
            }
          }
          return null;
        },

        find(filter) {
          const matched = Array.from(bucket.values())
            .filter((doc) => matchesFilter(doc, filter))
            .map((doc) => ({ ...doc }) as TDoc);
          return {
            sort(spec) {
              const firstEntry = Object.entries(spec)[0];
              if (firstEntry) {
                const [field, dir] = firstEntry;
                matched.sort((a, b) => {
                  const av = a[field] instanceof Date ? (a[field] as Date).getTime() : 0;
                  const bv = b[field] instanceof Date ? (b[field] as Date).getTime() : 0;
                  return (av - bv) * dir;
                });
              }
              return this;
            },
            async toArray() {
              return matched;
            },
          };
        },

        async findOneAndUpdate(filter, update) {
          for (const [id, doc] of bucket.entries()) {
            if (matchesFilter(doc, filter)) {
              const next = {
                ...doc,
                ...((update['$set'] as Record<string, unknown> | undefined) ?? {}),
              };
              bucket.set(id, next);
              return { ...next } as TDoc;
            }
          }
          return null;
        },

        async deleteOne(filter) {
          for (const [id, doc] of bucket.entries()) {
            if (matchesFilter(doc, filter)) {
              bucket.delete(id);
              return { deletedCount: 1 };
            }
          }
          return { deletedCount: 0 };
        },

        async deleteMany(filter) {
          let deletedCount = 0;
          for (const [id, doc] of Array.from(bucket.entries())) {
            if (matchesFilter(doc, filter)) {
              bucket.delete(id);
              deletedCount += 1;
            }
          }
          return { deletedCount };
        },

        async createIndex(indexSpec, options) {
          indexes.push({
            collection: name,
            spec: indexSpec,
            ...(options !== undefined ? { options } : {}),
          });
          return options?.name ?? 'idx';
        },
      };
    },

    async command() {
      return { ok: 1 };
    },
  };

  return { db, indexes };
}

describe('@sea-auth/mongodb — NoSQL injection defense, indexes, TTL & SeaAuth lifecycle', () => {
  it('blocks NoSQL operator injection objects ($gt, $ne, $regex) on every lookup field', async () => {
    const { db } = createInMemoryMongoDb();
    const adapter = createMongoAdapter(db);

    await expect(
      adapter.users.findByEmail({ $gt: '' } as unknown as string)
    ).rejects.toThrow(SeaAuthValidationError);

    await expect(
      adapter.users.findById({ $ne: null } as unknown as string)
    ).rejects.toThrow(SeaAuthValidationError);

    await expect(
      adapter.sessions.findByTokenHash({ $regex: '.*' } as unknown as string)
    ).rejects.toThrow(SeaAuthValidationError);

    await expect(
      adapter.verificationTokens.consumeByTokenHash(
        { $gt: '' } as unknown as string,
        'email_verification',
        new Date()
      )
    ).rejects.toThrow(SeaAuthValidationError);
  });

  it('provisions unique and TTL indexes on connect() and maps error 11000 to DATABASE_CONFLICT', async () => {
    const { db, indexes } = createInMemoryMongoDb();
    const adapter = createMongoAdapter(db);

    await adapter.connect!();

    expect(indexes.some((i) => i.options?.name === 'uniq_sea_auth_email' && i.options.unique)).toBe(
      true
    );
    expect(
      indexes.some(
        (i) => i.options?.name === 'ttl_sea_auth_session_expires' && i.options.expireAfterSeconds === 0
      )
    ).toBe(true);
    expect(
      indexes.some(
        (i) => i.options?.name === 'ttl_sea_auth_vtoken_expires' && i.options.expireAfterSeconds === 0
      )
    ).toBe(true);

    await adapter.users.create({
      id: 'usr_m1',
      email: 'dup@mongo.test',
      emailVerified: true,
      name: 'One',
      passwordHash: null,
      passwordUpdatedAt: null,
    });

    await expect(
      adapter.users.create({
        id: 'usr_m2',
        email: 'dup@mongo.test',
        emailVerified: false,
        name: 'Two',
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );
  });

  it('supports ClientSession transactions and runs full SeaAuth signUp/signIn/signOut flow', async () => {
    const { db } = createInMemoryMongoDb();
    let endedSessions = 0;

    const adapter = createMongoAdapter(db, {
      startSession(): MongoClientSessionLike {
        return {
          async withTransaction<T>(fn: () => Promise<T>): Promise<T> {
            return fn();
          },
          async endSession() {
            endedSessions += 1;
          },
        };
      },
    });

    expect(adapter.supportsTransactions).toBe(true);
    await adapter.transaction!(async (tx) => {
      await tx.users.findById('missing');
    });
    expect(endedSessions).toBe(1);

    const auth = SeaAuth({
      environment: 'test',
      database: adapter,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const up = await auth.signUp({
      email: 'mongo@example.com',
      password: 'MongoSecurePassword99!',
    });
    expect(up.token).toBeTruthy();

    const active = await auth.getSession({ sessionToken: up.token! });
    expect(active?.user.email).toBe('mongo@example.com');

    await auth.signOut({ sessionToken: up.token! });
    expect(await auth.getSession({ sessionToken: up.token! })).toBeNull();
    expect((await adapter.healthCheck!()).ok).toBe(true);
  });
});

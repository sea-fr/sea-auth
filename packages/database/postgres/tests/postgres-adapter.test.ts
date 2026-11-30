import { describe, expect, it } from 'vitest';
import {
  createPostgresAdapter,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from '@sea-auth/postgres';
import { SeaAuthDatabaseError, SeaAuthValidationError } from 'sea-auth';

interface RecordedQuery {
  readonly text: string;
  readonly values: readonly unknown[] | undefined;
}

function createFakePgPool() {
  const queries: RecordedQuery[] = [];
  const users = new Map<string, Record<string, unknown>>();
  const tokens = new Map<string, Record<string, unknown>>();
  const migrations = new Map<string, { version: string; name: string; applied_at: Date }>();
  let releaseCount = 0;
  let txClientQueries: RecordedQuery[] = [];

  function runQuery(
    text: string,
    values?: readonly unknown[],
    bucket: RecordedQuery[] = queries
  ): Promise<PgQueryResult<Record<string, unknown>>> {
    bucket.push({ text, values });

    if (text === 'SELECT 1 AS ok') {
      return Promise.resolve({ rows: [{ ok: 1 }], rowCount: 1 });
    }
    if (text === 'BEGIN' || text === 'COMMIT' || text === 'ROLLBACK') {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (text.startsWith('CREATE TABLE') || text.startsWith('CREATE ') || text.startsWith('DROP TABLE')) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (text.startsWith('SELECT "version", "name", "applied_at"')) {
      return Promise.resolve({
        rows: Array.from(migrations.values()),
        rowCount: migrations.size,
      });
    }
    if (text.startsWith('INSERT INTO "sea_auth_migrations"') && values) {
      migrations.set(String(values[0]), {
        version: String(values[0]),
        name: String(values[1]),
        applied_at: values[2] as Date,
      });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (text.startsWith('DELETE FROM "sea_auth_migrations"') && values) {
      const existed = migrations.delete(String(values[0]));
      return Promise.resolve({ rows: [], rowCount: existed ? 1 : 0 });
    }
    if (text.startsWith('INSERT INTO "sea_auth_users"') && values) {
      const email = String(values[1]);
      for (const existing of users.values()) {
        if (existing['email'] === email) {
          return Promise.reject(Object.assign(new Error('duplicate key'), { code: '23505' }));
        }
      }
      const row = {
        id: values[0],
        email,
        email_verified: values[2],
        name: values[3],
        password_hash: values[4],
        password_updated_at: values[5],
        metadata: values[6] ? JSON.parse(String(values[6])) : null,
        created_at: values[7],
        updated_at: values[8],
      };
      users.set(String(values[0]), row);
      return Promise.resolve({ rows: [row], rowCount: 1 });
    }
    if (text.startsWith('SELECT * FROM "sea_auth_users" WHERE "email" = $1') && values) {
      const found = Array.from(users.values()).find((u) => u['email'] === values[0]);
      return Promise.resolve({ rows: found ? [found] : [], rowCount: found ? 1 : 0 });
    }
    if (text.startsWith('INSERT INTO "sea_auth_verification_tokens"') && values) {
      const row = {
        id: values[0],
        user_id: values[1],
        identifier: values[2],
        purpose: values[3],
        token_hash: values[4],
        expires_at: values[5],
        created_at: values[6],
        consumed_at: null,
      };
      tokens.set(String(values[4]), row);
      return Promise.resolve({ rows: [row], rowCount: 1 });
    }
    if (text.startsWith('UPDATE "sea_auth_verification_tokens"') && values) {
      const [now, hash, purpose] = values as [Date, string, string];
      const tok = tokens.get(hash);
      if (
        !tok ||
        tok['purpose'] !== purpose ||
        tok['consumed_at'] !== null ||
        (tok['expires_at'] as Date).getTime() <= now.getTime()
      ) {
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      tok['consumed_at'] = now;
      return Promise.resolve({ rows: [tok], rowCount: 1 });
    }

    return Promise.resolve({ rows: [], rowCount: 0 });
  }

  const pool: PgPoolLike = {
    query<TRow = Record<string, unknown>>(text: string, values?: readonly unknown[]) {
      return runQuery(text, values, queries) as Promise<PgQueryResult<TRow>>;
    },
    connect(): Promise<PgClientLike> {
      const client: PgClientLike = {
        query<TRow = Record<string, unknown>>(text: string, values?: readonly unknown[]) {
          return runQuery(text, values, txClientQueries) as Promise<PgQueryResult<TRow>>;
        },
        release() {
          releaseCount += 1;
        },
      };
      return Promise.resolve(client);
    },
  };

  return {
    pool,
    queries,
    getTxQueries: () => txClientQueries,
    getReleaseCount: () => releaseCount,
    resetTxQueries: () => {
      txClientQueries = [];
    },
  };
}

describe('@sea-auth/postgres — parameterized queries, transactions & migrations', () => {
  it('uses $1..$N placeholders exclusively and never interpolates untrusted SQLi payloads', async () => {
    const fake = createFakePgPool();
    const adapter = createPostgresAdapter(fake.pool);

    const payload = `admin@example.com' OR 1=1; DROP TABLE "sea_auth_users";--`;
    await adapter.users.create({
      id: 'usr_pg_1',
      email: payload,
      emailVerified: true,
      name: 'Pg User',
      passwordHash: null,
      passwordUpdatedAt: null,
      metadata: { role: 'owner' },
    });

    const found = await adapter.users.findByEmail(payload);
    expect(found?.email).toBe(payload);
    expect(found?.metadata).toEqual({ role: 'owner' });

    for (const q of fake.queries) {
      expect(q.text).not.toContain('DROP TABLE');
      expect(q.text).not.toContain("OR 1=1");
    }

    // Rejects NoSQL object filter injection
    await expect(
      adapter.users.findByEmail({ $ne: '' } as unknown as string)
    ).rejects.toThrow(SeaAuthValidationError);
  });

  it('maps PostgreSQL error code 23505 to DATABASE_CONFLICT', async () => {
    const fake = createFakePgPool();
    const adapter = createPostgresAdapter(fake.pool);

    await adapter.users.create({
      id: 'usr_1',
      email: 'dup@example.com',
      emailVerified: false,
      name: null,
      passwordHash: null,
      passwordUpdatedAt: null,
    });

    await expect(
      adapter.users.create({
        id: 'usr_2',
        email: 'dup@example.com',
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );
  });

  it('atomically consumes verification tokens with UPDATE ... RETURNING * (blocks replay)', async () => {
    const fake = createFakePgPool();
    const adapter = createPostgresAdapter(fake.pool);

    await adapter.verificationTokens.create({
      id: 'tok_1',
      userId: 'usr_1',
      identifier: 'alice@example.com',
      purpose: 'email_verification',
      tokenHash: 'hash_abc',
      expiresAt: new Date(Date.now() + 60_000),
    });

    const first = await adapter.verificationTokens.consumeByTokenHash(
      'hash_abc',
      'email_verification',
      new Date()
    );
    expect(first?.consumedAt).toBeInstanceOf(Date);

    // Second call returns null
    const replay = await adapter.verificationTokens.consumeByTokenHash(
      'hash_abc',
      'email_verification',
      new Date()
    );
    expect(replay).toBeNull();
  });

  it('scopes transactions to a dedicated PoolClient and always calls release() on commit and rollback', async () => {
    const fake = createFakePgPool();
    const adapter = createPostgresAdapter(fake.pool);

    await adapter.transaction!(async (tx) => {
      await tx.users.findByEmail('a@example.com');
    });

    expect(fake.getTxQueries().map((q) => q.text)).toEqual([
      'BEGIN',
      'SELECT * FROM "sea_auth_users" WHERE "email" = $1 LIMIT 1',
      'COMMIT',
    ]);
    expect(fake.getReleaseCount()).toBe(1);

    fake.resetTxQueries();
    await expect(
      adapter.transaction!(async (tx) => {
        await tx.users.findByEmail('b@example.com');
        throw new Error('boom');
      })
    ).rejects.toThrow('boom');

    expect(fake.getTxQueries().map((q) => q.text)).toEqual([
      'BEGIN',
      'SELECT * FROM "sea_auth_users" WHERE "email" = $1 LIMIT 1',
      'ROLLBACK',
    ]);
    expect(fake.getReleaseCount()).toBe(2);
  });

  it('runs migrations.up() and healthCheck() against Postgres pool', async () => {
    const fake = createFakePgPool();
    const adapter = createPostgresAdapter(fake.pool, { autoMigrate: true });

    await adapter.connect!();
    const status = await adapter.migrations.status();
    expect(status.applied).toHaveLength(1);
    expect((await adapter.healthCheck!()).ok).toBe(true);
  });
});

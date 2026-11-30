import { describe, expect, it } from 'vitest';
import {
  createMySqlAdapter,
  type MySqlConnectionLike,
  type MySqlPoolLike,
  type MySqlResultSetHeader,
} from '@sea-auth/mysql';
import { SeaAuthDatabaseError, SeaAuthValidationError } from 'sea-auth';

function createFakeMySqlPool() {
  const executed: Array<{ sql: string; values: readonly unknown[] | undefined }> = [];
  const users = new Map<string, Record<string, unknown>>();
  const tokens = new Map<string, Record<string, unknown>>();
  const txEvents: string[] = [];
  let releaseCount = 0;

  async function runExecute<TResult>(
    sql: string,
    values?: readonly unknown[]
  ): Promise<[TResult, unknown?]> {
    executed.push({ sql, values });

    if (sql === 'SELECT 1 AS ok') {
      return [[{ ok: 1 }] as unknown as TResult];
    }
    if (sql.startsWith('INSERT INTO `sea_auth_users`') && values) {
      const email = String(values[1]);
      for (const u of users.values()) {
        if (u['email'] === email) {
          throw Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY', errno: 1062 });
        }
      }
      users.set(String(values[0]), {
        id: values[0],
        email,
        email_verified: values[2],
        name: values[3],
        password_hash: values[4],
        password_updated_at: values[5],
        metadata: values[6],
        created_at: values[7],
        updated_at: values[8],
      });
      return [{ affectedRows: 1 } as MySqlResultSetHeader as unknown as TResult];
    }
    if (sql.startsWith('SELECT * FROM `sea_auth_users` WHERE `id` = ?') && values) {
      const row = users.get(String(values[0]));
      return [(row ? [row] : []) as unknown as TResult];
    }
    if (sql.startsWith('SELECT * FROM `sea_auth_users` WHERE `email` = ?') && values) {
      const row = Array.from(users.values()).find((u) => u['email'] === values[0]);
      return [(row ? [row] : []) as unknown as TResult];
    }
    if (sql.startsWith('INSERT INTO `sea_auth_verification_tokens`') && values) {
      tokens.set(String(values[4]), {
        id: values[0],
        user_id: values[1],
        identifier: values[2],
        purpose: values[3],
        token_hash: values[4],
        expires_at: values[5],
        created_at: values[6],
        consumed_at: null,
      });
      return [{ affectedRows: 1 } as MySqlResultSetHeader as unknown as TResult];
    }
    if (sql.startsWith('SELECT * FROM `sea_auth_verification_tokens` WHERE `id` = ?') && values) {
      const row = Array.from(tokens.values()).find((t) => t['id'] === values[0]);
      return [(row ? [row] : []) as unknown as TResult];
    }
    if (sql.startsWith('UPDATE `sea_auth_verification_tokens`') && values) {
      const [now, hash, purpose] = values as [Date, string, string];
      const tok = tokens.get(hash);
      if (
        !tok ||
        tok['purpose'] !== purpose ||
        tok['consumed_at'] !== null ||
        (tok['expires_at'] as Date).getTime() <= now.getTime()
      ) {
        return [{ affectedRows: 0 } as MySqlResultSetHeader as unknown as TResult];
      }
      tok['consumed_at'] = now;
      return [{ affectedRows: 1 } as MySqlResultSetHeader as unknown as TResult];
    }
    if (sql.startsWith('SELECT * FROM `sea_auth_verification_tokens` WHERE `token_hash` = ?') && values) {
      const tok = tokens.get(String(values[0]));
      return [(tok && tok['purpose'] === values[1] ? [tok] : []) as unknown as TResult];
    }

    return [{ affectedRows: 0 } as MySqlResultSetHeader as unknown as TResult];
  }

  const pool: MySqlPoolLike = {
    execute: runExecute,
    getConnection(): Promise<MySqlConnectionLike> {
      const conn: MySqlConnectionLike = {
        execute: runExecute,
        async beginTransaction() {
          txEvents.push('BEGIN');
        },
        async commit() {
          txEvents.push('COMMIT');
        },
        async rollback() {
          txEvents.push('ROLLBACK');
        },
        release() {
          releaseCount += 1;
        },
      };
      return Promise.resolve(conn);
    },
  };

  return { pool, executed, txEvents, getReleaseCount: () => releaseCount };
}

describe('@sea-auth/mysql — prepared statements, InnoDB transactions & duplicate mapping', () => {
  it('binds all values with ? placeholders and maps ER_DUP_ENTRY (1062) to DATABASE_CONFLICT', async () => {
    const fake = createFakeMySqlPool();
    const adapter = createMySqlAdapter(fake.pool);

    const maliciousEmail = `user@example.com' UNION SELECT password_hash FROM sea_auth_users--`;
    const created = await adapter.users.create({
      id: 'usr_my_1',
      email: maliciousEmail,
      emailVerified: true,
      name: 'MySQL User',
      passwordHash: null,
      passwordUpdatedAt: null,
    });

    expect(created.email).toBe(maliciousEmail);
    expect(created.emailVerified).toBe(true);
    for (const q of fake.executed) {
      expect(q.sql).not.toContain('UNION SELECT');
    }

    await expect(
      adapter.users.create({
        id: 'usr_my_2',
        email: maliciousEmail,
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );

    await expect(
      adapter.users.findByEmail({ $gt: '' } as unknown as string)
    ).rejects.toThrow(SeaAuthValidationError);
  });

  it('enforces single-use atomic token consumption via affectedRows === 1', async () => {
    const fake = createFakeMySqlPool();
    const adapter = createMySqlAdapter(fake.pool);

    await adapter.verificationTokens.create({
      id: 'tok_my_1',
      userId: 'usr_my_1',
      identifier: 'a@example.com',
      purpose: 'password_reset',
      tokenHash: 'hash_my_1',
      expiresAt: new Date(Date.now() + 60_000),
    });

    const consumed = await adapter.verificationTokens.consumeByTokenHash(
      'hash_my_1',
      'password_reset',
      new Date()
    );
    expect(consumed?.consumedAt).toBeInstanceOf(Date);

    const second = await adapter.verificationTokens.consumeByTokenHash(
      'hash_my_1',
      'password_reset',
      new Date()
    );
    expect(second).toBeNull();
  });

  it('uses getConnection / beginTransaction / commit / rollback and always calls release()', async () => {
    const fake = createFakeMySqlPool();
    const adapter = createMySqlAdapter(fake.pool);

    await adapter.transaction!(async (tx) => {
      await tx.users.findById('usr_missing');
    });
    expect(fake.txEvents).toEqual(['BEGIN', 'COMMIT']);
    expect(fake.getReleaseCount()).toBe(1);

    await expect(
      adapter.transaction!(async () => {
        throw new Error('mysql fail');
      })
    ).rejects.toThrow('mysql fail');

    expect(fake.txEvents).toEqual(['BEGIN', 'COMMIT', 'BEGIN', 'ROLLBACK']);
    expect(fake.getReleaseCount()).toBe(2);
    expect((await adapter.healthCheck!()).ok).toBe(true);
  });
});

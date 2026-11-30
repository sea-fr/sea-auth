import { SeaAuthDatabaseError } from '../errors/sea-auth-error';
import type {
  AccountRecord,
  SessionRecord,
  UserRecord,
  VerificationTokenPurpose,
  VerificationTokenRecord,
} from '../types/common';
import type {
  CoreDatabaseAdapter,
  CreateAccountInput,
  CreateSessionInput,
  CreateUserInput,
  CreateVerificationTokenInput,
  UpdateAccountRecordInput,
  UpdateSessionInput,
  UpdateUserInput,
} from './adapter';

function cloneUser(record: UserRecord): UserRecord {
  return {
    ...record,
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime()),
    passwordUpdatedAt: record.passwordUpdatedAt
      ? new Date(record.passwordUpdatedAt.getTime())
      : null,
    ...(record.metadata !== undefined ? { metadata: { ...record.metadata } } : {}),
  };
}

function cloneSession(record: SessionRecord): SessionRecord {
  return {
    ...record,
    expiresAt: new Date(record.expiresAt.getTime()),
    absoluteExpiresAt: new Date(record.absoluteExpiresAt.getTime()),
    createdAt: new Date(record.createdAt.getTime()),
    lastActiveAt: new Date(record.lastActiveAt.getTime()),
    revokedAt: record.revokedAt ? new Date(record.revokedAt.getTime()) : null,
    device: record.device ? { ...record.device } : null,
    ...(record.metadata !== undefined ? { metadata: { ...record.metadata } } : {}),
  };
}

function cloneToken(record: VerificationTokenRecord): VerificationTokenRecord {
  return {
    ...record,
    expiresAt: new Date(record.expiresAt.getTime()),
    createdAt: new Date(record.createdAt.getTime()),
    consumedAt: record.consumedAt ? new Date(record.consumedAt.getTime()) : null,
  };
}

function cloneAccount(record: AccountRecord): AccountRecord {
  return {
    ...record,
    accessTokenExpiresAt: record.accessTokenExpiresAt
      ? new Date(record.accessTokenExpiresAt.getTime())
      : null,
    refreshTokenExpiresAt: record.refreshTokenExpiresAt
      ? new Date(record.refreshTokenExpiresAt.getTime())
      : null,
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime()),
  };
}

/**
 * In-memory `CoreDatabaseAdapter` for local development, unit/security testing, and browser sandboxes.
 * Not intended for persistent multi-instance production deployments (use Phase 3 SQL/NoSQL/ORM adapters).
 */
export function createMemoryAdapter(): CoreDatabaseAdapter {
  const usersById = new Map<string, UserRecord>();
  const userIdByEmail = new Map<string, string>();
  const sessionsById = new Map<string, SessionRecord>();
  const sessionIdByTokenHash = new Map<string, string>();
  const tokensByHash = new Map<string, VerificationTokenRecord>();
  const accountsById = new Map<string, AccountRecord>();
  const accountIdByProviderKey = new Map<string, string>();

  const providerKey = (providerId: string, accountId: string) => `${providerId}\u0000${accountId}`;

  const adapter: CoreDatabaseAdapter = {
    name: 'sea-auth-memory',
    dialect: 'memory',
    supportsTransactions: true,

    healthCheck() {
      return { ok: true, latencyMs: 0 };
    },

    async transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
      // Snapshot maps for rollback semantics if transaction throws
      const snapUsers = new Map(usersById);
      const snapEmails = new Map(userIdByEmail);
      const snapSessions = new Map(sessionsById);
      const snapSessionHashes = new Map(sessionIdByTokenHash);
      const snapTokens = new Map(tokensByHash);
      const snapAccounts = new Map(accountsById);
      const snapAccountKeys = new Map(accountIdByProviderKey);

      try {
        return await fn(adapter);
      } catch (err) {
        usersById.clear();
        for (const [k, v] of snapUsers) usersById.set(k, v);
        userIdByEmail.clear();
        for (const [k, v] of snapEmails) userIdByEmail.set(k, v);
        sessionsById.clear();
        for (const [k, v] of snapSessions) sessionsById.set(k, v);
        sessionIdByTokenHash.clear();
        for (const [k, v] of snapSessionHashes) sessionIdByTokenHash.set(k, v);
        tokensByHash.clear();
        for (const [k, v] of snapTokens) tokensByHash.set(k, v);
        accountsById.clear();
        for (const [k, v] of snapAccounts) accountsById.set(k, v);
        accountIdByProviderKey.clear();
        for (const [k, v] of snapAccountKeys) accountIdByProviderKey.set(k, v);
        throw err;
      }
    },

    users: {
      create(input: CreateUserInput): UserRecord {
        if (userIdByEmail.has(input.email)) {
          throw new SeaAuthDatabaseError(
            'DATABASE_CONFLICT',
            'A user record with this email already exists.'
          );
        }
        const now = new Date();
        const record: UserRecord = {
          id: input.id,
          email: input.email,
          emailVerified: input.emailVerified,
          name: input.name,
          passwordHash: input.passwordHash,
          passwordUpdatedAt: input.passwordUpdatedAt,
          createdAt: now,
          updatedAt: now,
          ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
        };
        usersById.set(record.id, record);
        userIdByEmail.set(record.email, record.id);
        return cloneUser(record);
      },

      findById(id: string): UserRecord | null {
        const found = usersById.get(id);
        return found ? cloneUser(found) : null;
      },

      findByEmail(normalizedEmail: string): UserRecord | null {
        const id = userIdByEmail.get(normalizedEmail);
        if (!id) return null;
        const found = usersById.get(id);
        return found ? cloneUser(found) : null;
      },

      update(id: string, data: UpdateUserInput): UserRecord | null {
        const existing = usersById.get(id);
        if (!existing) return null;

        if (data.email !== undefined && data.email !== existing.email) {
          if (userIdByEmail.has(data.email)) {
            throw new SeaAuthDatabaseError(
              'DATABASE_CONFLICT',
              'Cannot update user email to an address already in use.'
            );
          }
          userIdByEmail.delete(existing.email);
          userIdByEmail.set(data.email, id);
        }

        const updated: UserRecord = {
          ...existing,
          ...(data.email !== undefined ? { email: data.email } : {}),
          ...(data.emailVerified !== undefined ? { emailVerified: data.emailVerified } : {}),
          ...(data.name !== undefined ? { name: data.name } : {}),
          ...(data.passwordHash !== undefined ? { passwordHash: data.passwordHash } : {}),
          ...(data.passwordUpdatedAt !== undefined
            ? { passwordUpdatedAt: data.passwordUpdatedAt }
            : {}),
          ...(data.metadata !== undefined ? { metadata: { ...data.metadata } } : {}),
          updatedAt: new Date(),
        };

        usersById.set(id, updated);
        return cloneUser(updated);
      },

      delete(id: string): boolean {
        const existing = usersById.get(id);
        if (!existing) return false;
        usersById.delete(id);
        userIdByEmail.delete(existing.email);
        return true;
      },
    },

    sessions: {
      create(input: CreateSessionInput): SessionRecord {
        const now = new Date();
        const record: SessionRecord = {
          id: input.id,
          userId: input.userId,
          tokenHash: input.tokenHash,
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
        sessionsById.set(record.id, record);
        sessionIdByTokenHash.set(record.tokenHash, record.id);
        return cloneSession(record);
      },

      findById(id: string): SessionRecord | null {
        const found = sessionsById.get(id);
        return found ? cloneSession(found) : null;
      },

      findByTokenHash(tokenHash: string): SessionRecord | null {
        const id = sessionIdByTokenHash.get(tokenHash);
        if (!id) return null;
        const found = sessionsById.get(id);
        return found ? cloneSession(found) : null;
      },

      findByUserId(userId: string): readonly SessionRecord[] {
        const list: SessionRecord[] = [];
        for (const session of sessionsById.values()) {
          if (session.userId === userId && !session.revokedAt) {
            list.push(cloneSession(session));
          }
        }
        return list.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
      },

      update(id: string, data: UpdateSessionInput): SessionRecord | null {
        const existing = sessionsById.get(id);
        if (!existing) return null;

        if (data.tokenHash !== undefined && data.tokenHash !== existing.tokenHash) {
          sessionIdByTokenHash.delete(existing.tokenHash);
          sessionIdByTokenHash.set(data.tokenHash, id);
        }

        const updated: SessionRecord = {
          ...existing,
          ...(data.tokenHash !== undefined ? { tokenHash: data.tokenHash } : {}),
          ...(data.expiresAt !== undefined ? { expiresAt: new Date(data.expiresAt.getTime()) } : {}),
          ...(data.lastActiveAt !== undefined
            ? { lastActiveAt: new Date(data.lastActiveAt.getTime()) }
            : {}),
          ...(data.ipAddress !== undefined ? { ipAddress: data.ipAddress } : {}),
          ...(data.userAgent !== undefined ? { userAgent: data.userAgent } : {}),
          ...(data.device !== undefined ? { device: data.device ? { ...data.device } : null } : {}),
          ...(data.revokedAt !== undefined
            ? { revokedAt: data.revokedAt ? new Date(data.revokedAt.getTime()) : null }
            : {}),
        };

        sessionsById.set(id, updated);
        return cloneSession(updated);
      },

      delete(id: string): boolean {
        const existing = sessionsById.get(id);
        if (!existing) return false;
        sessionsById.delete(id);
        sessionIdByTokenHash.delete(existing.tokenHash);
        return true;
      },

      deleteByUserId(userId: string, exceptSessionId?: string): number {
        let count = 0;
        for (const [id, session] of sessionsById) {
          if (session.userId === userId && id !== exceptSessionId) {
            sessionsById.delete(id);
            sessionIdByTokenHash.delete(session.tokenHash);
            count += 1;
          }
        }
        return count;
      },

      deleteExpired(now: Date): number {
        let count = 0;
        const nowMs = now.getTime();
        for (const [id, session] of sessionsById) {
          if (
            session.revokedAt !== null && session.revokedAt !== undefined ||
            session.expiresAt.getTime() <= nowMs ||
            session.absoluteExpiresAt.getTime() <= nowMs
          ) {
            sessionsById.delete(id);
            sessionIdByTokenHash.delete(session.tokenHash);
            count += 1;
          }
        }
        return count;
      },
    },

    verificationTokens: {
      create(input: CreateVerificationTokenInput): VerificationTokenRecord {
        const record: VerificationTokenRecord = {
          id: input.id,
          userId: input.userId,
          identifier: input.identifier,
          purpose: input.purpose,
          tokenHash: input.tokenHash,
          expiresAt: new Date(input.expiresAt.getTime()),
          createdAt: new Date(),
          consumedAt: null,
        };
        tokensByHash.set(record.tokenHash, record);
        return cloneToken(record);
      },

      findByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose
      ): VerificationTokenRecord | null {
        const found = tokensByHash.get(tokenHash);
        if (!found || found.purpose !== purpose) return null;
        return cloneToken(found);
      },

      consumeByTokenHash(
        tokenHash: string,
        purpose: VerificationTokenPurpose,
        now: Date
      ): VerificationTokenRecord | null {
        const found = tokensByHash.get(tokenHash);
        if (!found || found.purpose !== purpose) return null;
        if (found.consumedAt !== null) return null;
        if (found.expiresAt.getTime() <= now.getTime()) return null;

        const consumed: VerificationTokenRecord = {
          ...found,
          consumedAt: new Date(now.getTime()),
        };
        tokensByHash.set(tokenHash, consumed);
        return cloneToken(consumed);
      },

      deleteByUserAndPurpose(userId: string, purpose: VerificationTokenPurpose): number {
        let count = 0;
        for (const [hash, record] of tokensByHash) {
          if (record.userId === userId && record.purpose === purpose) {
            tokensByHash.delete(hash);
            count += 1;
          }
        }
        return count;
      },

      deleteExpired(now: Date): number {
        let count = 0;
        const nowMs = now.getTime();
        for (const [hash, record] of tokensByHash) {
          if (record.expiresAt.getTime() <= nowMs || record.consumedAt !== null) {
            tokensByHash.delete(hash);
            count += 1;
          }
        }
        return count;
      },
    },

    accounts: {
      create(input: CreateAccountInput): AccountRecord {
        const key = providerKey(input.providerId, input.accountId);
        if (accountIdByProviderKey.has(key) || accountsById.has(input.id)) {
          throw new SeaAuthDatabaseError(
            'DATABASE_CONFLICT',
            'An account with this provider and accountId already exists.'
          );
        }
        const now = new Date();
        const record: AccountRecord = {
          id: input.id,
          userId: input.userId,
          providerId: input.providerId,
          accountId: input.accountId,
          accessToken: input.accessToken ?? null,
          refreshToken: input.refreshToken ?? null,
          idToken: input.idToken ?? null,
          accessTokenExpiresAt: input.accessTokenExpiresAt
            ? new Date(input.accessTokenExpiresAt.getTime())
            : null,
          refreshTokenExpiresAt: input.refreshTokenExpiresAt
            ? new Date(input.refreshTokenExpiresAt.getTime())
            : null,
          scope: input.scope ?? null,
          password: input.password ?? null,
          createdAt: now,
          updatedAt: now,
        };
        accountsById.set(record.id, record);
        accountIdByProviderKey.set(key, record.id);
        return cloneAccount(record);
      },

      findById(id: string): AccountRecord | null {
        const found = accountsById.get(id);
        return found ? cloneAccount(found) : null;
      },

      findByProviderAccount(providerId: string, accountId: string): AccountRecord | null {
        const id = accountIdByProviderKey.get(providerKey(providerId, accountId));
        if (!id) return null;
        const found = accountsById.get(id);
        return found ? cloneAccount(found) : null;
      },

      findByUserId(userId: string): readonly AccountRecord[] {
        const list: AccountRecord[] = [];
        for (const acct of accountsById.values()) {
          if (acct.userId === userId) list.push(cloneAccount(acct));
        }
        return list.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
      },

      update(id: string, data: UpdateAccountRecordInput): AccountRecord | null {
        const existing = accountsById.get(id);
        if (!existing) return null;
        const updated: AccountRecord = {
          ...existing,
          ...(data.accessToken !== undefined ? { accessToken: data.accessToken } : {}),
          ...(data.refreshToken !== undefined ? { refreshToken: data.refreshToken } : {}),
          ...(data.idToken !== undefined ? { idToken: data.idToken } : {}),
          ...(data.accessTokenExpiresAt !== undefined
            ? {
                accessTokenExpiresAt: data.accessTokenExpiresAt
                  ? new Date(data.accessTokenExpiresAt.getTime())
                  : null,
              }
            : {}),
          ...(data.refreshTokenExpiresAt !== undefined
            ? {
                refreshTokenExpiresAt: data.refreshTokenExpiresAt
                  ? new Date(data.refreshTokenExpiresAt.getTime())
                  : null,
              }
            : {}),
          ...(data.scope !== undefined ? { scope: data.scope } : {}),
          ...(data.password !== undefined ? { password: data.password } : {}),
          updatedAt: new Date(),
        };
        accountsById.set(id, updated);
        return cloneAccount(updated);
      },

      delete(id: string): boolean {
        const existing = accountsById.get(id);
        if (!existing) return false;
        accountsById.delete(id);
        accountIdByProviderKey.delete(providerKey(existing.providerId, existing.accountId));
        return true;
      },

      deleteByUserId(userId: string): number {
        let count = 0;
        for (const [id, acct] of accountsById) {
          if (acct.userId === userId) {
            accountsById.delete(id);
            accountIdByProviderKey.delete(providerKey(acct.providerId, acct.accountId));
            count += 1;
          }
        }
        return count;
      },
    },
  };

  return adapter;
}

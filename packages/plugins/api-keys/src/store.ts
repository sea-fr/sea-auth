import type { ApiKeyOwnerType, ApiKeyRecord, ApiKeyStore, PublicApiKeyRecord } from './types';

export function toPublicApiKey(record: ApiKeyRecord): PublicApiKeyRecord {
  return {
    id: record.id,
    name: record.name,
    ownerType: record.ownerType,
    ownerId: record.ownerId,
    ...(record.organizationId !== undefined ? { organizationId: record.organizationId } : {}),
    keyPrefix: record.keyPrefix,
    lastFour: record.lastFour,
    scopes: [...record.scopes],
    ...(record.metadata !== undefined ? { metadata: record.metadata } : {}),
    ...(record.rateLimitPerMinute !== undefined
      ? { rateLimitPerMinute: record.rateLimitPerMinute }
      : {}),
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    lastUsedAt: record.lastUsedAt,
    createdAt: record.createdAt,
  };
}

/**
 * In-memory API key repository storing only SHA-256 key hashes (never raw secrets).
 */
export function createMemoryApiKeyStore(): ApiKeyStore {
  const byId = new Map<string, ApiKeyRecord>();
  const idByHash = new Map<string, string>();

  return {
    create(record) {
      if (byId.has(record.id) || idByHash.has(record.keyHash)) {
        throw new Error(`API key conflict for id "${record.id}".`);
      }
      byId.set(record.id, { ...record, scopes: [...record.scopes] });
      idByHash.set(record.keyHash, record.id);
    },

    findByKeyHash(keyHash) {
      const id = idByHash.get(keyHash);
      if (!id) return null;
      return byId.get(id) ?? null;
    },

    findById(id) {
      return byId.get(id) ?? null;
    },

    listByOwner(ownerType: ApiKeyOwnerType, ownerId: string) {
      const results: ApiKeyRecord[] = [];
      for (const rec of byId.values()) {
        if (rec.ownerType === ownerType && rec.ownerId === ownerId) {
          results.push(rec);
        }
      }
      return results;
    },

    revoke(id, revokedAt) {
      const existing = byId.get(id);
      if (!existing || existing.revokedAt !== null) {
        return false;
      }
      byId.set(id, { ...existing, revokedAt });
      return true;
    },

    touchLastUsed(id, lastUsedAt) {
      const existing = byId.get(id);
      if (!existing) return;
      byId.set(id, { ...existing, lastUsedAt });
    },
  };
}

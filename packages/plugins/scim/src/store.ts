import type {
  ScimGroupLinkRecord,
  ScimStore,
  ScimTenantTokenRecord,
  ScimUserLinkRecord,
} from './types';

export function createMemoryScimStore(): ScimStore {
  const tokensById = new Map<string, ScimTenantTokenRecord>();
  const tokenIdByHash = new Map<string, string>();
  const userLinks = new Map<string, ScimUserLinkRecord>(); // key: `${orgId}::${userId}`
  const groupLinks = new Map<string, ScimGroupLinkRecord>(); // key: `${orgId}::${teamId}`

  return {
    saveToken(record) {
      tokensById.set(record.id, record);
      tokenIdByHash.set(record.tokenHash, record.id);
      return record;
    },
    findTokenByHash(tokenHash) {
      const id = tokenIdByHash.get(tokenHash);
      if (!id) return null;
      return tokensById.get(id) ?? null;
    },
    findTokenById(id) {
      return tokensById.get(id) ?? null;
    },
    listTokensByOrganization(organizationId) {
      return Array.from(tokensById.values()).filter((t) => t.organizationId === organizationId);
    },
    revokeToken(id, revokedAt) {
      const existing = tokensById.get(id);
      if (!existing) return false;
      tokensById.set(id, { ...existing, revokedAt });
      return true;
    },

    saveUserLink(link) {
      userLinks.set(`${link.organizationId}::${link.userId}`, link);
      return link;
    },
    findUserLink(organizationId, userId) {
      return userLinks.get(`${organizationId}::${userId}`) ?? null;
    },
    findUserLinkByUserName(organizationId, userName) {
      const target = userName.trim().toLowerCase();
      for (const link of userLinks.values()) {
        if (link.organizationId === organizationId && link.userName.toLowerCase() === target) {
          return link;
        }
      }
      return null;
    },
    listUserLinks(organizationId) {
      return Array.from(userLinks.values()).filter((l) => l.organizationId === organizationId);
    },
    deleteUserLink(organizationId, userId) {
      return userLinks.delete(`${organizationId}::${userId}`);
    },

    saveGroupLink(link) {
      groupLinks.set(`${link.organizationId}::${link.teamId}`, link);
      return link;
    },
    findGroupLink(organizationId, teamId) {
      return groupLinks.get(`${organizationId}::${teamId}`) ?? null;
    },
    deleteGroupLink(organizationId, teamId) {
      return groupLinks.delete(`${organizationId}::${teamId}`);
    },
  };
}

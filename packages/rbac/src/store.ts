import { RbacError } from './errors';
import type {
  OrganizationInvitationRecord,
  OrganizationMembershipRecord,
  OrganizationRecord,
  RbacStore,
  TeamMembershipRecord,
  TeamRecord,
} from './types';

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Generates a cryptographically strong opaque token (CSPRNG Base64URL).
 */
export function generateOpaqueToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/**
 * Generates a prefixed random entity ID using Web Crypto CSPRNG.
 */
export function generateEntityId(prefix: string): string {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}_${bytesToHex(bytes)}`;
}

/**
 * Computes a lowercase SHA-256 hex digest using Web Crypto (`crypto.subtle`).
 */
export async function sha256HexAsync(input: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Normalizes and validates an organization/team slug (lowercase alphanumeric + hyphens).
 */
export function normalizeSlug(raw: string): string {
  const slug = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (slug.length < 2 || slug.length > 64) {
    throw new RbacError(
      'AUTHZ_CONFIG_INVALID',
      'Slug must produce between 2 and 64 alphanumeric/hyphen characters.',
      { status: 400 }
    );
  }
  return slug;
}

function cloneOrg(org: OrganizationRecord): OrganizationRecord {
  return {
    ...org,
    ...(org.metadata !== undefined ? { metadata: { ...org.metadata } } : {}),
  };
}

function cloneMembership(m: OrganizationMembershipRecord): OrganizationMembershipRecord {
  return {
    ...m,
    roles: [...m.roles],
    ...(m.directPermissions !== undefined ? { directPermissions: [...m.directPermissions] } : {}),
    ...(m.deniedPermissions !== undefined ? { deniedPermissions: [...m.deniedPermissions] } : {}),
  };
}

function cloneTeam(t: TeamRecord): TeamRecord {
  return { ...t };
}

function cloneTeamMembership(tm: TeamMembershipRecord): TeamMembershipRecord {
  return { ...tm, roles: [...tm.roles] };
}

function cloneInvitation(inv: OrganizationInvitationRecord): OrganizationInvitationRecord {
  return { ...inv, roles: [...inv.roles] };
}

/**
 * Zero-dependency in-memory `RbacStore` with slug uniqueness, cascade cleanup,
 * defensive record cloning, and atomic single-use invitation consumption.
 */
export function createMemoryRbacStore(): RbacStore {
  const orgsById = new Map<string, OrganizationRecord>();
  const orgIdBySlug = new Map<string, string>();
  const memberships = new Map<string, OrganizationMembershipRecord>(); // `${orgId}::${userId}`
  const teamsById = new Map<string, TeamRecord>();
  const teamMemberships = new Map<string, TeamMembershipRecord>(); // `${teamId}::${userId}`
  const systemRolesByUser = new Map<string, readonly string[]>();
  const invitationsByHash = new Map<string, OrganizationInvitationRecord>();

  const memKey = (orgId: string, userId: string) => `${orgId}::${userId}`;
  const teamMemKey = (teamId: string, userId: string) => `${teamId}::${userId}`;

  return {
    createOrganization(org) {
      if (orgsById.has(org.id) || orgIdBySlug.has(org.slug)) {
        throw new RbacError('AUTHZ_CONFLICT', `Organization with slug "${org.slug}" already exists.`);
      }
      const copy = cloneOrg(org);
      orgsById.set(copy.id, copy);
      orgIdBySlug.set(copy.slug, copy.id);
      return cloneOrg(copy);
    },

    getOrganizationById(id) {
      const found = orgsById.get(id);
      return found ? cloneOrg(found) : null;
    },

    getOrganizationBySlug(slug) {
      const id = orgIdBySlug.get(slug);
      if (!id) return null;
      const found = orgsById.get(id);
      return found ? cloneOrg(found) : null;
    },

    updateOrganization(id, patch) {
      const existing = orgsById.get(id);
      if (!existing) return null;

      if (patch.slug !== undefined && patch.slug !== existing.slug) {
        const conflictId = orgIdBySlug.get(patch.slug);
        if (conflictId && conflictId !== id) {
          throw new RbacError('AUTHZ_CONFLICT', `Organization slug "${patch.slug}" is already in use.`);
        }
        orgIdBySlug.delete(existing.slug);
        orgIdBySlug.set(patch.slug, id);
      }

      const updated: OrganizationRecord = {
        ...existing,
        ...(patch.name !== undefined ? { name: patch.name } : {}),
        ...(patch.slug !== undefined ? { slug: patch.slug } : {}),
        ...(patch.metadata !== undefined ? { metadata: { ...patch.metadata } } : {}),
        updatedAt: patch.updatedAt ?? new Date(),
      };
      orgsById.set(id, updated);
      return cloneOrg(updated);
    },

    deleteOrganization(id) {
      const existing = orgsById.get(id);
      if (!existing) return false;
      orgsById.delete(id);
      orgIdBySlug.delete(existing.slug);

      for (const [k, m] of memberships.entries()) {
        if (m.organizationId === id) memberships.delete(k);
      }
      for (const [tid, t] of teamsById.entries()) {
        if (t.organizationId === id) teamsById.delete(tid);
      }
      for (const [k, tm] of teamMemberships.entries()) {
        if (tm.organizationId === id) teamMemberships.delete(k);
      }
      for (const [h, inv] of invitationsByHash.entries()) {
        if (inv.organizationId === id) invitationsByHash.delete(h);
      }
      return true;
    },

    saveMembership(membership) {
      const copy = cloneMembership(membership);
      memberships.set(memKey(copy.organizationId, copy.userId), copy);
      return cloneMembership(copy);
    },

    getMembership(organizationId, userId) {
      const found = memberships.get(memKey(organizationId, userId));
      return found ? cloneMembership(found) : null;
    },

    listMembershipsByOrganization(organizationId) {
      const rows: OrganizationMembershipRecord[] = [];
      for (const m of memberships.values()) {
        if (m.organizationId === organizationId) rows.push(cloneMembership(m));
      }
      return rows;
    },

    listMembershipsByUser(userId) {
      const rows: OrganizationMembershipRecord[] = [];
      for (const m of memberships.values()) {
        if (m.userId === userId) rows.push(cloneMembership(m));
      }
      return rows;
    },

    deleteMembership(organizationId, userId) {
      const deleted = memberships.delete(memKey(organizationId, userId));
      if (deleted) {
        // Also revoke all team memberships within this organization
        for (const [k, tm] of teamMemberships.entries()) {
          if (tm.organizationId === organizationId && tm.userId === userId) {
            teamMemberships.delete(k);
          }
        }
      }
      return deleted;
    },

    createTeam(team) {
      for (const existing of teamsById.values()) {
        if (existing.organizationId === team.organizationId && existing.slug === team.slug) {
          throw new RbacError(
            'AUTHZ_CONFLICT',
            `Team slug "${team.slug}" already exists in organization "${team.organizationId}".`
          );
        }
      }
      const copy = cloneTeam(team);
      teamsById.set(copy.id, copy);
      return cloneTeam(copy);
    },

    getTeamById(teamId) {
      const found = teamsById.get(teamId);
      return found ? cloneTeam(found) : null;
    },

    listTeamsByOrganization(organizationId) {
      const rows: TeamRecord[] = [];
      for (const t of teamsById.values()) {
        if (t.organizationId === organizationId) rows.push(cloneTeam(t));
      }
      return rows;
    },

    deleteTeam(teamId) {
      const deleted = teamsById.delete(teamId);
      if (deleted) {
        for (const [k, tm] of teamMemberships.entries()) {
          if (tm.teamId === teamId) teamMemberships.delete(k);
        }
      }
      return deleted;
    },

    saveTeamMembership(record) {
      const copy = cloneTeamMembership(record);
      teamMemberships.set(teamMemKey(copy.teamId, copy.userId), copy);
      return cloneTeamMembership(copy);
    },

    getTeamMembership(teamId, userId) {
      const found = teamMemberships.get(teamMemKey(teamId, userId));
      return found ? cloneTeamMembership(found) : null;
    },

    listTeamMembershipsByTeam(teamId) {
      const rows: TeamMembershipRecord[] = [];
      for (const tm of teamMemberships.values()) {
        if (tm.teamId === teamId) rows.push(cloneTeamMembership(tm));
      }
      return rows;
    },

    listTeamMembershipsByUser(organizationId, userId) {
      const rows: TeamMembershipRecord[] = [];
      for (const tm of teamMemberships.values()) {
        if (tm.organizationId === organizationId && tm.userId === userId) {
          rows.push(cloneTeamMembership(tm));
        }
      }
      return rows;
    },

    deleteTeamMembership(teamId, userId) {
      return teamMemberships.delete(teamMemKey(teamId, userId));
    },

    setSystemRoles(userId, roles) {
      systemRolesByUser.set(userId, [...roles]);
    },

    getSystemRoles(userId) {
      return [...(systemRolesByUser.get(userId) ?? [])];
    },

    saveInvitation(invitation) {
      const copy = cloneInvitation(invitation);
      invitationsByHash.set(copy.tokenHash, copy);
      return cloneInvitation(copy);
    },

    consumeInvitationByTokenHash(tokenHash, now) {
      const existing = invitationsByHash.get(tokenHash);
      if (!existing || existing.acceptedAt !== null || existing.expiresAt.getTime() <= now.getTime()) {
        return null;
      }
      const consumed: OrganizationInvitationRecord = { ...existing, acceptedAt: now };
      invitationsByHash.set(tokenHash, consumed);
      return cloneInvitation(consumed);
    },

    findInvitationByTokenHash(tokenHash) {
      const found = invitationsByHash.get(tokenHash);
      return found ? cloneInvitation(found) : null;
    },

    deleteInvitation(id) {
      for (const [hash, inv] of invitationsByHash.entries()) {
        if (inv.id === id) {
          invitationsByHash.delete(hash);
          return true;
        }
      }
      return false;
    },
  };
}

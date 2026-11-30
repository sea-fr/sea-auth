"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  DEFAULT_SAAS_ROLES: () => DEFAULT_SAAS_ROLES,
  DEFAULT_SAAS_STATEMENTS: () => DEFAULT_SAAS_STATEMENTS,
  RbacAuthorizationError: () => RbacAuthorizationError,
  RbacConfigurationError: () => RbacConfigurationError,
  RbacEngine: () => RbacEngine,
  RbacError: () => RbacError,
  compileRoleRegistry: () => compileRoleRegistry,
  createMemoryRbacStore: () => createMemoryRbacStore,
  createRbac: () => createRbac,
  defineAccessControl: () => defineAccessControl,
  generateEntityId: () => generateEntityId,
  generateOpaqueToken: () => generateOpaqueToken,
  matchesPermission: () => matchesPermission,
  normalizeSlug: () => normalizeSlug,
  parsePermission: () => parsePermission,
  rbacPlugin: () => rbacPlugin,
  sha256HexAsync: () => sha256HexAsync
});
module.exports = __toCommonJS(index_exports);

// src/errors.ts
var DEFAULT_STATUS = {
  AUTHZ_FORBIDDEN: 403,
  AUTHZ_TENANT_ISOLATION_VIOLATION: 403,
  AUTHZ_PRIVILEGE_ESCALATION_BLOCKED: 403,
  AUTHZ_LAST_OWNER_PROTECTED: 409,
  AUTHZ_NOT_FOUND: 404,
  AUTHZ_CONFLICT: 409,
  AUTHZ_INVITATION_INVALID: 400,
  AUTHZ_INVITATION_EXPIRED: 410,
  AUTHZ_CONFIG_INVALID: 500,
  AUTHZ_ROLE_CYCLE_DETECTED: 500
};
var DEFAULT_PUBLIC_MESSAGE = {
  AUTHZ_FORBIDDEN: "You do not have permission to perform this action.",
  AUTHZ_TENANT_ISOLATION_VIOLATION: "Access across tenant boundaries is denied.",
  AUTHZ_PRIVILEGE_ESCALATION_BLOCKED: "Cannot assign or modify roles exceeding your own privilege level.",
  AUTHZ_LAST_OWNER_PROTECTED: "Cannot remove or demote the sole owner of an organization.",
  AUTHZ_NOT_FOUND: "The requested authorization resource was not found.",
  AUTHZ_CONFLICT: "The requested authorization resource already exists.",
  AUTHZ_INVITATION_INVALID: "The organization invitation token is invalid or has already been used.",
  AUTHZ_INVITATION_EXPIRED: "The organization invitation has expired.",
  AUTHZ_CONFIG_INVALID: "Invalid RBAC configuration.",
  AUTHZ_ROLE_CYCLE_DETECTED: "Circular role inheritance detected."
};
var RbacError = class extends Error {
  code;
  status;
  publicMessage;
  details;
  constructor(code, message, options = {}) {
    super(
      message ?? DEFAULT_PUBLIC_MESSAGE[code],
      options.cause !== void 0 ? { cause: options.cause } : void 0
    );
    this.name = new.target.name;
    this.code = code;
    this.status = options.status ?? DEFAULT_STATUS[code];
    this.publicMessage = options.publicMessage ?? DEFAULT_PUBLIC_MESSAGE[code];
    if (options.details !== void 0) {
      this.details = Object.freeze({ ...options.details });
    }
  }
  toPublicJSON() {
    return {
      error: {
        code: this.code,
        message: this.publicMessage
      }
    };
  }
};
var RbacAuthorizationError = class extends RbacError {
  constructor(code = "AUTHZ_FORBIDDEN", message, options) {
    super(code, message, options);
  }
};
var RbacConfigurationError = class extends RbacError {
  constructor(code = "AUTHZ_CONFIG_INVALID", message, options) {
    super(code, message, options);
  }
};

// src/permissions.ts
var PERMISSION_SEGMENT_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
function parsePermission(permission) {
  const trimmed = permission.trim();
  if (trimmed === "*") {
    return {
      raw: "*",
      resource: "*",
      action: "*",
      isGlobalWildcard: true,
      isResourceWildcard: false
    };
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx <= 0 || colonIdx !== trimmed.lastIndexOf(":")) {
    throw new RbacConfigurationError(
      "AUTHZ_CONFIG_INVALID",
      `Invalid permission syntax "${permission}". Expected "*", "resource:*", or "resource:action".`
    );
  }
  const resource = trimmed.slice(0, colonIdx);
  const action = trimmed.slice(colonIdx + 1);
  if (!PERMISSION_SEGMENT_REGEX.test(resource)) {
    throw new RbacConfigurationError(
      "AUTHZ_CONFIG_INVALID",
      `Invalid resource identifier "${resource}" in permission "${permission}".`
    );
  }
  if (action !== "*" && !PERMISSION_SEGMENT_REGEX.test(action)) {
    throw new RbacConfigurationError(
      "AUTHZ_CONFIG_INVALID",
      `Invalid action identifier "${action}" in permission "${permission}".`
    );
  }
  return {
    raw: `${resource}:${action}`,
    resource,
    action,
    isGlobalWildcard: false,
    isResourceWildcard: action === "*"
  };
}
function matchesPermission(pattern, requested) {
  const p = parsePermission(pattern);
  const r = parsePermission(requested);
  if (p.isGlobalWildcard) return true;
  if (p.resource !== r.resource) return false;
  if (p.isResourceWildcard) return true;
  return p.action === r.action;
}
function compileRoleRegistry(roles) {
  const names = Object.keys(roles);
  const compiled = /* @__PURE__ */ new Map();
  const visiting = /* @__PURE__ */ new Set();
  const visited = /* @__PURE__ */ new Set();
  function resolveRole(roleKey, stack) {
    const cached = compiled.get(roleKey);
    if (cached) return cached;
    const def = roles[roleKey];
    if (!def) {
      throw new RbacConfigurationError(
        "AUTHZ_CONFIG_INVALID",
        `Role "${roleKey}" referenced in inheritance chain does not exist.`
      );
    }
    if (visiting.has(roleKey)) {
      const cycle = [...stack.slice(stack.indexOf(roleKey)), roleKey].join(" -> ");
      throw new RbacConfigurationError(
        "AUTHZ_ROLE_CYCLE_DETECTED",
        `Circular role inheritance detected: ${cycle}`
      );
    }
    visiting.add(roleKey);
    const allowSet = /* @__PURE__ */ new Set();
    const denySet = /* @__PURE__ */ new Set();
    const parentChain = def.inherits ?? [];
    for (const parentName of parentChain) {
      if (!roles[parentName]) {
        throw new RbacConfigurationError(
          "AUTHZ_CONFIG_INVALID",
          `Role "${roleKey}" inherits from unknown role "${parentName}".`
        );
      }
      const parent = resolveRole(parentName, [...stack, roleKey]);
      for (const perm of parent.allow) allowSet.add(perm);
      for (const perm of parent.deny) denySet.add(perm);
    }
    for (const perm of def.permissions) {
      parsePermission(perm);
      allowSet.add(perm);
    }
    for (const perm of def.deny ?? []) {
      parsePermission(perm);
      denySet.add(perm);
    }
    visiting.delete(roleKey);
    visited.add(roleKey);
    const resolved = {
      name: roleKey,
      ...def.description !== void 0 ? { description: def.description } : {},
      rank: def.rank ?? 0,
      inherits: [...parentChain],
      allow: Array.from(allowSet),
      deny: Array.from(denySet)
    };
    compiled.set(roleKey, resolved);
    return resolved;
  }
  for (const name of names) {
    if (!visited.has(name)) {
      resolveRole(name, []);
    }
  }
  return compiled;
}
function defineAccessControl(statements) {
  for (const [resource, actions] of Object.entries(statements)) {
    if (!PERMISSION_SEGMENT_REGEX.test(resource)) {
      throw new RbacConfigurationError(
        "AUTHZ_CONFIG_INVALID",
        `Invalid resource name "${resource}" in access control statements.`
      );
    }
    for (const action of actions) {
      if (!PERMISSION_SEGMENT_REGEX.test(action)) {
        throw new RbacConfigurationError(
          "AUTHZ_CONFIG_INVALID",
          `Invalid action "${action}" for resource "${resource}".`
        );
      }
    }
  }
  return {
    statements,
    defineRole(role) {
      return {
        name: role.name ?? "custom",
        ...role.description !== void 0 ? { description: role.description } : {},
        ...role.rank !== void 0 ? { rank: role.rank } : {},
        ...role.inherits !== void 0 ? { inherits: role.inherits } : {},
        permissions: role.permissions,
        ...role.deny !== void 0 ? { deny: role.deny } : {}
      };
    },
    defineRoles(roles) {
      const out = {};
      for (const [key, def] of Object.entries(roles)) {
        out[key] = {
          name: key,
          ...def.description !== void 0 ? { description: def.description } : {},
          ...def.rank !== void 0 ? { rank: def.rank } : {},
          ...def.inherits !== void 0 ? { inherits: def.inherits } : {},
          permissions: def.permissions,
          ...def.deny !== void 0 ? { deny: def.deny } : {}
        };
      }
      return out;
    },
    definePolicy(policy) {
      return policy;
    },
    isValidPermission(permission) {
      try {
        const parsed = parsePermission(permission);
        if (parsed.isGlobalWildcard) return true;
        const allowedActions = statements[parsed.resource];
        if (!allowedActions) return false;
        if (parsed.isResourceWildcard) return true;
        return allowedActions.includes(parsed.action);
      } catch {
        return false;
      }
    }
  };
}
var DEFAULT_SAAS_STATEMENTS = {
  organization: ["read", "update", "delete"],
  member: ["read", "invite", "update_role", "remove"],
  team: ["create", "read", "update", "delete", "manage_members"],
  project: ["create", "read", "update", "delete"],
  billing: ["read", "manage"]
};
var DEFAULT_SAAS_ROLES = defineAccessControl(
  DEFAULT_SAAS_STATEMENTS
).defineRoles({
  viewer: {
    description: "Read-only access to organization resources and projects.",
    rank: 10,
    permissions: ["organization:read", "member:read", "team:read", "project:read"]
  },
  member: {
    description: "Standard contributor able to create and update projects.",
    rank: 40,
    inherits: ["viewer"],
    permissions: ["project:create", "project:update"]
  },
  admin: {
    description: "Organization administrator managing teams, members, and projects (except org deletion).",
    rank: 80,
    inherits: ["member"],
    permissions: ["organization:update", "member:*", "team:*", "project:*", "billing:read"],
    deny: ["organization:delete"]
  },
  owner: {
    description: "Full tenant owner including billing management and organization lifecycle.",
    rank: 100,
    permissions: ["*"]
  }
});

// src/store.ts
function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}
function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function generateOpaqueToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}
function generateEntityId(prefix) {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}_${bytesToHex(bytes)}`;
}
async function sha256HexAsync(input) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return bytesToHex(new Uint8Array(digest));
}
function normalizeSlug(raw) {
  const slug = raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  if (slug.length < 2 || slug.length > 64) {
    throw new RbacError(
      "AUTHZ_CONFIG_INVALID",
      "Slug must produce between 2 and 64 alphanumeric/hyphen characters.",
      { status: 400 }
    );
  }
  return slug;
}
function cloneOrg(org) {
  return {
    ...org,
    ...org.metadata !== void 0 ? { metadata: { ...org.metadata } } : {}
  };
}
function cloneMembership(m) {
  return {
    ...m,
    roles: [...m.roles],
    ...m.directPermissions !== void 0 ? { directPermissions: [...m.directPermissions] } : {},
    ...m.deniedPermissions !== void 0 ? { deniedPermissions: [...m.deniedPermissions] } : {}
  };
}
function cloneTeam(t) {
  return { ...t };
}
function cloneTeamMembership(tm) {
  return { ...tm, roles: [...tm.roles] };
}
function cloneInvitation(inv) {
  return { ...inv, roles: [...inv.roles] };
}
function createMemoryRbacStore() {
  const orgsById = /* @__PURE__ */ new Map();
  const orgIdBySlug = /* @__PURE__ */ new Map();
  const memberships = /* @__PURE__ */ new Map();
  const teamsById = /* @__PURE__ */ new Map();
  const teamMemberships = /* @__PURE__ */ new Map();
  const systemRolesByUser = /* @__PURE__ */ new Map();
  const invitationsByHash = /* @__PURE__ */ new Map();
  const memKey = (orgId, userId) => `${orgId}::${userId}`;
  const teamMemKey = (teamId, userId) => `${teamId}::${userId}`;
  return {
    createOrganization(org) {
      if (orgsById.has(org.id) || orgIdBySlug.has(org.slug)) {
        throw new RbacError("AUTHZ_CONFLICT", `Organization with slug "${org.slug}" already exists.`);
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
      if (patch.slug !== void 0 && patch.slug !== existing.slug) {
        const conflictId = orgIdBySlug.get(patch.slug);
        if (conflictId && conflictId !== id) {
          throw new RbacError("AUTHZ_CONFLICT", `Organization slug "${patch.slug}" is already in use.`);
        }
        orgIdBySlug.delete(existing.slug);
        orgIdBySlug.set(patch.slug, id);
      }
      const updated = {
        ...existing,
        ...patch.name !== void 0 ? { name: patch.name } : {},
        ...patch.slug !== void 0 ? { slug: patch.slug } : {},
        ...patch.metadata !== void 0 ? { metadata: { ...patch.metadata } } : {},
        updatedAt: patch.updatedAt ?? /* @__PURE__ */ new Date()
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
      const rows = [];
      for (const m of memberships.values()) {
        if (m.organizationId === organizationId) rows.push(cloneMembership(m));
      }
      return rows;
    },
    listMembershipsByUser(userId) {
      const rows = [];
      for (const m of memberships.values()) {
        if (m.userId === userId) rows.push(cloneMembership(m));
      }
      return rows;
    },
    deleteMembership(organizationId, userId) {
      const deleted = memberships.delete(memKey(organizationId, userId));
      if (deleted) {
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
            "AUTHZ_CONFLICT",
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
      const rows = [];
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
      const rows = [];
      for (const tm of teamMemberships.values()) {
        if (tm.teamId === teamId) rows.push(cloneTeamMembership(tm));
      }
      return rows;
    },
    listTeamMembershipsByUser(organizationId, userId) {
      const rows = [];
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
      return [...systemRolesByUser.get(userId) ?? []];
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
      const consumed = { ...existing, acceptedAt: now };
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
    }
  };
}

// src/engine.ts
var RbacEngine = class {
  store;
  roles;
  policies;
  ownerRole;
  allowGlobalRolesInTenant;
  invitationTtlSeconds;
  constructor(options = {}) {
    const roleMap = options.roles ?? DEFAULT_SAAS_ROLES;
    this.roles = compileRoleRegistry(roleMap);
    this.policies = [...options.policies ?? []];
    this.store = options.store ?? createMemoryRbacStore();
    this.ownerRole = options.ownerRole ?? "owner";
    this.allowGlobalRolesInTenant = options.allowGlobalRolesInTenant === true;
    this.invitationTtlSeconds = options.invitationTtlSeconds ?? 7 * 24 * 3600;
  }
  getRole(roleName) {
    return this.roles.get(roleName);
  }
  listRoles() {
    return Array.from(this.roles.values());
  }
  assertRolesExist(roleNames) {
    if (roleNames.length === 0) {
      throw new RbacConfigurationError("AUTHZ_CONFIG_INVALID", "At least one role must be specified.");
    }
    for (const r of roleNames) {
      if (!this.roles.has(r)) {
        throw new RbacConfigurationError("AUTHZ_CONFIG_INVALID", `Unknown role "${r}".`);
      }
    }
  }
  maxRoleRank(roleNames) {
    let max = -Infinity;
    for (const r of roleNames) {
      const compiled = this.roles.get(r);
      if (compiled && compiled.rank > max) {
        max = compiled.rank;
      }
    }
    return max;
  }
  async enforceActorManagementGuard(actorId, organizationId, requiredPermission, targetRolesToAssign) {
    const decision = await this.evaluate({
      userId: actorId,
      permission: requiredPermission,
      organizationId
    });
    if (!decision.allowed) {
      throw new RbacAuthorizationError(
        "AUTHZ_FORBIDDEN",
        `Actor "${actorId}" lacks "${requiredPermission}" in organization "${organizationId}".`
      );
    }
    if (targetRolesToAssign && targetRolesToAssign.length > 0) {
      const actorMembership = await this.store.getMembership(organizationId, actorId);
      const actorSystemRoles = this.allowGlobalRolesInTenant ? await this.store.getSystemRoles(actorId) : [];
      const actorRoles = [...actorMembership?.roles ?? [], ...actorSystemRoles];
      const actorMaxRank = this.maxRoleRank(actorRoles);
      const targetMaxRank = this.maxRoleRank(targetRolesToAssign);
      if (targetMaxRank > actorMaxRank) {
        throw new RbacAuthorizationError(
          "AUTHZ_PRIVILEGE_ESCALATION_BLOCKED",
          `Actor "${actorId}" cannot assign roles exceeding their own rank (${actorMaxRank} < ${targetMaxRank}).`
        );
      }
    }
  }
  /**
   * Evaluates an authorization check with full decision trace.
   * Security invariants:
   * - Fail-closed default (`allowed: false`).
   * - Strict multi-tenant isolation (`resource.organizationId` mismatch ALWAYS denies).
   * - Explicit deny precedence (`direct deny` / `role deny` / `policy deny` ALWAYS override any allow).
   * - Policy errors fail closed (`policy_error`).
   */
  async evaluate(request) {
    const evaluatedAt = (/* @__PURE__ */ new Date()).toISOString();
    parsePermission(request.permission);
    const resourceOrgId = request.resource?.organizationId;
    const requestedOrgId = request.organizationId;
    if (resourceOrgId !== void 0 && requestedOrgId !== void 0 && resourceOrgId !== requestedOrgId) {
      return {
        allowed: false,
        permission: request.permission,
        reason: "cross_tenant_denied",
        organizationId: requestedOrgId,
        ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
        evaluatedAt
      };
    }
    const effectiveOrgId = requestedOrgId ?? resourceOrgId;
    const systemRoles = await this.store.getSystemRoles(request.userId);
    const activeRoles = new Set(request.roles ?? []);
    const directAllows = [];
    const directDenies = [];
    if (effectiveOrgId !== void 0) {
      const membership = await this.store.getMembership(effectiveOrgId, request.userId);
      if (request.teamId !== void 0) {
        const team = await this.store.getTeamById(request.teamId);
        if (!team || team.organizationId !== effectiveOrgId) {
          return {
            allowed: false,
            permission: request.permission,
            reason: "team_tenant_mismatch",
            organizationId: effectiveOrgId,
            teamId: request.teamId,
            evaluatedAt
          };
        }
        if (membership) {
          const teamMembership = await this.store.getTeamMembership(request.teamId, request.userId);
          if (teamMembership) {
            for (const r of teamMembership.roles) activeRoles.add(r);
          }
        }
      }
      if (membership) {
        for (const r of membership.roles) activeRoles.add(r);
        if (membership.directPermissions) directAllows.push(...membership.directPermissions);
        if (membership.deniedPermissions) directDenies.push(...membership.deniedPermissions);
      } else if (this.allowGlobalRolesInTenant && systemRoles.length > 0) {
        for (const r of systemRoles) activeRoles.add(r);
      } else if (!request.roles || request.roles.length === 0) {
        return {
          allowed: false,
          permission: request.permission,
          reason: "not_a_member",
          organizationId: effectiveOrgId,
          ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
          evaluatedAt
        };
      }
      if (this.allowGlobalRolesInTenant) {
        for (const r of systemRoles) activeRoles.add(r);
      }
    } else {
      for (const r of systemRoles) activeRoles.add(r);
    }
    const effectiveRolesList = Array.from(activeRoles);
    for (const deniedPattern of directDenies) {
      if (matchesPermission(deniedPattern, request.permission)) {
        return {
          allowed: false,
          permission: request.permission,
          reason: "direct_permission_denied",
          ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
          ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
          evaluatedAt
        };
      }
    }
    for (const roleName of effectiveRolesList) {
      const compiled = this.roles.get(roleName);
      if (!compiled) continue;
      for (const deniedPattern of compiled.deny) {
        if (matchesPermission(deniedPattern, request.permission)) {
          return {
            allowed: false,
            permission: request.permission,
            reason: "explicit_role_denied",
            matchedRole: roleName,
            ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
            ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
            evaluatedAt
          };
        }
      }
    }
    let policyAllowedId;
    for (const policy of this.policies) {
      const applies = !policy.permissions || policy.permissions.length === 0 || policy.permissions.some((pattern) => matchesPermission(pattern, request.permission));
      if (!applies) continue;
      try {
        const verdict = await policy.evaluate({
          userId: request.userId,
          permission: request.permission,
          ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
          ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
          roles: effectiveRolesList,
          systemRoles,
          ...request.resource !== void 0 ? { resource: request.resource } : {},
          ...request.attributes !== void 0 ? { attributes: request.attributes } : {}
        });
        if (verdict === "deny") {
          return {
            allowed: false,
            permission: request.permission,
            reason: "policy_denied",
            matchedPolicy: policy.id,
            ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
            ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
            evaluatedAt
          };
        }
        if (verdict === "allow" && policyAllowedId === void 0) {
          policyAllowedId = policy.id;
        }
      } catch {
        return {
          allowed: false,
          permission: request.permission,
          reason: "policy_error",
          matchedPolicy: policy.id,
          ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
          ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
          evaluatedAt
        };
      }
    }
    for (const allowPattern of directAllows) {
      if (matchesPermission(allowPattern, request.permission)) {
        return {
          allowed: true,
          permission: request.permission,
          reason: "direct_permission_allowed",
          ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
          ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
          evaluatedAt
        };
      }
    }
    for (const roleName of effectiveRolesList) {
      const compiled = this.roles.get(roleName);
      if (!compiled) continue;
      for (const allowPattern of compiled.allow) {
        if (matchesPermission(allowPattern, request.permission)) {
          return {
            allowed: true,
            permission: request.permission,
            reason: "role_allowed",
            matchedRole: roleName,
            ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
            ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
            evaluatedAt
          };
        }
      }
    }
    if (policyAllowedId !== void 0) {
      return {
        allowed: true,
        permission: request.permission,
        reason: "policy_allowed",
        matchedPolicy: policyAllowedId,
        ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
        ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
        evaluatedAt
      };
    }
    return {
      allowed: false,
      permission: request.permission,
      reason: "default_denied",
      ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
      ...request.teamId !== void 0 ? { teamId: request.teamId } : {},
      evaluatedAt
    };
  }
  async can(request) {
    const decision = await this.evaluate(request);
    return decision.allowed;
  }
  async canAll(base, permissions) {
    if (permissions.length === 0) return false;
    for (const permission of permissions) {
      if (!await this.can({ ...base, permission })) return false;
    }
    return true;
  }
  async canAny(base, permissions) {
    for (const permission of permissions) {
      if (await this.can({ ...base, permission })) return true;
    }
    return false;
  }
  async assertCan(request) {
    const decision = await this.evaluate(request);
    if (!decision.allowed) {
      const code = decision.reason === "cross_tenant_denied" || decision.reason === "team_tenant_mismatch" ? "AUTHZ_TENANT_ISOLATION_VIOLATION" : "AUTHZ_FORBIDDEN";
      throw new RbacAuthorizationError(
        code,
        `Permission "${request.permission}" denied (${decision.reason}).`,
        { details: { reason: decision.reason, permission: request.permission } }
      );
    }
    return decision;
  }
  // ---------------------------------------------------------------------------
  // Organizations (Multi-Tenant Management)
  // ---------------------------------------------------------------------------
  async createOrganization(input) {
    const cleanName = input.name.trim();
    if (cleanName.length < 2 || cleanName.length > 120) {
      throw new RbacError("AUTHZ_CONFIG_INVALID", "Organization name must be between 2 and 120 characters.", {
        status: 400
      });
    }
    this.assertRolesExist([this.ownerRole]);
    const slug = normalizeSlug(input.slug ?? cleanName);
    const now = /* @__PURE__ */ new Date();
    const org = await this.store.createOrganization({
      id: generateEntityId("org"),
      name: cleanName,
      slug,
      ...input.metadata !== void 0 ? { metadata: input.metadata } : {},
      createdAt: now,
      updatedAt: now
    });
    const ownerMembership = await this.store.saveMembership({
      id: generateEntityId("mem"),
      organizationId: org.id,
      userId: input.ownerUserId,
      roles: [this.ownerRole],
      createdAt: now,
      updatedAt: now
    });
    return { organization: org, ownerMembership };
  }
  async getOrganization(organizationId) {
    return this.store.getOrganizationById(organizationId);
  }
  async getOrganizationBySlug(slug) {
    return this.store.getOrganizationBySlug(normalizeSlug(slug));
  }
  async updateOrganization(organizationId, patch, actorId) {
    if (actorId !== void 0) {
      await this.enforceActorManagementGuard(actorId, organizationId, "organization:update");
    }
    const updated = await this.store.updateOrganization(organizationId, {
      ...patch.name !== void 0 ? { name: patch.name.trim() } : {},
      ...patch.slug !== void 0 ? { slug: normalizeSlug(patch.slug) } : {},
      ...patch.metadata !== void 0 ? { metadata: patch.metadata } : {},
      updatedAt: /* @__PURE__ */ new Date()
    });
    if (!updated) {
      throw new RbacError("AUTHZ_NOT_FOUND", `Organization "${organizationId}" was not found.`);
    }
    return updated;
  }
  async deleteOrganization(organizationId, actorId) {
    if (actorId !== void 0) {
      await this.enforceActorManagementGuard(actorId, organizationId, "organization:delete");
    }
    return this.store.deleteOrganization(organizationId);
  }
  async listUserOrganizations(userId) {
    const memberships = await this.store.listMembershipsByUser(userId);
    const out = [];
    for (const membership of memberships) {
      const organization = await this.store.getOrganizationById(membership.organizationId);
      if (organization) {
        out.push({ organization, membership });
      }
    }
    return out;
  }
  // ---------------------------------------------------------------------------
  // Organization Memberships
  // ---------------------------------------------------------------------------
  async addMember(input) {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError("AUTHZ_NOT_FOUND", `Organization "${input.organizationId}" was not found.`);
    }
    this.assertRolesExist(input.roles);
    if (input.actorId !== void 0) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, "member:invite", input.roles);
    }
    for (const p of input.directPermissions ?? []) parsePermission(p);
    for (const p of input.deniedPermissions ?? []) parsePermission(p);
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    const now = /* @__PURE__ */ new Date();
    return this.store.saveMembership({
      id: existing?.id ?? generateEntityId("mem"),
      organizationId: input.organizationId,
      userId: input.userId,
      roles: [...new Set(input.roles)],
      ...input.directPermissions !== void 0 ? { directPermissions: [...input.directPermissions] } : {},
      ...input.deniedPermissions !== void 0 ? { deniedPermissions: [...input.deniedPermissions] } : {},
      createdAt: existing?.createdAt ?? now,
      updatedAt: now
    });
  }
  async getMembership(organizationId, userId) {
    return this.store.getMembership(organizationId, userId);
  }
  async listMembers(organizationId) {
    return this.store.listMembershipsByOrganization(organizationId);
  }
  async updateMemberRoles(input) {
    this.assertRolesExist(input.roles);
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) {
      throw new RbacError("AUTHZ_NOT_FOUND", "Target user is not a member of this organization.");
    }
    if (input.actorId !== void 0) {
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        "member:update_role",
        [...existing.roles, ...input.roles]
      );
    }
    const wasOwner = existing.roles.includes(this.ownerRole);
    const willBeOwner = input.roles.includes(this.ownerRole);
    if (wasOwner && !willBeOwner) {
      const allMembers = await this.store.listMembershipsByOrganization(input.organizationId);
      const ownerCount = allMembers.filter((m) => m.roles.includes(this.ownerRole)).length;
      if (ownerCount <= 1) {
        throw new RbacError("AUTHZ_LAST_OWNER_PROTECTED");
      }
    }
    return this.store.saveMembership({
      ...existing,
      roles: [...new Set(input.roles)],
      updatedAt: /* @__PURE__ */ new Date()
    });
  }
  async setMemberPermissions(input) {
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) {
      throw new RbacError("AUTHZ_NOT_FOUND", "Target user is not a member of this organization.");
    }
    if (input.actorId !== void 0) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, "member:update_role");
    }
    for (const p of input.directPermissions ?? []) parsePermission(p);
    for (const p of input.deniedPermissions ?? []) parsePermission(p);
    return this.store.saveMembership({
      ...existing,
      ...input.directPermissions !== void 0 ? { directPermissions: [...input.directPermissions] } : {},
      ...input.deniedPermissions !== void 0 ? { deniedPermissions: [...input.deniedPermissions] } : {},
      updatedAt: /* @__PURE__ */ new Date()
    });
  }
  async removeMember(input) {
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) return false;
    if (input.actorId !== void 0 && input.actorId !== input.userId) {
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        "member:remove",
        existing.roles
      );
    }
    if (existing.roles.includes(this.ownerRole)) {
      const allMembers = await this.store.listMembershipsByOrganization(input.organizationId);
      const ownerCount = allMembers.filter((m) => m.roles.includes(this.ownerRole)).length;
      if (ownerCount <= 1) {
        throw new RbacError("AUTHZ_LAST_OWNER_PROTECTED");
      }
    }
    return this.store.deleteMembership(input.organizationId, input.userId);
  }
  // ---------------------------------------------------------------------------
  // Teams (Strictly Scoped to Parent Organization)
  // ---------------------------------------------------------------------------
  async createTeam(input) {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError("AUTHZ_NOT_FOUND", `Organization "${input.organizationId}" was not found.`);
    }
    if (input.actorId !== void 0) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, "team:create");
    }
    const cleanName = input.name.trim();
    const now = /* @__PURE__ */ new Date();
    return this.store.createTeam({
      id: generateEntityId("team"),
      organizationId: input.organizationId,
      name: cleanName,
      slug: normalizeSlug(input.slug ?? cleanName),
      ...input.description !== void 0 ? { description: input.description.trim() } : {},
      createdAt: now,
      updatedAt: now
    });
  }
  async getTeam(teamId) {
    return this.store.getTeamById(teamId);
  }
  async listTeams(organizationId) {
    return this.store.listTeamsByOrganization(organizationId);
  }
  async addTeamMember(input) {
    const team = await this.store.getTeamById(input.teamId);
    if (!team || team.organizationId !== input.organizationId) {
      throw new RbacAuthorizationError(
        "AUTHZ_TENANT_ISOLATION_VIOLATION",
        "Team does not belong to the specified organization."
      );
    }
    if (input.actorId !== void 0) {
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        "team:manage_members",
        input.roles
      );
    }
    const orgMembership = await this.store.getMembership(input.organizationId, input.userId);
    if (!orgMembership) {
      throw new RbacAuthorizationError(
        "AUTHZ_TENANT_ISOLATION_VIOLATION",
        "Cannot add a non-member of the organization to a team."
      );
    }
    const roles = input.roles ?? [];
    if (roles.length > 0) {
      this.assertRolesExist(roles);
    }
    return this.store.saveTeamMembership({
      id: generateEntityId("tmem"),
      teamId: input.teamId,
      organizationId: input.organizationId,
      userId: input.userId,
      roles: [...new Set(roles)],
      createdAt: /* @__PURE__ */ new Date()
    });
  }
  async removeTeamMember(teamId, userId) {
    return this.store.deleteTeamMembership(teamId, userId);
  }
  async listTeamMembers(teamId) {
    return this.store.listTeamMembershipsByTeam(teamId);
  }
  async deleteTeam(organizationId, teamId, actorId) {
    const team = await this.store.getTeamById(teamId);
    if (!team || team.organizationId !== organizationId) {
      throw new RbacAuthorizationError(
        "AUTHZ_TENANT_ISOLATION_VIOLATION",
        "Team does not belong to the specified organization."
      );
    }
    if (actorId !== void 0) {
      await this.enforceActorManagementGuard(actorId, organizationId, "team:delete");
    }
    return this.store.deleteTeam(teamId);
  }
  // ---------------------------------------------------------------------------
  // Hashed Single-Use Organization Invitations
  // ---------------------------------------------------------------------------
  async createInvitation(input) {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError("AUTHZ_NOT_FOUND", `Organization "${input.organizationId}" was not found.`);
    }
    this.assertRolesExist(input.roles);
    await this.enforceActorManagementGuard(
      input.invitedByUserId,
      input.organizationId,
      "member:invite",
      input.roles
    );
    const normalizedEmail = input.email.trim().toLowerCase();
    const token = generateOpaqueToken(32);
    const tokenHash = await sha256HexAsync(token);
    const now = /* @__PURE__ */ new Date();
    const expiresAt = new Date(now.getTime() + (input.expiresInSeconds ?? this.invitationTtlSeconds) * 1e3);
    const saved = await this.store.saveInvitation({
      id: generateEntityId("inv"),
      organizationId: input.organizationId,
      email: normalizedEmail,
      roles: [...new Set(input.roles)],
      invitedByUserId: input.invitedByUserId,
      tokenHash,
      expiresAt,
      acceptedAt: null,
      createdAt: now
    });
    const { tokenHash: _redacted, ...publicInvitation } = saved;
    return { invitation: publicInvitation, token };
  }
  async acceptInvitation(input) {
    const tokenHash = await sha256HexAsync(input.token.trim());
    const now = /* @__PURE__ */ new Date();
    const peek = await this.store.findInvitationByTokenHash(tokenHash);
    if (!peek) {
      throw new RbacError("AUTHZ_INVITATION_INVALID");
    }
    if (peek.acceptedAt !== null) {
      throw new RbacError("AUTHZ_INVITATION_INVALID", "This invitation has already been accepted.");
    }
    if (peek.expiresAt.getTime() <= now.getTime()) {
      throw new RbacError("AUTHZ_INVITATION_EXPIRED");
    }
    if (peek.email !== input.userEmail.trim().toLowerCase()) {
      throw new RbacAuthorizationError(
        "AUTHZ_FORBIDDEN",
        "Authenticated email address does not match the invitation recipient."
      );
    }
    const consumed = await this.store.consumeInvitationByTokenHash(tokenHash, now);
    if (!consumed) {
      throw new RbacError("AUTHZ_INVITATION_INVALID");
    }
    return this.addMember({
      organizationId: consumed.organizationId,
      userId: input.userId,
      roles: consumed.roles
    });
  }
  async revokeInvitation(invitationId) {
    return this.store.deleteInvitation(invitationId);
  }
  // ---------------------------------------------------------------------------
  // Global System Roles & Framework Adapters
  // ---------------------------------------------------------------------------
  async setSystemRoles(userId, roles) {
    if (roles.length > 0) {
      this.assertRolesExist(roles);
    }
    await this.store.setSystemRoles(userId, [...new Set(roles)]);
  }
  async getSystemRoles(userId) {
    return this.store.getSystemRoles(userId);
  }
  /**
   * Produces a checker function directly compatible with `@sea-auth/seakit`'s
   * `requirePermission(event, permission, { check })`.
   */
  toSeakitChecker(options = {}) {
    return async (user, session, permission) => {
      const resolved = options.resolveContext?.(user, session, permission);
      const orgId = resolved?.organizationId ?? options.organizationId;
      return this.can({
        userId: user.id,
        permission,
        ...orgId !== void 0 ? { organizationId: orgId } : {},
        ...resolved?.teamId !== void 0 ? { teamId: resolved.teamId } : {},
        ...resolved?.resource !== void 0 ? { resource: resolved.resource } : {}
      });
    };
  }
};
function createRbac(options = {}) {
  return new RbacEngine(options);
}

// src/plugin.ts
function parseCookieHeader(cookieHeader) {
  const map = /* @__PURE__ */ new Map();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}
function extractRawSessionToken(headers, ctx) {
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookieHeader(headers.get("cookie"));
  const hostPrefixed = cookies.get(`__Host-${cookieName}`);
  if (hostPrefixed) return hostPrefixed;
  const plain = cookies.get(cookieName);
  if (plain) return plain;
  if (ctx.config.session.allowBearerToken) {
    const authz = headers.get("authorization");
    if (authz && authz.toLowerCase().startsWith("bearer ")) {
      const token = authz.slice(7).trim();
      if (token.length > 0) return token;
    }
  }
  return null;
}
function isCoreAdapterLike(db) {
  if (!db || typeof db !== "object") return false;
  const rec = db;
  return typeof rec["users"] === "object" && rec["users"] !== null && typeof rec["sessions"] === "object" && rec["sessions"] !== null;
}
async function resolveAuthenticatedUser(headers, ctx) {
  const db = ctx.config.database;
  if (!isCoreAdapterLike(db)) return null;
  const rawToken = extractRawSessionToken(headers, ctx);
  if (!rawToken) return null;
  const verifier = ctx.config.session.hashVerifier ? await sha256HexAsync(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session) return null;
  const now = Date.now();
  if (session.revokedAt !== null || session.expiresAt.getTime() <= now) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  if (!user) return null;
  return { id: user.id, email: user.email };
}
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}
function rbacErrorResponse(err) {
  if (err instanceof RbacError) {
    return jsonResponse(err.toPublicJSON(), err.status);
  }
  return jsonResponse(
    { error: { code: "AUTHZ_FORBIDDEN", message: "Authorization check failed." } },
    403
  );
}
function rbacPlugin(options = {}) {
  const engine = options.rbac ?? createRbac(options);
  const enableRoutes = options.enableRoutes !== false;
  const routes = enableRoutes ? [
    {
      method: "GET",
      path: "/rbac/organizations",
      requireAuth: true,
      description: "List organizations and memberships for the authenticated user",
      handler: async (reqCtx, pluginCtx) => {
        const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
        if (!user) {
          return jsonResponse(
            { error: { code: "AUTH_SESSION_NOT_FOUND", message: "Authentication is required." } },
            401
          );
        }
        const organizations = await engine.listUserOrganizations(user.id);
        return jsonResponse({ organizations }, 200);
      }
    },
    {
      method: "POST",
      path: "/rbac/organizations",
      requireAuth: true,
      description: "Create an organization with the authenticated user as owner",
      handler: async (reqCtx, pluginCtx) => {
        const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
        if (!user) {
          return jsonResponse(
            { error: { code: "AUTH_SESSION_NOT_FOUND", message: "Authentication is required." } },
            401
          );
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["name"] !== "string" || body["name"].trim().length < 2) {
          return jsonResponse(
            { error: { code: "VALIDATION_FAILED", message: 'Field "name" is required.' } },
            400
          );
        }
        try {
          const created = await engine.createOrganization({
            name: body["name"],
            ...typeof body["slug"] === "string" ? { slug: body["slug"] } : {},
            // Always derive ownerUserId from verified server session, never from client body
            ownerUserId: user.id
          });
          return jsonResponse(created, 201);
        } catch (err) {
          return rbacErrorResponse(err);
        }
      }
    },
    {
      method: "POST",
      path: "/rbac/check",
      requireAuth: true,
      description: "Evaluate a permission check for the authenticated user inside a tenant context",
      handler: async (reqCtx, pluginCtx) => {
        const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
        if (!user) {
          return jsonResponse(
            { error: { code: "AUTH_SESSION_NOT_FOUND", message: "Authentication is required." } },
            401
          );
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["permission"] !== "string" || body["permission"].trim().length === 0) {
          return jsonResponse(
            { error: { code: "VALIDATION_FAILED", message: 'Field "permission" is required.' } },
            400
          );
        }
        try {
          const resource = body["resource"] && typeof body["resource"] === "object" ? body["resource"] : void 0;
          const decision = await engine.evaluate({
            // Always evaluate against the verified session user
            userId: user.id,
            permission: body["permission"],
            ...typeof body["organizationId"] === "string" ? { organizationId: body["organizationId"] } : {},
            ...typeof body["teamId"] === "string" ? { teamId: body["teamId"] } : {},
            ...resource !== void 0 ? { resource } : {}
          });
          return jsonResponse({ decision }, 200);
        } catch (err) {
          return rbacErrorResponse(err);
        }
      }
    },
    {
      method: "POST",
      path: "/rbac/organizations/members",
      requireAuth: true,
      description: "Add a member to an organization with actor permission & rank escalation checks",
      handler: async (reqCtx, pluginCtx) => {
        const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
        if (!user) {
          return jsonResponse(
            { error: { code: "AUTH_SESSION_NOT_FOUND", message: "Authentication is required." } },
            401
          );
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["organizationId"] !== "string" || typeof body["userId"] !== "string" || !Array.isArray(body["roles"])) {
          return jsonResponse(
            {
              error: {
                code: "VALIDATION_FAILED",
                message: 'Fields "organizationId", "userId", and "roles" are required.'
              }
            },
            400
          );
        }
        const roles = body["roles"].filter((r) => typeof r === "string");
        try {
          const membership = await engine.addMember({
            organizationId: body["organizationId"],
            userId: body["userId"],
            roles,
            // Actor is always the authenticated session user
            actorId: user.id
          });
          return jsonResponse({ membership }, 201);
        } catch (err) {
          return rbacErrorResponse(err);
        }
      }
    },
    {
      method: "POST",
      path: "/rbac/invitations/accept",
      requireAuth: true,
      description: "Accept a single-use hashed organization invitation for the authenticated user",
      handler: async (reqCtx, pluginCtx) => {
        const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
        if (!user) {
          return jsonResponse(
            { error: { code: "AUTH_SESSION_NOT_FOUND", message: "Authentication is required." } },
            401
          );
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["token"] !== "string" || body["token"].trim().length < 16) {
          return jsonResponse(
            { error: { code: "VALIDATION_FAILED", message: 'Field "token" is required.' } },
            400
          );
        }
        try {
          const membership = await engine.acceptInvitation({
            token: body["token"],
            userId: user.id,
            userEmail: user.email
          });
          return jsonResponse({ membership }, 200);
        } catch (err) {
          return rbacErrorResponse(err);
        }
      }
    }
  ] : [];
  return {
    id: "rbac",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    routes,
    extend: () => ({
      engine,
      can: engine.can.bind(engine),
      canAll: engine.canAll.bind(engine),
      canAny: engine.canAny.bind(engine),
      assertCan: engine.assertCan.bind(engine),
      evaluate: engine.evaluate.bind(engine),
      createOrganization: engine.createOrganization.bind(engine),
      getOrganization: engine.getOrganization.bind(engine),
      listUserOrganizations: engine.listUserOrganizations.bind(engine),
      addMember: engine.addMember.bind(engine),
      updateMemberRoles: engine.updateMemberRoles.bind(engine),
      removeMember: engine.removeMember.bind(engine),
      createTeam: engine.createTeam.bind(engine),
      addTeamMember: engine.addTeamMember.bind(engine),
      createInvitation: engine.createInvitation.bind(engine),
      acceptInvitation: engine.acceptInvitation.bind(engine),
      toSeakitChecker: engine.toSeakitChecker.bind(engine)
    })
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  DEFAULT_SAAS_ROLES,
  DEFAULT_SAAS_STATEMENTS,
  RbacAuthorizationError,
  RbacConfigurationError,
  RbacEngine,
  RbacError,
  compileRoleRegistry,
  createMemoryRbacStore,
  createRbac,
  defineAccessControl,
  generateEntityId,
  generateOpaqueToken,
  matchesPermission,
  normalizeSlug,
  parsePermission,
  rbacPlugin,
  sha256HexAsync
});
//# sourceMappingURL=index.cjs.map

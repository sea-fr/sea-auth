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
  SCIM_ERROR_SCHEMA: () => SCIM_ERROR_SCHEMA,
  SCIM_GROUP_SCHEMA: () => SCIM_GROUP_SCHEMA,
  SCIM_LIST_SCHEMA: () => SCIM_LIST_SCHEMA,
  SCIM_PATCH_SCHEMA: () => SCIM_PATCH_SCHEMA,
  SCIM_RESOURCE_TYPE_SCHEMA: () => SCIM_RESOURCE_TYPE_SCHEMA,
  SCIM_SCHEMA_DEF_SCHEMA: () => SCIM_SCHEMA_DEF_SCHEMA,
  SCIM_SERVICE_PROVIDER_SCHEMA: () => SCIM_SERVICE_PROVIDER_SCHEMA,
  SCIM_USER_SCHEMA: () => SCIM_USER_SCHEMA,
  ScimProtocolError: () => ScimProtocolError,
  compileScimFilter: () => compileScimFilter,
  createMemoryScimStore: () => createMemoryScimStore,
  scimPlugin: () => scimPlugin
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth2 = require("sea-auth");

// src/filter.ts
var import_sea_auth = require("sea-auth");
var ALLOWED_USER_ATTRIBUTES = /* @__PURE__ */ new Set([
  "id",
  "externalid",
  "username",
  "active",
  "displayname",
  "name.formatted",
  "name.givenname",
  "name.familyname",
  "emails",
  "emails.value"
]);
var ALLOWED_GROUP_ATTRIBUTES = /* @__PURE__ */ new Set([
  "id",
  "externalid",
  "displayname",
  "members.value"
]);
function tokenizeFilter(filter) {
  if (filter.length > 512) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "SCIM filter expression exceeds maximum length.");
  }
  const tokens = [];
  let i = 0;
  while (i < filter.length) {
    const ch = filter[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen" });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let str = "";
      let closed = false;
      while (i < filter.length) {
        const cur = filter[i];
        if (cur === "\\" && i + 1 < filter.length) {
          str += filter[i + 1];
          i += 2;
          continue;
        }
        if (cur === quote) {
          closed = true;
          i += 1;
          break;
        }
        str += cur;
        i += 1;
      }
      if (!closed) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unterminated string literal in SCIM filter.");
      }
      tokens.push({ kind: "string", value: str });
      continue;
    }
    const start = i;
    while (i < filter.length && !/[\s()"']/.test(filter[i])) {
      i += 1;
    }
    const word = filter.slice(start, i);
    const lower = word.toLowerCase();
    if (lower === "true") {
      tokens.push({ kind: "bool", value: true });
    } else if (lower === "false") {
      tokens.push({ kind: "bool", value: false });
    } else if (/^-?\d+(\.\d+)?$/.test(word)) {
      tokens.push({ kind: "number", value: Number(word) });
    } else if (/^[A-Za-z_][A-Za-z0-9_.:-]*$/.test(word)) {
      tokens.push({ kind: "ident", value: word });
    } else {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Invalid token "${word}" in SCIM filter.`);
    }
  }
  return tokens;
}
function readAllowlistedField(resource, attrPath, kind) {
  const normalized = attrPath.toLowerCase();
  if (normalized.includes("__proto__") || normalized.includes("constructor") || normalized.includes("prototype")) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Forbidden attribute path in SCIM filter.");
  }
  const allowlist = kind === "user" ? ALLOWED_USER_ATTRIBUTES : ALLOWED_GROUP_ATTRIBUTES;
  if (!allowlist.has(normalized)) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Unsupported SCIM filter attribute "${attrPath}".`);
  }
  switch (normalized) {
    case "id":
      return typeof resource["id"] === "string" ? [resource["id"]] : [];
    case "externalid":
      return typeof resource["externalId"] === "string" ? [resource["externalId"]] : [];
    case "username":
      return typeof resource["userName"] === "string" ? [resource["userName"]] : [];
    case "active":
      return typeof resource["active"] === "boolean" ? [resource["active"]] : [];
    case "displayname":
      return typeof resource["displayName"] === "string" ? [resource["displayName"]] : [];
    case "name.formatted": {
      const n = resource["name"];
      return typeof n?.["formatted"] === "string" ? [n["formatted"]] : [];
    }
    case "name.givenname": {
      const n = resource["name"];
      return typeof n?.["givenName"] === "string" ? [n["givenName"]] : [];
    }
    case "name.familyname": {
      const n = resource["name"];
      return typeof n?.["familyName"] === "string" ? [n["familyName"]] : [];
    }
    case "emails":
    case "emails.value": {
      const emails = resource["emails"];
      if (!Array.isArray(emails)) return [];
      return emails.map((e) => e && typeof e === "object" ? e["value"] : void 0).filter((v) => typeof v === "string");
    }
    case "members.value": {
      const members = resource["members"];
      if (!Array.isArray(members)) return [];
      return members.map((m) => m && typeof m === "object" ? m["value"] : void 0).filter((v) => typeof v === "string");
    }
    default:
      return [];
  }
}
function compileScimFilter(filter, kind) {
  if (!filter || filter.trim().length === 0) {
    return () => true;
  }
  const tokens = tokenizeFilter(filter);
  let pos = 0;
  function peek() {
    return tokens[pos];
  }
  function consume() {
    const t = tokens[pos];
    if (!t) {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unexpected end of SCIM filter.");
    }
    pos += 1;
    return t;
  }
  function parseOr() {
    let left = parseAnd();
    while (true) {
      const next = peek();
      if (next?.kind === "ident" && next.value.toLowerCase() === "or") {
        consume();
        const right = parseAnd();
        const prev = left;
        left = (res) => prev(res) || right(res);
      } else {
        break;
      }
    }
    return left;
  }
  function parseAnd() {
    let left = parsePrimary();
    while (true) {
      const next = peek();
      if (next?.kind === "ident" && next.value.toLowerCase() === "and") {
        consume();
        const right = parsePrimary();
        const prev = left;
        left = (res) => prev(res) && right(res);
      } else {
        break;
      }
    }
    return left;
  }
  function parsePrimary() {
    const next = peek();
    if (!next) {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Incomplete SCIM filter clause.");
    }
    if (next.kind === "lparen") {
      consume();
      const inner = parseOr();
      const rparen = consume();
      if (rparen.kind !== "rparen") {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'Expected closing ")" in SCIM filter.');
      }
      return inner;
    }
    const attrTok = consume();
    if (attrTok.kind !== "ident") {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Expected attribute name in SCIM filter.");
    }
    readAllowlistedField({}, attrTok.value, kind);
    const opTok = consume();
    if (opTok.kind !== "ident") {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Expected operator in SCIM filter.");
    }
    const op = opTok.value.toLowerCase();
    if (op === "pr") {
      return (res) => readAllowlistedField(res, attrTok.value, kind).length > 0;
    }
    const valTok = consume();
    if (valTok.kind !== "string" && valTok.kind !== "bool" && valTok.kind !== "number") {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Expected comparison value in SCIM filter.");
    }
    const target = valTok.value;
    return (res) => {
      const vals = readAllowlistedField(res, attrTok.value, kind);
      return vals.some((actual) => {
        if (typeof actual === "boolean" || typeof target === "boolean") {
          if (op === "eq") return actual === target;
          if (op === "ne") return actual !== target;
          return false;
        }
        const a = String(actual).toLowerCase();
        const b = String(target).toLowerCase();
        switch (op) {
          case "eq":
            return a === b;
          case "ne":
            return a !== b;
          case "co":
            return a.includes(b);
          case "sw":
            return a.startsWith(b);
          case "ew":
            return a.endsWith(b);
          default:
            throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Unsupported SCIM operator "${opTok.value}".`);
        }
      });
    };
  }
  const predicate = parseOr();
  if (pos !== tokens.length) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unexpected trailing tokens in SCIM filter.");
  }
  return predicate;
}

// src/store.ts
function createMemoryScimStore() {
  const tokensById = /* @__PURE__ */ new Map();
  const tokenIdByHash = /* @__PURE__ */ new Map();
  const userLinks = /* @__PURE__ */ new Map();
  const groupLinks = /* @__PURE__ */ new Map();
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
    }
  };
}

// src/types.ts
var SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
var SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
var SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
var SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
var SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
var SCIM_SERVICE_PROVIDER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
var SCIM_RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
var SCIM_SCHEMA_DEF_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";

// src/index.ts
var ScimProtocolError = class extends import_sea_auth2.SeaAuthError {
  scimType;
  constructor(status, detail, scimType) {
    const code = status === 401 ? "AUTH_TOKEN_INVALID" : status === 403 ? "AUTHZ_FORBIDDEN" : status === 409 ? "DATABASE_CONFLICT" : "VALIDATION_FAILED";
    super(code, detail, { status });
    if (scimType !== void 0) {
      this.scimType = scimType;
    }
  }
};
function scimResponse(body, status = 200) {
  if (status === 204) {
    return new Response(null, {
      status: 204,
      headers: { "cache-control": "no-store" }
    });
  }
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/scim+json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}
function scimErrorResponse(err) {
  if (err instanceof ScimProtocolError) {
    return scimResponse(
      {
        schemas: [SCIM_ERROR_SCHEMA],
        detail: err.message,
        status: String(err.status),
        ...err.scimType !== void 0 ? { scimType: err.scimType } : {}
      },
      err.status
    );
  }
  if (err instanceof import_sea_auth2.SeaAuthError) {
    return scimResponse(
      {
        schemas: [SCIM_ERROR_SCHEMA],
        detail: err.message,
        status: String(err.status)
      },
      err.status
    );
  }
  return scimResponse(
    {
      schemas: [SCIM_ERROR_SCHEMA],
      detail: "SCIM provisioning error.",
      status: "500"
    },
    500
  );
}
function redactToken(record) {
  const { tokenHash: _redacted, ...pub } = record;
  return pub;
}
function extractEmailAndNameFromScimUser(payload) {
  const rawUserName = typeof payload["userName"] === "string" ? payload["userName"].trim() : "";
  const emailsRaw = Array.isArray(payload["emails"]) ? payload["emails"] : [];
  let primaryEmail = "";
  for (const entry of emailsRaw) {
    if (entry && typeof entry === "object") {
      const rec = entry;
      if (typeof rec["value"] === "string" && rec["value"].trim()) {
        if (rec["primary"] === true || !primaryEmail) {
          primaryEmail = rec["value"].trim();
        }
      }
    }
  }
  const candidateEmail = primaryEmail || (rawUserName.includes("@") ? rawUserName : "");
  if (!rawUserName && !candidateEmail) {
    throw new ScimProtocolError(400, "SCIM User requires userName or primary email.", "invalidValue");
  }
  const email = (0, import_sea_auth2.normalizeAndValidateEmail)(candidateEmail);
  const userName = rawUserName || email;
  const externalId = typeof payload["externalId"] === "string" ? payload["externalId"].trim() : void 0;
  const active = payload["active"] === void 0 ? true : payload["active"] === true;
  const nameObj = payload["name"] && typeof payload["name"] === "object" ? payload["name"] : void 0;
  const givenName = typeof nameObj?.["givenName"] === "string" ? nameObj["givenName"].trim() : void 0;
  const familyName = typeof nameObj?.["familyName"] === "string" ? nameObj["familyName"].trim() : void 0;
  const formattedName = typeof nameObj?.["formatted"] === "string" ? nameObj["formatted"].trim() : void 0;
  const displayNameRaw = typeof payload["displayName"] === "string" ? payload["displayName"].trim() : formattedName;
  const displayName = displayNameRaw || ([givenName, familyName].filter(Boolean).join(" ").trim() || void 0);
  return {
    userName,
    email,
    ...externalId ? { externalId } : {},
    active,
    ...displayName ? { displayName } : {},
    ...givenName ? { givenName } : {},
    ...familyName ? { familyName } : {}
  };
}
function scimPlugin(options = {}) {
  const store = options.store ?? createMemoryScimStore();
  const defaultRoles = options.defaultMemberRoles ?? ["member"];
  const autoRevoke = options.autoRevokeSessionsOnDeprovision !== false;
  const enableRoutes = options.enableRoutes !== false;
  let runtimeCtx;
  let extensionRef;
  function requireContext() {
    if (!runtimeCtx) {
      throw new import_sea_auth2.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "SCIM plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
      throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "SCIM plugin requires a CoreDatabaseAdapter.");
    }
    const rbacFromPlugin = runtimeCtx.getExtension("rbac");
    const rbac = options.rbac ?? rbacFromPlugin?.engine ?? rbacFromPlugin;
    if (!rbac || typeof rbac.createTeam !== "function") {
      throw new import_sea_auth2.SeaAuthConfigError(
        "CONFIG_INVALID",
        "SCIM plugin requires @sea-auth/rbac (pass `rbac` option or register `rbacPlugin()`)."
      );
    }
    return { ctx: runtimeCtx, db, rbac };
  }
  function formatScimUser(link, email, groups) {
    const baseLocation = options.baseUrl ? `${options.baseUrl.replace(/\/$/, "")}/Users/${link.userId}` : void 0;
    return {
      schemas: [SCIM_USER_SCHEMA],
      id: link.userId,
      ...link.externalId !== void 0 ? { externalId: link.externalId } : {},
      userName: link.userName,
      ...link.givenName !== void 0 || link.familyName !== void 0 || link.displayName !== void 0 ? {
        name: {
          ...link.displayName !== void 0 ? { formatted: link.displayName } : {},
          ...link.givenName !== void 0 ? { givenName: link.givenName } : {},
          ...link.familyName !== void 0 ? { familyName: link.familyName } : {}
        }
      } : {},
      ...link.displayName !== void 0 ? { displayName: link.displayName } : {},
      emails: [{ value: email, type: "work", primary: true }],
      active: link.active,
      groups,
      meta: {
        resourceType: "User",
        created: link.createdAt.toISOString(),
        lastModified: link.updatedAt.toISOString(),
        ...baseLocation !== void 0 ? { location: baseLocation } : {}
      }
    };
  }
  async function buildUserResource(organizationId, link) {
    const { db, rbac } = requireContext();
    const user = await db.users.findById(link.userId);
    const email = user?.email ?? link.userName;
    const teamMemberships = rbac.store?.listTeamMembershipsByUser ? await rbac.store.listTeamMembershipsByUser(organizationId, link.userId) : [];
    const orgTeams = await rbac.listTeams(organizationId);
    const teamNameMap = new Map(orgTeams.map((t) => [t.id, t.name]));
    const groups = teamMemberships.map((tm) => ({
      value: tm.teamId,
      ...teamNameMap.get(tm.teamId) !== void 0 ? { display: teamNameMap.get(tm.teamId) } : {}
    }));
    return formatScimUser(link, email, groups);
  }
  async function buildGroupResource(organizationId, team) {
    const { rbac } = requireContext();
    if (team.organizationId !== organizationId) {
      throw new ScimProtocolError(404, `SCIM Group "${team.id}" was not found.`);
    }
    const members = await rbac.listTeamMembers(team.id);
    const groupLink = await store.findGroupLink(organizationId, team.id);
    const formattedMembers = [];
    for (const m of members) {
      const uLink = await store.findUserLink(organizationId, m.userId);
      formattedMembers.push({
        value: m.userId,
        ...uLink?.displayName ? { display: uLink.displayName } : {}
      });
    }
    return {
      schemas: [SCIM_GROUP_SCHEMA],
      id: team.id,
      ...groupLink?.externalId !== void 0 ? { externalId: groupLink.externalId } : {},
      displayName: team.name,
      members: formattedMembers,
      meta: {
        resourceType: "Group",
        created: team.createdAt.toISOString(),
        lastModified: team.updatedAt.toISOString()
      }
    };
  }
  function paginateList(items, query) {
    const startIndex = Math.max(1, Math.floor(query?.startIndex ?? 1));
    const count = Math.min(Math.max(0, Math.floor(query?.count ?? 100)), 500);
    const slice = items.slice(startIndex - 1, startIndex - 1 + count);
    return {
      schemas: [SCIM_LIST_SCHEMA],
      totalResults: items.length,
      startIndex,
      itemsPerPage: slice.length,
      Resources: slice
    };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    const ext = {
      async createTenantToken(input) {
        const { rbac } = requireContext();
        const org = await rbac.getOrganization(input.organizationId);
        if (!org) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Organization "${input.organizationId}" not found.`);
        }
        const rawSecret = (0, import_sea_auth2.generateSecureToken)(32);
        const fullToken = `sa_scim_${rawSecret}`;
        const now = /* @__PURE__ */ new Date();
        const record = {
          id: (0, import_sea_auth2.generateId)("scimtok"),
          organizationId: org.id,
          name: input.name.trim() || "SCIM Provisioning Token",
          tokenPrefix: fullToken.slice(0, 14),
          tokenHash: (0, import_sea_auth2.hashTokenVerifier)(fullToken),
          revokedAt: null,
          expiresAt: input.expiresInSeconds !== void 0 ? new Date(now.getTime() + input.expiresInSeconds * 1e3) : null,
          createdAt: now
        };
        await store.saveToken(record);
        return { token: fullToken, record: redactToken(record) };
      },
      async revokeTenantToken(tokenId) {
        return store.revokeToken(tokenId, /* @__PURE__ */ new Date());
      },
      async listTenantTokens(organizationId) {
        const list = await store.listTokensByOrganization(organizationId);
        return list.map(redactToken);
      },
      async authenticateBearerToken(bearerToken) {
        const trimmed = bearerToken.trim();
        if (!trimmed.startsWith("sa_scim_")) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid SCIM Bearer token.");
        }
        const hashed = (0, import_sea_auth2.hashTokenVerifier)(trimmed);
        const record = await store.findTokenByHash(hashed);
        if (!record || !(0, import_sea_auth2.constantTimeEqual)(record.tokenHash, hashed)) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SCIM Bearer token rejected.");
        }
        if (record.revokedAt !== null) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SCIM Bearer token has been revoked.");
        }
        if (record.expiresAt && record.expiresAt.getTime() <= Date.now()) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED", "SCIM Bearer token has expired.");
        }
        return { organizationId: record.organizationId, tokenId: record.id };
      },
      getServiceProviderConfig() {
        return {
          schemas: [SCIM_SERVICE_PROVIDER_SCHEMA],
          patch: { supported: true },
          bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
          filter: { supported: true, maxResults: 500 },
          changePassword: { supported: false },
          sort: { supported: false },
          etag: { supported: false },
          authenticationSchemes: [
            {
              type: "oauthbearertoken",
              name: "Tenant-Scoped SCIM Bearer Token",
              description: "Per-organization SHA-256 hashed Bearer token authentication",
              primary: true
            }
          ]
        };
      },
      getSchemas() {
        return {
          schemas: [SCIM_LIST_SCHEMA],
          totalResults: 2,
          Resources: [
            { schemas: [SCIM_SCHEMA_DEF_SCHEMA], id: SCIM_USER_SCHEMA, name: "User" },
            { schemas: [SCIM_SCHEMA_DEF_SCHEMA], id: SCIM_GROUP_SCHEMA, name: "Group" }
          ]
        };
      },
      getResourceTypes() {
        return {
          schemas: [SCIM_LIST_SCHEMA],
          totalResults: 2,
          Resources: [
            {
              schemas: [SCIM_RESOURCE_TYPE_SCHEMA],
              id: "User",
              name: "User",
              endpoint: "/Users",
              schema: SCIM_USER_SCHEMA
            },
            {
              schemas: [SCIM_RESOURCE_TYPE_SCHEMA],
              id: "Group",
              name: "Group",
              endpoint: "/Groups",
              schema: SCIM_GROUP_SCHEMA
            }
          ]
        };
      },
      async listUsers(organizationId, query) {
        const links = await store.listUserLinks(organizationId);
        const resources = [];
        for (const l of links) {
          resources.push(await buildUserResource(organizationId, l));
        }
        const pred = compileScimFilter(query?.filter, "user");
        const filtered = resources.filter((r) => pred(r));
        return paginateList(filtered, query);
      },
      async getUser(organizationId, userId) {
        const link = await store.findUserLink(organizationId, userId);
        if (!link) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }
        return buildUserResource(organizationId, link);
      },
      async createUser(organizationId, payload) {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const org = await rbac.getOrganization(organizationId);
        if (!org) {
          throw new ScimProtocolError(404, `Organization "${organizationId}" not found.`);
        }
        const parsed = extractEmailAndNameFromScimUser(payload);
        const existingInTenant = await store.findUserLinkByUserName(organizationId, parsed.userName);
        if (existingInTenant) {
          throw new ScimProtocolError(409, `SCIM User "${parsed.userName}" already exists in this organization.`, "uniqueness");
        }
        let userRecord = await db.users.findByEmail(parsed.email);
        if (!userRecord) {
          userRecord = await db.users.create({
            id: (0, import_sea_auth2.generateId)("usr"),
            email: parsed.email,
            emailVerified: true,
            name: (0, import_sea_auth2.normalizeName)(parsed.displayName ?? null),
            passwordHash: null,
            passwordUpdatedAt: null,
            metadata: {
              scimProvisioned: true,
              organizationId
            }
          });
        }
        const now = /* @__PURE__ */ new Date();
        const link = {
          id: (0, import_sea_auth2.generateId)("scimu"),
          organizationId,
          userId: userRecord.id,
          ...parsed.externalId !== void 0 ? { externalId: parsed.externalId } : {},
          userName: parsed.userName,
          active: parsed.active,
          ...parsed.displayName !== void 0 ? { displayName: parsed.displayName } : {},
          ...parsed.givenName !== void 0 ? { givenName: parsed.givenName } : {},
          ...parsed.familyName !== void 0 ? { familyName: parsed.familyName } : {},
          createdAt: now,
          updatedAt: now
        };
        await store.saveUserLink(link);
        if (parsed.active) {
          await rbac.addMember({
            organizationId,
            userId: userRecord.id,
            roles: defaultRoles
          });
        }
        await currentCtx.events.emit("scim:user_provisioned", {
          organizationId,
          userId: userRecord.id,
          userName: parsed.userName,
          timestamp: Date.now()
        });
        return buildUserResource(organizationId, link);
      },
      async replaceUser(organizationId, userId, payload) {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }
        const parsed = extractEmailAndNameFromScimUser(payload);
        await db.users.update(userId, {
          email: parsed.email,
          name: (0, import_sea_auth2.normalizeName)(parsed.displayName ?? null)
        });
        const updatedLink = {
          ...existingLink,
          ...parsed.externalId !== void 0 ? { externalId: parsed.externalId } : {},
          userName: parsed.userName,
          active: parsed.active,
          ...parsed.displayName !== void 0 ? { displayName: parsed.displayName } : {},
          ...parsed.givenName !== void 0 ? { givenName: parsed.givenName } : {},
          ...parsed.familyName !== void 0 ? { familyName: parsed.familyName } : {},
          updatedAt: /* @__PURE__ */ new Date()
        };
        await store.saveUserLink(updatedLink);
        if (!parsed.active) {
          await rbac.removeMember({ organizationId, userId });
          if (autoRevoke) {
            await db.sessions.deleteByUserId(userId);
          }
        } else {
          const existingMembership = await rbac.getMembership(organizationId, userId);
          if (!existingMembership) {
            await rbac.addMember({ organizationId, userId, roles: defaultRoles });
          }
        }
        await currentCtx.events.emit("scim:user_updated", {
          organizationId,
          userId,
          active: parsed.active,
          timestamp: Date.now()
        });
        return buildUserResource(organizationId, updatedLink);
      },
      async patchUser(organizationId, userId, patch) {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }
        if (!Array.isArray(patch.Operations)) {
          throw new ScimProtocolError(400, "SCIM PatchOp requires Operations array.", "invalidSyntax");
        }
        let nextActive = existingLink.active;
        let nextDisplayName = existingLink.displayName;
        let nextGivenName = existingLink.givenName;
        let nextFamilyName = existingLink.familyName;
        let nextExternalId = existingLink.externalId;
        let nextUserName = existingLink.userName;
        for (const op of patch.Operations) {
          const pathLower = (op.path ?? "").toLowerCase();
          if (op.op === "replace" || op.op === "add") {
            if (!op.path && op.value && typeof op.value === "object") {
              const obj = op.value;
              if (typeof obj["active"] === "boolean") nextActive = obj["active"];
              if (typeof obj["displayName"] === "string") nextDisplayName = obj["displayName"];
              if (typeof obj["externalId"] === "string") nextExternalId = obj["externalId"];
              if (typeof obj["userName"] === "string") nextUserName = obj["userName"];
            } else if (pathLower === "active" && typeof op.value === "boolean") {
              nextActive = op.value;
            } else if (pathLower === "displayname" && typeof op.value === "string") {
              nextDisplayName = op.value;
            } else if (pathLower === "name.givenname" && typeof op.value === "string") {
              nextGivenName = op.value;
            } else if (pathLower === "name.familyname" && typeof op.value === "string") {
              nextFamilyName = op.value;
            } else if (pathLower === "externalid" && typeof op.value === "string") {
              nextExternalId = op.value;
            } else if (pathLower === "username" && typeof op.value === "string") {
              nextUserName = op.value;
            }
          } else if (op.op === "remove") {
            if (pathLower === "displayname") nextDisplayName = void 0;
            if (pathLower === "externalid") nextExternalId = void 0;
          }
        }
        const updatedLink = {
          id: existingLink.id,
          organizationId,
          userId,
          userName: nextUserName,
          active: nextActive,
          createdAt: existingLink.createdAt,
          updatedAt: /* @__PURE__ */ new Date(),
          ...nextExternalId !== void 0 ? { externalId: nextExternalId } : {},
          ...nextDisplayName !== void 0 ? { displayName: nextDisplayName } : {},
          ...nextGivenName !== void 0 ? { givenName: nextGivenName } : {},
          ...nextFamilyName !== void 0 ? { familyName: nextFamilyName } : {}
        };
        await store.saveUserLink(updatedLink);
        await db.users.update(userId, {
          name: (0, import_sea_auth2.normalizeName)(nextDisplayName ?? null)
        });
        let revokedSessions = 0;
        if (!nextActive && existingLink.active) {
          await rbac.removeMember({ organizationId, userId });
          if (autoRevoke) {
            revokedSessions = await db.sessions.deleteByUserId(userId);
          }
          await currentCtx.events.emit("scim:user_deprovisioned", {
            organizationId,
            userId,
            revokedSessions,
            timestamp: Date.now()
          });
        } else {
          if (nextActive && !existingLink.active) {
            await rbac.addMember({ organizationId, userId, roles: defaultRoles });
          }
          await currentCtx.events.emit("scim:user_updated", {
            organizationId,
            userId,
            active: nextActive,
            timestamp: Date.now()
          });
        }
        return buildUserResource(organizationId, updatedLink);
      },
      async deleteUser(organizationId, userId) {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }
        const teams = await rbac.listTeams(organizationId);
        for (const t of teams) {
          await rbac.removeTeamMember(t.id, userId);
        }
        await rbac.removeMember({ organizationId, userId });
        await store.deleteUserLink(organizationId, userId);
        const revokedSessions = autoRevoke ? await db.sessions.deleteByUserId(userId) : 0;
        await currentCtx.events.emit("scim:user_deprovisioned", {
          organizationId,
          userId,
          revokedSessions,
          timestamp: Date.now()
        });
      },
      async listGroups(organizationId, query) {
        const { rbac } = requireContext();
        const teams = await rbac.listTeams(organizationId);
        const resources = [];
        for (const t of teams) {
          resources.push(await buildGroupResource(organizationId, t));
        }
        const pred = compileScimFilter(query?.filter, "group");
        const filtered = resources.filter((r) => pred(r));
        return paginateList(filtered, query);
      },
      async getGroup(organizationId, groupId) {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        return buildGroupResource(organizationId, team);
      },
      async createGroup(organizationId, payload) {
        const { ctx: currentCtx, rbac } = requireContext();
        const displayName = typeof payload["displayName"] === "string" ? payload["displayName"].trim() : "";
        if (!displayName) {
          throw new ScimProtocolError(400, "SCIM Group requires displayName.", "invalidValue");
        }
        const team = await rbac.createTeam({ organizationId, name: displayName });
        const externalId = typeof payload["externalId"] === "string" ? payload["externalId"].trim() : void 0;
        await store.saveGroupLink({
          teamId: team.id,
          organizationId,
          ...externalId !== void 0 ? { externalId } : {},
          updatedAt: /* @__PURE__ */ new Date()
        });
        const members = Array.isArray(payload["members"]) ? payload["members"] : [];
        for (const m of members) {
          const memberId = m && typeof m === "object" ? m["value"] : void 0;
          if (typeof memberId === "string") {
            const link = await store.findUserLink(organizationId, memberId);
            if (link) {
              await rbac.addTeamMember({
                organizationId,
                teamId: team.id,
                userId: memberId
              });
            }
          }
        }
        await currentCtx.events.emit("scim:group_provisioned", {
          organizationId,
          groupId: team.id,
          displayName: team.name,
          timestamp: Date.now()
        });
        return buildGroupResource(organizationId, team);
      },
      async replaceGroup(organizationId, groupId, payload) {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        const currentMembers = await rbac.listTeamMembers(team.id);
        for (const cm of currentMembers) {
          await rbac.removeTeamMember(team.id, cm.userId);
        }
        const nextMembers = Array.isArray(payload["members"]) ? payload["members"] : [];
        for (const m of nextMembers) {
          const memberId = m && typeof m === "object" ? m["value"] : void 0;
          if (typeof memberId === "string") {
            const link = await store.findUserLink(organizationId, memberId);
            if (link) {
              await rbac.addTeamMember({ organizationId, teamId: team.id, userId: memberId });
            }
          }
        }
        return buildGroupResource(organizationId, team);
      },
      async patchGroup(organizationId, groupId, patch) {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        if (!Array.isArray(patch.Operations)) {
          throw new ScimProtocolError(400, "SCIM PatchOp requires Operations array.", "invalidSyntax");
        }
        for (const op of patch.Operations) {
          const path = (op.path ?? "").trim();
          const pathLower = path.toLowerCase();
          if (op.op === "add" && (pathLower === "members" || !path)) {
            const arr = Array.isArray(op.value) ? op.value : op.value && typeof op.value === "object" && Array.isArray(op.value["members"]) ? op.value["members"] : [op.value];
            for (const entry of arr) {
              const uid = entry && typeof entry === "object" ? entry["value"] : void 0;
              if (typeof uid === "string") {
                const tenantUser = await store.findUserLink(organizationId, uid);
                if (!tenantUser) {
                  throw new ScimProtocolError(404, `Target user "${uid}" does not belong to this tenant.`);
                }
                await rbac.addTeamMember({ organizationId, teamId: team.id, userId: uid });
              }
            }
          } else if (op.op === "remove") {
            const matchById = /^members\[value eq ['"]([^'"]+)['"]\]$/i.exec(path);
            if (matchById?.[1]) {
              await rbac.removeTeamMember(team.id, matchById[1]);
            } else if (pathLower === "members") {
              const values = Array.isArray(op.value) ? op.value : op.value ? [op.value] : [];
              if (values.length === 0) {
                const all = await rbac.listTeamMembers(team.id);
                for (const m of all) {
                  await rbac.removeTeamMember(team.id, m.userId);
                }
              } else {
                for (const entry of values) {
                  const uid = entry && typeof entry === "object" ? entry["value"] : void 0;
                  if (typeof uid === "string") {
                    await rbac.removeTeamMember(team.id, uid);
                  }
                }
              }
            }
          } else if (op.op === "replace" && pathLower === "members") {
            const existing = await rbac.listTeamMembers(team.id);
            for (const m of existing) {
              await rbac.removeTeamMember(team.id, m.userId);
            }
            const values = Array.isArray(op.value) ? op.value : [];
            for (const entry of values) {
              const uid = entry && typeof entry === "object" ? entry["value"] : void 0;
              if (typeof uid === "string") {
                const tenantUser = await store.findUserLink(organizationId, uid);
                if (tenantUser) {
                  await rbac.addTeamMember({ organizationId, teamId: team.id, userId: uid });
                }
              }
            }
          }
        }
        return buildGroupResource(organizationId, team);
      },
      async deleteGroup(organizationId, groupId) {
        const { ctx: currentCtx, rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        await rbac.deleteTeam(organizationId, groupId);
        await store.deleteGroupLink(organizationId, groupId);
        await currentCtx.events.emit("scim:group_deleted", {
          organizationId,
          groupId,
          timestamp: Date.now()
        });
      }
    };
    extensionRef = ext;
    return ext;
  }
  async function authenticateScimHeader(headers) {
    const authz = (0, import_sea_auth2.readHeader)(headers, "authorization");
    if (!authz || !authz.toLowerCase().startsWith("bearer ")) {
      throw new ScimProtocolError(401, "Missing SCIM Bearer authentication token.");
    }
    const { organizationId } = await extensionRef.authenticateBearerToken(authz.slice(7).trim());
    return organizationId;
  }
  function parseQuery(url) {
    const filter = url.searchParams.get("filter") ?? void 0;
    const startRaw = url.searchParams.get("startIndex");
    const countRaw = url.searchParams.get("count");
    return {
      ...filter !== void 0 ? { filter } : {},
      ...startRaw ? { startIndex: Number(startRaw) } : {},
      ...countRaw ? { count: Number(countRaw) } : {}
    };
  }
  async function parseJsonPayload(request) {
    const raw = await request.text();
    if (!raw.trim()) return {};
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Must be object");
      }
      return parsed;
    } catch {
      throw new ScimProtocolError(400, "Malformed SCIM JSON body.", "invalidSyntax");
    }
  }
  const routes = enableRoutes ? [
    {
      method: "GET",
      path: "/scim/v2/ServiceProviderConfig",
      description: "SCIM 2.0 ServiceProviderConfig discovery metadata",
      handler: async () => scimResponse(extensionRef.getServiceProviderConfig(), 200)
    },
    {
      method: "GET",
      path: "/scim/v2/Schemas",
      description: "SCIM 2.0 Schemas discovery endpoint",
      handler: async () => scimResponse(extensionRef.getSchemas(), 200)
    },
    {
      method: "GET",
      path: "/scim/v2/ResourceTypes",
      description: "SCIM 2.0 ResourceTypes discovery endpoint",
      handler: async () => scimResponse(extensionRef.getResourceTypes(), 200)
    },
    {
      method: "GET",
      path: "/scim/v2/Users",
      description: "List or filter SCIM 2.0 Users scoped strictly to authenticated tenant",
      handler: async (reqCtx) => {
        try {
          const orgId = await authenticateScimHeader(reqCtx.headers);
          const list = await extensionRef.listUsers(orgId, parseQuery(reqCtx.url));
          return scimResponse(list, 200);
        } catch (err) {
          return scimErrorResponse(err);
        }
      }
    },
    {
      method: "POST",
      path: "/scim/v2/Users",
      description: "Provision a SCIM 2.0 User into the authenticated tenant organization",
      handler: async (reqCtx) => {
        try {
          const orgId = await authenticateScimHeader(reqCtx.headers);
          const payload = await parseJsonPayload(reqCtx.request);
          const created = await extensionRef.createUser(orgId, payload);
          return scimResponse(created, 201);
        } catch (err) {
          return scimErrorResponse(err);
        }
      }
    },
    {
      method: "GET",
      path: "/scim/v2/Groups",
      description: "List or filter SCIM 2.0 Groups (RBAC Teams) scoped to authenticated tenant",
      handler: async (reqCtx) => {
        try {
          const orgId = await authenticateScimHeader(reqCtx.headers);
          const list = await extensionRef.listGroups(orgId, parseQuery(reqCtx.url));
          return scimResponse(list, 200);
        } catch (err) {
          return scimErrorResponse(err);
        }
      }
    },
    {
      method: "POST",
      path: "/scim/v2/Groups",
      description: "Create a SCIM 2.0 Group mapped to a tenant RBAC Team",
      handler: async (reqCtx) => {
        try {
          const orgId = await authenticateScimHeader(reqCtx.headers);
          const payload = await parseJsonPayload(reqCtx.request);
          const created = await extensionRef.createGroup(orgId, payload);
          return scimResponse(created, 201);
        } catch (err) {
          return scimErrorResponse(err);
        }
      }
    }
  ] : [];
  return (0, import_sea_auth2.definePlugin)({
    id: "scim",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    routes,
    extend: createExtension,
    ...enableRoutes ? {
      hooks: {
        async onRequest(reqCtx, pluginCtx) {
          const base = pluginCtx.config.basePath === "/" ? "" : pluginCtx.config.basePath;
          const rel = reqCtx.url.pathname.slice(base.length);
          const userItem = /^\/scim\/v2\/Users\/([^/]+)\/?$/.exec(rel);
          const groupItem = /^\/scim\/v2\/Groups\/([^/]+)\/?$/.exec(rel);
          if (!userItem && !groupItem) {
            return void 0;
          }
          try {
            const orgId = await authenticateScimHeader(reqCtx.headers);
            if (userItem?.[1]) {
              const targetId = decodeURIComponent(userItem[1]);
              if (reqCtx.method === "GET") {
                return scimResponse(await extensionRef.getUser(orgId, targetId), 200);
              }
              if (reqCtx.method === "PUT") {
                const body = await parseJsonPayload(reqCtx.request);
                return scimResponse(await extensionRef.replaceUser(orgId, targetId, body), 200);
              }
              if (reqCtx.method === "PATCH") {
                const body = await parseJsonPayload(reqCtx.request);
                return scimResponse(
                  await extensionRef.patchUser(orgId, targetId, body),
                  200
                );
              }
              if (reqCtx.method === "DELETE") {
                await extensionRef.deleteUser(orgId, targetId);
                return scimResponse(null, 204);
              }
            }
            if (groupItem?.[1]) {
              const groupId = decodeURIComponent(groupItem[1]);
              if (reqCtx.method === "GET") {
                return scimResponse(await extensionRef.getGroup(orgId, groupId), 200);
              }
              if (reqCtx.method === "PUT") {
                const body = await parseJsonPayload(reqCtx.request);
                return scimResponse(await extensionRef.replaceGroup(orgId, groupId, body), 200);
              }
              if (reqCtx.method === "PATCH") {
                const body = await parseJsonPayload(reqCtx.request);
                return scimResponse(
                  await extensionRef.patchGroup(orgId, groupId, body),
                  200
                );
              }
              if (reqCtx.method === "DELETE") {
                await extensionRef.deleteGroup(orgId, groupId);
                return scimResponse(null, 204);
              }
            }
            throw new ScimProtocolError(405, "Unsupported SCIM HTTP method.");
          } catch (err) {
            if (err instanceof import_sea_auth2.SeaAuthAuthorizationError) {
              return scimErrorResponse(new ScimProtocolError(403, err.message));
            }
            return scimErrorResponse(err);
          }
        }
      }
    } : {}
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SCIM_ERROR_SCHEMA,
  SCIM_GROUP_SCHEMA,
  SCIM_LIST_SCHEMA,
  SCIM_PATCH_SCHEMA,
  SCIM_RESOURCE_TYPE_SCHEMA,
  SCIM_SCHEMA_DEF_SCHEMA,
  SCIM_SERVICE_PROVIDER_SCHEMA,
  SCIM_USER_SCHEMA,
  ScimProtocolError,
  compileScimFilter,
  createMemoryScimStore,
  scimPlugin
});
//# sourceMappingURL=index.cjs.map

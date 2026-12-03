import {
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthValidationError,
  constantTimeEqual,
  definePlugin,
  generateId,
  generateSecureToken,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  normalizeAndValidateEmail,
  normalizeName,
  readHeader,
  type CoreDatabaseAdapter,
  type PluginContext,
  type PluginRouteDefinition,
  type SeaAuthPlugin,
} from 'sea-auth';
import { compileScimFilter } from './filter';
import { createMemoryScimStore } from './store';
import {
  SCIM_ERROR_SCHEMA,
  SCIM_GROUP_SCHEMA,
  SCIM_LIST_SCHEMA,
  SCIM_RESOURCE_TYPE_SCHEMA,
  SCIM_SCHEMA_DEF_SCHEMA,
  SCIM_SERVICE_PROVIDER_SCHEMA,
  SCIM_USER_SCHEMA,
  type CreateScimTokenInput,
  type CreateScimTokenResult,
  type ScimExtension,
  type ScimGroupMemberRef,
  type ScimGroupResource,
  type ScimListResponse,
  type ScimPatchRequest,
  type ScimPluginOptions,
  type ScimQueryParams,
  type ScimRbacBridge,
  type ScimTenantTokenRecord,
  type ScimUserLinkRecord,
  type ScimUserResource,
} from './types';

declare module 'sea-auth' {
  interface SeaAuthCustomEvents {
    'scim:user_provisioned': {
      readonly organizationId: string;
      readonly userId: string;
      readonly userName: string;
      readonly timestamp: number;
    };
    'scim:user_updated': {
      readonly organizationId: string;
      readonly userId: string;
      readonly active: boolean;
      readonly timestamp: number;
    };
    'scim:user_deprovisioned': {
      readonly organizationId: string;
      readonly userId: string;
      readonly revokedSessions: number;
      readonly timestamp: number;
    };
    'scim:group_provisioned': {
      readonly organizationId: string;
      readonly groupId: string;
      readonly displayName: string;
      readonly timestamp: number;
    };
    'scim:group_deleted': {
      readonly organizationId: string;
      readonly groupId: string;
      readonly timestamp: number;
    };
  }
}

export { compileScimFilter, type ScimFilterResourceKind, type ScimPredicate } from './filter';
export { createMemoryScimStore } from './store';
export {
  SCIM_ERROR_SCHEMA,
  SCIM_GROUP_SCHEMA,
  SCIM_LIST_SCHEMA,
  SCIM_PATCH_SCHEMA,
  SCIM_RESOURCE_TYPE_SCHEMA,
  SCIM_SCHEMA_DEF_SCHEMA,
  SCIM_SERVICE_PROVIDER_SCHEMA,
  SCIM_USER_SCHEMA,
  type CreateScimTokenInput,
  type CreateScimTokenResult,
  type ScimEmail,
  type ScimExtension,
  type ScimGroupLinkRecord,
  type ScimGroupMemberRef,
  type ScimGroupResource,
  type ScimListResponse,
  type ScimName,
  type ScimPatchOperation,
  type ScimPatchRequest,
  type ScimPluginOptions,
  type ScimQueryParams,
  type ScimRbacBridge,
  type ScimResourceMeta,
  type ScimStore,
  type ScimTenantTokenRecord,
  type ScimUserLinkRecord,
  type ScimUserResource,
} from './types';

export class ScimProtocolError extends SeaAuthError {
  public readonly scimType?: string;

  public constructor(status: number, detail: string, scimType?: string) {
    const code =
      status === 401
        ? 'AUTH_TOKEN_INVALID'
        : status === 403
          ? 'AUTHZ_FORBIDDEN'
          : status === 409
            ? 'DATABASE_CONFLICT'
            : 'VALIDATION_FAILED';
    super(code, detail, { status });
    if (scimType !== undefined) {
      this.scimType = scimType;
    }
  }
}

function scimResponse(body: unknown, status = 200): Response {
  if (status === 204) {
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/scim+json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function scimErrorResponse(err: unknown): Response {
  if (err instanceof ScimProtocolError) {
    return scimResponse(
      {
        schemas: [SCIM_ERROR_SCHEMA],
        detail: err.message,
        status: String(err.status),
        ...(err.scimType !== undefined ? { scimType: err.scimType } : {}),
      },
      err.status
    );
  }
  if (err instanceof SeaAuthError) {
    return scimResponse(
      {
        schemas: [SCIM_ERROR_SCHEMA],
        detail: err.message,
        status: String(err.status),
      },
      err.status
    );
  }
  return scimResponse(
    {
      schemas: [SCIM_ERROR_SCHEMA],
      detail: 'SCIM provisioning error.',
      status: '500',
    },
    500
  );
}

function redactToken(record: ScimTenantTokenRecord): Omit<ScimTenantTokenRecord, 'tokenHash'> {
  const { tokenHash: _redacted, ...pub } = record;
  return pub;
}

function extractEmailAndNameFromScimUser(payload: Record<string, unknown>): {
  readonly userName: string;
  readonly email: string;
  readonly externalId?: string;
  readonly active: boolean;
  readonly displayName?: string;
  readonly givenName?: string;
  readonly familyName?: string;
} {
  const rawUserName = typeof payload['userName'] === 'string' ? payload['userName'].trim() : '';
  const emailsRaw = Array.isArray(payload['emails']) ? payload['emails'] : [];
  let primaryEmail = '';
  for (const entry of emailsRaw) {
    if (entry && typeof entry === 'object') {
      const rec = entry as Record<string, unknown>;
      if (typeof rec['value'] === 'string' && rec['value'].trim()) {
        if (rec['primary'] === true || !primaryEmail) {
          primaryEmail = rec['value'].trim();
        }
      }
    }
  }

  const candidateEmail = primaryEmail || (rawUserName.includes('@') ? rawUserName : '');
  if (!rawUserName && !candidateEmail) {
    throw new ScimProtocolError(400, 'SCIM User requires userName or primary email.', 'invalidValue');
  }
  const email = normalizeAndValidateEmail(candidateEmail);
  const userName = rawUserName || email;
  const externalId = typeof payload['externalId'] === 'string' ? payload['externalId'].trim() : undefined;
  const active = payload['active'] === undefined ? true : payload['active'] === true;

  const nameObj =
    payload['name'] && typeof payload['name'] === 'object'
      ? (payload['name'] as Record<string, unknown>)
      : undefined;
  const givenName = typeof nameObj?.['givenName'] === 'string' ? nameObj['givenName'].trim() : undefined;
  const familyName = typeof nameObj?.['familyName'] === 'string' ? nameObj['familyName'].trim() : undefined;
  const formattedName = typeof nameObj?.['formatted'] === 'string' ? nameObj['formatted'].trim() : undefined;
  const displayNameRaw =
    typeof payload['displayName'] === 'string' ? payload['displayName'].trim() : formattedName;
  const displayName =
    displayNameRaw || ([givenName, familyName].filter(Boolean).join(' ').trim() || undefined);

  return {
    userName,
    email,
    ...(externalId ? { externalId } : {}),
    active,
    ...(displayName ? { displayName } : {}),
    ...(givenName ? { givenName } : {}),
    ...(familyName ? { familyName } : {}),
  };
}

/**
 * SCIM 2.0 (RFC 7643 / 7644) Enterprise Provisioning plugin integrated with @sea-auth/rbac.
 */
export function scimPlugin(
  options: ScimPluginOptions = {}
): SeaAuthPlugin<'scim', ScimPluginOptions, ScimExtension> {
  const store = options.store ?? createMemoryScimStore();
  const defaultRoles = options.defaultMemberRoles ?? ['member'];
  const autoRevoke = options.autoRevokeSessionsOnDeprovision !== false;
  const enableRoutes = options.enableRoutes !== false;

  let runtimeCtx: PluginContext | undefined;
  let extensionRef: ScimExtension | undefined;

  function requireContext(): { readonly ctx: PluginContext; readonly db: CoreDatabaseAdapter; readonly rbac: ScimRbacBridge } {
    if (!runtimeCtx) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'SCIM plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db)) {
      throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'SCIM plugin requires a CoreDatabaseAdapter.');
    }
    const rbacFromPlugin = runtimeCtx.getExtension<{ readonly engine?: ScimRbacBridge } & ScimRbacBridge>('rbac');
    const rbac = options.rbac ?? rbacFromPlugin?.engine ?? rbacFromPlugin;
    if (!rbac || typeof rbac.createTeam !== 'function') {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        'SCIM plugin requires @sea-auth/rbac (pass `rbac` option or register `rbacPlugin()`).'
      );
    }
    return { ctx: runtimeCtx, db, rbac };
  }

  function formatScimUser(
    link: ScimUserLinkRecord,
    email: string,
    groups: readonly { readonly value: string; readonly display?: string }[]
  ): ScimUserResource {
    const baseLocation = options.baseUrl ? `${options.baseUrl.replace(/\/$/, '')}/Users/${link.userId}` : undefined;
    return {
      schemas: [SCIM_USER_SCHEMA],
      id: link.userId,
      ...(link.externalId !== undefined ? { externalId: link.externalId } : {}),
      userName: link.userName,
      ...((link.givenName !== undefined || link.familyName !== undefined || link.displayName !== undefined)
        ? {
            name: {
              ...(link.displayName !== undefined ? { formatted: link.displayName } : {}),
              ...(link.givenName !== undefined ? { givenName: link.givenName } : {}),
              ...(link.familyName !== undefined ? { familyName: link.familyName } : {}),
            },
          }
        : {}),
      ...(link.displayName !== undefined ? { displayName: link.displayName } : {}),
      emails: [{ value: email, type: 'work', primary: true }],
      active: link.active,
      groups,
      meta: {
        resourceType: 'User',
        created: link.createdAt.toISOString(),
        lastModified: link.updatedAt.toISOString(),
        ...(baseLocation !== undefined ? { location: baseLocation } : {}),
      },
    };
  }

  async function buildUserResource(organizationId: string, link: ScimUserLinkRecord): Promise<ScimUserResource> {
    const { db, rbac } = requireContext();
    const user = await db.users.findById(link.userId);
    const email = user?.email ?? link.userName;
    const teamMemberships = rbac.store?.listTeamMembershipsByUser
      ? await rbac.store.listTeamMembershipsByUser(organizationId, link.userId)
      : [];
    const orgTeams = await rbac.listTeams(organizationId);
    const teamNameMap = new Map(orgTeams.map((t) => [t.id, t.name]));
    const groups = teamMemberships.map((tm) => ({
      value: tm.teamId,
      ...(teamNameMap.get(tm.teamId) !== undefined ? { display: teamNameMap.get(tm.teamId)! } : {}),
    }));
    return formatScimUser(link, email, groups);
  }

  async function buildGroupResource(
    organizationId: string,
    team: { readonly id: string; readonly organizationId: string; readonly name: string; readonly createdAt: Date; readonly updatedAt: Date }
  ): Promise<ScimGroupResource> {
    const { rbac } = requireContext();
    if (team.organizationId !== organizationId) {
      throw new ScimProtocolError(404, `SCIM Group "${team.id}" was not found.`);
    }
    const members = await rbac.listTeamMembers(team.id);
    const groupLink = await store.findGroupLink(organizationId, team.id);
    const formattedMembers: ScimGroupMemberRef[] = [];
    for (const m of members) {
      const uLink = await store.findUserLink(organizationId, m.userId);
      formattedMembers.push({
        value: m.userId,
        ...(uLink?.displayName ? { display: uLink.displayName } : {}),
      });
    }
    return {
      schemas: [SCIM_GROUP_SCHEMA],
      id: team.id,
      ...(groupLink?.externalId !== undefined ? { externalId: groupLink.externalId } : {}),
      displayName: team.name,
      members: formattedMembers,
      meta: {
        resourceType: 'Group',
        created: team.createdAt.toISOString(),
        lastModified: team.updatedAt.toISOString(),
      },
    };
  }

  function paginateList<T>(
    items: readonly T[],
    query?: ScimQueryParams
  ): ScimListResponse<T> {
    const startIndex = Math.max(1, Math.floor(query?.startIndex ?? 1));
    const count = Math.min(Math.max(0, Math.floor(query?.count ?? 100)), 500);
    const slice = items.slice(startIndex - 1, startIndex - 1 + count);
    return {
      schemas: [SCIM_LIST_SCHEMA],
      totalResults: items.length,
      startIndex,
      itemsPerPage: slice.length,
      Resources: slice,
    };
  }

  function createExtension(ctx: PluginContext): ScimExtension {
    runtimeCtx = ctx;

    const ext: ScimExtension = {
      async createTenantToken(input: CreateScimTokenInput): Promise<CreateScimTokenResult> {
        const { rbac } = requireContext();
        const org = await rbac.getOrganization(input.organizationId);
        if (!org) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', `Organization "${input.organizationId}" not found.`);
        }
        const rawSecret = generateSecureToken(32);
        const fullToken = `sa_scim_${rawSecret}`;
        const now = new Date();
        const record: ScimTenantTokenRecord = {
          id: generateId('scimtok'),
          organizationId: org.id,
          name: input.name.trim() || 'SCIM Provisioning Token',
          tokenPrefix: fullToken.slice(0, 14),
          tokenHash: hashTokenVerifier(fullToken),
          revokedAt: null,
          expiresAt:
            input.expiresInSeconds !== undefined
              ? new Date(now.getTime() + input.expiresInSeconds * 1000)
              : null,
          createdAt: now,
        };
        await store.saveToken(record);
        return { token: fullToken, record: redactToken(record) };
      },

      async revokeTenantToken(tokenId: string): Promise<boolean> {
        return store.revokeToken(tokenId, new Date());
      },

      async listTenantTokens(organizationId: string) {
        const list = await store.listTokensByOrganization(organizationId);
        return list.map(redactToken);
      },

      async authenticateBearerToken(bearerToken: string) {
        const trimmed = bearerToken.trim();
        if (!trimmed.startsWith('sa_scim_')) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid SCIM Bearer token.');
        }
        const hashed = hashTokenVerifier(trimmed);
        const record = await store.findTokenByHash(hashed);
        if (!record || !constantTimeEqual(record.tokenHash, hashed)) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SCIM Bearer token rejected.');
        }
        if (record.revokedAt !== null) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SCIM Bearer token has been revoked.');
        }
        if (record.expiresAt && record.expiresAt.getTime() <= Date.now()) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED', 'SCIM Bearer token has expired.');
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
              type: 'oauthbearertoken',
              name: 'Tenant-Scoped SCIM Bearer Token',
              description: 'Per-organization SHA-256 hashed Bearer token authentication',
              primary: true,
            },
          ],
        };
      },

      getSchemas() {
        return {
          schemas: [SCIM_LIST_SCHEMA],
          totalResults: 2,
          Resources: [
            { schemas: [SCIM_SCHEMA_DEF_SCHEMA], id: SCIM_USER_SCHEMA, name: 'User' },
            { schemas: [SCIM_SCHEMA_DEF_SCHEMA], id: SCIM_GROUP_SCHEMA, name: 'Group' },
          ],
        };
      },

      getResourceTypes() {
        return {
          schemas: [SCIM_LIST_SCHEMA],
          totalResults: 2,
          Resources: [
            {
              schemas: [SCIM_RESOURCE_TYPE_SCHEMA],
              id: 'User',
              name: 'User',
              endpoint: '/Users',
              schema: SCIM_USER_SCHEMA,
            },
            {
              schemas: [SCIM_RESOURCE_TYPE_SCHEMA],
              id: 'Group',
              name: 'Group',
              endpoint: '/Groups',
              schema: SCIM_GROUP_SCHEMA,
            },
          ],
        };
      },

      async listUsers(organizationId: string, query?: ScimQueryParams) {
        const links = await store.listUserLinks(organizationId);
        const resources: ScimUserResource[] = [];
        for (const l of links) {
          resources.push(await buildUserResource(organizationId, l));
        }
        const pred = compileScimFilter(query?.filter, 'user');
        const filtered = resources.filter((r) => pred(r as unknown as Record<string, unknown>));
        return paginateList(filtered, query);
      },

      async getUser(organizationId: string, userId: string): Promise<ScimUserResource> {
        const link = await store.findUserLink(organizationId, userId);
        if (!link) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }
        return buildUserResource(organizationId, link);
      },

      async createUser(organizationId: string, payload: Record<string, unknown>): Promise<ScimUserResource> {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const org = await rbac.getOrganization(organizationId);
        if (!org) {
          throw new ScimProtocolError(404, `Organization "${organizationId}" not found.`);
        }

        const parsed = extractEmailAndNameFromScimUser(payload);
        const existingInTenant = await store.findUserLinkByUserName(organizationId, parsed.userName);
        if (existingInTenant) {
          throw new ScimProtocolError(409, `SCIM User "${parsed.userName}" already exists in this organization.`, 'uniqueness');
        }

        let userRecord = await db.users.findByEmail(parsed.email);
        if (!userRecord) {
          userRecord = await db.users.create({
            id: generateId('usr'),
            email: parsed.email,
            emailVerified: true,
            name: normalizeName(parsed.displayName ?? null),
            passwordHash: null,
            passwordUpdatedAt: null,
            metadata: {
              scimProvisioned: true,
              organizationId,
            },
          });
        }

        const now = new Date();
        const link: ScimUserLinkRecord = {
          id: generateId('scimu'),
          organizationId,
          userId: userRecord.id,
          ...(parsed.externalId !== undefined ? { externalId: parsed.externalId } : {}),
          userName: parsed.userName,
          active: parsed.active,
          ...(parsed.displayName !== undefined ? { displayName: parsed.displayName } : {}),
          ...(parsed.givenName !== undefined ? { givenName: parsed.givenName } : {}),
          ...(parsed.familyName !== undefined ? { familyName: parsed.familyName } : {}),
          createdAt: now,
          updatedAt: now,
        };
        await store.saveUserLink(link);

        if (parsed.active) {
          await rbac.addMember({
            organizationId,
            userId: userRecord.id,
            roles: defaultRoles,
          });
        }

        await currentCtx.events.emit('scim:user_provisioned', {
          organizationId,
          userId: userRecord.id,
          userName: parsed.userName,
          timestamp: Date.now(),
        });

        return buildUserResource(organizationId, link);
      },

      async replaceUser(
        organizationId: string,
        userId: string,
        payload: Record<string, unknown>
      ): Promise<ScimUserResource> {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }

        const parsed = extractEmailAndNameFromScimUser(payload);
        await db.users.update(userId, {
          email: parsed.email,
          name: normalizeName(parsed.displayName ?? null),
        });

        const updatedLink: ScimUserLinkRecord = {
          ...existingLink,
          ...(parsed.externalId !== undefined ? { externalId: parsed.externalId } : {}),
          userName: parsed.userName,
          active: parsed.active,
          ...(parsed.displayName !== undefined ? { displayName: parsed.displayName } : {}),
          ...(parsed.givenName !== undefined ? { givenName: parsed.givenName } : {}),
          ...(parsed.familyName !== undefined ? { familyName: parsed.familyName } : {}),
          updatedAt: new Date(),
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

        await currentCtx.events.emit('scim:user_updated', {
          organizationId,
          userId,
          active: parsed.active,
          timestamp: Date.now(),
        });

        return buildUserResource(organizationId, updatedLink);
      },

      async patchUser(
        organizationId: string,
        userId: string,
        patch: ScimPatchRequest
      ): Promise<ScimUserResource> {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }

        if (!Array.isArray(patch.Operations)) {
          throw new ScimProtocolError(400, 'SCIM PatchOp requires Operations array.', 'invalidSyntax');
        }

        let nextActive = existingLink.active;
        let nextDisplayName = existingLink.displayName;
        let nextGivenName = existingLink.givenName;
        let nextFamilyName = existingLink.familyName;
        let nextExternalId = existingLink.externalId;
        let nextUserName = existingLink.userName;

        for (const op of patch.Operations) {
          const pathLower = (op.path ?? '').toLowerCase();
          if (op.op === 'replace' || op.op === 'add') {
            if (!op.path && op.value && typeof op.value === 'object') {
              const obj = op.value as Record<string, unknown>;
              if (typeof obj['active'] === 'boolean') nextActive = obj['active'];
              if (typeof obj['displayName'] === 'string') nextDisplayName = obj['displayName'];
              if (typeof obj['externalId'] === 'string') nextExternalId = obj['externalId'];
              if (typeof obj['userName'] === 'string') nextUserName = obj['userName'];
            } else if (pathLower === 'active' && typeof op.value === 'boolean') {
              nextActive = op.value;
            } else if (pathLower === 'displayname' && typeof op.value === 'string') {
              nextDisplayName = op.value;
            } else if (pathLower === 'name.givenname' && typeof op.value === 'string') {
              nextGivenName = op.value;
            } else if (pathLower === 'name.familyname' && typeof op.value === 'string') {
              nextFamilyName = op.value;
            } else if (pathLower === 'externalid' && typeof op.value === 'string') {
              nextExternalId = op.value;
            } else if (pathLower === 'username' && typeof op.value === 'string') {
              nextUserName = op.value;
            }
          } else if (op.op === 'remove') {
            if (pathLower === 'displayname') nextDisplayName = undefined;
            if (pathLower === 'externalid') nextExternalId = undefined;
          }
        }

        const updatedLink: ScimUserLinkRecord = {
          id: existingLink.id,
          organizationId,
          userId,
          userName: nextUserName,
          active: nextActive,
          createdAt: existingLink.createdAt,
          updatedAt: new Date(),
          ...(nextExternalId !== undefined ? { externalId: nextExternalId } : {}),
          ...(nextDisplayName !== undefined ? { displayName: nextDisplayName } : {}),
          ...(nextGivenName !== undefined ? { givenName: nextGivenName } : {}),
          ...(nextFamilyName !== undefined ? { familyName: nextFamilyName } : {}),
        };
        await store.saveUserLink(updatedLink);

        await db.users.update(userId, {
          name: normalizeName(nextDisplayName ?? null),
        });

        let revokedSessions = 0;
        if (!nextActive && existingLink.active) {
          await rbac.removeMember({ organizationId, userId });
          if (autoRevoke) {
            revokedSessions = await db.sessions.deleteByUserId(userId);
          }
          await currentCtx.events.emit('scim:user_deprovisioned', {
            organizationId,
            userId,
            revokedSessions,
            timestamp: Date.now(),
          });
        } else {
          if (nextActive && !existingLink.active) {
            await rbac.addMember({ organizationId, userId, roles: defaultRoles });
          }
          await currentCtx.events.emit('scim:user_updated', {
            organizationId,
            userId,
            active: nextActive,
            timestamp: Date.now(),
          });
        }

        return buildUserResource(organizationId, updatedLink);
      },

      async deleteUser(organizationId: string, userId: string): Promise<void> {
        const { ctx: currentCtx, db, rbac } = requireContext();
        const existingLink = await store.findUserLink(organizationId, userId);
        if (!existingLink) {
          throw new ScimProtocolError(404, `SCIM User "${userId}" not found in tenant.`);
        }

        // Remove user from all tenant teams + org membership
        const teams = await rbac.listTeams(organizationId);
        for (const t of teams) {
          await rbac.removeTeamMember(t.id, userId);
        }
        await rbac.removeMember({ organizationId, userId });
        await store.deleteUserLink(organizationId, userId);

        const revokedSessions = autoRevoke ? await db.sessions.deleteByUserId(userId) : 0;

        await currentCtx.events.emit('scim:user_deprovisioned', {
          organizationId,
          userId,
          revokedSessions,
          timestamp: Date.now(),
        });
      },

      async listGroups(organizationId: string, query?: ScimQueryParams) {
        const { rbac } = requireContext();
        const teams = await rbac.listTeams(organizationId);
        const resources: ScimGroupResource[] = [];
        for (const t of teams) {
          resources.push(await buildGroupResource(organizationId, t));
        }
        const pred = compileScimFilter(query?.filter, 'group');
        const filtered = resources.filter((r) => pred(r as unknown as Record<string, unknown>));
        return paginateList(filtered, query);
      },

      async getGroup(organizationId: string, groupId: string): Promise<ScimGroupResource> {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        return buildGroupResource(organizationId, team);
      },

      async createGroup(organizationId: string, payload: Record<string, unknown>): Promise<ScimGroupResource> {
        const { ctx: currentCtx, rbac } = requireContext();
        const displayName =
          typeof payload['displayName'] === 'string' ? payload['displayName'].trim() : '';
        if (!displayName) {
          throw new ScimProtocolError(400, 'SCIM Group requires displayName.', 'invalidValue');
        }

        const team = await rbac.createTeam({ organizationId, name: displayName });
        const externalId =
          typeof payload['externalId'] === 'string' ? payload['externalId'].trim() : undefined;
        await store.saveGroupLink({
          teamId: team.id,
          organizationId,
          ...(externalId !== undefined ? { externalId } : {}),
          updatedAt: new Date(),
        });

        const members = Array.isArray(payload['members']) ? payload['members'] : [];
        for (const m of members) {
          const memberId =
            m && typeof m === 'object' ? (m as Record<string, unknown>)['value'] : undefined;
          if (typeof memberId === 'string') {
            // Strict tenant check: only add users belonging to this organization
            const link = await store.findUserLink(organizationId, memberId);
            if (link) {
              await rbac.addTeamMember({
                organizationId,
                teamId: team.id,
                userId: memberId,
              });
            }
          }
        }

        await currentCtx.events.emit('scim:group_provisioned', {
          organizationId,
          groupId: team.id,
          displayName: team.name,
          timestamp: Date.now(),
        });

        return buildGroupResource(organizationId, team);
      },

      async replaceGroup(
        organizationId: string,
        groupId: string,
        payload: Record<string, unknown>
      ): Promise<ScimGroupResource> {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }

        const currentMembers = await rbac.listTeamMembers(team.id);
        for (const cm of currentMembers) {
          await rbac.removeTeamMember(team.id, cm.userId);
        }

        const nextMembers = Array.isArray(payload['members']) ? payload['members'] : [];
        for (const m of nextMembers) {
          const memberId =
            m && typeof m === 'object' ? (m as Record<string, unknown>)['value'] : undefined;
          if (typeof memberId === 'string') {
            const link = await store.findUserLink(organizationId, memberId);
            if (link) {
              await rbac.addTeamMember({ organizationId, teamId: team.id, userId: memberId });
            }
          }
        }

        return buildGroupResource(organizationId, team);
      },

      async patchGroup(
        organizationId: string,
        groupId: string,
        patch: ScimPatchRequest
      ): Promise<ScimGroupResource> {
        const { rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        if (!Array.isArray(patch.Operations)) {
          throw new ScimProtocolError(400, 'SCIM PatchOp requires Operations array.', 'invalidSyntax');
        }

        for (const op of patch.Operations) {
          const path = (op.path ?? '').trim();
          const pathLower = path.toLowerCase();

          if (op.op === 'add' && (pathLower === 'members' || !path)) {
            const arr = Array.isArray(op.value)
              ? op.value
              : op.value && typeof op.value === 'object' && Array.isArray((op.value as Record<string, unknown>)['members'])
                ? ((op.value as Record<string, unknown>)['members'] as unknown[])
                : [op.value];
            for (const entry of arr) {
              const uid =
                entry && typeof entry === 'object'
                  ? (entry as Record<string, unknown>)['value']
                  : undefined;
              if (typeof uid === 'string') {
                const tenantUser = await store.findUserLink(organizationId, uid);
                if (!tenantUser) {
                  throw new ScimProtocolError(404, `Target user "${uid}" does not belong to this tenant.`);
                }
                await rbac.addTeamMember({ organizationId, teamId: team.id, userId: uid });
              }
            }
          } else if (op.op === 'remove') {
            const matchById = /^members\[value eq ['"]([^'"]+)['"]\]$/i.exec(path);
            if (matchById?.[1]) {
              await rbac.removeTeamMember(team.id, matchById[1]);
            } else if (pathLower === 'members') {
              const values = Array.isArray(op.value) ? op.value : op.value ? [op.value] : [];
              if (values.length === 0) {
                const all = await rbac.listTeamMembers(team.id);
                for (const m of all) {
                  await rbac.removeTeamMember(team.id, m.userId);
                }
              } else {
                for (const entry of values) {
                  const uid =
                    entry && typeof entry === 'object'
                      ? (entry as Record<string, unknown>)['value']
                      : undefined;
                  if (typeof uid === 'string') {
                    await rbac.removeTeamMember(team.id, uid);
                  }
                }
              }
            }
          } else if (op.op === 'replace' && pathLower === 'members') {
            const existing = await rbac.listTeamMembers(team.id);
            for (const m of existing) {
              await rbac.removeTeamMember(team.id, m.userId);
            }
            const values = Array.isArray(op.value) ? op.value : [];
            for (const entry of values) {
              const uid =
                entry && typeof entry === 'object'
                  ? (entry as Record<string, unknown>)['value']
                  : undefined;
              if (typeof uid === 'string') {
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

      async deleteGroup(organizationId: string, groupId: string): Promise<void> {
        const { ctx: currentCtx, rbac } = requireContext();
        const team = await rbac.getTeam(groupId);
        if (!team || team.organizationId !== organizationId) {
          throw new ScimProtocolError(404, `SCIM Group "${groupId}" not found in tenant.`);
        }
        await rbac.deleteTeam(organizationId, groupId);
        await store.deleteGroupLink(organizationId, groupId);

        await currentCtx.events.emit('scim:group_deleted', {
          organizationId,
          groupId,
          timestamp: Date.now(),
        });
      },
    };

    extensionRef = ext;
    return ext;
  }

  async function authenticateScimHeader(headers: Headers): Promise<string> {
    const authz = readHeader(headers, 'authorization');
    if (!authz || !authz.toLowerCase().startsWith('bearer ')) {
      throw new ScimProtocolError(401, 'Missing SCIM Bearer authentication token.');
    }
    const { organizationId } = await extensionRef!.authenticateBearerToken(authz.slice(7).trim());
    return organizationId;
  }

  function parseQuery(url: URL): ScimQueryParams {
    const filter = url.searchParams.get('filter') ?? undefined;
    const startRaw = url.searchParams.get('startIndex');
    const countRaw = url.searchParams.get('count');
    return {
      ...(filter !== undefined ? { filter } : {}),
      ...(startRaw ? { startIndex: Number(startRaw) } : {}),
      ...(countRaw ? { count: Number(countRaw) } : {}),
    };
  }

  async function parseJsonPayload(request: Request): Promise<Record<string, unknown>> {
    const raw = await request.text();
    if (!raw.trim()) return {};
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Must be object');
      }
      return parsed as Record<string, unknown>;
    } catch {
      throw new ScimProtocolError(400, 'Malformed SCIM JSON body.', 'invalidSyntax');
    }
  }

  const routes: PluginRouteDefinition[] = enableRoutes
    ? [
        {
          method: 'GET',
          path: '/scim/v2/ServiceProviderConfig',
          description: 'SCIM 2.0 ServiceProviderConfig discovery metadata',
          handler: async () => scimResponse(extensionRef!.getServiceProviderConfig(), 200),
        },
        {
          method: 'GET',
          path: '/scim/v2/Schemas',
          description: 'SCIM 2.0 Schemas discovery endpoint',
          handler: async () => scimResponse(extensionRef!.getSchemas(), 200),
        },
        {
          method: 'GET',
          path: '/scim/v2/ResourceTypes',
          description: 'SCIM 2.0 ResourceTypes discovery endpoint',
          handler: async () => scimResponse(extensionRef!.getResourceTypes(), 200),
        },
        {
          method: 'GET',
          path: '/scim/v2/Users',
          description: 'List or filter SCIM 2.0 Users scoped strictly to authenticated tenant',
          handler: async (reqCtx) => {
            try {
              const orgId = await authenticateScimHeader(reqCtx.headers);
              const list = await extensionRef!.listUsers(orgId, parseQuery(reqCtx.url));
              return scimResponse(list, 200);
            } catch (err) {
              return scimErrorResponse(err);
            }
          },
        },
        {
          method: 'POST',
          path: '/scim/v2/Users',
          description: 'Provision a SCIM 2.0 User into the authenticated tenant organization',
          handler: async (reqCtx) => {
            try {
              const orgId = await authenticateScimHeader(reqCtx.headers);
              const payload = await parseJsonPayload(reqCtx.request);
              const created = await extensionRef!.createUser(orgId, payload);
              return scimResponse(created, 201);
            } catch (err) {
              return scimErrorResponse(err);
            }
          },
        },
        {
          method: 'GET',
          path: '/scim/v2/Groups',
          description: 'List or filter SCIM 2.0 Groups (RBAC Teams) scoped to authenticated tenant',
          handler: async (reqCtx) => {
            try {
              const orgId = await authenticateScimHeader(reqCtx.headers);
              const list = await extensionRef!.listGroups(orgId, parseQuery(reqCtx.url));
              return scimResponse(list, 200);
            } catch (err) {
              return scimErrorResponse(err);
            }
          },
        },
        {
          method: 'POST',
          path: '/scim/v2/Groups',
          description: 'Create a SCIM 2.0 Group mapped to a tenant RBAC Team',
          handler: async (reqCtx) => {
            try {
              const orgId = await authenticateScimHeader(reqCtx.headers);
              const payload = await parseJsonPayload(reqCtx.request);
              const created = await extensionRef!.createGroup(orgId, payload);
              return scimResponse(created, 201);
            } catch (err) {
              return scimErrorResponse(err);
            }
          },
        },
      ]
    : [];

  return definePlugin({
    id: 'scim',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    routes,
    extend: createExtension,
    ...(enableRoutes
      ? {
          hooks: {
            async onRequest(reqCtx, pluginCtx) {
              const base = pluginCtx.config.basePath === '/' ? '' : pluginCtx.config.basePath;
              const rel = reqCtx.url.pathname.slice(base.length);
              const userItem = /^\/scim\/v2\/Users\/([^/]+)\/?$/.exec(rel);
              const groupItem = /^\/scim\/v2\/Groups\/([^/]+)\/?$/.exec(rel);

              if (!userItem && !groupItem) {
                return undefined;
              }

              try {
                const orgId = await authenticateScimHeader(reqCtx.headers);
                if (userItem?.[1]) {
                  const targetId = decodeURIComponent(userItem[1]);
                  if (reqCtx.method === 'GET') {
                    return scimResponse(await extensionRef!.getUser(orgId, targetId), 200);
                  }
                  if (reqCtx.method === 'PUT') {
                    const body = await parseJsonPayload(reqCtx.request);
                    return scimResponse(await extensionRef!.replaceUser(orgId, targetId, body), 200);
                  }
                  if (reqCtx.method === 'PATCH') {
                    const body = await parseJsonPayload(reqCtx.request);
                    return scimResponse(
                      await extensionRef!.patchUser(orgId, targetId, body as unknown as ScimPatchRequest),
                      200
                    );
                  }
                  if (reqCtx.method === 'DELETE') {
                    await extensionRef!.deleteUser(orgId, targetId);
                    return scimResponse(null, 204);
                  }
                }

                if (groupItem?.[1]) {
                  const groupId = decodeURIComponent(groupItem[1]);
                  if (reqCtx.method === 'GET') {
                    return scimResponse(await extensionRef!.getGroup(orgId, groupId), 200);
                  }
                  if (reqCtx.method === 'PUT') {
                    const body = await parseJsonPayload(reqCtx.request);
                    return scimResponse(await extensionRef!.replaceGroup(orgId, groupId, body), 200);
                  }
                  if (reqCtx.method === 'PATCH') {
                    const body = await parseJsonPayload(reqCtx.request);
                    return scimResponse(
                      await extensionRef!.patchGroup(orgId, groupId, body as unknown as ScimPatchRequest),
                      200
                    );
                  }
                  if (reqCtx.method === 'DELETE') {
                    await extensionRef!.deleteGroup(orgId, groupId);
                    return scimResponse(null, 204);
                  }
                }

                throw new ScimProtocolError(405, 'Unsupported SCIM HTTP method.');
              } catch (err) {
                if (err instanceof SeaAuthAuthorizationError) {
                  return scimErrorResponse(new ScimProtocolError(403, err.message));
                }
                return scimErrorResponse(err);
              }
            },
          },
        }
      : {}),
  });
}

import type { CoreDatabaseAdapter, PluginContext, SeaAuthPlugin } from 'sea-auth';
import { createRbac, RbacEngine, type CreateRbacOptions } from './engine';
import { RbacError } from './errors';
import { sha256HexAsync } from './store';
import type { ResourceContext } from './types';

export interface RbacPluginOptions<TPermission extends string = string>
  extends CreateRbacOptions<TPermission> {
  /** Optional pre-configured standalone `RbacEngine` instance to bridge into Sea Auth. */
  readonly rbac?: RbacEngine<TPermission>;
  /** Whether to mount authenticated RBAC HTTP routes under `basePath`. Default: `true`. */
  readonly enableRoutes?: boolean;
}

export type RbacExtension<TPermission extends string = string> = {
  readonly engine: RbacEngine<TPermission>;
  readonly can: RbacEngine<TPermission>['can'];
  readonly canAll: RbacEngine<TPermission>['canAll'];
  readonly canAny: RbacEngine<TPermission>['canAny'];
  readonly assertCan: RbacEngine<TPermission>['assertCan'];
  readonly evaluate: RbacEngine<TPermission>['evaluate'];
  readonly createOrganization: RbacEngine<TPermission>['createOrganization'];
  readonly getOrganization: RbacEngine<TPermission>['getOrganization'];
  readonly listUserOrganizations: RbacEngine<TPermission>['listUserOrganizations'];
  readonly addMember: RbacEngine<TPermission>['addMember'];
  readonly updateMemberRoles: RbacEngine<TPermission>['updateMemberRoles'];
  readonly removeMember: RbacEngine<TPermission>['removeMember'];
  readonly createTeam: RbacEngine<TPermission>['createTeam'];
  readonly addTeamMember: RbacEngine<TPermission>['addTeamMember'];
  readonly createInvitation: RbacEngine<TPermission>['createInvitation'];
  readonly acceptInvitation: RbacEngine<TPermission>['acceptInvitation'];
  readonly toSeakitChecker: RbacEngine<TPermission>['toSeakitChecker'];
};

function parseCookieHeader(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}

function extractRawSessionToken(headers: Headers, ctx: PluginContext): string | null {
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookieHeader(headers.get('cookie'));
  const hostPrefixed = cookies.get(`__Host-${cookieName}`);
  if (hostPrefixed) return hostPrefixed;
  const plain = cookies.get(cookieName);
  if (plain) return plain;

  if (ctx.config.session.allowBearerToken) {
    const authz = headers.get('authorization');
    if (authz && authz.toLowerCase().startsWith('bearer ')) {
      const token = authz.slice(7).trim();
      if (token.length > 0) return token;
    }
  }
  return null;
}

function isCoreAdapterLike(db: unknown): db is CoreDatabaseAdapter {
  if (!db || typeof db !== 'object') return false;
  const rec = db as Record<string, unknown>;
  return (
    typeof rec['users'] === 'object' &&
    rec['users'] !== null &&
    typeof rec['sessions'] === 'object' &&
    rec['sessions'] !== null
  );
}

async function resolveAuthenticatedUser(
  headers: Headers,
  ctx: PluginContext
): Promise<{ readonly id: string; readonly email: string } | null> {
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

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function rbacErrorResponse(err: unknown): Response {
  if (err instanceof RbacError) {
    return jsonResponse(err.toPublicJSON(), err.status);
  }
  return jsonResponse(
    { error: { code: 'AUTHZ_FORBIDDEN', message: 'Authorization check failed.' } },
    403
  );
}

/**
 * Optional Sea Auth plugin bridge for `@sea-auth/rbac`.
 * Zero runtime dependency on `sea-auth` so `@sea-auth/rbac` remains 100% standalone when needed.
 */
export function rbacPlugin<TPermission extends string = string>(
  options: RbacPluginOptions<TPermission> = {}
): SeaAuthPlugin<'rbac', RbacPluginOptions<TPermission>, RbacExtension<TPermission>> {
  const engine = options.rbac ?? createRbac<TPermission>(options);
  const enableRoutes = options.enableRoutes !== false;

  const routes = enableRoutes
    ? [
        {
          method: 'GET' as const,
          path: '/rbac/organizations',
          requireAuth: true,
          description: 'List organizations and memberships for the authenticated user',
          handler: async (reqCtx: { readonly headers: Headers }, pluginCtx: PluginContext) => {
            const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
            if (!user) {
              return jsonResponse(
                { error: { code: 'AUTH_SESSION_NOT_FOUND', message: 'Authentication is required.' } },
                401
              );
            }
            const organizations = await engine.listUserOrganizations(user.id);
            return jsonResponse({ organizations }, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/rbac/organizations',
          requireAuth: true,
          description: 'Create an organization with the authenticated user as owner',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
            if (!user) {
              return jsonResponse(
                { error: { code: 'AUTH_SESSION_NOT_FOUND', message: 'Authentication is required.' } },
                401
              );
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (typeof body['name'] !== 'string' || body['name'].trim().length < 2) {
              return jsonResponse(
                { error: { code: 'VALIDATION_FAILED', message: 'Field "name" is required.' } },
                400
              );
            }
            try {
              const created = await engine.createOrganization({
                name: body['name'],
                ...(typeof body['slug'] === 'string' ? { slug: body['slug'] } : {}),
                // Always derive ownerUserId from verified server session, never from client body
                ownerUserId: user.id,
              });
              return jsonResponse(created, 201);
            } catch (err) {
              return rbacErrorResponse(err);
            }
          },
        },
        {
          method: 'POST' as const,
          path: '/rbac/check',
          requireAuth: true,
          description: 'Evaluate a permission check for the authenticated user inside a tenant context',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
            if (!user) {
              return jsonResponse(
                { error: { code: 'AUTH_SESSION_NOT_FOUND', message: 'Authentication is required.' } },
                401
              );
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (typeof body['permission'] !== 'string' || body['permission'].trim().length === 0) {
              return jsonResponse(
                { error: { code: 'VALIDATION_FAILED', message: 'Field "permission" is required.' } },
                400
              );
            }
            try {
              const resource =
                body['resource'] && typeof body['resource'] === 'object'
                  ? (body['resource'] as ResourceContext)
                  : undefined;
              const decision = await engine.evaluate({
                // Always evaluate against the verified session user
                userId: user.id,
                permission: body['permission'] as TPermission,
                ...(typeof body['organizationId'] === 'string'
                  ? { organizationId: body['organizationId'] }
                  : {}),
                ...(typeof body['teamId'] === 'string' ? { teamId: body['teamId'] } : {}),
                ...(resource !== undefined ? { resource } : {}),
              });
              return jsonResponse({ decision }, 200);
            } catch (err) {
              return rbacErrorResponse(err);
            }
          },
        },
        {
          method: 'POST' as const,
          path: '/rbac/organizations/members',
          requireAuth: true,
          description: 'Add a member to an organization with actor permission & rank escalation checks',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
            if (!user) {
              return jsonResponse(
                { error: { code: 'AUTH_SESSION_NOT_FOUND', message: 'Authentication is required.' } },
                401
              );
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (
              typeof body['organizationId'] !== 'string' ||
              typeof body['userId'] !== 'string' ||
              !Array.isArray(body['roles'])
            ) {
              return jsonResponse(
                {
                  error: {
                    code: 'VALIDATION_FAILED',
                    message: 'Fields "organizationId", "userId", and "roles" are required.',
                  },
                },
                400
              );
            }
            const roles = body['roles'].filter((r): r is string => typeof r === 'string');
            try {
              const membership = await engine.addMember({
                organizationId: body['organizationId'],
                userId: body['userId'],
                roles,
                // Actor is always the authenticated session user
                actorId: user.id,
              });
              return jsonResponse({ membership }, 201);
            } catch (err) {
              return rbacErrorResponse(err);
            }
          },
        },
        {
          method: 'POST' as const,
          path: '/rbac/invitations/accept',
          requireAuth: true,
          description: 'Accept a single-use hashed organization invitation for the authenticated user',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const user = await resolveAuthenticatedUser(reqCtx.headers, pluginCtx);
            if (!user) {
              return jsonResponse(
                { error: { code: 'AUTH_SESSION_NOT_FOUND', message: 'Authentication is required.' } },
                401
              );
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (typeof body['token'] !== 'string' || body['token'].trim().length < 16) {
              return jsonResponse(
                { error: { code: 'VALIDATION_FAILED', message: 'Field "token" is required.' } },
                400
              );
            }
            try {
              const membership = await engine.acceptInvitation({
                token: body['token'],
                userId: user.id,
                userEmail: user.email,
              });
              return jsonResponse({ membership }, 200);
            } catch (err) {
              return rbacErrorResponse(err);
            }
          },
        },
      ]
    : [];

  return {
    id: 'rbac',
    version: '0.1.0',
    coreVersion: '^0.1.0',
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
      toSeakitChecker: engine.toSeakitChecker.bind(engine),
    }),
  };
}

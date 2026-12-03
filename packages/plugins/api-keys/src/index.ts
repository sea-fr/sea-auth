import {
  MemoryRateLimitStore,
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthValidationError,
  constantTimeEqual,
  definePlugin,
  generateId,
  generateSecureToken,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  readHeader,
  type CoreDatabaseAdapter,
  type PluginContext,
  type RateLimitStore,
  type SeaAuthPlugin,
} from 'sea-auth';
import {
  assertValidPrefix,
  extractApiKeyFromHeaders,
  hasAllApiKeyScopes,
  normalizeScopes,
} from './scopes';
import { createMemoryApiKeyStore, toPublicApiKey } from './store';
import type {
  ApiKeyOwnerType,
  ApiKeyRecord,
  ApiKeyRejectionReason,
  ApiKeysExtension,
  ApiKeysPluginOptions,
  CreateApiKeyInput,
  CreateApiKeyResult,
  ListApiKeysInput,
  PublicApiKeyRecord,
  RbacEvaluatorLike,
  RevokeApiKeyInput,
  RotateApiKeyInput,
  VerifyApiKeyInput,
  VerifyApiKeyResult,
} from './types';

declare module 'sea-auth' {
  interface SeaAuthCustomEvents {
    'api_key:created': {
      readonly keyId: string;
      readonly ownerType: ApiKeyOwnerType;
      readonly ownerId: string;
      readonly organizationId?: string;
      readonly keyPrefix: string;
      readonly scopes: readonly string[];
      readonly timestamp: number;
    };
    'api_key:verified': {
      readonly keyId: string;
      readonly ownerType: ApiKeyOwnerType;
      readonly ownerId: string;
      readonly organizationId?: string;
      readonly timestamp: number;
    };
    'api_key:rejected': {
      readonly keyId?: string;
      readonly reason: ApiKeyRejectionReason;
      readonly keyPrefix?: string;
      readonly timestamp: number;
    };
    'api_key:revoked': {
      readonly keyId: string;
      readonly ownerId: string;
      readonly timestamp: number;
    };
    'api_key:rotated': {
      readonly previousKeyId: string;
      readonly newKeyId: string;
      readonly ownerId: string;
      readonly timestamp: number;
    };
  }
}

export {
  assertValidPrefix,
  extractApiKeyFromHeaders,
  hasAllApiKeyScopes,
  matchesApiKeyScope,
  normalizeScopes,
} from './scopes';
export { createMemoryApiKeyStore, toPublicApiKey } from './store';
export type {
  ApiKeyOwnerType,
  ApiKeyRecord,
  ApiKeyRejectionReason,
  ApiKeysExtension,
  ApiKeysPluginOptions,
  ApiKeyStore,
  CreateApiKeyInput,
  CreateApiKeyResult,
  ListApiKeysInput,
  PublicApiKeyRecord,
  RbacDecisionLike,
  RbacEvaluatorLike,
  RevokeApiKeyInput,
  RotateApiKeyInput,
  VerifyApiKeyInput,
  VerifyApiKeyResult,
} from './types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function parseCookies(cookieHeader: string | null): Map<string, string> {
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

async function resolveSessionUserId(
  headers: Headers,
  ctx: PluginContext
): Promise<string | null> {
  const db: CoreDatabaseAdapter | undefined = isCoreDatabaseAdapter(ctx.config.database)
    ? ctx.config.database
    : undefined;
  if (!db) return null;

  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies(readHeader(headers, 'cookie') ?? null);
  let rawToken = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;

  if (!rawToken && ctx.config.session.allowBearerToken) {
    const authz = readHeader(headers, 'authorization');
    if (authz && authz.toLowerCase().startsWith('bearer ')) {
      rawToken = authz.slice(7).trim();
    }
  }
  if (!rawToken) return null;

  const verifier = ctx.config.session.hashVerifier ? hashTokenVerifier(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now()) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  return user ? user.id : null;
}

/**
 * Official Personal Access Tokens & Service Account API Keys plugin for Sea Auth.
 */
export function apiKeysPlugin(
  options: ApiKeysPluginOptions = {}
): SeaAuthPlugin<'api-keys', ApiKeysPluginOptions, ApiKeysExtension> {
  const defaultPrefix = assertValidPrefix(options.prefix ?? 'sa_live_');
  const secretBytes = options.secretBytes ?? 32;
  const maxKeysPerOwner = options.maxKeysPerOwner ?? 50;
  const defaultRpm = options.defaultRateLimitPerMinute ?? 120;
  const store = options.store ?? createMemoryApiKeyStore();
  const rateLimitStore: RateLimitStore = options.rateLimitStore ?? new MemoryRateLimitStore();
  const enforceRbac = options.enforceRbac !== false;
  const verifyScopesOnCreate = options.verifyScopesOnCreate !== false;
  const enableRoutes = options.enableRoutes !== false;

  let runtimeCtx: PluginContext | undefined;
  let extensionRef: ApiKeysExtension | undefined;

  function requireContext(): PluginContext {
    if (!runtimeCtx) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'API Keys plugin is not initialized.');
    }
    return runtimeCtx;
  }

  function resolveRbacEvaluator(override?: RbacEvaluatorLike): RbacEvaluatorLike | undefined {
    if (override) return override;
    if (options.rbac) return options.rbac;
    const fromPlugin = runtimeCtx?.getExtension<RbacEvaluatorLike>('rbac');
    return fromPlugin;
  }

  function buildExtension(ctx: PluginContext): ApiKeysExtension {
    runtimeCtx = ctx;

    const ext: ApiKeysExtension = {
      async createKey(input: CreateApiKeyInput): Promise<CreateApiKeyResult> {
        const currentCtx = requireContext();
        const name = typeof input.name === 'string' ? input.name.trim() : '';
        if (name.length < 1 || name.length > 120) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            'API key "name" must be between 1 and 120 characters.'
          );
        }

        const ownerId = typeof input.ownerId === 'string' ? input.ownerId.trim() : '';
        if (!ownerId) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'API key "ownerId" is required.');
        }

        const ownerType: ApiKeyOwnerType = input.ownerType ?? 'user';
        let normalizedPrefix: string;
        try {
          normalizedPrefix = input.prefix !== undefined ? assertValidPrefix(input.prefix) : defaultPrefix;
        } catch (err) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            err instanceof Error ? err.message : 'Invalid API key prefix.'
          );
        }

        let scopes: readonly string[];
        try {
          scopes = normalizeScopes(input.scopes);
        } catch (err) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            err instanceof Error ? err.message : 'Invalid API key scopes.'
          );
        }

        const existingKeys = await store.listByOwner(ownerType, ownerId);
        const activeCount = existingKeys.filter((k) => k.revokedAt === null).length;
        if (activeCount >= maxKeysPerOwner) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            `Active API key limit reached (${maxKeysPerOwner}) for this owner.`
          );
        }

        if (
          verifyScopesOnCreate &&
          ownerType === 'user' &&
          scopes.length > 0 &&
          input.organizationId !== undefined
        ) {
          const rbac = resolveRbacEvaluator();
          if (rbac) {
            for (const scope of scopes) {
              const decision = await rbac.evaluate({
                userId: ownerId,
                organizationId: input.organizationId,
                permission: scope,
              });
              if (!decision.allowed) {
                throw new SeaAuthAuthorizationError(
                  'AUTHZ_FORBIDDEN',
                  `Owner lacks permission "${scope}" in organization "${input.organizationId}".`
                );
              }
            }
          }
        }

        if (
          input.expiresInSeconds !== undefined &&
          input.expiresInSeconds !== null &&
          (!Number.isFinite(input.expiresInSeconds) || input.expiresInSeconds < 60)
        ) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            'expiresInSeconds must be null or at least 60 seconds.'
          );
        }

        const rawSecret = generateSecureToken(secretBytes);
        const rawKey = `${normalizedPrefix}${rawSecret}`;
        const keyHash = hashTokenVerifier(rawKey);
        const keyPrefix = rawKey.slice(0, Math.min(rawKey.length, normalizedPrefix.length + 6));
        const lastFour = rawKey.slice(-4);
        const now = new Date();
        const expiresAt =
          input.expiresInSeconds !== undefined && input.expiresInSeconds !== null
            ? new Date(now.getTime() + input.expiresInSeconds * 1000)
            : null;

        const record: ApiKeyRecord = {
          id: generateId('key'),
          name,
          ownerType,
          ownerId,
          ...(input.organizationId !== undefined ? { organizationId: input.organizationId } : {}),
          keyPrefix,
          lastFour,
          keyHash,
          scopes,
          ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
          ...(input.rateLimitPerMinute !== undefined
            ? { rateLimitPerMinute: input.rateLimitPerMinute }
            : {}),
          expiresAt,
          revokedAt: null,
          lastUsedAt: null,
          createdAt: now,
        };

        await store.create(record);

        await currentCtx.events.emit('api_key:created', {
          keyId: record.id,
          ownerType: record.ownerType,
          ownerId: record.ownerId,
          ...(record.organizationId !== undefined ? { organizationId: record.organizationId } : {}),
          keyPrefix: record.keyPrefix,
          scopes: record.scopes,
          timestamp: now.getTime(),
        });

        return {
          apiKey: toPublicApiKey(record),
          key: rawKey,
        };
      },

      async verifyKey(input: VerifyApiKeyInput): Promise<VerifyApiKeyResult> {
        const currentCtx = requireContext();
        const rawKey = typeof input.key === 'string' ? input.key.trim() : '';

        if (rawKey.length < 24 || rawKey.length > 256 || /\s/.test(rawKey)) {
          await currentCtx.events.emit('api_key:rejected', {
            reason: 'invalid_format',
            timestamp: Date.now(),
          });
          return {
            valid: false,
            reason: 'invalid_format',
            message: 'Malformed API key format.',
          };
        }

        const candidateHash = hashTokenVerifier(rawKey);
        const record = await store.findByKeyHash(candidateHash);

        if (!record || !constantTimeEqual(record.keyHash, candidateHash)) {
          await currentCtx.events.emit('api_key:rejected', {
            reason: 'not_found',
            keyPrefix: rawKey.slice(0, Math.min(rawKey.length, 14)),
            timestamp: Date.now(),
          });
          return {
            valid: false,
            reason: 'not_found',
            message: 'API key is invalid.',
          };
        }

        const publicRecord = toPublicApiKey(record);

        if (record.revokedAt !== null) {
          await currentCtx.events.emit('api_key:rejected', {
            keyId: record.id,
            reason: 'revoked',
            keyPrefix: record.keyPrefix,
            timestamp: Date.now(),
          });
          return {
            valid: false,
            reason: 'revoked',
            message: 'API key has been revoked.',
            apiKey: publicRecord,
          };
        }

        const now = new Date();
        if (record.expiresAt !== null && record.expiresAt.getTime() <= now.getTime()) {
          await currentCtx.events.emit('api_key:rejected', {
            keyId: record.id,
            reason: 'expired',
            keyPrefix: record.keyPrefix,
            timestamp: now.getTime(),
          });
          return {
            valid: false,
            reason: 'expired',
            message: 'API key has expired.',
            apiKey: publicRecord,
          };
        }

        if (
          record.organizationId !== undefined &&
          input.organizationId !== undefined &&
          record.organizationId !== input.organizationId
        ) {
          await currentCtx.events.emit('api_key:rejected', {
            keyId: record.id,
            reason: 'organization_mismatch',
            keyPrefix: record.keyPrefix,
            timestamp: now.getTime(),
          });
          return {
            valid: false,
            reason: 'organization_mismatch',
            message: 'API key is not authorized for the target organization.',
            apiKey: publicRecord,
          };
        }

        let rateLimitRemaining: number | undefined;
        if (!input.skipRateLimit) {
          const rpm = record.rateLimitPerMinute ?? defaultRpm;
          const hit = await rateLimitStore.increment(`api-key:${record.id}`, 60, rpm);
          rateLimitRemaining = hit.remaining;
          if (!hit.allowed) {
            await currentCtx.events.emit('api_key:rejected', {
              keyId: record.id,
              reason: 'rate_limited',
              keyPrefix: record.keyPrefix,
              timestamp: now.getTime(),
            });
            return {
              valid: false,
              reason: 'rate_limited',
              message: 'API key rate limit exceeded.',
              apiKey: publicRecord,
              retryAfterSeconds: hit.retryAfterSeconds,
            };
          }
        }

        const requiredPermissions = input.requiredPermissions ?? [];
        if (requiredPermissions.length > 0) {
          if (!hasAllApiKeyScopes(record.scopes, requiredPermissions)) {
            await currentCtx.events.emit('api_key:rejected', {
              keyId: record.id,
              reason: 'insufficient_scope',
              keyPrefix: record.keyPrefix,
              timestamp: now.getTime(),
            });
            return {
              valid: false,
              reason: 'insufficient_scope',
              message: 'API key does not include the required permission scopes.',
              apiKey: publicRecord,
            };
          }

          if (enforceRbac && record.ownerType === 'user') {
            const rbac = resolveRbacEvaluator(input.rbac);
            if (rbac) {
              const orgContext = input.organizationId ?? record.organizationId;
              for (const permission of requiredPermissions) {
                const decision = await rbac.evaluate({
                  userId: record.ownerId,
                  permission,
                  ...(orgContext !== undefined ? { organizationId: orgContext } : {}),
                  ...(input.resource !== undefined ? { resource: input.resource } : {}),
                });
                if (!decision.allowed) {
                  await currentCtx.events.emit('api_key:rejected', {
                    keyId: record.id,
                    reason: 'rbac_denied',
                    keyPrefix: record.keyPrefix,
                    timestamp: now.getTime(),
                  });
                  return {
                    valid: false,
                    reason: 'rbac_denied',
                    message: decision.reason ?? 'RBAC denied the requested permission.',
                    apiKey: publicRecord,
                  };
                }
              }
            }
          }
        }

        await store.touchLastUsed(record.id, now);
        const refreshed = { ...publicRecord, lastUsedAt: now };

        await currentCtx.events.emit('api_key:verified', {
          keyId: record.id,
          ownerType: record.ownerType,
          ownerId: record.ownerId,
          ...(record.organizationId !== undefined ? { organizationId: record.organizationId } : {}),
          timestamp: now.getTime(),
        });

        return {
          valid: true,
          apiKey: refreshed,
          ...(rateLimitRemaining !== undefined ? { rateLimitRemaining } : {}),
        };
      },

      async authenticateRequest(
        request: Request | Headers,
        verifyOptions?: Omit<VerifyApiKeyInput, 'key'>
      ): Promise<VerifyApiKeyResult> {
        const extracted = extractApiKeyFromHeaders(request);
        if (!extracted) {
          return {
            valid: false,
            reason: 'invalid_format',
            message: 'Missing API key header (X-API-Key or Authorization Bearer).',
          };
        }
        return ext.verifyKey({
          key: extracted,
          ...(verifyOptions ?? {}),
        });
      },

      async listKeys(input: ListApiKeysInput): Promise<readonly PublicApiKeyRecord[]> {
        requireContext();
        const records = await store.listByOwner(input.ownerType ?? 'user', input.ownerId);
        return records.map(toPublicApiKey);
      },

      async revokeKey(input: RevokeApiKeyInput): Promise<boolean> {
        const currentCtx = requireContext();
        const existing = await store.findById(input.id);
        if (!existing) return false;

        if (input.ownerId !== undefined && existing.ownerId !== input.ownerId) {
          throw new SeaAuthAuthorizationError(
            'AUTHZ_FORBIDDEN',
            'You do not have permission to revoke this API key.'
          );
        }
        if (input.ownerType !== undefined && existing.ownerType !== input.ownerType) {
          throw new SeaAuthAuthorizationError(
            'AUTHZ_FORBIDDEN',
            'API key owner type mismatch.'
          );
        }

        const now = new Date();
        const revoked = await store.revoke(existing.id, now);
        if (revoked) {
          await currentCtx.events.emit('api_key:revoked', {
            keyId: existing.id,
            ownerId: existing.ownerId,
            timestamp: now.getTime(),
          });
        }
        return revoked;
      },

      async rotateKey(input: RotateApiKeyInput): Promise<CreateApiKeyResult> {
        const currentCtx = requireContext();
        const existing = await store.findById(input.id);
        if (!existing) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'API key not found.');
        }
        if (existing.ownerId !== input.ownerId) {
          throw new SeaAuthAuthorizationError(
            'AUTHZ_FORBIDDEN',
            'You do not have permission to rotate this API key.'
          );
        }
        if (input.ownerType !== undefined && existing.ownerType !== input.ownerType) {
          throw new SeaAuthAuthorizationError('AUTHZ_FORBIDDEN', 'API key owner type mismatch.');
        }
        if (existing.revokedAt !== null) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            'Cannot rotate an already revoked API key.'
          );
        }

        const inferredPrefix = existing.keyPrefix.replace(/[A-Za-z0-9_-]{1,6}$/, '');
        const safePrefix = /^[a-z0-9_]{2,24}$/.test(inferredPrefix) ? inferredPrefix : defaultPrefix;
        const remainingLifetime =
          input.expiresInSeconds !== undefined
            ? input.expiresInSeconds
            : existing.expiresAt !== null
              ? Math.max(60, Math.ceil((existing.expiresAt.getTime() - Date.now()) / 1000))
              : null;

        await store.revoke(existing.id, new Date());

        const created = await ext.createKey({
          name: existing.name,
          ownerType: existing.ownerType,
          ownerId: existing.ownerId,
          ...(existing.organizationId !== undefined ? { organizationId: existing.organizationId } : {}),
          prefix: safePrefix,
          scopes: existing.scopes,
          expiresInSeconds: remainingLifetime,
          ...(existing.rateLimitPerMinute !== undefined
            ? { rateLimitPerMinute: existing.rateLimitPerMinute }
            : {}),
          ...(existing.metadata !== undefined ? { metadata: existing.metadata } : {}),
        });

        await currentCtx.events.emit('api_key:rotated', {
          previousKeyId: existing.id,
          newKeyId: created.apiKey.id,
          ownerId: existing.ownerId,
          timestamp: Date.now(),
        });

        return created;
      },
    };

    extensionRef = ext;
    return ext;
  }

  const routes = enableRoutes
    ? [
        {
          method: 'GET' as const,
          path: '/api-keys',
          requireAuth: true,
          description: 'List active and revoked API keys owned by the authenticated user',
          handler: async (reqCtx: { readonly headers: Headers }, pluginCtx: PluginContext) => {
            const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
            if (!userId) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            const keys = await extensionRef!.listKeys({ ownerId: userId, ownerType: 'user' });
            return jsonResponse({ keys }, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/api-keys',
          requireAuth: true,
          description: 'Create a Personal Access Token for the authenticated user',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
            if (!userId) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            const name = typeof body['name'] === 'string' ? body['name'] : '';
            const scopes = Array.isArray(body['scopes'])
              ? body['scopes'].filter((s): s is string => typeof s === 'string')
              : undefined;
            const created = await extensionRef!.createKey({
              name,
              ownerType: 'user',
              ownerId: userId,
              ...(typeof body['organizationId'] === 'string'
                ? { organizationId: body['organizationId'] }
                : {}),
              ...(typeof body['prefix'] === 'string' ? { prefix: body['prefix'] } : {}),
              ...(scopes !== undefined ? { scopes } : {}),
              ...(typeof body['expiresInSeconds'] === 'number'
                ? { expiresInSeconds: body['expiresInSeconds'] }
                : {}),
            });
            return jsonResponse(created, 201);
          },
        },
        {
          method: 'POST' as const,
          path: '/api-keys/revoke',
          requireAuth: true,
          description: 'Revoke an API key owned by the authenticated user',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
            if (!userId) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (typeof body['id'] !== 'string' || !body['id'].trim()) {
              throw new SeaAuthValidationError('VALIDATION_FAILED', 'Field "id" is required.');
            }
            const revoked = await extensionRef!.revokeKey({
              id: body['id'].trim(),
              ownerId: userId,
              ownerType: 'user',
            });
            return jsonResponse({ revoked }, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/api-keys/rotate',
          requireAuth: true,
          description: 'Atomically revoke an existing API key and issue a replacement key',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
            if (!userId) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            if (typeof body['id'] !== 'string' || !body['id'].trim()) {
              throw new SeaAuthValidationError('VALIDATION_FAILED', 'Field "id" is required.');
            }
            const rotated = await extensionRef!.rotateKey({
              id: body['id'].trim(),
              ownerId: userId,
              ownerType: 'user',
            });
            return jsonResponse(rotated, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/api-keys/verify',
          description: 'Verify an API key and optional required permission scopes',
          handler: async (reqCtx: { readonly headers: Headers; readonly request: Request }) => {
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            const fromHeader = extractApiKeyFromHeaders(reqCtx.headers);
            const rawKey = typeof body['key'] === 'string' ? body['key'] : fromHeader ?? '';
            const requiredPermissions = Array.isArray(body['requiredPermissions'])
              ? body['requiredPermissions'].filter((p): p is string => typeof p === 'string')
              : undefined;
            const verification = await extensionRef!.verifyKey({
              key: rawKey,
              ...(requiredPermissions !== undefined ? { requiredPermissions } : {}),
              ...(typeof body['organizationId'] === 'string'
                ? { organizationId: body['organizationId'] }
                : {}),
            });
            const status = verification.valid
              ? 200
              : verification.reason === 'rate_limited'
                ? 429
                : verification.reason === 'insufficient_scope' ||
                    verification.reason === 'rbac_denied' ||
                    verification.reason === 'organization_mismatch'
                  ? 403
                  : 401;
            return jsonResponse(verification, status);
          },
        },
      ]
    : [];

  return definePlugin({
    id: 'api-keys',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    validateConfig(opts) {
      if (opts.prefix !== undefined) {
        assertValidPrefix(opts.prefix);
      }
      if (opts.secretBytes !== undefined && (opts.secretBytes < 16 || opts.secretBytes > 128)) {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          'API key secretBytes must be between 16 and 128.'
        );
      }
    },
    extend: buildExtension,
    routes,
  });
}

import {
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthValidationError,
  definePlugin,
  generateId,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  readHeader,
  type CoreDatabaseAdapter,
  type PluginContext,
  type SeaAuthPlugin,
} from 'sea-auth';
import {
  generateManagedSigningKey,
  signJwtAccessToken,
  verifyJwtAccessToken,
} from './crypto-jwt';
import { createMemoryJwtKeyStore } from './store';
import type {
  IssueJwtInput,
  IssueJwtResult,
  JwksDocument,
  JwtAccessTokenClaims,
  JwtExtension,
  JwtPluginOptions,
  JwtSigningAlgorithm,
  ManagedSigningKey,
  PublicJsonWebKey,
  VerifyJwtOptions,
} from './types';

declare module 'sea-auth' {
  interface SeaAuthCustomEvents {
    'jwt:issued': {
      readonly jti: string;
      readonly subject: string;
      readonly kid: string;
      readonly alg: JwtSigningAlgorithm;
      readonly expiresAt: number;
      readonly timestamp: number;
    };
    'jwt:verified': {
      readonly jti: string;
      readonly subject: string;
      readonly timestamp: number;
    };
    'jwt:rejected': {
      readonly reason: string;
      readonly timestamp: number;
    };
    'jwt:key_rotated': {
      readonly newKid: string;
      readonly previousKid?: string;
      readonly alg: JwtSigningAlgorithm;
      readonly timestamp: number;
    };
  }
}

export {
  assertSafeJwksUrl,
  createRemoteJwksVerifier,
  generateManagedSigningKey,
  signJwtAccessToken,
  verifyJwtAccessToken,
} from './crypto-jwt';
export { createMemoryJwtKeyStore } from './store';
export type {
  IssueJwtInput,
  IssueJwtResult,
  JwksDocument,
  JwtAccessTokenClaims,
  JwtExtension,
  JwtKeyStore,
  JwtPluginOptions,
  JwtSigningAlgorithm,
  ManagedKeyStatus,
  ManagedSigningKey,
  PublicJsonWebKey,
  RemoteJwksVerifierOptions,
  VerifyJwtOptions,
} from './types';

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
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

async function resolveAuthenticatedSession(
  headers: Headers,
  ctx: PluginContext
): Promise<{ readonly userId: string; readonly email: string; readonly sessionId: string } | null> {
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
  if (!user) return null;

  return { userId: user.id, email: user.email, sessionId: session.id };
}

/**
 * Official stateless JWT access token & automatic JWKS rotation plugin for Sea Auth.
 */
export function jwtPlugin(
  options: JwtPluginOptions = {}
): SeaAuthPlugin<'jwt', JwtPluginOptions, JwtExtension> {
  const defaultAlg: JwtSigningAlgorithm = options.algorithm ?? 'EdDSA';
  const acceptedAlgs: readonly JwtSigningAlgorithm[] = options.acceptedAlgorithms ?? ['EdDSA', 'ES256'];
  const accessTokenTtlSeconds = options.accessTokenTtlSeconds ?? 900;
  const rotationIntervalSeconds = options.rotationIntervalSeconds ?? 7 * 86_400;
  const gracePeriodSeconds = Math.max(options.gracePeriodSeconds ?? 3600, accessTokenTtlSeconds * 2);
  const clockSkewSeconds = options.clockSkewSeconds ?? 15;
  const keyStore = options.keyStore ?? createMemoryJwtKeyStore();
  const enableRoutes = options.enableRoutes !== false;

  let runtimeCtx: PluginContext | undefined;
  let extensionRef: JwtExtension | undefined;
  let rotationPromise: Promise<ManagedSigningKey> | undefined;

  function requireContext(): PluginContext {
    if (!runtimeCtx) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'JWT plugin is not initialized.');
    }
    return runtimeCtx;
  }

  function resolveIssuer(ctx: PluginContext): string {
    return options.issuer ?? ctx.config.trustedOrigins[0] ?? 'https://sea-auth.local';
  }

  function resolveDefaultAudience(): string | readonly string[] {
    return options.audience ?? 'sea-auth-api';
  }

  async function pruneExpiredKeys(now: Date): Promise<readonly ManagedSigningKey[]> {
    const all = await keyStore.listKeys();
    const activeOrGrace: ManagedSigningKey[] = [];
    for (const key of all) {
      if (key.status !== 'active' && key.expiresAt.getTime() <= now.getTime()) {
        await keyStore.deleteKey(key.kid);
      } else {
        activeOrGrace.push(key);
      }
    }
    return activeOrGrace;
  }

  async function performRotateKeys(ctx: PluginContext): Promise<{
    readonly activeKey: ManagedSigningKey;
    readonly totalKeys: number;
  }> {
    const now = new Date();
    const existing = await pruneExpiredKeys(now);
    const previousActive = existing.find((k) => k.status === 'active');

    if (previousActive) {
      await keyStore.saveKey({
        ...previousActive,
        status: 'verify_only',
        expiresAt: new Date(now.getTime() + gracePeriodSeconds * 1000),
      });
    }

    const freshKey = await generateManagedSigningKey({
      alg: defaultAlg,
      rotationIntervalSeconds,
      gracePeriodSeconds,
      now,
    });
    await keyStore.saveKey(freshKey);

    const remaining = await pruneExpiredKeys(now);

    await ctx.events.emit('jwt:key_rotated', {
      newKid: freshKey.kid,
      ...(previousActive !== undefined ? { previousKid: previousActive.kid } : {}),
      alg: freshKey.alg,
      timestamp: now.getTime(),
    });

    return {
      activeKey: freshKey,
      totalKeys: remaining.length,
    };
  }

  async function ensureActiveSigningKey(ctx: PluginContext): Promise<ManagedSigningKey> {
    const now = new Date();
    const keys = await pruneExpiredKeys(now);
    const active = keys.find((k) => k.status === 'active');

    if (active && active.rotateAfterAt.getTime() > now.getTime()) {
      return active;
    }

    if (!rotationPromise) {
      rotationPromise = performRotateKeys(ctx)
        .then((res) => res.activeKey)
        .finally(() => {
          rotationPromise = undefined;
        });
    }
    return rotationPromise;
  }

  function buildExtension(ctx: PluginContext): JwtExtension {
    runtimeCtx = ctx;

    const ext: JwtExtension = {
      async issueToken(input: IssueJwtInput): Promise<IssueJwtResult> {
        const currentCtx = requireContext();
        const subject = typeof input.subject === 'string' ? input.subject.trim() : '';
        if (!subject) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'JWT "subject" is required.');
        }

        const ttlSeconds = input.expiresInSeconds ?? accessTokenTtlSeconds;
        if (!Number.isFinite(ttlSeconds) || ttlSeconds < 30 || ttlSeconds > 86_400) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            'JWT expiresInSeconds must be between 30 and 86400 seconds.'
          );
        }

        const activeKey = await ensureActiveSigningKey(currentCtx);
        const nowSec = Math.floor(Date.now() / 1000);
        const expSec = nowSec + Math.floor(ttlSeconds);
        const jti = generateId('jti');

        const customClaims = { ...(input.claims ?? {}) };
        // Protect reserved claims from accidental override via customClaims
        delete customClaims['sub'];
        delete customClaims['iss'];
        delete customClaims['aud'];
        delete customClaims['exp'];
        delete customClaims['iat'];
        delete customClaims['nbf'];
        delete customClaims['jti'];

        const claims: JwtAccessTokenClaims = {
          ...customClaims,
          sub: subject,
          iss: resolveIssuer(currentCtx),
          aud: input.audience ?? resolveDefaultAudience(),
          iat: nowSec,
          nbf: nowSec,
          exp: expSec,
          jti,
          ...(input.sessionId !== undefined ? { sid: input.sessionId } : {}),
          ...(input.email !== undefined ? { email: input.email } : {}),
          ...(input.organizationId !== undefined ? { org_id: input.organizationId } : {}),
          ...(input.scope !== undefined ? { scope: input.scope } : {}),
        };

        const token = await signJwtAccessToken(activeKey, claims);

        await currentCtx.events.emit('jwt:issued', {
          jti,
          subject,
          kid: activeKey.kid,
          alg: activeKey.alg,
          expiresAt: expSec * 1000,
          timestamp: Date.now(),
        });

        return {
          token,
          tokenType: 'Bearer',
          expiresIn: Math.floor(ttlSeconds),
          expiresAt: new Date(expSec * 1000),
          kid: activeKey.kid,
          alg: activeKey.alg,
          jti,
        };
      },

      async verifyToken(input: VerifyJwtOptions | string): Promise<JwtAccessTokenClaims> {
        const currentCtx = requireContext();
        const opts: VerifyJwtOptions = typeof input === 'string' ? { token: input } : input;
        await ensureActiveSigningKey(currentCtx);

        const allKeys = await keyStore.listKeys();
        const publicKeys: PublicJsonWebKey[] = allKeys
          .filter((k) => k.status !== 'retired')
          .map((k) => k.publicJwk);

        const defaultAud = resolveDefaultAudience();
        const fallbackExpectedAudience = Array.isArray(defaultAud)
          ? defaultAud[0]
          : (defaultAud as string);

        try {
          const verified = await verifyJwtAccessToken({
            token: opts.token,
            keys: publicKeys,
            expectedIssuer: opts.expectedIssuer ?? resolveIssuer(currentCtx),
            expectedAudience: opts.expectedAudience ?? fallbackExpectedAudience,
            allowedAlgorithms: opts.allowedAlgorithms ?? acceptedAlgs,
            clockSkewSeconds: opts.clockSkewSeconds ?? clockSkewSeconds,
            ...(opts.nowSeconds !== undefined ? { nowSeconds: opts.nowSeconds } : {}),
          });

          await currentCtx.events.emit('jwt:verified', {
            jti: verified.jti,
            subject: verified.sub,
            timestamp: Date.now(),
          });

          return verified;
        } catch (err) {
          await currentCtx.events.emit('jwt:rejected', {
            reason: err instanceof Error ? err.message : 'JWT verification failed',
            timestamp: Date.now(),
          });
          throw err;
        }
      },

      async getJwks(forceRotateCheck = true): Promise<JwksDocument> {
        const currentCtx = requireContext();
        if (forceRotateCheck) {
          await ensureActiveSigningKey(currentCtx);
        }
        const keys = await pruneExpiredKeys(new Date());
        return {
          keys: keys.filter((k) => k.status !== 'retired').map((k) => k.publicJwk),
        };
      },

      async rotateKeys(): Promise<{ readonly activeKey: PublicJsonWebKey; readonly totalKeys: number }> {
        const currentCtx = requireContext();
        const res = await performRotateKeys(currentCtx);
        return {
          activeKey: res.activeKey.publicJwk,
          totalKeys: res.totalKeys,
        };
      },
    };

    extensionRef = ext;
    return ext;
  }

  const routes = enableRoutes
    ? [
        {
          method: 'GET' as const,
          path: '/.well-known/jwks.json',
          description: 'Public JSON Web Key Set (JWKS) for stateless microservice JWT verification',
          handler: async () => {
            const jwks = await extensionRef!.getJwks(true);
            return jsonResponse(jwks, 200, {
              'cache-control': 'public, max-age=300',
            });
          },
        },
        {
          method: 'POST' as const,
          path: '/jwt/token',
          requireAuth: true,
          description: 'Exchange an authenticated Sea Auth session for a short-lived signed JWT access token',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly request: Request },
            pluginCtx: PluginContext
          ) => {
            const authSession = await resolveAuthenticatedSession(reqCtx.headers, pluginCtx);
            if (!authSession) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            const customClaims = options.defineClaims
              ? await options.defineClaims(authSession)
              : undefined;

            const issued = await extensionRef!.issueToken({
              subject: authSession.userId,
              sessionId: authSession.sessionId,
              email: authSession.email,
              ...(typeof body['audience'] === 'string' ? { audience: body['audience'] } : {}),
              ...(typeof body['scope'] === 'string' ? { scope: body['scope'] } : {}),
              ...(typeof body['organizationId'] === 'string'
                ? { organizationId: body['organizationId'] }
                : {}),
              ...(customClaims !== undefined ? { claims: customClaims } : {}),
            });
            return jsonResponse(issued, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/jwt/verify',
          description: 'Verify a compact JWT access token against active and grace-period JWKS keys',
          handler: async (reqCtx: { readonly headers: Headers; readonly request: Request }) => {
            const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
            const authz = readHeader(reqCtx.headers, 'authorization');
            const bearer =
              authz && authz.toLowerCase().startsWith('bearer ') ? authz.slice(7).trim() : '';
            const token = typeof body['token'] === 'string' ? body['token'] : bearer;
            const claims = await extensionRef!.verifyToken({
              token,
              ...(typeof body['audience'] === 'string' ? { expectedAudience: body['audience'] } : {}),
            });
            return jsonResponse({ valid: true, claims }, 200);
          },
        },
        {
          method: 'POST' as const,
          path: '/jwt/rotate',
          requireAuth: true,
          description: 'Rotate the active JWT signing key while retaining previous public keys in JWKS grace window',
          handler: async (reqCtx: { readonly headers: Headers }, pluginCtx: PluginContext) => {
            const authSession = await resolveAuthenticatedSession(reqCtx.headers, pluginCtx);
            if (!authSession) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }
            if (options.canRotateKeys) {
              const allowed = await options.canRotateKeys(authSession.userId);
              if (!allowed) {
                throw new SeaAuthAuthorizationError(
                  'AUTHZ_FORBIDDEN',
                  'You are not authorized to rotate signing keys.'
                );
              }
            }
            const rotated = await extensionRef!.rotateKeys();
            return jsonResponse(rotated, 200);
          },
        },
      ]
    : [];

  return definePlugin({
    id: 'jwt',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    validateConfig(opts) {
      if (opts.algorithm !== undefined && opts.algorithm !== 'EdDSA' && opts.algorithm !== 'ES256') {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          'JWT algorithm must be "EdDSA" or "ES256".'
        );
      }
      if (
        opts.accessTokenTtlSeconds !== undefined &&
        (opts.accessTokenTtlSeconds < 30 || opts.accessTokenTtlSeconds > 86_400)
      ) {
        throw new SeaAuthConfigError(
          'CONFIG_DURATION_INVALID',
          'JWT accessTokenTtlSeconds must be between 30 and 86400 seconds.'
        );
      }
    },
    extend: buildExtension,
    hooks: {
      async onInit(ctx) {
        await ensureActiveSigningKey(ctx);
      },
    },
    routes,
  });
}

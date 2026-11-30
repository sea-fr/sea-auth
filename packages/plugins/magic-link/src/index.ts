import {
  MemoryRateLimitStore,
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  definePlugin,
  generateId,
  generateSecureToken,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  normalizeAndValidateEmail,
  normalizeName,
  toPublicUser,
  validateRedirectUrl,
  type CoreDatabaseAdapter,
  type MaybePromise,
  type PluginContext,
  type PublicSession,
  type PublicUser,
  type RateLimitStore,
  type SeaAuthPlugin,
} from 'sea-auth';

export interface MagicLinkTokenRecord {
  readonly id: string;
  readonly email: string;
  readonly name?: string | null;
  readonly tokenHash: string;
  readonly redirectTo?: string;
  readonly expiresAt: Date;
  readonly consumedAt: Date | null;
}

export interface MagicLinkStore {
  create(record: MagicLinkTokenRecord): MaybePromise<void>;
  /** Atomically marks a valid unconsumed token as consumed and returns it, or `null` if invalid/expired/replayed. */
  consumeByTokenHash(tokenHash: string, now: Date): MaybePromise<MagicLinkTokenRecord | null>;
  findByTokenHash(tokenHash: string): MaybePromise<MagicLinkTokenRecord | null>;
  deleteByEmail(email: string): MaybePromise<void>;
}

export interface MagicLinkDeliveryContext {
  readonly email: string;
  readonly token: string;
  readonly url: string;
  readonly expiresAt: Date;
  readonly redirectTo?: string;
}

export interface MagicLinkPluginOptions {
  /** Required callback responsible for delivering the magic link email to the user. */
  readonly sendMagicLink: (ctx: MagicLinkDeliveryContext) => MaybePromise<void>;
  /** Base verification URL used to build `ctx.url` (e.g. `https://app.example.com/api/auth/magic-link/verify`). */
  readonly verifyUrl?: string;
  /** Token lifetime in seconds. Default: `900` (15 minutes). */
  readonly expiresInSeconds?: number;
  /** Automatically create a new user account when email is not yet registered. Default: `true`. */
  readonly autoCreateUser?: boolean;
  readonly store?: MagicLinkStore;
  readonly rateLimitStore?: RateLimitStore;
  /** Max magic-link requests per email+IP window. Default: `5` per 15 minutes. */
  readonly maxRequestsPerWindow?: number;
  readonly rateLimitWindowSeconds?: number;
}

export interface RequestMagicLinkInput {
  readonly email: string;
  readonly name?: string | null;
  readonly redirectTo?: string;
  readonly ipAddress?: string;
}

export interface VerifyMagicLinkInput {
  readonly token: string;
  readonly ipAddress?: string;
  readonly userAgent?: string;
}

export interface VerifyMagicLinkResult {
  readonly user: PublicUser;
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
  readonly isNewUser: boolean;
  readonly redirectTo?: string;
}

export type MagicLinkExtension = {
  request(input: RequestMagicLinkInput): Promise<{ readonly accepted: true }>;
  verify(input: VerifyMagicLinkInput): Promise<VerifyMagicLinkResult>;
};

export function createMemoryMagicLinkStore(): MagicLinkStore {
  const byHash = new Map<string, MagicLinkTokenRecord>();

  return {
    create(record) {
      byHash.set(record.tokenHash, record);
    },
    consumeByTokenHash(tokenHash, now) {
      const existing = byHash.get(tokenHash);
      if (!existing || existing.consumedAt !== null || existing.expiresAt.getTime() <= now.getTime()) {
        return null;
      }
      const consumed: MagicLinkTokenRecord = { ...existing, consumedAt: now };
      byHash.set(tokenHash, consumed);
      return consumed;
    },
    findByTokenHash(tokenHash) {
      return byHash.get(tokenHash) ?? null;
    },
    deleteByEmail(email) {
      for (const [hash, rec] of byHash.entries()) {
        if (rec.email === email && rec.consumedAt === null) {
          byHash.delete(hash);
        }
      }
    },
  };
}

/**
 * Official Passwordless Magic Link plugin for Sea Auth.
 */
export function magicLinkPlugin(
  options: MagicLinkPluginOptions
): SeaAuthPlugin<'magic-link', MagicLinkPluginOptions, MagicLinkExtension> {
  const store = options.store ?? createMemoryMagicLinkStore();
  const rateLimitStore = options.rateLimitStore ?? new MemoryRateLimitStore();
  const expiresInSeconds = options.expiresInSeconds ?? 900;
  const autoCreateUser = options.autoCreateUser !== false;
  const maxRequests = options.maxRequestsPerWindow ?? 5;
  const rateLimitWindowSeconds = options.rateLimitWindowSeconds ?? 900;

  let runtimeCtx: PluginContext | undefined;
  let sessionManager: SessionManager | undefined;
  let extensionRef: MagicLinkExtension | undefined;

  function requireRuntime(): { ctx: PluginContext; db: CoreDatabaseAdapter; sessions: SessionManager } {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'Magic Link plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db)) {
      throw new SeaAuthError(
        'DATABASE_NOT_CONFIGURED',
        'Magic Link plugin requires a configured CoreDatabaseAdapter.'
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }

  function createExtension(ctx: PluginContext): MagicLinkExtension {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'Magic Link plugin requires a CoreDatabaseAdapter.');
        }
        return db;
      },
      events: ctx.events,
    });

    const ext: MagicLinkExtension = {
      async request(input: RequestMagicLinkInput): Promise<{ readonly accepted: true }> {
        const { db } = requireRuntime();
        const email = normalizeAndValidateEmail(input.email);

        // Enforce rate limit per email + IP to prevent inbox bombing
        const rateKey = `magic-link:${email}:${input.ipAddress ?? 'unknown'}`;
        const hit = await rateLimitStore.increment(rateKey, rateLimitWindowSeconds, maxRequests);
        if (!hit.allowed) {
          throw new SeaAuthSecurityError('SECURITY_RATE_LIMITED');
        }

        const safeRedirectTo =
          input.redirectTo !== undefined
            ? validateRedirectUrl(input.redirectTo, ctx.config.trustedOrigins)
            : undefined;

        const existingUser = await db.users.findByEmail(email);
        if (!existingUser && !autoCreateUser) {
          // Anti-enumeration: identical response regardless of account existence
          return { accepted: true };
        }

        await store.deleteByEmail(email);
        const rawToken = generateSecureToken(32);
        const tokenHash = hashTokenVerifier(rawToken);
        const expiresAt = new Date(Date.now() + expiresInSeconds * 1000);

        await store.create({
          id: generateId('mlk'),
          email,
          name: input.name !== undefined ? normalizeName(input.name) : null,
          tokenHash,
          ...(safeRedirectTo !== undefined ? { redirectTo: safeRedirectTo } : {}),
          expiresAt,
          consumedAt: null,
        });

        const baseOrigin = ctx.config.trustedOrigins[0] ?? 'http://localhost:3000';
        const baseVerify = options.verifyUrl ?? `${baseOrigin}${ctx.config.basePath}/magic-link/verify`;
        const verifyUrl = new URL(baseVerify);
        verifyUrl.searchParams.set('token', rawToken);

        await options.sendMagicLink({
          email,
          token: rawToken,
          url: verifyUrl.toString(),
          expiresAt,
          ...(safeRedirectTo !== undefined ? { redirectTo: safeRedirectTo } : {}),
        });

        return { accepted: true };
      },

      async verify(input: VerifyMagicLinkInput): Promise<VerifyMagicLinkResult> {
        const { db, sessions } = requireRuntime();
        if (typeof input.token !== 'string' || input.token.trim().length < 16) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
        }

        const tokenHash = hashTokenVerifier(input.token.trim());
        const now = new Date();
        const consumed = await store.consumeByTokenHash(tokenHash, now);

        if (!consumed) {
          const existing = await store.findByTokenHash(tokenHash);
          if (existing?.consumedAt) {
            throw new SeaAuthAuthenticationError('AUTH_TOKEN_REPLAYED');
          }
          if (existing && existing.expiresAt.getTime() <= now.getTime()) {
            throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED');
          }
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
        }

        let userRecord = await db.users.findByEmail(consumed.email);
        let isNewUser = false;

        if (!userRecord) {
          if (!autoCreateUser) {
            throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
          }
          userRecord = await db.users.create({
            id: generateId('usr'),
            email: consumed.email,
            emailVerified: true,
            name: consumed.name ?? null,
            passwordHash: null,
            passwordUpdatedAt: null,
          });
          isNewUser = true;
        } else if (!userRecord.emailVerified) {
          userRecord = (await db.users.update(userRecord.id, { emailVerified: true })) ?? userRecord;
        }

        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
          metadata: { authMethod: 'magic-link' },
        });

        return {
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          ...(consumed.redirectTo !== undefined ? { redirectTo: consumed.redirectTo } : {}),
        };
      },
    };

    extensionRef = ext;
    return ext;
  }

  return definePlugin({
    id: 'magic-link',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    validateConfig(opts) {
      if (typeof opts?.sendMagicLink !== 'function') {
        throw new SeaAuthConfigError(
          'CONFIG_INVALID',
          'Magic Link plugin requires a "sendMagicLink" delivery callback.'
        );
      }
      if (expiresInSeconds < 60 || expiresInSeconds > 86400) {
        throw new SeaAuthConfigError(
          'CONFIG_DURATION_INVALID',
          'Magic Link expiresInSeconds must be between 60 and 86400 seconds.'
        );
      }
    },
    extend: createExtension,
    routes: [
      {
        method: 'POST',
        path: '/magic-link/request',
        handler: async (reqCtx) => {
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (typeof body['email'] !== 'string') {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Field "email" is required.');
          }
          const result = await extensionRef!.request({
            email: body['email'],
            ...(typeof body['name'] === 'string' ? { name: body['name'] } : {}),
            ...(typeof body['redirectTo'] === 'string' ? { redirectTo: body['redirectTo'] } : {}),
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/magic-link/verify',
        handler: async (reqCtx) => {
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          const token = typeof body['token'] === 'string' ? body['token'] : '';
          const result = await extensionRef!.verify({
            token,
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
            ...(reqCtx.userAgent !== undefined ? { userAgent: reqCtx.userAgent } : {}),
          });
          return new Response(
            JSON.stringify({
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              ...(result.redirectTo ? { redirectTo: result.redirectTo } : {}),
            }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json; charset=utf-8',
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            }
          );
        },
      },
      {
        method: 'GET',
        path: '/magic-link/verify',
        handler: async (reqCtx) => {
          const token = reqCtx.url.searchParams.get('token') ?? '';
          const result = await extensionRef!.verify({
            token,
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
            ...(reqCtx.userAgent !== undefined ? { userAgent: reqCtx.userAgent } : {}),
          });
          if (result.redirectTo) {
            return new Response(null, {
              status: 302,
              headers: {
                location: result.redirectTo,
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            });
          }
          return new Response(
            JSON.stringify({ user: result.user, session: result.session, isNewUser: result.isNewUser }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json; charset=utf-8',
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            }
          );
        },
      },
    ],
  });
}

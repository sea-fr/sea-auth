import {
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  bytesToBase64,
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
  type PluginContext,
  type PluginRouteDefinition,
  type SeaAuthPlugin,
  type UserRecord,
} from 'sea-auth';
import { verifyOidcIdToken } from './oidc';
import { assertSafeProviderUrl, generatePkcePair } from './pkce';
import type {
  OAuthAccountSummary,
  OAuthCallbackInput,
  OAuthCallbackResult,
  OAuthExtension,
  OAuthPluginOptions,
  OAuthProviderConfig,
  OAuthStartInput,
  OAuthStartResult,
  OAuthStateRecord,
  OAuthStateStore,
  OAuthTokenResponse,
  OAuthUserProfile,
} from './types';

export {
  assertSafeProviderUrl,
  base64UrlToBytes,
  computePkceChallengeS256,
  generatePkcePair,
  verifyPkceS256,
  type PkcePair,
} from './pkce';
export {
  verifyOidcIdToken,
  type VerifiedOidcClaims,
  type VerifyOidcIdTokenOptions,
} from './oidc';
export type {
  OAuthAccountSummary,
  OAuthCallbackInput,
  OAuthCallbackResult,
  OAuthExtension,
  OAuthPluginOptions,
  OAuthProviderConfig,
  OAuthStartInput,
  OAuthStartResult,
  OAuthStateRecord,
  OAuthStateStore,
  OAuthTokenResponse,
  OAuthUserProfile,
} from './types';

/**
 * Default in-memory OAuth state/PKCE/nonce store with atomic single-use consumption.
 */
export function createMemoryOAuthStateStore(): OAuthStateStore {
  const entries = new Map<string, OAuthStateRecord>();

  return {
    set(record) {
      entries.set(record.stateHash, record);
    },
    consume(stateHash, now) {
      const existing = entries.get(stateHash);
      if (!existing) return null;
      entries.delete(stateHash);
      if (existing.expiresAt.getTime() <= now.getTime()) {
        return null;
      }
      return existing;
    },
  };
}

function validateProviderConfig(provider: OAuthProviderConfig, allowLocalhost: boolean): void {
  if (!provider.id || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(provider.id)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Invalid OAuth provider id "${provider.id}".`
    );
  }
  if (!provider.clientId || provider.clientId.trim().length === 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `OAuth provider "${provider.id}" requires a non-empty clientId.`
    );
  }
  assertSafeProviderUrl(provider.authorizationUrl, allowLocalhost);
  assertSafeProviderUrl(provider.tokenUrl, allowLocalhost);
  if (provider.userInfoUrl) {
    assertSafeProviderUrl(provider.userInfoUrl, allowLocalhost);
  }
  if (provider.jwksUri) {
    assertSafeProviderUrl(provider.jwksUri, allowLocalhost);
  }
  try {
    const parsedRedirect = new URL(provider.redirectUri);
    if (parsedRedirect.protocol !== 'https:' && parsedRedirect.protocol !== 'http:') {
      throw new Error('Invalid scheme');
    }
  } catch {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `OAuth provider "${provider.id}" has an invalid redirectUri.`
    );
  }
}

async function exchangeAuthorizationCode(
  provider: OAuthProviderConfig,
  code: string,
  codeVerifier: string,
  fetchImpl: typeof fetch,
  allowLocalhost: boolean
): Promise<OAuthTokenResponse> {
  const tokenUrl = assertSafeProviderUrl(provider.tokenUrl, allowLocalhost);
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: provider.redirectUri,
    code_verifier: codeVerifier,
  });

  const headers: Record<string, string> = {
    'content-type': 'application/x-www-form-urlencoded',
    accept: 'application/json',
  };

  if (provider.tokenAuthMethod === 'client_secret_basic' && provider.clientSecret) {
    const credentialsBytes = new TextEncoder().encode(`${provider.clientId}:${provider.clientSecret}`);
    const basic = bytesToBase64(credentialsBytes);
    headers['authorization'] = `Basic ${basic}`;
  } else {
    form.set('client_id', provider.clientId);
    if (provider.clientSecret) {
      form.set('client_secret', provider.clientSecret);
    }
  }

  const res = await fetchImpl(tokenUrl.toString(), {
    method: 'POST',
    headers,
    body: form.toString(),
  });

  if (!res.ok) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `OAuth token exchange failed for "${provider.id}" (${res.status}).`
    );
  }

  const body = (await res.json()) as Record<string, unknown>;
  const accessToken = body['access_token'];
  if (typeof accessToken !== 'string' || accessToken.length === 0) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `OAuth provider "${provider.id}" did not return an access_token.`
    );
  }

  return {
    accessToken,
    ...(typeof body['token_type'] === 'string' ? { tokenType: body['token_type'] } : {}),
    ...(typeof body['refresh_token'] === 'string' ? { refreshToken: body['refresh_token'] } : {}),
    ...(typeof body['id_token'] === 'string' ? { idToken: body['id_token'] } : {}),
    ...(typeof body['scope'] === 'string' ? { scope: body['scope'] } : {}),
    ...(typeof body['expires_in'] === 'number' ? { expiresIn: body['expires_in'] } : {}),
  };
}

async function fetchDefaultUserProfile(
  provider: OAuthProviderConfig,
  tokens: OAuthTokenResponse,
  fetchImpl: typeof fetch,
  allowLocalhost: boolean
): Promise<OAuthUserProfile> {
  if (!provider.userInfoUrl) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `OAuth provider "${provider.id}" requires either id_token or userInfoUrl.`
    );
  }
  const safeUrl = assertSafeProviderUrl(provider.userInfoUrl, allowLocalhost);
  const res = await fetchImpl(safeUrl.toString(), {
    method: 'GET',
    headers: {
      authorization: `Bearer ${tokens.accessToken}`,
      accept: 'application/json',
    },
  });
  if (!res.ok) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `Failed to load OAuth user profile from "${provider.id}" (${res.status}).`
    );
  }

  const raw = (await res.json()) as Record<string, unknown>;
  const rawId = raw['sub'] ?? raw['id'];
  if (typeof rawId !== 'string' && typeof rawId !== 'number') {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `OAuth user profile from "${provider.id}" is missing a subject identifier.`
    );
  }

  const email = typeof raw['email'] === 'string' ? raw['email'] : null;
  const emailVerified = raw['email_verified'] === true || raw['verified_email'] === true;
  const name = typeof raw['name'] === 'string' ? raw['name'] : null;
  const avatarUrl = typeof raw['picture'] === 'string' ? raw['picture'] : null;

  return {
    accountId: String(rawId),
    email,
    emailVerified,
    name,
    avatarUrl,
    raw,
  };
}

/**
 * Official OAuth 2.0 + OpenID Connect (OIDC) plugin for Sea Auth.
 *
 * Security invariants:
 * - Mandatory PKCE S256 (rejects downgrade).
 * - Single-use hashed server-side `state` + `nonce` binding.
 * - Asymmetric JWKS ID token verification (`RS256`, `ES256`, `PS256`; blocks `alg: "none"`).
 * - Never auto-links accounts on unverified email addresses.
 * - Refuses to unlink a user's sole authentication method (prevents accidental lockout).
 */
export function oauthPlugin(
  options: OAuthPluginOptions = {}
): SeaAuthPlugin<'oauth', OAuthPluginOptions, OAuthExtension> {
  const providers = new Map<string, OAuthProviderConfig>();
  const stateStore = options.stateStore ?? createMemoryOAuthStateStore();
  const stateTtlSeconds = options.stateTtlSeconds ?? 600;
  const allowVerifiedEmailAutoLink = options.allowVerifiedEmailAutoLink === true;
  const allowLocalhost = options.allowLocalhostEndpoints === true;
  const fetchImpl = options.fetch ?? globalThis.fetch;

  for (const provider of options.providers ?? []) {
    validateProviderConfig(provider, allowLocalhost);
    providers.set(provider.id, provider);
  }

  let runtimeCtx: PluginContext | undefined;
  let sessionManager: SessionManager | undefined;
  let extensionRef: OAuthExtension | undefined;

  function requireRuntime(): { ctx: PluginContext; db: CoreDatabaseAdapter; sessions: SessionManager } {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'OAuth plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db) || !db.accounts) {
      throw new SeaAuthError(
        'DATABASE_NOT_CONFIGURED',
        'OAuth plugin requires a CoreDatabaseAdapter with an accounts repository.'
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }

  function createExtension(ctx: PluginContext): OAuthExtension {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'OAuth plugin requires a CoreDatabaseAdapter.');
        }
        return db;
      },
      events: ctx.events,
    });

    const ext: OAuthExtension = {
      registerProvider(provider) {
        validateProviderConfig(provider, allowLocalhost);
        providers.set(provider.id, provider);
      },

      getProvider(providerId) {
        return providers.get(providerId);
      },

      listProviders() {
        return Array.from(providers.keys());
      },

      async createAuthorizationUrl(input: OAuthStartInput): Promise<OAuthStartResult> {
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            `Unknown OAuth provider "${input.providerId}".`
          );
        }

        const safeRedirectTo =
          input.redirectTo !== undefined
            ? validateRedirectUrl(input.redirectTo, ctx.config.trustedOrigins)
            : undefined;

        const pkce = await generatePkcePair();
        const rawState = generateSecureToken(32);
        const nonce = generateSecureToken(24);
        const expiresAt = new Date(Date.now() + stateTtlSeconds * 1000);

        await stateStore.set({
          stateHash: hashTokenVerifier(rawState),
          providerId: provider.id,
          codeVerifier: pkce.codeVerifier,
          nonce,
          redirectUri: provider.redirectUri,
          ...(safeRedirectTo !== undefined ? { redirectTo: safeRedirectTo } : {}),
          ...(input.linkUserId !== undefined ? { linkUserId: input.linkUserId } : {}),
          expiresAt,
        });

        const authUrl = new URL(provider.authorizationUrl);
        authUrl.searchParams.set('response_type', 'code');
        authUrl.searchParams.set('client_id', provider.clientId);
        authUrl.searchParams.set('redirect_uri', provider.redirectUri);
        authUrl.searchParams.set('scope', provider.scopes.join(' '));
        authUrl.searchParams.set('state', rawState);
        authUrl.searchParams.set('code_challenge', pkce.codeChallenge);
        authUrl.searchParams.set('code_challenge_method', 'S256');
        if (provider.oidc !== false && provider.scopes.includes('openid')) {
          authUrl.searchParams.set('nonce', nonce);
        }
        if (provider.authorizationParams) {
          for (const [k, v] of Object.entries(provider.authorizationParams)) {
            authUrl.searchParams.set(k, v);
          }
        }

        return {
          url: authUrl.toString(),
          state: rawState,
          expiresAt,
        };
      },

      async handleCallback(input: OAuthCallbackInput): Promise<OAuthCallbackResult> {
        const { db, sessions } = requireRuntime();
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            `Unknown OAuth provider "${input.providerId}".`
          );
        }

        if (!input.code || !input.state) {
          throw new SeaAuthAuthenticationError(
            'AUTH_TOKEN_INVALID',
            'OAuth callback requires both code and state parameters.'
          );
        }

        const stateRecord = await stateStore.consume(hashTokenVerifier(input.state), new Date());
        if (!stateRecord) {
          throw new SeaAuthSecurityError(
            'SECURITY_CSRF_FAILED',
            'OAuth state is invalid, expired, or has already been consumed.'
          );
        }

        // Prevent OAuth provider mix-up attack: state MUST match the exact provider ID
        if (stateRecord.providerId !== provider.id) {
          throw new SeaAuthSecurityError(
            'SECURITY_CSRF_FAILED',
            'OAuth state does not belong to the requested provider.'
          );
        }

        const tokens = await exchangeAuthorizationCode(
          provider,
          input.code,
          stateRecord.codeVerifier,
          fetchImpl,
          allowLocalhost
        );

        // Verify OIDC ID token if present or required
        let profile: OAuthUserProfile;
        if (provider.oidc && tokens.idToken) {
          if (!provider.issuer) {
            throw new SeaAuthConfigError(
              'CONFIG_INVALID',
              `OIDC provider "${provider.id}" must configure "issuer".`
            );
          }
          const claims = await verifyOidcIdToken({
            idToken: tokens.idToken,
            expectedIssuer: provider.issuer,
            expectedAudience: provider.clientId,
            expectedNonce: stateRecord.nonce,
            ...(provider.jwksUri !== undefined ? { jwksUri: provider.jwksUri } : {}),
            ...(options.staticJwks?.[provider.id] !== undefined
              ? { staticKeys: options.staticJwks[provider.id]! }
              : {}),
            fetchImpl,
            allowLocalhost,
          });
          profile = {
            accountId: claims.sub,
            email: typeof claims.email === 'string' ? claims.email : null,
            emailVerified: claims.email_verified === true,
            name: typeof claims.name === 'string' ? claims.name : null,
            avatarUrl: typeof claims.picture === 'string' ? claims.picture : null,
            raw: claims,
          };
        } else if (provider.oidc && !tokens.idToken) {
          throw new SeaAuthAuthenticationError(
            'AUTH_TOKEN_INVALID',
            `OIDC provider "${provider.id}" did not return an id_token.`
          );
        } else if (provider.fetchUserProfile) {
          profile = await provider.fetchUserProfile(tokens, fetchImpl);
        } else {
          profile = await fetchDefaultUserProfile(provider, tokens, fetchImpl, allowLocalhost);
        }

        const accountsRepo = db.accounts!;
        const existingAccount = await accountsRepo.findByProviderAccount(
          provider.id,
          profile.accountId
        );

        let userRecord: UserRecord | null = null;
        let isNewUser = false;
        let linkedAccountRecord = existingAccount;

        // Flow A: Authenticated explicit account linking
        if (stateRecord.linkUserId) {
          if (existingAccount && existingAccount.userId !== stateRecord.linkUserId) {
            throw new SeaAuthAuthenticationError(
              'AUTH_EMAIL_ALREADY_EXISTS',
              'This external account is already linked to another user.'
            );
          }
          userRecord = await db.users.findById(stateRecord.linkUserId);
          if (!userRecord) {
            throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
          }
          if (!existingAccount) {
            linkedAccountRecord = await accountsRepo.create({
              id: generateId('acc'),
              userId: userRecord.id,
              providerId: provider.id,
              accountId: profile.accountId,
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken ?? null,
              idToken: tokens.idToken ?? null,
              accessTokenExpiresAt:
                tokens.expiresIn !== undefined
                  ? new Date(Date.now() + tokens.expiresIn * 1000)
                  : null,
              scope: tokens.scope ?? provider.scopes.join(' '),
            });
          } else {
            linkedAccountRecord = await accountsRepo.update(existingAccount.id, {
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken ?? existingAccount.refreshToken,
              idToken: tokens.idToken ?? existingAccount.idToken,
              scope: tokens.scope ?? existingAccount.scope,
            });
          }
        } else if (existingAccount) {
          // Flow B: Existing linked OAuth account sign-in
          userRecord = await db.users.findById(existingAccount.userId);
          if (!userRecord) {
            throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
          }
          linkedAccountRecord = await accountsRepo.update(existingAccount.id, {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken ?? existingAccount.refreshToken,
            idToken: tokens.idToken ?? existingAccount.idToken,
            accessTokenExpiresAt:
              tokens.expiresIn !== undefined
                ? new Date(Date.now() + tokens.expiresIn * 1000)
                : existingAccount.accessTokenExpiresAt,
            scope: tokens.scope ?? existingAccount.scope,
          });
        } else {
          // Flow C: First-time sign-in with this provider account
          const normalizedEmail = profile.email ? normalizeAndValidateEmail(profile.email) : null;
          if (!normalizedEmail) {
            throw new SeaAuthAuthenticationError(
              'AUTH_EMAIL_NOT_VERIFIED',
              `OAuth provider "${provider.id}" did not supply a valid email address.`
            );
          }

          const existingUser = await db.users.findByEmail(normalizedEmail);
          if (existingUser) {
            // SECURITY: Prevent account takeover via unverified OAuth email pre-hijacking
            if (!allowVerifiedEmailAutoLink || !profile.emailVerified || !existingUser.emailVerified) {
              throw new SeaAuthAuthenticationError(
                'AUTH_EMAIL_ALREADY_EXISTS',
                'An account with this email already exists. Sign in first to link this provider.'
              );
            }
            userRecord = existingUser;
          } else {
            userRecord = await db.users.create({
              id: generateId('usr'),
              email: normalizedEmail,
              emailVerified: profile.emailVerified,
              name: normalizeName(profile.name),
              passwordHash: null,
              passwordUpdatedAt: null,
              ...(profile.avatarUrl ? { metadata: { avatarUrl: profile.avatarUrl } } : {}),
            });
            isNewUser = true;
          }

          linkedAccountRecord = await accountsRepo.create({
            id: generateId('acc'),
            userId: userRecord.id,
            providerId: provider.id,
            accountId: profile.accountId,
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken ?? null,
            idToken: tokens.idToken ?? null,
            accessTokenExpiresAt:
              tokens.expiresIn !== undefined
                ? new Date(Date.now() + tokens.expiresIn * 1000)
                : null,
            scope: tokens.scope ?? provider.scopes.join(' '),
          });
        }

        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
          metadata: { authMethod: `oauth:${provider.id}` },
        });

        const acc = linkedAccountRecord!;
        return {
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          linkedAccount: {
            id: acc.id,
            providerId: acc.providerId,
            accountId: acc.accountId,
            scope: acc.scope,
            createdAt: acc.createdAt,
          },
          ...(stateRecord.redirectTo !== undefined ? { redirectTo: stateRecord.redirectTo } : {}),
        };
      },

      async listAccounts(userId: string): Promise<readonly OAuthAccountSummary[]> {
        const { db } = requireRuntime();
        const rows = await db.accounts!.findByUserId(userId);
        return rows.map((row) => ({
          id: row.id,
          providerId: row.providerId,
          accountId: row.accountId,
          scope: row.scope,
          createdAt: row.createdAt,
        }));
      },

      async unlinkAccount(userId: string, providerId: string, accountId: string): Promise<boolean> {
        const { db } = requireRuntime();
        const user = await db.users.findById(userId);
        if (!user) return false;

        const linked = await db.accounts!.findByUserId(userId);
        const target = linked.find((a) => a.providerId === providerId && a.accountId === accountId);
        if (!target) return false;

        // Prevent user lockout: cannot unlink the last remaining sign-in method when no password is set
        if (!user.passwordHash && linked.length <= 1) {
          throw new SeaAuthValidationError(
            'VALIDATION_FAILED',
            'Cannot unlink the last authentication method without setting a password first.'
          );
        }

        return db.accounts!.delete(target.id);
      },
    };

    extensionRef = ext;
    return ext;
  }

  // Register exact HTTP routes for configured providers
  const routes: PluginRouteDefinition[] = [];
  for (const provider of providers.values()) {
    routes.push(
      {
        method: 'GET',
        path: `/oauth/${provider.id}/authorize`,
        description: `Initiate OAuth 2.0 PKCE S256 flow for ${provider.name}`,
        handler: async (reqCtx) => {
          const redirectTo = reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await extensionRef!.createAuthorizationUrl({
            providerId: provider.id,
            ...(redirectTo !== undefined ? { redirectTo } : {}),
          });
          return new Response(null, {
            status: 302,
            headers: {
              location: started.url,
              'cache-control': 'no-store',
            },
          });
        },
      },
      {
        method: 'GET',
        path: `/oauth/${provider.id}/callback`,
        description: `Handle OAuth 2.0 / OIDC callback for ${provider.name}`,
        handler: async (reqCtx) => {
          const code = reqCtx.url.searchParams.get('code') ?? '';
          const state = reqCtx.url.searchParams.get('state') ?? '';
          const result = await extensionRef!.handleCallback({
            providerId: provider.id,
            code,
            state,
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
            JSON.stringify({
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              linkedAccount: result.linkedAccount,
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
      }
    );
  }

  return definePlugin({
    id: 'oauth',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    routes,
    extend: createExtension,
  });
}

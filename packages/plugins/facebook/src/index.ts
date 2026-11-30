import { SeaAuthAuthenticationError, definePlugin, type SeaAuthPlugin } from 'sea-auth';
import type { OAuthExtension, OAuthProviderConfig, OAuthUserProfile } from '@sea-auth/oauth';

export interface FacebookProviderOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  readonly graphVersion?: string;
  readonly scopes?: readonly string[];
}

async function computeAppSecretProof(accessToken: string, appSecret: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(appSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(accessToken)
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function createFacebookProvider(options: FacebookProviderOptions): OAuthProviderConfig {
  const version = options.graphVersion ?? 'v20.0';

  return {
    id: 'facebook',
    name: 'Facebook',
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: `https://www.facebook.com/${version}/dialog/oauth`,
    tokenUrl: `https://graph.facebook.com/${version}/oauth/access_token`,
    userInfoUrl: `https://graph.facebook.com/${version}/me`,
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ['email', 'public_profile'],
    oidc: false,
    fetchUserProfile: async (tokens, fetchImpl): Promise<OAuthUserProfile> => {
      const proof = await computeAppSecretProof(tokens.accessToken, options.clientSecret);
      const url = new URL(`https://graph.facebook.com/${version}/me`);
      url.searchParams.set('fields', 'id,name,email,picture.type(large)');
      url.searchParams.set('appsecret_proof', proof);

      const res = await fetchImpl(url.toString(), {
        method: 'GET',
        headers: {
          authorization: `Bearer ${tokens.accessToken}`,
          accept: 'application/json',
        },
      });
      if (!res.ok) {
        throw new SeaAuthAuthenticationError(
          'AUTH_TOKEN_INVALID',
          `Facebook Graph API profile request failed (${res.status}).`
        );
      }

      const raw = (await res.json()) as Record<string, unknown>;
      if (typeof raw['id'] !== 'string' || raw['id'].length === 0) {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Facebook profile missing id.');
      }

      const picture = raw['picture'] as { data?: { url?: string } } | undefined;
      return {
        accountId: raw['id'],
        email: typeof raw['email'] === 'string' ? raw['email'] : null,
        // Facebook does not guarantee verified email status in Graph /me; keep conservative
        emailVerified: false,
        name: typeof raw['name'] === 'string' ? raw['name'] : null,
        avatarUrl: typeof picture?.data?.url === 'string' ? picture.data.url : null,
        raw,
      };
    },
  };
}

export function facebookPlugin(
  options: FacebookProviderOptions
): SeaAuthPlugin<'facebook', FacebookProviderOptions, { readonly provider: OAuthProviderConfig }> {
  const provider = createFacebookProvider(options);

  return definePlugin({
    id: 'facebook',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    dependencies: ['oauth'],
    options,
    extend: () => ({ provider }),
    hooks: {
      onInit: (ctx) => {
        const oauth = ctx.getExtension<OAuthExtension>('oauth');
        oauth?.registerProvider(provider);
      },
    },
    routes: [
      {
        method: 'GET',
        path: '/oauth/facebook/authorize',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const redirectTo = reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await oauth.createAuthorizationUrl({
            providerId: 'facebook',
            ...(redirectTo !== undefined ? { redirectTo } : {}),
          });
          return new Response(null, {
            status: 302,
            headers: { location: started.url, 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'GET',
        path: '/oauth/facebook/callback',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const result = await oauth.handleCallback({
            providerId: 'facebook',
            code: reqCtx.url.searchParams.get('code') ?? '',
            state: reqCtx.url.searchParams.get('state') ?? '',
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

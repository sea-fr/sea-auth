import { SeaAuthAuthenticationError, definePlugin, type SeaAuthPlugin } from 'sea-auth';
import type { OAuthExtension, OAuthProviderConfig, OAuthUserProfile } from '@sea-auth/oauth';

export interface GitHubProviderOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  readonly scopes?: readonly string[];
}

interface GitHubEmailItem {
  readonly email: string;
  readonly primary: boolean;
  readonly verified: boolean;
}

export function createGitHubProvider(options: GitHubProviderOptions): OAuthProviderConfig {
  return {
    id: 'github',
    name: 'GitHub',
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    userInfoUrl: 'https://api.github.com/user',
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ['read:user', 'user:email'],
    oidc: false,
    fetchUserProfile: async (tokens, fetchImpl): Promise<OAuthUserProfile> => {
      const headers = {
        authorization: `Bearer ${tokens.accessToken}`,
        accept: 'application/vnd.github+json',
        'user-agent': 'sea-auth-github-provider',
      };

      const userRes = await fetchImpl('https://api.github.com/user', { method: 'GET', headers });
      if (!userRes.ok) {
        throw new SeaAuthAuthenticationError(
          'AUTH_TOKEN_INVALID',
          `GitHub user profile request failed (${userRes.status}).`
        );
      }

      const rawUser = (await userRes.json()) as Record<string, unknown>;
      const rawId = rawUser['id'];
      if (typeof rawId !== 'number' && typeof rawId !== 'string') {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'GitHub profile missing id.');
      }

      let email: string | null = null;
      let emailVerified = false;

      // Always consult /user/emails to verify primary email ownership (public profile email is unverified)
      const emailsRes = await fetchImpl('https://api.github.com/user/emails', {
        method: 'GET',
        headers,
      });
      if (emailsRes.ok) {
        const list = (await emailsRes.json()) as unknown;
        if (Array.isArray(list)) {
          const typed = list.filter(
            (item): item is GitHubEmailItem =>
              Boolean(item) && typeof item === 'object' && typeof (item as GitHubEmailItem).email === 'string'
          );
          const primaryVerified = typed.find((e) => e.primary && e.verified);
          const anyVerified = typed.find((e) => e.verified);
          const picked = primaryVerified ?? anyVerified;
          if (picked) {
            email = picked.email;
            emailVerified = picked.verified === true;
          }
        }
      }

      if (!email && typeof rawUser['email'] === 'string') {
        email = rawUser['email'];
        emailVerified = false;
      }

      return {
        accountId: String(rawId),
        email,
        emailVerified,
        name:
          typeof rawUser['name'] === 'string'
            ? rawUser['name']
            : typeof rawUser['login'] === 'string'
              ? rawUser['login']
              : null,
        avatarUrl: typeof rawUser['avatar_url'] === 'string' ? rawUser['avatar_url'] : null,
        raw: rawUser,
      };
    },
  };
}

export function githubPlugin(
  options: GitHubProviderOptions
): SeaAuthPlugin<'github', GitHubProviderOptions, { readonly provider: OAuthProviderConfig }> {
  const provider = createGitHubProvider(options);

  return definePlugin({
    id: 'github',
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
        path: '/oauth/github/authorize',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const redirectTo = reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await oauth.createAuthorizationUrl({
            providerId: 'github',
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
        path: '/oauth/github/callback',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const result = await oauth.handleCallback({
            providerId: 'github',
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

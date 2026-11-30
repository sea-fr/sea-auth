import { SeaAuthConfigError, definePlugin, type SeaAuthPlugin } from 'sea-auth';
import type { OAuthExtension, OAuthProviderConfig } from '@sea-auth/oauth';

export interface MicrosoftProviderOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  /** Tenant ID, `'common'`, `'organizations'`, or `'consumers'`. Default: `'common'`. */
  readonly tenant?: string;
  readonly scopes?: readonly string[];
  readonly prompt?: 'login' | 'none' | 'consent' | 'select_account';
}

export function createMicrosoftProvider(options: MicrosoftProviderOptions): OAuthProviderConfig {
  const tenant = (options.tenant ?? 'common').trim();
  if (!/^[a-zA-Z0-9._-]+$/.test(tenant)) {
    throw new SeaAuthConfigError('CONFIG_INVALID', `Invalid Microsoft tenant identifier "${tenant}".`);
  }

  return {
    id: 'microsoft',
    name: 'Microsoft',
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
    tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
    userInfoUrl: 'https://graph.microsoft.com/oidc/userinfo',
    issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
    jwksUri: `https://login.microsoftonline.com/${tenant}/discovery/v2.0/keys`,
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ['openid', 'profile', 'email', 'User.Read'],
    oidc: true,
    ...(options.prompt ? { authorizationParams: { prompt: options.prompt } } : {}),
  };
}

export function microsoftPlugin(
  options: MicrosoftProviderOptions
): SeaAuthPlugin<'microsoft', MicrosoftProviderOptions, { readonly provider: OAuthProviderConfig }> {
  const provider = createMicrosoftProvider(options);

  return definePlugin({
    id: 'microsoft',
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
        path: '/oauth/microsoft/authorize',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const redirectTo = reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await oauth.createAuthorizationUrl({
            providerId: 'microsoft',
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
        path: '/oauth/microsoft/callback',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const result = await oauth.handleCallback({
            providerId: 'microsoft',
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

import { definePlugin, type SeaAuthPlugin } from 'sea-auth';
import type { OAuthExtension, OAuthProviderConfig } from '@sea-auth/oauth';

export interface GoogleProviderOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  readonly scopes?: readonly string[];
  /** Optional Google Workspace hosted domain hint (`hd` param). */
  readonly hostedDomain?: string;
  readonly accessType?: 'online' | 'offline';
  readonly prompt?: 'none' | 'consent' | 'select_account';
}

export function createGoogleProvider(options: GoogleProviderOptions): OAuthProviderConfig {
  const authorizationParams: Record<string, string> = {};
  if (options.hostedDomain) authorizationParams['hd'] = options.hostedDomain;
  if (options.accessType) authorizationParams['access_type'] = options.accessType;
  if (options.prompt) authorizationParams['prompt'] = options.prompt;

  return {
    id: 'google',
    name: 'Google',
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
    issuer: 'https://accounts.google.com',
    jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ['openid', 'email', 'profile'],
    oidc: true,
    ...(Object.keys(authorizationParams).length > 0 ? { authorizationParams } : {}),
  };
}

export function googlePlugin(
  options: GoogleProviderOptions
): SeaAuthPlugin<'google', GoogleProviderOptions, { readonly provider: OAuthProviderConfig }> {
  const provider = createGoogleProvider(options);

  return definePlugin({
    id: 'google',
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
        path: '/oauth/google/authorize',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const redirectTo = reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await oauth.createAuthorizationUrl({
            providerId: 'google',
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
        path: '/oauth/google/callback',
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension<OAuthExtension>('oauth')!;
          const result = await oauth.handleCallback({
            providerId: 'google',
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

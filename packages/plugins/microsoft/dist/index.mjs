// src/index.ts
import { SeaAuthConfigError, definePlugin } from "sea-auth";
function createMicrosoftProvider(options) {
  const tenant = (options.tenant ?? "common").trim();
  if (!/^[a-zA-Z0-9._-]+$/.test(tenant)) {
    throw new SeaAuthConfigError("CONFIG_INVALID", `Invalid Microsoft tenant identifier "${tenant}".`);
  }
  return {
    id: "microsoft",
    name: "Microsoft",
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
    tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
    userInfoUrl: "https://graph.microsoft.com/oidc/userinfo",
    issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
    jwksUri: `https://login.microsoftonline.com/${tenant}/discovery/v2.0/keys`,
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ["openid", "profile", "email", "User.Read"],
    oidc: true,
    ...options.prompt ? { authorizationParams: { prompt: options.prompt } } : {}
  };
}
function microsoftPlugin(options) {
  const provider = createMicrosoftProvider(options);
  return definePlugin({
    id: "microsoft",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    dependencies: ["oauth"],
    options,
    extend: () => ({ provider }),
    hooks: {
      onInit: (ctx) => {
        const oauth = ctx.getExtension("oauth");
        oauth?.registerProvider(provider);
      }
    },
    routes: [
      {
        method: "GET",
        path: "/oauth/microsoft/authorize",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const redirectTo = reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await oauth.createAuthorizationUrl({
            providerId: "microsoft",
            ...redirectTo !== void 0 ? { redirectTo } : {}
          });
          return new Response(null, {
            status: 302,
            headers: { location: started.url, "cache-control": "no-store" }
          });
        }
      },
      {
        method: "GET",
        path: "/oauth/microsoft/callback",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const result = await oauth.handleCallback({
            providerId: "microsoft",
            code: reqCtx.url.searchParams.get("code") ?? "",
            state: reqCtx.url.searchParams.get("state") ?? "",
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          if (result.redirectTo) {
            return new Response(null, {
              status: 302,
              headers: {
                location: result.redirectTo,
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            });
          }
          return new Response(
            JSON.stringify({ user: result.user, session: result.session, isNewUser: result.isNewUser }),
            {
              status: 200,
              headers: {
                "content-type": "application/json; charset=utf-8",
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            }
          );
        }
      }
    ]
  });
}
export {
  createMicrosoftProvider,
  microsoftPlugin
};
//# sourceMappingURL=index.mjs.map

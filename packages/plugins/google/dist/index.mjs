// src/index.ts
import { definePlugin } from "sea-auth";
function createGoogleProvider(options) {
  const authorizationParams = {};
  if (options.hostedDomain) authorizationParams["hd"] = options.hostedDomain;
  if (options.accessType) authorizationParams["access_type"] = options.accessType;
  if (options.prompt) authorizationParams["prompt"] = options.prompt;
  return {
    id: "google",
    name: "Google",
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    userInfoUrl: "https://openidconnect.googleapis.com/v1/userinfo",
    issuer: "https://accounts.google.com",
    jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ["openid", "email", "profile"],
    oidc: true,
    ...Object.keys(authorizationParams).length > 0 ? { authorizationParams } : {}
  };
}
function googlePlugin(options) {
  const provider = createGoogleProvider(options);
  return definePlugin({
    id: "google",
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
        path: "/oauth/google/authorize",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const redirectTo = reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await oauth.createAuthorizationUrl({
            providerId: "google",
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
        path: "/oauth/google/callback",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const result = await oauth.handleCallback({
            providerId: "google",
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
  createGoogleProvider,
  googlePlugin
};
//# sourceMappingURL=index.mjs.map

"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  createGoogleProvider: () => createGoogleProvider,
  googlePlugin: () => googlePlugin
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth = require("sea-auth");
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
  return (0, import_sea_auth.definePlugin)({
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
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createGoogleProvider,
  googlePlugin
});
//# sourceMappingURL=index.cjs.map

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
  createFacebookProvider: () => createFacebookProvider,
  facebookPlugin: () => facebookPlugin
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth = require("sea-auth");
async function computeAppSecretProof(accessToken, appSecret) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(appSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(accessToken)
  );
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function createFacebookProvider(options) {
  const version = options.graphVersion ?? "v20.0";
  return {
    id: "facebook",
    name: "Facebook",
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: `https://www.facebook.com/${version}/dialog/oauth`,
    tokenUrl: `https://graph.facebook.com/${version}/oauth/access_token`,
    userInfoUrl: `https://graph.facebook.com/${version}/me`,
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ["email", "public_profile"],
    oidc: false,
    fetchUserProfile: async (tokens, fetchImpl) => {
      const proof = await computeAppSecretProof(tokens.accessToken, options.clientSecret);
      const url = new URL(`https://graph.facebook.com/${version}/me`);
      url.searchParams.set("fields", "id,name,email,picture.type(large)");
      url.searchParams.set("appsecret_proof", proof);
      const res = await fetchImpl(url.toString(), {
        method: "GET",
        headers: {
          authorization: `Bearer ${tokens.accessToken}`,
          accept: "application/json"
        }
      });
      if (!res.ok) {
        throw new import_sea_auth.SeaAuthAuthenticationError(
          "AUTH_TOKEN_INVALID",
          `Facebook Graph API profile request failed (${res.status}).`
        );
      }
      const raw = await res.json();
      if (typeof raw["id"] !== "string" || raw["id"].length === 0) {
        throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Facebook profile missing id.");
      }
      const picture = raw["picture"];
      return {
        accountId: raw["id"],
        email: typeof raw["email"] === "string" ? raw["email"] : null,
        // Facebook does not guarantee verified email status in Graph /me; keep conservative
        emailVerified: false,
        name: typeof raw["name"] === "string" ? raw["name"] : null,
        avatarUrl: typeof picture?.data?.url === "string" ? picture.data.url : null,
        raw
      };
    }
  };
}
function facebookPlugin(options) {
  const provider = createFacebookProvider(options);
  return (0, import_sea_auth.definePlugin)({
    id: "facebook",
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
        path: "/oauth/facebook/authorize",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const redirectTo = reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await oauth.createAuthorizationUrl({
            providerId: "facebook",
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
        path: "/oauth/facebook/callback",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const result = await oauth.handleCallback({
            providerId: "facebook",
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
  createFacebookProvider,
  facebookPlugin
});
//# sourceMappingURL=index.cjs.map

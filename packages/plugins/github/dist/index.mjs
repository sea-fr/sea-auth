// src/index.ts
import { SeaAuthAuthenticationError, definePlugin } from "sea-auth";
function createGitHubProvider(options) {
  return {
    id: "github",
    name: "GitHub",
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    authorizationUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    userInfoUrl: "https://api.github.com/user",
    redirectUri: options.redirectUri,
    scopes: options.scopes ?? ["read:user", "user:email"],
    oidc: false,
    fetchUserProfile: async (tokens, fetchImpl) => {
      const headers = {
        authorization: `Bearer ${tokens.accessToken}`,
        accept: "application/vnd.github+json",
        "user-agent": "sea-auth-github-provider"
      };
      const userRes = await fetchImpl("https://api.github.com/user", { method: "GET", headers });
      if (!userRes.ok) {
        throw new SeaAuthAuthenticationError(
          "AUTH_TOKEN_INVALID",
          `GitHub user profile request failed (${userRes.status}).`
        );
      }
      const rawUser = await userRes.json();
      const rawId = rawUser["id"];
      if (typeof rawId !== "number" && typeof rawId !== "string") {
        throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "GitHub profile missing id.");
      }
      let email = null;
      let emailVerified = false;
      const emailsRes = await fetchImpl("https://api.github.com/user/emails", {
        method: "GET",
        headers
      });
      if (emailsRes.ok) {
        const list = await emailsRes.json();
        if (Array.isArray(list)) {
          const typed = list.filter(
            (item) => Boolean(item) && typeof item === "object" && typeof item.email === "string"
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
      if (!email && typeof rawUser["email"] === "string") {
        email = rawUser["email"];
        emailVerified = false;
      }
      return {
        accountId: String(rawId),
        email,
        emailVerified,
        name: typeof rawUser["name"] === "string" ? rawUser["name"] : typeof rawUser["login"] === "string" ? rawUser["login"] : null,
        avatarUrl: typeof rawUser["avatar_url"] === "string" ? rawUser["avatar_url"] : null,
        raw: rawUser
      };
    }
  };
}
function githubPlugin(options) {
  const provider = createGitHubProvider(options);
  return definePlugin({
    id: "github",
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
        path: "/oauth/github/authorize",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const redirectTo = reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await oauth.createAuthorizationUrl({
            providerId: "github",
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
        path: "/oauth/github/callback",
        handler: async (reqCtx, pluginCtx) => {
          const oauth = pluginCtx.getExtension("oauth");
          const result = await oauth.handleCallback({
            providerId: "github",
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
  createGitHubProvider,
  githubPlugin
};
//# sourceMappingURL=index.mjs.map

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
  assertSafeProviderUrl: () => assertSafeProviderUrl,
  base64UrlToBytes: () => base64UrlToBytes,
  computePkceChallengeS256: () => computePkceChallengeS256,
  createMemoryOAuthStateStore: () => createMemoryOAuthStateStore,
  generatePkcePair: () => generatePkcePair,
  oauthPlugin: () => oauthPlugin,
  verifyOidcIdToken: () => verifyOidcIdToken,
  verifyPkceS256: () => verifyPkceS256
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth3 = require("sea-auth");

// src/oidc.ts
var import_sea_auth2 = require("sea-auth");

// src/pkce.ts
var import_sea_auth = require("sea-auth");
function base64UrlToBytes(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  return (0, import_sea_auth.base64ToBytes)(normalized);
}
async function computePkceChallengeS256(codeVerifier) {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return (0, import_sea_auth.bytesToBase64Url)(new Uint8Array(digest));
}
async function generatePkcePair() {
  const codeVerifier = (0, import_sea_auth.generateSecureToken)(32);
  const codeChallenge = await computePkceChallengeS256(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256"
  };
}
async function verifyPkceS256(codeVerifier, expectedChallenge) {
  const actual = await computePkceChallengeS256(codeVerifier);
  return (0, import_sea_auth.constantTimeEqual)(actual, expectedChallenge);
}
var PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./
];
function assertSafeProviderUrl(rawUrl, allowLocalhost = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `Invalid OAuth provider URL: "${rawUrl}".`
    );
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:") {
    if (!(allowLocalhost && parsed.protocol === "http:" && isLoopback)) {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        `OAuth provider endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "OAuth provider URL must not contain embedded credentials."
    );
  }
  if (isLoopback && !allowLocalhost) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "OAuth provider URL cannot target loopback addresses."
    );
  }
  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_ORIGIN_NOT_TRUSTED",
          "OAuth provider URL cannot target private or link-local metadata networks."
        );
      }
    }
    if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:") || host === "[::]") {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        "OAuth provider URL cannot target private IPv6 ranges."
      );
    }
  }
  return parsed;
}

// src/oidc.ts
var ALLOWED_OIDC_ALGS = /* @__PURE__ */ new Set(["RS256", "ES256", "PS256"]);
var CLOCK_SKEW_SECONDS = 60;
var jwksCache = /* @__PURE__ */ new Map();
function decodeJsonSegment(segment) {
  try {
    const bytes = base64UrlToBytes(segment);
    const json = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(json);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Not a JSON object");
    }
    return parsed;
  } catch {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Malformed OIDC ID token segment.");
  }
}
function getWebCryptoImportAlgorithm(alg, jwk) {
  if (alg === "RS256") {
    return {
      importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      verifyAlg: { name: "RSASSA-PKCS1-v1_5" }
    };
  }
  if (alg === "PS256") {
    return {
      importAlg: { name: "RSA-PSS", hash: "SHA-256" },
      verifyAlg: { name: "RSA-PSS", saltLength: 32 }
    };
  }
  if (alg === "ES256") {
    const crv = jwk.crv ?? "P-256";
    if (crv !== "P-256") {
      throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", `Unsupported EC curve "${crv}" for ES256.`);
    }
    return {
      importAlg: { name: "ECDSA", namedCurve: "P-256" },
      verifyAlg: { name: "ECDSA", hash: "SHA-256" }
    };
  }
  throw new import_sea_auth2.SeaAuthSecurityError("SECURITY_SUSPICIOUS_ACTIVITY", `Disallowed OIDC JWT algorithm "${alg}".`);
}
async function resolveJwksKeys(options, forceRefresh = false) {
  if (options.staticKeys && options.staticKeys.length > 0) {
    return options.staticKeys;
  }
  if (!options.jwksUri) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "OIDC provider is missing jwksUri for ID token signature verification."
    );
  }
  const nowMs = Date.now();
  const cached = jwksCache.get(options.jwksUri);
  if (!forceRefresh && cached && cached.expiresAt > nowMs) {
    return cached.keys;
  }
  const safeUrl = assertSafeProviderUrl(options.jwksUri, options.allowLocalhost === true);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const response = await fetchFn(safeUrl.toString(), {
    method: "GET",
    headers: { accept: "application/json" }
  });
  if (!response.ok) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `Failed to fetch OIDC JWKS (${response.status}).`
    );
  }
  const body = await response.json();
  if (!Array.isArray(body.keys)) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid JWKS document.");
  }
  const keys = body.keys.filter(
    (k) => Boolean(k) && typeof k === "object"
  );
  jwksCache.set(options.jwksUri, {
    keys,
    expiresAt: nowMs + 5 * 60 * 1e3
  });
  return keys;
}
async function verifySignatureWithKey(alg, jwk, signingInput, signature) {
  const { importAlg, verifyAlg } = getWebCryptoImportAlgorithm(alg, jwk);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    jwk,
    importAlg,
    false,
    ["verify"]
  );
  return globalThis.crypto.subtle.verify(
    verifyAlg,
    cryptoKey,
    signature,
    signingInput
  );
}
async function verifyOidcIdToken(options) {
  const parts = options.idToken.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid JWT compact serialization.");
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJsonSegment(headerB64);
  if (typeof header.alg !== "string" || !ALLOWED_OIDC_ALGS.has(header.alg)) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `Disallowed OIDC ID token algorithm: "${String(header.alg)}".`
    );
  }
  const claims = decodeJsonSegment(payloadB64);
  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1e3);
  if (typeof claims.sub !== "string" || claims.sub.trim().length === 0) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", 'OIDC ID token missing "sub" claim.');
  }
  const normIss = (v) => v.endsWith("/") ? v.slice(0, -1) : v;
  if (typeof claims.iss !== "string" || normIss(claims.iss) !== normIss(options.expectedIssuer)) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "OIDC ID token issuer mismatch.");
  }
  const audMatches = Array.isArray(claims.aud) ? claims.aud.includes(options.expectedAudience) : claims.aud === options.expectedAudience;
  if (!audMatches) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "OIDC ID token audience mismatch.");
  }
  if (typeof claims.exp !== "number" || claims.exp + CLOCK_SKEW_SECONDS < nowSec) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED", "OIDC ID token has expired.");
  }
  if (typeof claims["nbf"] === "number" && claims["nbf"] - CLOCK_SKEW_SECONDS > nowSec) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "OIDC ID token is not yet valid.");
  }
  if (typeof claims.nonce !== "string" || !(0, import_sea_auth2.constantTimeEqual)(claims.nonce, options.expectedNonce)) {
    throw new import_sea_auth2.SeaAuthSecurityError("SECURITY_CSRF_FAILED", "OIDC ID token nonce mismatch.");
  }
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToBytes(signatureB64);
  const kid = typeof header.kid === "string" ? header.kid : void 0;
  let keys = await resolveJwksKeys(options, false);
  let candidates = kid ? keys.filter((k) => k.kid === kid) : keys;
  if (candidates.length === 0 && kid && !options.staticKeys) {
    keys = await resolveJwksKeys(options, true);
    candidates = keys.filter((k) => k.kid === kid);
  }
  if (candidates.length === 0) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "No matching signing key found in OIDC JWKS."
    );
  }
  let verified = false;
  for (const key of candidates) {
    try {
      if (await verifySignatureWithKey(header.alg, key, signingInput, signature)) {
        verified = true;
        break;
      }
    } catch {
    }
  }
  if (!verified) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "OIDC ID token cryptographic signature verification failed."
    );
  }
  return claims;
}

// src/index.ts
function createMemoryOAuthStateStore() {
  const entries = /* @__PURE__ */ new Map();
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
    }
  };
}
function validateProviderConfig(provider, allowLocalhost) {
  if (!provider.id || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(provider.id)) {
    throw new import_sea_auth3.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Invalid OAuth provider id "${provider.id}".`
    );
  }
  if (!provider.clientId || provider.clientId.trim().length === 0) {
    throw new import_sea_auth3.SeaAuthConfigError(
      "CONFIG_INVALID",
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
    if (parsedRedirect.protocol !== "https:" && parsedRedirect.protocol !== "http:") {
      throw new Error("Invalid scheme");
    }
  } catch {
    throw new import_sea_auth3.SeaAuthConfigError(
      "CONFIG_INVALID",
      `OAuth provider "${provider.id}" has an invalid redirectUri.`
    );
  }
}
async function exchangeAuthorizationCode(provider, code, codeVerifier, fetchImpl, allowLocalhost) {
  const tokenUrl = assertSafeProviderUrl(provider.tokenUrl, allowLocalhost);
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: provider.redirectUri,
    code_verifier: codeVerifier
  });
  const headers = {
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json"
  };
  if (provider.tokenAuthMethod === "client_secret_basic" && provider.clientSecret) {
    const credentialsBytes = new TextEncoder().encode(`${provider.clientId}:${provider.clientSecret}`);
    const basic = (0, import_sea_auth3.bytesToBase64)(credentialsBytes);
    headers["authorization"] = `Basic ${basic}`;
  } else {
    form.set("client_id", provider.clientId);
    if (provider.clientSecret) {
      form.set("client_secret", provider.clientSecret);
    }
  }
  const res = await fetchImpl(tokenUrl.toString(), {
    method: "POST",
    headers,
    body: form.toString()
  });
  if (!res.ok) {
    throw new import_sea_auth3.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `OAuth token exchange failed for "${provider.id}" (${res.status}).`
    );
  }
  const body = await res.json();
  const accessToken = body["access_token"];
  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw new import_sea_auth3.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `OAuth provider "${provider.id}" did not return an access_token.`
    );
  }
  return {
    accessToken,
    ...typeof body["token_type"] === "string" ? { tokenType: body["token_type"] } : {},
    ...typeof body["refresh_token"] === "string" ? { refreshToken: body["refresh_token"] } : {},
    ...typeof body["id_token"] === "string" ? { idToken: body["id_token"] } : {},
    ...typeof body["scope"] === "string" ? { scope: body["scope"] } : {},
    ...typeof body["expires_in"] === "number" ? { expiresIn: body["expires_in"] } : {}
  };
}
async function fetchDefaultUserProfile(provider, tokens, fetchImpl, allowLocalhost) {
  if (!provider.userInfoUrl) {
    throw new import_sea_auth3.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `OAuth provider "${provider.id}" requires either id_token or userInfoUrl.`
    );
  }
  const safeUrl = assertSafeProviderUrl(provider.userInfoUrl, allowLocalhost);
  const res = await fetchImpl(safeUrl.toString(), {
    method: "GET",
    headers: {
      authorization: `Bearer ${tokens.accessToken}`,
      accept: "application/json"
    }
  });
  if (!res.ok) {
    throw new import_sea_auth3.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `Failed to load OAuth user profile from "${provider.id}" (${res.status}).`
    );
  }
  const raw = await res.json();
  const rawId = raw["sub"] ?? raw["id"];
  if (typeof rawId !== "string" && typeof rawId !== "number") {
    throw new import_sea_auth3.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `OAuth user profile from "${provider.id}" is missing a subject identifier.`
    );
  }
  const email = typeof raw["email"] === "string" ? raw["email"] : null;
  const emailVerified = raw["email_verified"] === true || raw["verified_email"] === true;
  const name = typeof raw["name"] === "string" ? raw["name"] : null;
  const avatarUrl = typeof raw["picture"] === "string" ? raw["picture"] : null;
  return {
    accountId: String(rawId),
    email,
    emailVerified,
    name,
    avatarUrl,
    raw
  };
}
function oauthPlugin(options = {}) {
  const providers = /* @__PURE__ */ new Map();
  const stateStore = options.stateStore ?? createMemoryOAuthStateStore();
  const stateTtlSeconds = options.stateTtlSeconds ?? 600;
  const allowVerifiedEmailAutoLink = options.allowVerifiedEmailAutoLink === true;
  const allowLocalhost = options.allowLocalhostEndpoints === true;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  for (const provider of options.providers ?? []) {
    validateProviderConfig(provider, allowLocalhost);
    providers.set(provider.id, provider);
  }
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new import_sea_auth3.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "OAuth plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth3.isCoreDatabaseAdapter)(db) || !db.accounts) {
      throw new import_sea_auth3.SeaAuthError(
        "DATABASE_NOT_CONFIGURED",
        "OAuth plugin requires a CoreDatabaseAdapter with an accounts repository."
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new import_sea_auth3.SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!(0, import_sea_auth3.isCoreDatabaseAdapter)(db)) {
          throw new import_sea_auth3.SeaAuthError("DATABASE_NOT_CONFIGURED", "OAuth plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const ext = {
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
      async createAuthorizationUrl(input) {
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new import_sea_auth3.SeaAuthValidationError(
            "VALIDATION_FAILED",
            `Unknown OAuth provider "${input.providerId}".`
          );
        }
        const safeRedirectTo = input.redirectTo !== void 0 ? (0, import_sea_auth3.validateRedirectUrl)(input.redirectTo, ctx.config.trustedOrigins) : void 0;
        const pkce = await generatePkcePair();
        const rawState = (0, import_sea_auth3.generateSecureToken)(32);
        const nonce = (0, import_sea_auth3.generateSecureToken)(24);
        const expiresAt = new Date(Date.now() + stateTtlSeconds * 1e3);
        await stateStore.set({
          stateHash: (0, import_sea_auth3.hashTokenVerifier)(rawState),
          providerId: provider.id,
          codeVerifier: pkce.codeVerifier,
          nonce,
          redirectUri: provider.redirectUri,
          ...safeRedirectTo !== void 0 ? { redirectTo: safeRedirectTo } : {},
          ...input.linkUserId !== void 0 ? { linkUserId: input.linkUserId } : {},
          expiresAt
        });
        const authUrl = new URL(provider.authorizationUrl);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("client_id", provider.clientId);
        authUrl.searchParams.set("redirect_uri", provider.redirectUri);
        authUrl.searchParams.set("scope", provider.scopes.join(" "));
        authUrl.searchParams.set("state", rawState);
        authUrl.searchParams.set("code_challenge", pkce.codeChallenge);
        authUrl.searchParams.set("code_challenge_method", "S256");
        if (provider.oidc !== false && provider.scopes.includes("openid")) {
          authUrl.searchParams.set("nonce", nonce);
        }
        if (provider.authorizationParams) {
          for (const [k, v] of Object.entries(provider.authorizationParams)) {
            authUrl.searchParams.set(k, v);
          }
        }
        return {
          url: authUrl.toString(),
          state: rawState,
          expiresAt
        };
      },
      async handleCallback(input) {
        const { db, sessions } = requireRuntime();
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new import_sea_auth3.SeaAuthValidationError(
            "VALIDATION_FAILED",
            `Unknown OAuth provider "${input.providerId}".`
          );
        }
        if (!input.code || !input.state) {
          throw new import_sea_auth3.SeaAuthAuthenticationError(
            "AUTH_TOKEN_INVALID",
            "OAuth callback requires both code and state parameters."
          );
        }
        const stateRecord = await stateStore.consume((0, import_sea_auth3.hashTokenVerifier)(input.state), /* @__PURE__ */ new Date());
        if (!stateRecord) {
          throw new import_sea_auth3.SeaAuthSecurityError(
            "SECURITY_CSRF_FAILED",
            "OAuth state is invalid, expired, or has already been consumed."
          );
        }
        if (stateRecord.providerId !== provider.id) {
          throw new import_sea_auth3.SeaAuthSecurityError(
            "SECURITY_CSRF_FAILED",
            "OAuth state does not belong to the requested provider."
          );
        }
        const tokens = await exchangeAuthorizationCode(
          provider,
          input.code,
          stateRecord.codeVerifier,
          fetchImpl,
          allowLocalhost
        );
        let profile;
        if (provider.oidc && tokens.idToken) {
          if (!provider.issuer) {
            throw new import_sea_auth3.SeaAuthConfigError(
              "CONFIG_INVALID",
              `OIDC provider "${provider.id}" must configure "issuer".`
            );
          }
          const claims = await verifyOidcIdToken({
            idToken: tokens.idToken,
            expectedIssuer: provider.issuer,
            expectedAudience: provider.clientId,
            expectedNonce: stateRecord.nonce,
            ...provider.jwksUri !== void 0 ? { jwksUri: provider.jwksUri } : {},
            ...options.staticJwks?.[provider.id] !== void 0 ? { staticKeys: options.staticJwks[provider.id] } : {},
            fetchImpl,
            allowLocalhost
          });
          profile = {
            accountId: claims.sub,
            email: typeof claims.email === "string" ? claims.email : null,
            emailVerified: claims.email_verified === true,
            name: typeof claims.name === "string" ? claims.name : null,
            avatarUrl: typeof claims.picture === "string" ? claims.picture : null,
            raw: claims
          };
        } else if (provider.oidc && !tokens.idToken) {
          throw new import_sea_auth3.SeaAuthAuthenticationError(
            "AUTH_TOKEN_INVALID",
            `OIDC provider "${provider.id}" did not return an id_token.`
          );
        } else if (provider.fetchUserProfile) {
          profile = await provider.fetchUserProfile(tokens, fetchImpl);
        } else {
          profile = await fetchDefaultUserProfile(provider, tokens, fetchImpl, allowLocalhost);
        }
        const accountsRepo = db.accounts;
        const existingAccount = await accountsRepo.findByProviderAccount(
          provider.id,
          profile.accountId
        );
        let userRecord = null;
        let isNewUser = false;
        let linkedAccountRecord = existingAccount;
        if (stateRecord.linkUserId) {
          if (existingAccount && existingAccount.userId !== stateRecord.linkUserId) {
            throw new import_sea_auth3.SeaAuthAuthenticationError(
              "AUTH_EMAIL_ALREADY_EXISTS",
              "This external account is already linked to another user."
            );
          }
          userRecord = await db.users.findById(stateRecord.linkUserId);
          if (!userRecord) {
            throw new import_sea_auth3.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
          }
          if (!existingAccount) {
            linkedAccountRecord = await accountsRepo.create({
              id: (0, import_sea_auth3.generateId)("acc"),
              userId: userRecord.id,
              providerId: provider.id,
              accountId: profile.accountId,
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken ?? null,
              idToken: tokens.idToken ?? null,
              accessTokenExpiresAt: tokens.expiresIn !== void 0 ? new Date(Date.now() + tokens.expiresIn * 1e3) : null,
              scope: tokens.scope ?? provider.scopes.join(" ")
            });
          } else {
            linkedAccountRecord = await accountsRepo.update(existingAccount.id, {
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken ?? existingAccount.refreshToken,
              idToken: tokens.idToken ?? existingAccount.idToken,
              scope: tokens.scope ?? existingAccount.scope
            });
          }
        } else if (existingAccount) {
          userRecord = await db.users.findById(existingAccount.userId);
          if (!userRecord) {
            throw new import_sea_auth3.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
          }
          linkedAccountRecord = await accountsRepo.update(existingAccount.id, {
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken ?? existingAccount.refreshToken,
            idToken: tokens.idToken ?? existingAccount.idToken,
            accessTokenExpiresAt: tokens.expiresIn !== void 0 ? new Date(Date.now() + tokens.expiresIn * 1e3) : existingAccount.accessTokenExpiresAt,
            scope: tokens.scope ?? existingAccount.scope
          });
        } else {
          const normalizedEmail = profile.email ? (0, import_sea_auth3.normalizeAndValidateEmail)(profile.email) : null;
          if (!normalizedEmail) {
            throw new import_sea_auth3.SeaAuthAuthenticationError(
              "AUTH_EMAIL_NOT_VERIFIED",
              `OAuth provider "${provider.id}" did not supply a valid email address.`
            );
          }
          const existingUser = await db.users.findByEmail(normalizedEmail);
          if (existingUser) {
            if (!allowVerifiedEmailAutoLink || !profile.emailVerified || !existingUser.emailVerified) {
              throw new import_sea_auth3.SeaAuthAuthenticationError(
                "AUTH_EMAIL_ALREADY_EXISTS",
                "An account with this email already exists. Sign in first to link this provider."
              );
            }
            userRecord = existingUser;
          } else {
            userRecord = await db.users.create({
              id: (0, import_sea_auth3.generateId)("usr"),
              email: normalizedEmail,
              emailVerified: profile.emailVerified,
              name: (0, import_sea_auth3.normalizeName)(profile.name),
              passwordHash: null,
              passwordUpdatedAt: null,
              ...profile.avatarUrl ? { metadata: { avatarUrl: profile.avatarUrl } } : {}
            });
            isNewUser = true;
          }
          linkedAccountRecord = await accountsRepo.create({
            id: (0, import_sea_auth3.generateId)("acc"),
            userId: userRecord.id,
            providerId: provider.id,
            accountId: profile.accountId,
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken ?? null,
            idToken: tokens.idToken ?? null,
            accessTokenExpiresAt: tokens.expiresIn !== void 0 ? new Date(Date.now() + tokens.expiresIn * 1e3) : null,
            scope: tokens.scope ?? provider.scopes.join(" ")
          });
        }
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: { authMethod: `oauth:${provider.id}` }
        });
        const acc = linkedAccountRecord;
        return {
          user: (0, import_sea_auth3.toPublicUser)(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          linkedAccount: {
            id: acc.id,
            providerId: acc.providerId,
            accountId: acc.accountId,
            scope: acc.scope,
            createdAt: acc.createdAt
          },
          ...stateRecord.redirectTo !== void 0 ? { redirectTo: stateRecord.redirectTo } : {}
        };
      },
      async listAccounts(userId) {
        const { db } = requireRuntime();
        const rows = await db.accounts.findByUserId(userId);
        return rows.map((row) => ({
          id: row.id,
          providerId: row.providerId,
          accountId: row.accountId,
          scope: row.scope,
          createdAt: row.createdAt
        }));
      },
      async unlinkAccount(userId, providerId, accountId) {
        const { db } = requireRuntime();
        const user = await db.users.findById(userId);
        if (!user) return false;
        const linked = await db.accounts.findByUserId(userId);
        const target = linked.find((a) => a.providerId === providerId && a.accountId === accountId);
        if (!target) return false;
        if (!user.passwordHash && linked.length <= 1) {
          throw new import_sea_auth3.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "Cannot unlink the last authentication method without setting a password first."
          );
        }
        return db.accounts.delete(target.id);
      }
    };
    extensionRef = ext;
    return ext;
  }
  const routes = [];
  for (const provider of providers.values()) {
    routes.push(
      {
        method: "GET",
        path: `/oauth/${provider.id}/authorize`,
        description: `Initiate OAuth 2.0 PKCE S256 flow for ${provider.name}`,
        handler: async (reqCtx) => {
          const redirectTo = reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await extensionRef.createAuthorizationUrl({
            providerId: provider.id,
            ...redirectTo !== void 0 ? { redirectTo } : {}
          });
          return new Response(null, {
            status: 302,
            headers: {
              location: started.url,
              "cache-control": "no-store"
            }
          });
        }
      },
      {
        method: "GET",
        path: `/oauth/${provider.id}/callback`,
        description: `Handle OAuth 2.0 / OIDC callback for ${provider.name}`,
        handler: async (reqCtx) => {
          const code = reqCtx.url.searchParams.get("code") ?? "";
          const state = reqCtx.url.searchParams.get("state") ?? "";
          const result = await extensionRef.handleCallback({
            providerId: provider.id,
            code,
            state,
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
            JSON.stringify({
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              linkedAccount: result.linkedAccount
            }),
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
    );
  }
  return (0, import_sea_auth3.definePlugin)({
    id: "oauth",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    routes,
    extend: createExtension
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  assertSafeProviderUrl,
  base64UrlToBytes,
  computePkceChallengeS256,
  createMemoryOAuthStateStore,
  generatePkcePair,
  oauthPlugin,
  verifyOidcIdToken,
  verifyPkceS256
});
//# sourceMappingURL=index.cjs.map

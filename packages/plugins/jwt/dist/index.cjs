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
  assertSafeJwksUrl: () => assertSafeJwksUrl,
  createMemoryJwtKeyStore: () => createMemoryJwtKeyStore,
  createRemoteJwksVerifier: () => createRemoteJwksVerifier,
  generateManagedSigningKey: () => generateManagedSigningKey,
  jwtPlugin: () => jwtPlugin,
  signJwtAccessToken: () => signJwtAccessToken,
  verifyJwtAccessToken: () => verifyJwtAccessToken
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth2 = require("sea-auth");

// src/crypto-jwt.ts
var import_sea_auth = require("sea-auth");
var ALLOWED_JWT_ALGS = /* @__PURE__ */ new Set(["EdDSA", "ES256"]);
var PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./
];
function decodeBase64Url(input) {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid Base64URL encoding in JWT.");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  return (0, import_sea_auth.base64ToBytes)(normalized);
}
function encodeJsonBase64Url(value) {
  const json = JSON.stringify(value);
  return (0, import_sea_auth.bytesToBase64Url)(new TextEncoder().encode(json));
}
function decodeJsonSegment(segment, label) {
  try {
    const bytes = decodeBase64Url(segment);
    const json = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(json);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Segment is not a JSON object");
    }
    return parsed;
  } catch {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", `Malformed JWT ${label} segment.`);
  }
}
function assertSafeJwksUrl(rawUrl, allowLocalhost = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new import_sea_auth.SeaAuthSecurityError("SECURITY_ORIGIN_NOT_TRUSTED", `Invalid JWKS URL: "${rawUrl}".`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:") {
    if (!(allowLocalhost && parsed.protocol === "http:" && isLoopback)) {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        `JWKS endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "JWKS URL must not contain embedded credentials."
    );
  }
  if (isLoopback && !allowLocalhost) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "JWKS URL cannot target loopback addresses."
    );
  }
  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_ORIGIN_NOT_TRUSTED",
          "JWKS URL cannot target private or link-local metadata networks."
        );
      }
    }
    if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:") || host === "[::]") {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        "JWKS URL cannot target private IPv6 networks."
      );
    }
  }
  return parsed;
}
async function generateManagedSigningKey(options) {
  const now = options.now ?? /* @__PURE__ */ new Date();
  const kid = (0, import_sea_auth.generateId)("kid");
  let keyPair;
  if (options.alg === "EdDSA") {
    keyPair = await globalThis.crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"]
    );
  } else {
    keyPair = await globalThis.crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
  }
  const exportedPub = await globalThis.crypto.subtle.exportKey(
    "jwk",
    keyPair.publicKey
  );
  const exportedPriv = await globalThis.crypto.subtle.exportKey(
    "jwk",
    keyPair.privateKey
  );
  if (!exportedPub.x || options.alg === "ES256" && !exportedPub.y) {
    throw new Error("Generated Web Crypto JWK is missing required public coordinate fields.");
  }
  const publicJwk = options.alg === "EdDSA" ? {
    kty: "OKP",
    crv: "Ed25519",
    x: exportedPub.x,
    kid,
    use: "sig",
    alg: "EdDSA"
  } : {
    kty: "EC",
    crv: "P-256",
    x: exportedPub.x,
    ...exportedPub.y !== void 0 ? { y: exportedPub.y } : {},
    kid,
    use: "sig",
    alg: "ES256"
  };
  const privateJwk = {
    ...exportedPriv,
    alg: options.alg,
    use: "sig"
  };
  const rotateAfterAt = new Date(now.getTime() + options.rotationIntervalSeconds * 1e3);
  const expiresAt = new Date(
    rotateAfterAt.getTime() + options.gracePeriodSeconds * 1e3
  );
  return {
    kid,
    alg: options.alg,
    status: "active",
    publicJwk,
    privateJwk,
    createdAt: now,
    rotateAfterAt,
    expiresAt
  };
}
async function signJwtAccessToken(key, claims) {
  const headerB64 = encodeJsonBase64Url({
    alg: key.alg,
    typ: "at+jwt",
    kid: key.kid
  });
  const payloadB64 = encodeJsonBase64Url(claims);
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const importAlg = key.alg === "EdDSA" ? { name: "Ed25519" } : { name: "ECDSA", namedCurve: "P-256" };
  const signAlg = key.alg === "EdDSA" ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    key.privateJwk,
    importAlg,
    false,
    ["sign"]
  );
  const signatureBuffer = await globalThis.crypto.subtle.sign(
    signAlg,
    privateKey,
    signingInput
  );
  const signatureB64 = (0, import_sea_auth.bytesToBase64Url)(new Uint8Array(signatureBuffer));
  return `${headerB64}.${payloadB64}.${signatureB64}`;
}
async function verifySignatureWithPublicJwk(alg, jwk, signingInput, signature) {
  if (jwk.alg !== alg) {
    return false;
  }
  let importAlg;
  let verifyAlg;
  if (alg === "EdDSA") {
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
      return false;
    }
    importAlg = { name: "Ed25519" };
    verifyAlg = { name: "Ed25519" };
  } else {
    if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
      return false;
    }
    importAlg = { name: "ECDSA", namedCurve: "P-256" };
    verifyAlg = { name: "ECDSA", hash: "SHA-256" };
  }
  const sanitizedJwk = {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    ...jwk.y !== void 0 ? { y: jwk.y } : {}
  };
  const publicKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    sanitizedJwk,
    importAlg,
    false,
    ["verify"]
  );
  return globalThis.crypto.subtle.verify(
    verifyAlg,
    publicKey,
    signature,
    signingInput
  );
}
async function verifyJwtAccessToken(params) {
  const parts = typeof params.token === "string" ? params.token.trim().split(".") : [];
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid JWT serialization.");
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJsonSegment(headerB64, "header");
  if (header["jwk"] !== void 0 || header["jku"] !== void 0 || header["x5u"] !== void 0 || header["x5c"] !== void 0) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Embedded key headers (jwk/jku/x5u/x5c) are forbidden in JWT tokens."
    );
  }
  const alg = header["alg"];
  const allowedAlgs = new Set(
    (params.allowedAlgorithms ?? ["EdDSA", "ES256"]).filter((a) => ALLOWED_JWT_ALGS.has(a))
  );
  if (typeof alg !== "string" || !allowedAlgs.has(alg)) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `Disallowed or unsupported JWT algorithm: "${String(alg)}".`
    );
  }
  if (header["typ"] !== void 0 && header["typ"] !== "JWT" && header["typ"] !== "at+jwt") {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Unexpected JWT typ header.");
  }
  const claims = decodeJsonSegment(payloadB64, "payload");
  const clockSkew = Math.min(Math.max(params.clockSkewSeconds ?? 15, 0), 60);
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1e3);
  if (typeof claims.sub !== "string" || claims.sub.trim().length === 0) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", 'JWT missing valid "sub" claim.');
  }
  if (params.expectedIssuer !== void 0) {
    const norm = (s) => s.endsWith("/") ? s.slice(0, -1) : s;
    if (typeof claims.iss !== "string" || norm(claims.iss) !== norm(params.expectedIssuer)) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "JWT issuer mismatch.");
    }
  }
  if (params.expectedAudience !== void 0) {
    const audMatches = Array.isArray(claims.aud) ? claims.aud.includes(params.expectedAudience) : claims.aud === params.expectedAudience;
    if (!audMatches) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "JWT audience mismatch.");
    }
  }
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", 'JWT missing numeric "exp" claim.');
  }
  if (claims.exp + clockSkew <= nowSec) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED", "JWT access token has expired.");
  }
  if (claims.nbf !== void 0) {
    if (typeof claims.nbf !== "number" || claims.nbf - clockSkew > nowSec) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "JWT access token is not yet valid.");
    }
  }
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = decodeBase64Url(signatureB64);
  const kid = typeof header["kid"] === "string" ? header["kid"] : void 0;
  const candidates = kid ? params.keys.filter((k) => k.kid === kid && k.alg === alg) : params.keys.filter((k) => k.alg === alg);
  if (candidates.length === 0) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "No matching signing key found in JWKS."
    );
  }
  let verified = false;
  for (const key of candidates) {
    try {
      if (await verifySignatureWithPublicJwk(alg, key, signingInput, signature)) {
        verified = true;
        break;
      }
    } catch {
    }
  }
  if (!verified) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "JWT cryptographic signature verification failed."
    );
  }
  return claims;
}
function createRemoteJwksVerifier(options) {
  const safeUrl = assertSafeJwksUrl(options.jwksUri, options.allowLocalhost === true);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const cacheTtlMs = Math.max(10, options.cacheTtlSeconds ?? 300) * 1e3;
  let cachedKeys = [];
  let cacheExpiresAt = 0;
  let lastForcedRefreshAt = 0;
  async function refreshKeys() {
    const res = await fetchFn(safeUrl.toString(), {
      method: "GET",
      headers: { accept: "application/json" }
    });
    if (!res.ok) {
      throw new import_sea_auth.SeaAuthAuthenticationError(
        "AUTH_TOKEN_INVALID",
        `Failed to fetch remote JWKS (${res.status}).`
      );
    }
    const body = await res.json();
    if (!Array.isArray(body.keys)) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Remote JWKS document is invalid.");
    }
    cachedKeys = body.keys.filter(
      (k) => Boolean(k) && typeof k === "object" && typeof k.kid === "string" && typeof k.x === "string"
    );
    cacheExpiresAt = Date.now() + cacheTtlMs;
    return cachedKeys;
  }
  async function verify(token, nowSeconds) {
    const now = Date.now();
    if (cachedKeys.length === 0 || now >= cacheExpiresAt) {
      await refreshKeys();
    }
    try {
      return await verifyJwtAccessToken({
        token,
        keys: cachedKeys,
        expectedIssuer: options.expectedIssuer,
        expectedAudience: options.expectedAudience,
        ...options.allowedAlgorithms !== void 0 ? { allowedAlgorithms: options.allowedAlgorithms } : {},
        ...options.clockSkewSeconds !== void 0 ? { clockSkewSeconds: options.clockSkewSeconds } : {},
        ...nowSeconds !== void 0 ? { nowSeconds } : {}
      });
    } catch (err) {
      if (err instanceof import_sea_auth.SeaAuthAuthenticationError && err.message.includes("No matching signing key") && now - lastForcedRefreshAt >= 5e3) {
        lastForcedRefreshAt = now;
        await refreshKeys();
        return verifyJwtAccessToken({
          token,
          keys: cachedKeys,
          expectedIssuer: options.expectedIssuer,
          expectedAudience: options.expectedAudience,
          ...options.allowedAlgorithms !== void 0 ? { allowedAlgorithms: options.allowedAlgorithms } : {},
          ...options.clockSkewSeconds !== void 0 ? { clockSkewSeconds: options.clockSkewSeconds } : {},
          ...nowSeconds !== void 0 ? { nowSeconds } : {}
        });
      }
      throw err;
    }
  }
  return { verify, refreshKeys };
}

// src/store.ts
function createMemoryJwtKeyStore() {
  const keys = /* @__PURE__ */ new Map();
  return {
    listKeys() {
      return Array.from(keys.values()).sort(
        (a, b) => b.createdAt.getTime() - a.createdAt.getTime()
      );
    },
    saveKey(key) {
      keys.set(key.kid, key);
    },
    deleteKey(kid) {
      keys.delete(kid);
    }
  };
}

// src/index.ts
function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });
}
function parseCookies(cookieHeader) {
  const map = /* @__PURE__ */ new Map();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}
async function resolveAuthenticatedSession(headers, ctx) {
  const db = (0, import_sea_auth2.isCoreDatabaseAdapter)(ctx.config.database) ? ctx.config.database : void 0;
  if (!db) return null;
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies((0, import_sea_auth2.readHeader)(headers, "cookie") ?? null);
  let rawToken = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;
  if (!rawToken && ctx.config.session.allowBearerToken) {
    const authz = (0, import_sea_auth2.readHeader)(headers, "authorization");
    if (authz && authz.toLowerCase().startsWith("bearer ")) {
      rawToken = authz.slice(7).trim();
    }
  }
  if (!rawToken) return null;
  const verifier = ctx.config.session.hashVerifier ? (0, import_sea_auth2.hashTokenVerifier)(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now()) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  if (!user) return null;
  return { userId: user.id, email: user.email, sessionId: session.id };
}
function jwtPlugin(options = {}) {
  const defaultAlg = options.algorithm ?? "EdDSA";
  const acceptedAlgs = options.acceptedAlgorithms ?? ["EdDSA", "ES256"];
  const accessTokenTtlSeconds = options.accessTokenTtlSeconds ?? 900;
  const rotationIntervalSeconds = options.rotationIntervalSeconds ?? 7 * 86400;
  const gracePeriodSeconds = Math.max(options.gracePeriodSeconds ?? 3600, accessTokenTtlSeconds * 2);
  const clockSkewSeconds = options.clockSkewSeconds ?? 15;
  const keyStore = options.keyStore ?? createMemoryJwtKeyStore();
  const enableRoutes = options.enableRoutes !== false;
  let runtimeCtx;
  let extensionRef;
  let rotationPromise;
  function requireContext() {
    if (!runtimeCtx) {
      throw new import_sea_auth2.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "JWT plugin is not initialized.");
    }
    return runtimeCtx;
  }
  function resolveIssuer(ctx) {
    return options.issuer ?? ctx.config.trustedOrigins[0] ?? "https://sea-auth.local";
  }
  function resolveDefaultAudience() {
    return options.audience ?? "sea-auth-api";
  }
  async function pruneExpiredKeys(now) {
    const all = await keyStore.listKeys();
    const activeOrGrace = [];
    for (const key of all) {
      if (key.status !== "active" && key.expiresAt.getTime() <= now.getTime()) {
        await keyStore.deleteKey(key.kid);
      } else {
        activeOrGrace.push(key);
      }
    }
    return activeOrGrace;
  }
  async function performRotateKeys(ctx) {
    const now = /* @__PURE__ */ new Date();
    const existing = await pruneExpiredKeys(now);
    const previousActive = existing.find((k) => k.status === "active");
    if (previousActive) {
      await keyStore.saveKey({
        ...previousActive,
        status: "verify_only",
        expiresAt: new Date(now.getTime() + gracePeriodSeconds * 1e3)
      });
    }
    const freshKey = await generateManagedSigningKey({
      alg: defaultAlg,
      rotationIntervalSeconds,
      gracePeriodSeconds,
      now
    });
    await keyStore.saveKey(freshKey);
    const remaining = await pruneExpiredKeys(now);
    await ctx.events.emit("jwt:key_rotated", {
      newKid: freshKey.kid,
      ...previousActive !== void 0 ? { previousKid: previousActive.kid } : {},
      alg: freshKey.alg,
      timestamp: now.getTime()
    });
    return {
      activeKey: freshKey,
      totalKeys: remaining.length
    };
  }
  async function ensureActiveSigningKey(ctx) {
    const now = /* @__PURE__ */ new Date();
    const keys = await pruneExpiredKeys(now);
    const active = keys.find((k) => k.status === "active");
    if (active && active.rotateAfterAt.getTime() > now.getTime()) {
      return active;
    }
    if (!rotationPromise) {
      rotationPromise = performRotateKeys(ctx).then((res) => res.activeKey).finally(() => {
        rotationPromise = void 0;
      });
    }
    return rotationPromise;
  }
  function buildExtension(ctx) {
    runtimeCtx = ctx;
    const ext = {
      async issueToken(input) {
        const currentCtx = requireContext();
        const subject = typeof input.subject === "string" ? input.subject.trim() : "";
        if (!subject) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", 'JWT "subject" is required.');
        }
        const ttlSeconds = input.expiresInSeconds ?? accessTokenTtlSeconds;
        if (!Number.isFinite(ttlSeconds) || ttlSeconds < 30 || ttlSeconds > 86400) {
          throw new import_sea_auth2.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "JWT expiresInSeconds must be between 30 and 86400 seconds."
          );
        }
        const activeKey = await ensureActiveSigningKey(currentCtx);
        const nowSec = Math.floor(Date.now() / 1e3);
        const expSec = nowSec + Math.floor(ttlSeconds);
        const jti = (0, import_sea_auth2.generateId)("jti");
        const customClaims = { ...input.claims ?? {} };
        delete customClaims["sub"];
        delete customClaims["iss"];
        delete customClaims["aud"];
        delete customClaims["exp"];
        delete customClaims["iat"];
        delete customClaims["nbf"];
        delete customClaims["jti"];
        const claims = {
          ...customClaims,
          sub: subject,
          iss: resolveIssuer(currentCtx),
          aud: input.audience ?? resolveDefaultAudience(),
          iat: nowSec,
          nbf: nowSec,
          exp: expSec,
          jti,
          ...input.sessionId !== void 0 ? { sid: input.sessionId } : {},
          ...input.email !== void 0 ? { email: input.email } : {},
          ...input.organizationId !== void 0 ? { org_id: input.organizationId } : {},
          ...input.scope !== void 0 ? { scope: input.scope } : {}
        };
        const token = await signJwtAccessToken(activeKey, claims);
        await currentCtx.events.emit("jwt:issued", {
          jti,
          subject,
          kid: activeKey.kid,
          alg: activeKey.alg,
          expiresAt: expSec * 1e3,
          timestamp: Date.now()
        });
        return {
          token,
          tokenType: "Bearer",
          expiresIn: Math.floor(ttlSeconds),
          expiresAt: new Date(expSec * 1e3),
          kid: activeKey.kid,
          alg: activeKey.alg,
          jti
        };
      },
      async verifyToken(input) {
        const currentCtx = requireContext();
        const opts = typeof input === "string" ? { token: input } : input;
        await ensureActiveSigningKey(currentCtx);
        const allKeys = await keyStore.listKeys();
        const publicKeys = allKeys.filter((k) => k.status !== "retired").map((k) => k.publicJwk);
        const defaultAud = resolveDefaultAudience();
        const fallbackExpectedAudience = Array.isArray(defaultAud) ? defaultAud[0] : defaultAud;
        try {
          const verified = await verifyJwtAccessToken({
            token: opts.token,
            keys: publicKeys,
            expectedIssuer: opts.expectedIssuer ?? resolveIssuer(currentCtx),
            expectedAudience: opts.expectedAudience ?? fallbackExpectedAudience,
            allowedAlgorithms: opts.allowedAlgorithms ?? acceptedAlgs,
            clockSkewSeconds: opts.clockSkewSeconds ?? clockSkewSeconds,
            ...opts.nowSeconds !== void 0 ? { nowSeconds: opts.nowSeconds } : {}
          });
          await currentCtx.events.emit("jwt:verified", {
            jti: verified.jti,
            subject: verified.sub,
            timestamp: Date.now()
          });
          return verified;
        } catch (err) {
          await currentCtx.events.emit("jwt:rejected", {
            reason: err instanceof Error ? err.message : "JWT verification failed",
            timestamp: Date.now()
          });
          throw err;
        }
      },
      async getJwks(forceRotateCheck = true) {
        const currentCtx = requireContext();
        if (forceRotateCheck) {
          await ensureActiveSigningKey(currentCtx);
        }
        const keys = await pruneExpiredKeys(/* @__PURE__ */ new Date());
        return {
          keys: keys.filter((k) => k.status !== "retired").map((k) => k.publicJwk)
        };
      },
      async rotateKeys() {
        const currentCtx = requireContext();
        const res = await performRotateKeys(currentCtx);
        return {
          activeKey: res.activeKey.publicJwk,
          totalKeys: res.totalKeys
        };
      }
    };
    extensionRef = ext;
    return ext;
  }
  const routes = enableRoutes ? [
    {
      method: "GET",
      path: "/.well-known/jwks.json",
      description: "Public JSON Web Key Set (JWKS) for stateless microservice JWT verification",
      handler: async () => {
        const jwks = await extensionRef.getJwks(true);
        return jsonResponse(jwks, 200, {
          "cache-control": "public, max-age=300"
        });
      }
    },
    {
      method: "POST",
      path: "/jwt/token",
      requireAuth: true,
      description: "Exchange an authenticated Sea Auth session for a short-lived signed JWT access token",
      handler: async (reqCtx, pluginCtx) => {
        const authSession = await resolveAuthenticatedSession(reqCtx.headers, pluginCtx);
        if (!authSession) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        const customClaims = options.defineClaims ? await options.defineClaims(authSession) : void 0;
        const issued = await extensionRef.issueToken({
          subject: authSession.userId,
          sessionId: authSession.sessionId,
          email: authSession.email,
          ...typeof body["audience"] === "string" ? { audience: body["audience"] } : {},
          ...typeof body["scope"] === "string" ? { scope: body["scope"] } : {},
          ...typeof body["organizationId"] === "string" ? { organizationId: body["organizationId"] } : {},
          ...customClaims !== void 0 ? { claims: customClaims } : {}
        });
        return jsonResponse(issued, 200);
      }
    },
    {
      method: "POST",
      path: "/jwt/verify",
      description: "Verify a compact JWT access token against active and grace-period JWKS keys",
      handler: async (reqCtx) => {
        const body = await reqCtx.request.json().catch(() => ({}));
        const authz = (0, import_sea_auth2.readHeader)(reqCtx.headers, "authorization");
        const bearer = authz && authz.toLowerCase().startsWith("bearer ") ? authz.slice(7).trim() : "";
        const token = typeof body["token"] === "string" ? body["token"] : bearer;
        const claims = await extensionRef.verifyToken({
          token,
          ...typeof body["audience"] === "string" ? { expectedAudience: body["audience"] } : {}
        });
        return jsonResponse({ valid: true, claims }, 200);
      }
    },
    {
      method: "POST",
      path: "/jwt/rotate",
      requireAuth: true,
      description: "Rotate the active JWT signing key while retaining previous public keys in JWKS grace window",
      handler: async (reqCtx, pluginCtx) => {
        const authSession = await resolveAuthenticatedSession(reqCtx.headers, pluginCtx);
        if (!authSession) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        if (options.canRotateKeys) {
          const allowed = await options.canRotateKeys(authSession.userId);
          if (!allowed) {
            throw new import_sea_auth2.SeaAuthAuthorizationError(
              "AUTHZ_FORBIDDEN",
              "You are not authorized to rotate signing keys."
            );
          }
        }
        const rotated = await extensionRef.rotateKeys();
        return jsonResponse(rotated, 200);
      }
    }
  ] : [];
  return (0, import_sea_auth2.definePlugin)({
    id: "jwt",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    validateConfig(opts) {
      if (opts.algorithm !== void 0 && opts.algorithm !== "EdDSA" && opts.algorithm !== "ES256") {
        throw new import_sea_auth2.SeaAuthConfigError(
          "CONFIG_INVALID",
          'JWT algorithm must be "EdDSA" or "ES256".'
        );
      }
      if (opts.accessTokenTtlSeconds !== void 0 && (opts.accessTokenTtlSeconds < 30 || opts.accessTokenTtlSeconds > 86400)) {
        throw new import_sea_auth2.SeaAuthConfigError(
          "CONFIG_DURATION_INVALID",
          "JWT accessTokenTtlSeconds must be between 30 and 86400 seconds."
        );
      }
    },
    extend: buildExtension,
    hooks: {
      async onInit(ctx) {
        await ensureActiveSigningKey(ctx);
      }
    },
    routes
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  assertSafeJwksUrl,
  createMemoryJwtKeyStore,
  createRemoteJwksVerifier,
  generateManagedSigningKey,
  jwtPlugin,
  signJwtAccessToken,
  verifyJwtAccessToken
});
//# sourceMappingURL=index.cjs.map

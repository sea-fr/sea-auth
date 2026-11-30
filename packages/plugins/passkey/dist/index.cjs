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
  base64UrlToBytes: () => base64UrlToBytes,
  createMemoryPasskeyStore: () => createMemoryPasskeyStore,
  normalizeEcdsaP256Signature: () => normalizeEcdsaP256Signature,
  passkeyPlugin: () => passkeyPlugin,
  verifyAuthenticatorData: () => verifyAuthenticatorData,
  verifyClientDataJSON: () => verifyClientDataJSON,
  verifyWebAuthnAssertionSignature: () => verifyWebAuthnAssertionSignature
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth2 = require("sea-auth");

// src/webauthn.ts
var import_sea_auth = require("sea-auth");
function base64UrlToBytes(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  return (0, import_sea_auth.base64ToBytes)(normalized);
}
function verifyClientDataJSON(params) {
  const rawBytes = base64UrlToBytes(params.clientDataJSONBase64Url);
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Malformed WebAuthn clientDataJSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid WebAuthn clientDataJSON object.");
  }
  const data = parsed;
  if (data["type"] !== params.expectedType) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `Unexpected WebAuthn ceremony type "${String(data["type"])}".`
    );
  }
  if (typeof data["challenge"] !== "string" || !(0, import_sea_auth.constantTimeEqual)(data["challenge"], params.expectedChallenge)) {
    throw new import_sea_auth.SeaAuthSecurityError("SECURITY_CSRF_FAILED", "WebAuthn challenge mismatch.");
  }
  if (typeof data["origin"] !== "string" || !params.expectedOrigins.includes(data["origin"])) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `WebAuthn origin "${String(data["origin"])}" is not in expectedOrigins.`
    );
  }
  return {
    rawBytes,
    parsed: {
      type: params.expectedType,
      challenge: data["challenge"],
      origin: data["origin"],
      ...typeof data["crossOrigin"] === "boolean" ? { crossOrigin: data["crossOrigin"] } : {}
    }
  };
}
async function verifyAuthenticatorData(params) {
  const rawBytes = base64UrlToBytes(params.authenticatorDataBase64Url);
  if (rawBytes.length < 37) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "WebAuthn authenticatorData is shorter than the required 37 bytes."
    );
  }
  const rpIdHash = rawBytes.slice(0, 32);
  const expectedHash = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(params.expectedRpId))
  );
  if (!(0, import_sea_auth.constantTimeEqual)(rpIdHash, expectedHash)) {
    throw new import_sea_auth.SeaAuthSecurityError("SECURITY_ORIGIN_NOT_TRUSTED", "WebAuthn RP ID hash mismatch.");
  }
  const flags = rawBytes[32] ?? 0;
  const userPresent = (flags & 1) !== 0;
  const userVerified = (flags & 4) !== 0;
  const backupEligible = (flags & 8) !== 0;
  const backupState = (flags & 16) !== 0;
  if (!userPresent) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "WebAuthn User Presence (UP) flag is not set.");
  }
  if (params.requireUserVerification && !userVerified) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "WebAuthn User Verification (UV) flag is required."
    );
  }
  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  const signCount = view.getUint32(33, false);
  return {
    rawBytes,
    parsed: {
      rpIdHash,
      flags,
      userPresent,
      userVerified,
      backupEligible,
      backupState,
      signCount
    }
  };
}
function normalizeEcdsaP256Signature(signature) {
  const looksLikeDerSequence = signature.length >= 8 && signature[0] === 48 && signature[1] === signature.length - 2 && signature[2] === 2;
  if (signature.length === 64 && !looksLikeDerSequence) {
    return signature;
  }
  if (signature[0] !== 48) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid ECDSA signature encoding.");
  }
  let offset = 2;
  if ((signature[1] ?? 0) & 128) {
    offset = 2 + ((signature[1] ?? 0) & 127);
  }
  if (signature[offset] !== 2) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid ASN.1 ECDSA r component.");
  }
  const rLen = signature[offset + 1] ?? 0;
  const rBytes = signature.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;
  if (signature[offset] !== 2) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid ASN.1 ECDSA s component.");
  }
  const sLen = signature[offset + 1] ?? 0;
  const sBytes = signature.slice(offset + 2, offset + 2 + sLen);
  const toFixed32 = (input) => {
    let trimmed = input;
    while (trimmed.length > 32 && trimmed[0] === 0) {
      trimmed = trimmed.slice(1);
    }
    if (trimmed.length > 32) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "ECDSA coordinate exceeds 32 bytes.");
    }
    const out2 = new Uint8Array(32);
    out2.set(trimmed, 32 - trimmed.length);
    return out2;
  };
  const out = new Uint8Array(64);
  out.set(toFixed32(rBytes), 0);
  out.set(toFixed32(sBytes), 32);
  return out;
}
async function verifyWebAuthnAssertionSignature(params) {
  const spkiBytes = base64UrlToBytes(params.publicKeySpkiBase64Url);
  const rawSig = base64UrlToBytes(params.signatureBase64Url);
  const clientDataHash = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", params.clientDataBytes)
  );
  const signedPayload = new Uint8Array(params.authenticatorDataBytes.length + clientDataHash.length);
  signedPayload.set(params.authenticatorDataBytes, 0);
  signedPayload.set(clientDataHash, params.authenticatorDataBytes.length);
  if (params.algorithm === -7) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const p1363Sig = normalizeEcdsaP256Signature(rawSig);
    return globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      cryptoKey,
      p1363Sig,
      signedPayload
    );
  }
  if (params.algorithm === -257) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return globalThis.crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      cryptoKey,
      rawSig,
      signedPayload
    );
  }
  throw new import_sea_auth.SeaAuthAuthenticationError(
    "AUTH_TOKEN_INVALID",
    `Unsupported WebAuthn COSE algorithm "${String(params.algorithm)}".`
  );
}

// src/index.ts
function toSummary(rec) {
  return {
    id: rec.id,
    credentialId: rec.credentialId,
    deviceName: rec.deviceName,
    algorithm: rec.algorithm,
    transports: [...rec.transports],
    backupEligible: rec.backupEligible,
    backupState: rec.backupState,
    createdAt: rec.createdAt,
    lastUsedAt: rec.lastUsedAt
  };
}
function createMemoryPasskeyStore() {
  const challenges = /* @__PURE__ */ new Map();
  const credentials = /* @__PURE__ */ new Map();
  return {
    saveChallenge: (rec) => {
      challenges.set(rec.id, rec);
    },
    consumeChallenge: (id, now) => {
      const existing = challenges.get(id);
      if (!existing) return null;
      challenges.delete(id);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    },
    saveCredential: (rec) => {
      credentials.set(rec.credentialId, rec);
    },
    findCredentialById: (credId) => credentials.get(credId) ?? null,
    listCredentialsByUser: (userId) => Array.from(credentials.values()).filter((c) => c.userId === userId),
    updateCredential: (credId, patch) => {
      const existing = credentials.get(credId);
      if (!existing) return null;
      const updated = { ...existing, ...patch };
      credentials.set(credId, updated);
      return updated;
    },
    deleteCredential: (credId, userId) => {
      const existing = credentials.get(credId);
      if (!existing || existing.userId !== userId) return false;
      credentials.delete(credId);
      return true;
    }
  };
}
function passkeyPlugin(options) {
  const store = options.store ?? createMemoryPasskeyStore();
  const userVerification = options.userVerification ?? "preferred";
  const challengeTtlSeconds = options.challengeTtlSeconds ?? 300;
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new import_sea_auth2.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "Passkey plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
      throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "Passkey plugin requires a CoreDatabaseAdapter.");
    }
    const expectedOrigins = options.expectedOrigins && options.expectedOrigins.length > 0 ? options.expectedOrigins : runtimeCtx.config.trustedOrigins;
    return { ctx: runtimeCtx, db, sessions: sessionManager, expectedOrigins };
  }
  async function requireAuthenticatedUser(headers) {
    const { sessions } = requireRuntime();
    const current = await sessions.validateSession({ headers });
    if (!current) {
      throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    return { userId: current.user.id, email: current.user.email, name: current.user.name };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new import_sea_auth2.SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
          throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "Passkey plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const ext = {
      async generateRegistrationOptions(input) {
        const { db } = requireRuntime();
        const user = await db.users.findById(input.userId);
        if (!user) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
        }
        const existing = await store.listCredentialsByUser(user.id);
        const challengeId = (0, import_sea_auth2.generateId)("pkc");
        const challenge = (0, import_sea_auth2.generateSecureToken)(32);
        await store.saveChallenge({
          id: challengeId,
          challenge,
          ceremony: "registration",
          userId: user.id,
          expiresAt: new Date(Date.now() + challengeTtlSeconds * 1e3)
        });
        return {
          challengeId,
          options: {
            challenge,
            rp: { id: options.rpId, name: options.rpName },
            user: {
              id: user.id,
              name: input.userName ?? user.email,
              displayName: input.userDisplayName ?? user.name ?? user.email
            },
            pubKeyCredParams: [
              { type: "public-key", alg: -7 },
              { type: "public-key", alg: -257 }
            ],
            timeout: challengeTtlSeconds * 1e3,
            attestation: "none",
            authenticatorSelection: {
              residentKey: "preferred",
              userVerification
            },
            excludeCredentials: existing.map((c) => ({ type: "public-key", id: c.credentialId }))
          }
        };
      },
      async verifyRegistration(input) {
        const { expectedOrigins } = requireRuntime();
        const challengeRec = await store.consumeChallenge(input.challengeId, /* @__PURE__ */ new Date());
        if (!challengeRec || challengeRec.ceremony !== "registration" || challengeRec.userId !== input.userId) {
          throw new import_sea_auth2.SeaAuthSecurityError("SECURITY_CSRF_FAILED", "Passkey registration challenge is invalid or expired.");
        }
        verifyClientDataJSON({
          clientDataJSONBase64Url: input.clientDataJSON,
          expectedType: "webauthn.create",
          expectedChallenge: challengeRec.challenge,
          expectedOrigins
        });
        const { parsed: authData } = await verifyAuthenticatorData({
          authenticatorDataBase64Url: input.authenticatorData,
          expectedRpId: options.rpId,
          requireUserVerification: userVerification === "required"
        });
        const existing = await store.findCredentialById(input.credentialId);
        if (existing) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "This passkey credential is already registered.");
        }
        const record = {
          id: (0, import_sea_auth2.generateId)("psk"),
          credentialId: input.credentialId,
          userId: input.userId,
          publicKeySpki: input.publicKeySpki,
          algorithm: input.algorithm,
          signCount: authData.signCount,
          deviceName: (input.deviceName ?? "Passkey Device").trim().slice(0, 80),
          transports: input.transports ? [...input.transports] : ["internal"],
          backupEligible: authData.backupEligible,
          backupState: authData.backupState,
          createdAt: /* @__PURE__ */ new Date(),
          lastUsedAt: null
        };
        await store.saveCredential(record);
        return toSummary(record);
      },
      async generateAuthenticationOptions(input) {
        const allowList = input?.userId ? await store.listCredentialsByUser(input.userId) : [];
        const challengeId = (0, import_sea_auth2.generateId)("pka");
        const challenge = (0, import_sea_auth2.generateSecureToken)(32);
        await store.saveChallenge({
          id: challengeId,
          challenge,
          ceremony: "authentication",
          ...input?.userId !== void 0 ? { userId: input.userId } : {},
          expiresAt: new Date(Date.now() + challengeTtlSeconds * 1e3)
        });
        return {
          challengeId,
          options: {
            challenge,
            rpId: options.rpId,
            timeout: challengeTtlSeconds * 1e3,
            userVerification,
            allowCredentials: allowList.map((c) => ({ type: "public-key", id: c.credentialId }))
          }
        };
      },
      async verifyAuthentication(input) {
        const { db, sessions, expectedOrigins } = requireRuntime();
        const challengeRec = await store.consumeChallenge(input.challengeId, /* @__PURE__ */ new Date());
        if (!challengeRec || challengeRec.ceremony !== "authentication") {
          throw new import_sea_auth2.SeaAuthSecurityError("SECURITY_CSRF_FAILED", "Passkey authentication challenge is invalid or expired.");
        }
        const credential = await store.findCredentialById(input.credentialId);
        if (!credential) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
        }
        if (challengeRec.userId && credential.userId !== challengeRec.userId) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
        }
        const { rawBytes: clientDataBytes } = verifyClientDataJSON({
          clientDataJSONBase64Url: input.clientDataJSON,
          expectedType: "webauthn.get",
          expectedChallenge: challengeRec.challenge,
          expectedOrigins
        });
        const { rawBytes: authenticatorDataBytes, parsed: authData } = await verifyAuthenticatorData({
          authenticatorDataBase64Url: input.authenticatorData,
          expectedRpId: options.rpId,
          requireUserVerification: userVerification === "required"
        });
        const sigValid = await verifyWebAuthnAssertionSignature({
          publicKeySpkiBase64Url: credential.publicKeySpki,
          algorithm: credential.algorithm,
          authenticatorDataBytes,
          clientDataBytes,
          signatureBase64Url: input.signature
        });
        if (!sigValid) {
          throw new import_sea_auth2.SeaAuthAuthenticationError(
            "AUTH_INVALID_CREDENTIALS",
            "Passkey cryptographic signature verification failed."
          );
        }
        if ((credential.signCount > 0 || authData.signCount > 0) && authData.signCount <= credential.signCount) {
          throw new import_sea_auth2.SeaAuthSecurityError(
            "SECURITY_SUSPICIOUS_ACTIVITY",
            "Passkey authenticator signature counter did not advance (possible cloned authenticator)."
          );
        }
        const updatedCred = await store.updateCredential(credential.credentialId, {
          signCount: authData.signCount,
          backupState: authData.backupState,
          lastUsedAt: /* @__PURE__ */ new Date()
        }) ?? credential;
        const userRecord = await db.users.findById(credential.userId);
        if (!userRecord) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
        }
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: {
            authMethod: "passkey",
            passkeyId: updatedCred.id,
            deviceName: updatedCred.deviceName
          }
        });
        return {
          user: (0, import_sea_auth2.toPublicUser)(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          passkey: toSummary(updatedCred)
        };
      },
      async listPasskeys(userId) {
        const rows = await store.listCredentialsByUser(userId);
        return rows.map(toSummary);
      },
      async renamePasskey(userId, credentialId, deviceName) {
        const existing = await store.findCredentialById(credentialId);
        if (!existing || existing.userId !== userId) return null;
        const cleanName = deviceName.trim().slice(0, 80);
        if (!cleanName) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Device name cannot be empty.");
        }
        const updated = await store.updateCredential(credentialId, { deviceName: cleanName });
        return updated ? toSummary(updated) : null;
      },
      async deletePasskey(userId, credentialId) {
        return store.deleteCredential(credentialId, userId);
      }
    };
    extensionRef = ext;
    return ext;
  }
  return (0, import_sea_auth2.definePlugin)({
    id: "passkey",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    validateConfig(opts) {
      if (!opts?.rpId || opts.rpId.trim().length === 0) {
        throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", 'Passkey plugin requires a non-empty "rpId".');
      }
      if (!opts?.rpName || opts.rpName.trim().length === 0) {
        throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", 'Passkey plugin requires a non-empty "rpName".');
      }
    },
    extend: createExtension,
    routes: [
      {
        method: "POST",
        path: "/passkey/register/options",
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const result = await extensionRef.generateRegistrationOptions({
            userId: user.userId,
            userName: user.email,
            ...user.name ? { userDisplayName: user.name } : {}
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/passkey/register/verify",
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["challengeId"] !== "string" || typeof body["credentialId"] !== "string" || typeof body["publicKeySpki"] !== "string" || body["algorithm"] !== -7 && body["algorithm"] !== -257 || typeof body["clientDataJSON"] !== "string" || typeof body["authenticatorData"] !== "string") {
            throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Missing required passkey registration fields.");
          }
          const summary = await extensionRef.verifyRegistration({
            userId: user.userId,
            challengeId: body["challengeId"],
            credentialId: body["credentialId"],
            publicKeySpki: body["publicKeySpki"],
            algorithm: body["algorithm"],
            clientDataJSON: body["clientDataJSON"],
            authenticatorData: body["authenticatorData"],
            ...typeof body["deviceName"] === "string" ? { deviceName: body["deviceName"] } : {},
            ...Array.isArray(body["transports"]) ? { transports: body["transports"].filter((t) => typeof t === "string") } : {}
          });
          return new Response(JSON.stringify({ passkey: summary }), {
            status: 201,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/passkey/authenticate/options",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          const result = await extensionRef.generateAuthenticationOptions(
            typeof body["userId"] === "string" ? { userId: body["userId"] } : void 0
          );
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/passkey/authenticate/verify",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["challengeId"] !== "string" || typeof body["credentialId"] !== "string" || typeof body["clientDataJSON"] !== "string" || typeof body["authenticatorData"] !== "string" || typeof body["signature"] !== "string") {
            throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Missing required passkey assertion fields.");
          }
          const result = await extensionRef.verifyAuthentication({
            challengeId: body["challengeId"],
            credentialId: body["credentialId"],
            clientDataJSON: body["clientDataJSON"],
            authenticatorData: body["authenticatorData"],
            signature: body["signature"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          return new Response(
            JSON.stringify({ user: result.user, session: result.session, passkey: result.passkey }),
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
      },
      {
        method: "GET",
        path: "/passkey/list",
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const passkeys = await extensionRef.listPasskeys(user.userId);
          return new Response(JSON.stringify({ passkeys }), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      }
    ]
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  base64UrlToBytes,
  createMemoryPasskeyStore,
  normalizeEcdsaP256Signature,
  passkeyPlugin,
  verifyAuthenticatorData,
  verifyClientDataJSON,
  verifyWebAuthnAssertionSignature
});
//# sourceMappingURL=index.cjs.map

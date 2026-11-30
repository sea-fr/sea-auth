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
  buildTotpUri: () => buildTotpUri,
  createMemoryTwoFactorStore: () => createMemoryTwoFactorStore,
  decodeBase32: () => decodeBase32,
  decryptTotpSecret: () => decryptTotpSecret,
  encodeBase32: () => encodeBase32,
  encryptTotpSecret: () => encryptTotpSecret,
  generateHotp: () => generateHotp,
  generateTotp: () => generateTotp,
  generateTotpSecret: () => generateTotpSecret,
  twoFactorPlugin: () => twoFactorPlugin,
  verifyTotp: () => verifyTotp
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth2 = require("sea-auth");

// src/totp.ts
var import_sea_auth = require("sea-auth");
var BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function encodeBase32(bytes) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = value << 8 | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[value << 5 - bits & 31];
  }
  return output;
}
function decodeBase32(input) {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, "");
  const output = new Uint8Array(Math.floor(cleaned.length * 5 / 8));
  let bits = 0;
  let value = 0;
  let index = 0;
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${ch}".`);
    }
    value = value << 5 | idx;
    bits += 5;
    if (bits >= 8) {
      output[index++] = value >>> bits - 8 & 255;
      bits -= 8;
    }
  }
  return output.slice(0, index);
}
function generateTotpSecret(byteLength = 20) {
  return encodeBase32((0, import_sea_auth.generateRandomBytes)(byteLength));
}
async function generateHotp(secretBase32, counter, options = {}) {
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? "SHA-1";
  const keyBytes = decodeBase32(secretBase32);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 4294967296);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: algorithm },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(
    await globalThis.crypto.subtle.sign("HMAC", key, counterBuf)
  );
  const offset = (hmac[hmac.length - 1] ?? 0) & 15;
  const binary = ((hmac[offset] ?? 0) & 127) << 24 | ((hmac[offset + 1] ?? 0) & 255) << 16 | ((hmac[offset + 2] ?? 0) & 255) << 8 | (hmac[offset + 3] ?? 0) & 255;
  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, "0");
}
async function generateTotp(secretBase32, options = {}) {
  const period = options.period ?? 30;
  const nowMs = options.timestampMs ?? Date.now();
  const step = Math.floor(nowMs / 1e3 / period);
  const code = await generateHotp(secretBase32, step, {
    ...options.digits !== void 0 ? { digits: options.digits } : {},
    ...options.algorithm !== void 0 ? { algorithm: options.algorithm } : {}
  });
  return { code, step };
}
async function verifyTotp(secretBase32, candidateCode, options = {}) {
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const windowSize = options.window ?? 1;
  const nowMs = options.timestampMs ?? Date.now();
  const normalized = candidateCode.trim().replace(/\s+/g, "");
  if (normalized.length !== digits || !/^\d+$/.test(normalized)) {
    return { valid: false };
  }
  const baseStep = Math.floor(nowMs / 1e3 / period);
  let matchedStep;
  for (let delta = -windowSize; delta <= windowSize; delta += 1) {
    const step = baseStep + delta;
    if (step < 0) continue;
    const expected = await generateHotp(secretBase32, step, {
      digits,
      ...options.algorithm !== void 0 ? { algorithm: options.algorithm } : {}
    });
    if ((0, import_sea_auth.constantTimeEqual)(normalized, expected)) {
      matchedStep = step;
    }
  }
  return matchedStep !== void 0 ? { valid: true, step: matchedStep } : { valid: false };
}
function buildTotpUri(params) {
  const algMap = {
    "SHA-1": "SHA1",
    "SHA-256": "SHA256",
    "SHA-512": "SHA512"
  };
  const label = `${encodeURIComponent(params.issuer)}:${encodeURIComponent(params.accountName)}`;
  const url = new URL(`otpauth://totp/${label}`);
  url.searchParams.set("secret", params.secret);
  url.searchParams.set("issuer", params.issuer);
  url.searchParams.set("algorithm", algMap[params.algorithm ?? "SHA-1"]);
  url.searchParams.set("digits", String(params.digits ?? 6));
  url.searchParams.set("period", String(params.period ?? 30));
  return url.toString();
}
async function deriveAesGcmKey(masterSecret) {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`sea-auth:2fa:aes-256-gcm:${masterSecret}`)
  );
  return globalThis.crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt"
  ]);
}
async function encryptTotpSecret(plaintextSecret, masterSecret) {
  const key = await deriveAesGcmKey(masterSecret);
  const iv = (0, import_sea_auth.generateRandomBytes)(12);
  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintextSecret)
  );
  return `v1:${(0, import_sea_auth.bytesToBase64)(iv)}:${(0, import_sea_auth.bytesToBase64)(new Uint8Array(encrypted))}`;
}
async function decryptTotpSecret(ciphertext, masterSecret) {
  const parts = ciphertext.split(":");
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) {
    throw new Error("Invalid encrypted TOTP secret payload.");
  }
  const key = await deriveAesGcmKey(masterSecret);
  const iv = (0, import_sea_auth.base64ToBytes)(parts[1]);
  const data = (0, import_sea_auth.base64ToBytes)(parts[2]);
  const decrypted = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    data
  );
  return new TextDecoder().decode(decrypted);
}

// src/index.ts
var BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function generateBackupCodes(count) {
  const codes = [];
  for (let i = 0; i < count; i += 1) {
    const bytes = (0, import_sea_auth2.generateRandomBytes)(8);
    let raw = "";
    for (const b of bytes) {
      raw += BACKUP_ALPHABET[b % BACKUP_ALPHABET.length];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}
function normalizeBackupCode(input) {
  return input.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
}
function hashBackupCode(secret, userId, rawCode) {
  return (0, import_sea_auth2.sha256Hex)(`sea-auth:2fa:backup:${secret}:${userId}:${normalizeBackupCode(rawCode)}`);
}
function createMemoryTwoFactorStore() {
  const records = /* @__PURE__ */ new Map();
  const challenges = /* @__PURE__ */ new Map();
  return {
    get: (userId) => records.get(userId) ?? null,
    save: (record) => {
      records.set(record.userId, record);
    },
    delete: (userId) => {
      records.delete(userId);
    },
    saveChallenge: (record) => {
      challenges.set(record.tokenHash, record);
    },
    consumeChallenge: (tokenHash, now) => {
      const existing = challenges.get(tokenHash);
      if (!existing) return null;
      challenges.delete(tokenHash);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    }
  };
}
function twoFactorPlugin(options = {}) {
  const store = options.store ?? createMemoryTwoFactorStore();
  const rateLimitStore = options.rateLimitStore ?? new import_sea_auth2.MemoryRateLimitStore();
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const algorithm = options.algorithm ?? "SHA-1";
  const windowSize = options.window ?? 1;
  const backupCodeCount = options.backupCodeCount ?? 10;
  const challengeTtlSeconds = options.challengeTtlSeconds ?? 300;
  const maxFailedAttempts = options.maxFailedAttempts ?? 5;
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new import_sea_auth2.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "Two-Factor plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
      throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "Two-Factor plugin requires a CoreDatabaseAdapter.");
    }
    const masterSecret = runtimeCtx.config.secret ?? "sea-auth-dev-2fa-encryption-secret";
    return { ctx: runtimeCtx, db, sessions: sessionManager, masterSecret };
  }
  async function requireAuthenticatedUserId(headers) {
    const { sessions } = requireRuntime();
    const current = await sessions.validateSession({ headers });
    if (!current) {
      throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    return { userId: current.user.id, email: current.user.email };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new import_sea_auth2.SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
          throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "Two-Factor plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const ext = {
      async setup(userId, accountName) {
        const { db, masterSecret } = requireRuntime();
        const user = await db.users.findById(userId);
        if (!user) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
        }
        const secret = generateTotpSecret(20);
        const encryptedSecret = await encryptTotpSecret(secret, masterSecret);
        const now = /* @__PURE__ */ new Date();
        await store.save({
          userId,
          encryptedSecret,
          enabled: false,
          lastUsedStep: null,
          backupCodeHashes: [],
          createdAt: now,
          updatedAt: now
        });
        const uri = buildTotpUri({
          issuer: options.issuer ?? ctx.config.appName,
          accountName: accountName ?? user.email,
          secret,
          digits,
          period,
          algorithm
        });
        return { secret, uri };
      },
      async confirmSetup(userId, code) {
        const { masterSecret } = requireRuntime();
        const record = await store.get(userId);
        if (!record) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Two-factor setup has not been initiated.");
        }
        const secret = await decryptTotpSecret(record.encryptedSecret, masterSecret);
        const check = await verifyTotp(secret, code, { digits, period, algorithm, window: windowSize });
        if (!check.valid || check.step === void 0) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid authenticator verification code.");
        }
        const backupCodes = generateBackupCodes(backupCodeCount);
        const backupCodeHashes = backupCodes.map((c) => hashBackupCode(masterSecret, userId, c));
        await store.save({
          ...record,
          enabled: true,
          lastUsedStep: check.step,
          backupCodeHashes,
          updatedAt: /* @__PURE__ */ new Date()
        });
        return { enabled: true, backupCodes };
      },
      async verifyCode(userId, code) {
        const { masterSecret } = requireRuntime();
        const record = await store.get(userId);
        if (!record || !record.enabled) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Two-factor authentication is not enabled.");
        }
        const rateKey = `2fa:verify:${userId}`;
        const secret = await decryptTotpSecret(record.encryptedSecret, masterSecret);
        const totpCheck = await verifyTotp(secret, code, { digits, period, algorithm, window: windowSize });
        if (totpCheck.valid && totpCheck.step !== void 0) {
          if (record.lastUsedStep !== null && totpCheck.step <= record.lastUsedStep) {
            throw new import_sea_auth2.SeaAuthAuthenticationError(
              "AUTH_TOKEN_REPLAYED",
              "This verification code has already been used. Wait for the next code."
            );
          }
          await store.save({
            ...record,
            lastUsedStep: totpCheck.step,
            updatedAt: /* @__PURE__ */ new Date()
          });
          await rateLimitStore.reset(rateKey);
          return {
            verified: true,
            method: "totp",
            remainingBackupCodes: record.backupCodeHashes.length
          };
        }
        const candidateHash = hashBackupCode(masterSecret, userId, code);
        let matchedIdx = -1;
        for (let i = 0; i < record.backupCodeHashes.length; i += 1) {
          if ((0, import_sea_auth2.constantTimeEqual)(candidateHash, record.backupCodeHashes[i])) {
            matchedIdx = i;
          }
        }
        if (matchedIdx !== -1) {
          const remaining = record.backupCodeHashes.filter((_, idx) => idx !== matchedIdx);
          await store.save({
            ...record,
            backupCodeHashes: remaining,
            updatedAt: /* @__PURE__ */ new Date()
          });
          await rateLimitStore.reset(rateKey);
          return {
            verified: true,
            method: "backup_code",
            remainingBackupCodes: remaining.length
          };
        }
        const hit = await rateLimitStore.increment(rateKey, 900, maxFailedAttempts - 1);
        if (!hit.allowed) {
          throw new import_sea_auth2.SeaAuthSecurityError("SECURITY_RATE_LIMITED");
        }
        throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Invalid two-factor authentication code.");
      },
      async createChallenge(userId) {
        const record = await store.get(userId);
        if (!record || !record.enabled) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Two-factor authentication is not enabled.");
        }
        const challengeToken = (0, import_sea_auth2.generateSecureToken)(32);
        const expiresAt = new Date(Date.now() + challengeTtlSeconds * 1e3);
        await store.saveChallenge({
          tokenHash: (0, import_sea_auth2.hashTokenVerifier)(challengeToken),
          userId,
          expiresAt
        });
        return { challengeToken, expiresAt };
      },
      async verifyChallenge(input) {
        const { db, sessions } = requireRuntime();
        const challenge = await store.consumeChallenge((0, import_sea_auth2.hashTokenVerifier)(input.challengeToken), /* @__PURE__ */ new Date());
        if (!challenge) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Two-factor challenge is invalid or expired.");
        }
        const verified = await ext.verifyCode(challenge.userId, input.code);
        const userRecord = await db.users.findById(challenge.userId);
        if (!userRecord) {
          throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
        }
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: { authMethod: "two-factor", twoFactorVerified: true, twoFactorMethod: verified.method }
        });
        return {
          ...verified,
          user: (0, import_sea_auth2.toPublicUser)(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie
        };
      },
      async regenerateBackupCodes(userId, currentCode) {
        const { masterSecret } = requireRuntime();
        await ext.verifyCode(userId, currentCode);
        const record = await store.get(userId);
        if (!record) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Two-factor authentication is not enabled.");
        }
        const backupCodes = generateBackupCodes(backupCodeCount);
        const backupCodeHashes = backupCodes.map((c) => hashBackupCode(masterSecret, userId, c));
        await store.save({
          ...record,
          backupCodeHashes,
          updatedAt: /* @__PURE__ */ new Date()
        });
        return { backupCodes };
      },
      async disable(userId, currentCode) {
        await ext.verifyCode(userId, currentCode);
        await store.delete(userId);
        return { disabled: true };
      },
      async getStatus(userId) {
        const record = await store.get(userId);
        return {
          enabled: record?.enabled === true,
          remainingBackupCodes: record?.enabled ? record.backupCodeHashes.length : 0
        };
      }
    };
    extensionRef = ext;
    return ext;
  }
  return (0, import_sea_auth2.definePlugin)({
    id: "two-factor",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    extend: createExtension,
    routes: [
      {
        method: "POST",
        path: "/two-factor/setup",
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId, email } = await requireAuthenticatedUserId(reqCtx.headers);
          const result = await extensionRef.setup(userId, email);
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/two-factor/verify-setup",
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId } = await requireAuthenticatedUserId(reqCtx.headers);
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["code"] !== "string") {
            throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", 'Field "code" is required.');
          }
          const result = await extensionRef.confirmSetup(userId, body["code"]);
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/two-factor/verify",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["challengeToken"] !== "string" || typeof body["code"] !== "string") {
            throw new import_sea_auth2.SeaAuthValidationError(
              "VALIDATION_FAILED",
              'Fields "challengeToken" and "code" are required.'
            );
          }
          const result = await extensionRef.verifyChallenge({
            challengeToken: body["challengeToken"],
            code: body["code"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          return new Response(
            JSON.stringify({
              verified: true,
              method: result.method,
              remainingBackupCodes: result.remainingBackupCodes,
              user: result.user,
              session: result.session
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
      },
      {
        method: "POST",
        path: "/two-factor/disable",
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId } = await requireAuthenticatedUserId(reqCtx.headers);
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["code"] !== "string") {
            throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", 'Field "code" is required.');
          }
          const result = await extensionRef.disable(userId, body["code"]);
          return new Response(JSON.stringify(result), {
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
  buildTotpUri,
  createMemoryTwoFactorStore,
  decodeBase32,
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  generateHotp,
  generateTotp,
  generateTotpSecret,
  twoFactorPlugin,
  verifyTotp
});
//# sourceMappingURL=index.cjs.map

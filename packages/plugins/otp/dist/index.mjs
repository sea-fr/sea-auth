// src/index.ts
import {
  MemoryRateLimitStore,
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  constantTimeEqual,
  definePlugin,
  generateId,
  generateRandomBytes,
  generateSecureToken,
  isCoreDatabaseAdapter,
  normalizeAndValidateEmail,
  sha256Hex,
  toPublicUser
} from "sea-auth";
var E164_REGEX = /^\+[1-9]\d{6,14}$/;
function normalizeAndValidatePhone(raw) {
  const cleaned = raw.trim().replace(/[\s()-]/g, "");
  if (!E164_REGEX.test(cleaned)) {
    throw new SeaAuthValidationError(
      "VALIDATION_FAILED",
      "Phone number must be in valid E.164 format (e.g., +628123456789)."
    );
  }
  return cleaned;
}
function generateNumericOtp(digits = 6) {
  if (!Number.isInteger(digits) || digits < 4 || digits > 10) {
    throw new SeaAuthConfigError("CONFIG_INVALID", "OTP digits must be an integer between 4 and 10.");
  }
  let code = "";
  while (code.length < digits) {
    const bytes = generateRandomBytes(digits * 2);
    for (const b of bytes) {
      if (b < 250) {
        code += String(b % 10);
        if (code.length === digits) break;
      }
    }
  }
  return code;
}
function createMemoryOtpStore() {
  const records = /* @__PURE__ */ new Map();
  return {
    save(record) {
      records.set(record.id, record);
    },
    findLatest(channel, identifier, purpose) {
      let latest = null;
      for (const rec of records.values()) {
        if (rec.channel === channel && rec.identifier === identifier && rec.purpose === purpose) {
          if (!latest || rec.createdAt.getTime() >= latest.createdAt.getTime()) {
            latest = rec;
          }
        }
      }
      return latest;
    },
    incrementAttempts(id) {
      const existing = records.get(id);
      if (!existing) return null;
      const updated = { ...existing, attempts: existing.attempts + 1 };
      records.set(id, updated);
      return updated;
    },
    markConsumed(id, now) {
      const existing = records.get(id);
      if (!existing || existing.consumedAt !== null || existing.expiresAt.getTime() <= now.getTime()) {
        return false;
      }
      records.set(id, { ...existing, consumedAt: now });
      return true;
    },
    deleteActive(channel, identifier, purpose) {
      for (const [id, rec] of records.entries()) {
        if (rec.channel === channel && rec.identifier === identifier && rec.purpose === purpose && rec.consumedAt === null) {
          records.delete(id);
        }
      }
    }
  };
}
function hashOtpVerifier(secret, channel, identifier, purpose, salt, code) {
  return sha256Hex(`sea-auth:otp:${secret}:${channel}:${identifier}:${purpose}:${salt}:${code}`);
}
function otpPlugin(options) {
  const store = options.store ?? createMemoryOtpStore();
  const rateLimitStore = options.rateLimitStore ?? new MemoryRateLimitStore();
  const digits = options.digits ?? 6;
  const expiresInSeconds = options.expiresInSeconds ?? 300;
  const maxAttempts = options.maxAttempts ?? 5;
  const resendCooldownSeconds = options.resendCooldownSeconds ?? 30;
  const autoCreateUser = options.autoCreateUser !== false;
  const maxSendsPerHour = options.maxSendsPerHour ?? 10;
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "OTP plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db)) {
      throw new SeaAuthError("DATABASE_NOT_CONFIGURED", "OTP plugin requires a CoreDatabaseAdapter.");
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }
  function normalizeIdentifier(channel, raw) {
    return channel === "email" ? normalizeAndValidateEmail(raw) : normalizeAndValidatePhone(raw);
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError("DATABASE_NOT_CONFIGURED", "OTP plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const hashingKey = ctx.config.secret ?? "sea-auth-dev-otp-key";
    const ext = {
      async send(input) {
        const purpose = input.purpose ?? "sign_in";
        const identifier = normalizeIdentifier(input.channel, input.identifier);
        const deliver = input.channel === "email" ? options.sendEmailOtp : options.sendPhoneOtp;
        if (!deliver) {
          throw new SeaAuthConfigError(
            "CONFIG_INVALID",
            `OTP delivery callback for channel "${input.channel}" is not configured.`
          );
        }
        const rateKey = `otp:send:${input.channel}:${identifier}:${input.ipAddress ?? "unknown"}`;
        const hit = await rateLimitStore.increment(rateKey, 3600, maxSendsPerHour);
        if (!hit.allowed) {
          throw new SeaAuthSecurityError("SECURITY_RATE_LIMITED");
        }
        if (resendCooldownSeconds > 0) {
          const previous = await store.findLatest(input.channel, identifier, purpose);
          if (previous && previous.consumedAt === null && Date.now() - previous.createdAt.getTime() < resendCooldownSeconds * 1e3) {
            throw new SeaAuthSecurityError(
              "SECURITY_RATE_LIMITED",
              "Please wait before requesting another verification code."
            );
          }
        }
        await store.deleteActive(input.channel, identifier, purpose);
        const rawCode = generateNumericOtp(digits);
        const salt = generateSecureToken(16);
        const codeHash = hashOtpVerifier(hashingKey, input.channel, identifier, purpose, salt, rawCode);
        const now = /* @__PURE__ */ new Date();
        const expiresAt = new Date(now.getTime() + expiresInSeconds * 1e3);
        await store.save({
          id: generateId("otp"),
          channel: input.channel,
          identifier,
          purpose,
          salt,
          codeHash,
          attempts: 0,
          maxAttempts,
          expiresAt,
          createdAt: now,
          consumedAt: null
        });
        await deliver({
          channel: input.channel,
          identifier,
          code: rawCode,
          purpose,
          expiresAt
        });
        return { accepted: true };
      },
      async verify(input) {
        const { db, sessions } = requireRuntime();
        const purpose = input.purpose ?? "sign_in";
        const identifier = normalizeIdentifier(input.channel, input.identifier);
        const candidateCode = input.code.trim();
        if (!/^\d{4,10}$/.test(candidateCode)) {
          throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
        }
        const record = await store.findLatest(input.channel, identifier, purpose);
        const now = /* @__PURE__ */ new Date();
        if (!record || record.consumedAt !== null) {
          throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
        }
        if (record.expiresAt.getTime() <= now.getTime()) {
          throw new SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED");
        }
        if (record.attempts >= record.maxAttempts) {
          throw new SeaAuthSecurityError(
            "SECURITY_RATE_LIMITED",
            "Maximum OTP verification attempts exceeded. Please request a new code."
          );
        }
        const candidateHash = hashOtpVerifier(
          hashingKey,
          input.channel,
          identifier,
          purpose,
          record.salt,
          candidateCode
        );
        if (!constantTimeEqual(candidateHash, record.codeHash)) {
          const updated = await store.incrementAttempts(record.id);
          if (updated && updated.attempts >= updated.maxAttempts) {
            await store.deleteActive(input.channel, identifier, purpose);
            throw new SeaAuthSecurityError(
              "SECURITY_RATE_LIMITED",
              "Maximum OTP verification attempts exceeded. Please request a new code."
            );
          }
          throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
        }
        const consumed = await store.markConsumed(record.id, now);
        if (!consumed) {
          throw new SeaAuthAuthenticationError("AUTH_TOKEN_REPLAYED");
        }
        if (purpose !== "sign_in") {
          return { verified: true };
        }
        const lookupEmail = input.channel === "email" ? identifier : `phone_${sha256Hex(identifier).slice(0, 16)}@phone.sea-auth.local`;
        let userRecord = await db.users.findByEmail(lookupEmail);
        let isNewUser = false;
        if (!userRecord) {
          if (!autoCreateUser) {
            throw new SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
          }
          userRecord = await db.users.create({
            id: generateId("usr"),
            email: lookupEmail,
            emailVerified: input.channel === "email",
            name: null,
            passwordHash: null,
            passwordUpdatedAt: null,
            ...input.channel === "phone" ? { metadata: { phone: identifier, phoneVerified: true } } : {}
          });
          isNewUser = true;
        } else if (input.channel === "email" && !userRecord.emailVerified) {
          userRecord = await db.users.update(userRecord.id, { emailVerified: true }) ?? userRecord;
        }
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: { authMethod: `otp:${input.channel}` }
        });
        return {
          verified: true,
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser
        };
      }
    };
    extensionRef = ext;
    return ext;
  }
  return definePlugin({
    id: "otp",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    validateConfig(opts) {
      if (!opts?.sendEmailOtp && !opts?.sendPhoneOtp) {
        throw new SeaAuthConfigError(
          "CONFIG_INVALID",
          'OTP plugin requires at least one of "sendEmailOtp" or "sendPhoneOtp".'
        );
      }
      if (digits < 4 || digits > 10) {
        throw new SeaAuthConfigError("CONFIG_INVALID", "OTP digits must be between 4 and 10.");
      }
    },
    extend: createExtension,
    routes: [
      {
        method: "POST",
        path: "/otp/email/send",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["email"] !== "string") {
            throw new SeaAuthValidationError("VALIDATION_FAILED", 'Field "email" is required.');
          }
          const result = await extensionRef.send({
            channel: "email",
            identifier: body["email"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/otp/email/verify",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["email"] !== "string" || typeof body["code"] !== "string") {
            throw new SeaAuthValidationError("VALIDATION_FAILED", 'Fields "email" and "code" are required.');
          }
          const result = await extensionRef.verify({
            channel: "email",
            identifier: body["email"],
            code: body["code"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          const headers = {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store"
          };
          if (result.setCookie) headers["set-cookie"] = result.setCookie;
          return new Response(
            JSON.stringify({ verified: true, user: result.user, session: result.session }),
            { status: 200, headers }
          );
        }
      },
      {
        method: "POST",
        path: "/otp/phone/send",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["phone"] !== "string") {
            throw new SeaAuthValidationError("VALIDATION_FAILED", 'Field "phone" is required.');
          }
          const result = await extensionRef.send({
            channel: "phone",
            identifier: body["phone"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/otp/phone/verify",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["phone"] !== "string" || typeof body["code"] !== "string") {
            throw new SeaAuthValidationError("VALIDATION_FAILED", 'Fields "phone" and "code" are required.');
          }
          const result = await extensionRef.verify({
            channel: "phone",
            identifier: body["phone"],
            code: body["code"],
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          const headers = {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store"
          };
          if (result.setCookie) headers["set-cookie"] = result.setCookie;
          return new Response(
            JSON.stringify({ verified: true, user: result.user, session: result.session }),
            { status: 200, headers }
          );
        }
      }
    ]
  });
}
function emailOtpPlugin(options) {
  return otpPlugin(options);
}
function phoneOtpPlugin(options) {
  return otpPlugin(options);
}
export {
  createMemoryOtpStore,
  emailOtpPlugin,
  generateNumericOtp,
  normalizeAndValidatePhone,
  otpPlugin,
  phoneOtpPlugin
};
//# sourceMappingURL=index.mjs.map

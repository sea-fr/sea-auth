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
  Argon2idPasswordHasher: () => Argon2idPasswordHasher,
  BruteForceGuard: () => BruteForceGuard,
  CoreAuthService: () => CoreAuthService,
  ERROR_CATALOG: () => ERROR_CATALOG,
  MAX_DURATION_SECONDS: () => MAX_DURATION_SECONDS,
  MIN_SECRET_LENGTH: () => MIN_SECRET_LENGTH,
  MemoryRateLimitStore: () => MemoryRateLimitStore,
  OWASP_ARGON2ID_DEFAULTS: () => OWASP_ARGON2ID_DEFAULTS,
  OWASP_ARGON2ID_MINIMUMS: () => OWASP_ARGON2ID_MINIMUMS,
  PluginManager: () => PluginManager,
  SEA_AUTH_VERSION: () => SEA_AUTH_VERSION,
  SeaAuth: () => SeaAuth,
  SeaAuthAuthenticationError: () => SeaAuthAuthenticationError,
  SeaAuthAuthorizationError: () => SeaAuthAuthorizationError,
  SeaAuthConfigError: () => SeaAuthConfigError,
  SeaAuthDatabaseError: () => SeaAuthDatabaseError,
  SeaAuthEngine: () => SeaAuthEngine,
  SeaAuthError: () => SeaAuthError,
  SeaAuthEventBus: () => SeaAuthEventBus,
  SeaAuthPluginError: () => SeaAuthPluginError,
  SeaAuthSecurityError: () => SeaAuthSecurityError,
  SeaAuthValidationError: () => SeaAuthValidationError,
  SessionManager: () => SessionManager,
  base64ToBytes: () => base64ToBytes,
  bytesToBase64: () => bytesToBase64,
  bytesToBase64Url: () => bytesToBase64Url,
  constantTimeEqual: () => constantTimeEqual,
  createArgon2idHasher: () => createArgon2idHasher,
  createEventBus: () => createEventBus,
  createMemoryAdapter: () => createMemoryAdapter,
  defineConfig: () => defineConfig,
  definePlugin: () => definePlugin,
  extractSessionToken: () => extractSessionToken,
  generateCsrfToken: () => generateCsrfToken,
  generateId: () => generateId,
  generateRandomBytes: () => generateRandomBytes,
  generateSecureToken: () => generateSecureToken,
  hashTokenVerifier: () => hashTokenVerifier,
  isCoreDatabaseAdapter: () => isCoreDatabaseAdapter,
  isSeaAuthError: () => isSeaAuthError,
  normalizeAndValidateEmail: () => normalizeAndValidateEmail,
  normalizeName: () => normalizeName,
  parseCookies: () => parseCookies,
  parseDeviceInfo: () => parseDeviceInfo,
  parseDurationToSeconds: () => parseDurationToSeconds,
  parseSemver: () => parseSemver,
  readHeader: () => readHeader,
  redactConfig: () => redactConfig,
  resolveConfig: () => resolveConfig,
  sanitizeMetadata: () => sanitizeMetadata,
  satisfiesSemverRange: () => satisfiesSemverRange,
  serializeClearCookie: () => serializeClearCookie,
  serializeSessionCookie: () => serializeSessionCookie,
  sha256Hex: () => sha256Hex,
  toPublicSession: () => toPublicSession,
  toPublicUser: () => toPublicUser,
  toSeaAuthError: () => toSeaAuthError,
  validatePasswordPolicy: () => validatePasswordPolicy,
  validateRedirectUrl: () => validateRedirectUrl,
  validateRequestOrigin: () => validateRequestOrigin,
  verifyCsrfToken: () => verifyCsrfToken
});
module.exports = __toCommonJS(index_exports);

// src/version.ts
var SEA_AUTH_VERSION = "0.1.0";

// src/database/adapter.ts
function isCoreDatabaseAdapter(adapter) {
  if (!adapter || typeof adapter !== "object") return false;
  const candidate = adapter;
  return candidate.users !== void 0 && candidate.sessions !== void 0 && candidate.verificationTokens !== void 0;
}
function toPublicUser(user) {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerified,
    name: user.name,
    createdAt: new Date(user.createdAt.getTime()),
    updatedAt: new Date(user.updatedAt.getTime()),
    ...user.passwordUpdatedAt !== void 0 ? { passwordUpdatedAt: user.passwordUpdatedAt ? new Date(user.passwordUpdatedAt.getTime()) : null } : {},
    ...user.metadata !== void 0 ? { metadata: { ...user.metadata } } : {}
  };
}
function toPublicSession(session, isCurrent) {
  return {
    id: session.id,
    userId: session.userId,
    expiresAt: new Date(session.expiresAt.getTime()),
    absoluteExpiresAt: new Date(session.absoluteExpiresAt.getTime()),
    createdAt: new Date(session.createdAt.getTime()),
    lastActiveAt: new Date(session.lastActiveAt.getTime()),
    ipAddress: session.ipAddress ?? null,
    userAgent: session.userAgent ?? null,
    device: session.device ? { ...session.device } : null,
    ...session.metadata !== void 0 ? { metadata: { ...session.metadata } } : {},
    ...isCurrent !== void 0 ? { isCurrent } : {}
  };
}

// src/errors/error-codes.ts
var ERROR_CATALOG = Object.freeze({
  CONFIG_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_SECRET_REQUIRED: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_SECRET_WEAK: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_DURATION_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_ORIGIN_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_BASEPATH_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_COOKIE_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  CONFIG_PASSWORD_POLICY_INVALID: {
    status: 500,
    category: "configuration",
    publicMessage: "Authentication service is misconfigured."
  },
  ENGINE_NOT_INITIALIZED: {
    status: 503,
    category: "lifecycle",
    publicMessage: "Authentication service is starting up."
  },
  ENGINE_ALREADY_CLOSED: {
    status: 503,
    category: "lifecycle",
    publicMessage: "Authentication service is unavailable."
  },
  ENGINE_INVALID_STATE: {
    status: 500,
    category: "lifecycle",
    publicMessage: "Authentication service encountered a lifecycle error."
  },
  VALIDATION_FAILED: {
    status: 400,
    category: "validation",
    publicMessage: "The request payload is invalid."
  },
  VALIDATION_INVALID_EMAIL: {
    status: 400,
    category: "validation",
    publicMessage: "Please provide a valid email address."
  },
  VALIDATION_WEAK_PASSWORD: {
    status: 400,
    category: "validation",
    publicMessage: "The password does not meet security requirements."
  },
  AUTH_INVALID_CREDENTIALS: {
    status: 401,
    category: "authentication",
    publicMessage: "Invalid email or password."
  },
  AUTH_SESSION_NOT_FOUND: {
    status: 401,
    category: "authentication",
    publicMessage: "Authentication is required."
  },
  AUTH_SESSION_EXPIRED: {
    status: 401,
    category: "authentication",
    publicMessage: "Your session has expired. Please sign in again."
  },
  AUTH_SESSION_REVOKED: {
    status: 401,
    category: "authentication",
    publicMessage: "Your session is no longer valid. Please sign in again."
  },
  AUTH_USER_NOT_FOUND: {
    status: 401,
    category: "authentication",
    publicMessage: "Invalid email or password."
  },
  AUTH_EMAIL_ALREADY_EXISTS: {
    status: 409,
    category: "authentication",
    publicMessage: "Unable to complete registration with the provided details."
  },
  AUTH_EMAIL_NOT_VERIFIED: {
    status: 403,
    category: "authentication",
    publicMessage: "Please verify your email address before signing in."
  },
  AUTH_TOKEN_INVALID: {
    status: 400,
    category: "authentication",
    publicMessage: "The verification token is invalid or has expired."
  },
  AUTH_TOKEN_EXPIRED: {
    status: 400,
    category: "authentication",
    publicMessage: "The verification token is invalid or has expired."
  },
  AUTH_TOKEN_REPLAYED: {
    status: 400,
    category: "authentication",
    publicMessage: "The verification token has already been used."
  },
  AUTHZ_FORBIDDEN: {
    status: 403,
    category: "authorization",
    publicMessage: "You do not have permission to perform this action."
  },
  AUTHZ_INSUFFICIENT_PERMISSION: {
    status: 403,
    category: "authorization",
    publicMessage: "You do not have permission to perform this action."
  },
  AUTHZ_TENANT_MISMATCH: {
    status: 403,
    category: "authorization",
    publicMessage: "You do not have access to the requested organization."
  },
  SECURITY_CSRF_FAILED: {
    status: 403,
    category: "security",
    publicMessage: "Request verification failed. Please refresh and try again."
  },
  SECURITY_ORIGIN_NOT_TRUSTED: {
    status: 403,
    category: "security",
    publicMessage: "Request origin is not permitted."
  },
  SECURITY_RATE_LIMITED: {
    status: 429,
    category: "security",
    publicMessage: "Too many requests. Please try again later."
  },
  SECURITY_ACCOUNT_LOCKED: {
    status: 423,
    category: "security",
    publicMessage: "Account is temporarily locked. Please try again later."
  },
  SECURITY_OPEN_REDIRECT_BLOCKED: {
    status: 400,
    category: "security",
    publicMessage: "The requested redirect destination is not permitted."
  },
  SECURITY_SUSPICIOUS_ACTIVITY: {
    status: 403,
    category: "security",
    publicMessage: "Additional verification is required to continue."
  },
  PLUGIN_INVALID: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_ALREADY_REGISTERED: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_NOT_FOUND: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_MISSING_DEPENDENCY: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_CIRCULAR_DEPENDENCY: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_CONFLICT: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_INCOMPATIBLE_CORE: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_ROUTE_COLLISION: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_INIT_FAILED: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_HOOK_FAILED: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  PLUGIN_DESTROY_FAILED: {
    status: 500,
    category: "plugin",
    publicMessage: "Authentication plugin error."
  },
  DATABASE_NOT_CONFIGURED: {
    status: 500,
    category: "database",
    publicMessage: "Authentication storage is unavailable."
  },
  DATABASE_QUERY_FAILED: {
    status: 500,
    category: "database",
    publicMessage: "An internal storage error occurred."
  },
  DATABASE_TRANSACTION_FAILED: {
    status: 500,
    category: "database",
    publicMessage: "An internal storage error occurred."
  },
  DATABASE_CONFLICT: {
    status: 409,
    category: "database",
    publicMessage: "The requested change conflicts with existing data."
  },
  INTERNAL_ERROR: {
    status: 500,
    category: "internal",
    publicMessage: "An unexpected error occurred."
  }
});

// src/errors/sea-auth-error.ts
var SeaAuthError = class extends Error {
  code;
  category;
  status;
  publicMessage;
  details;
  timestamp;
  constructor(code, message, options = {}) {
    const descriptor = ERROR_CATALOG[code];
    super(message ?? descriptor.publicMessage, options.cause !== void 0 ? { cause: options.cause } : void 0);
    this.name = new.target.name;
    this.code = code;
    this.category = descriptor.category;
    this.status = options.status ?? descriptor.status;
    this.publicMessage = options.publicMessage ?? descriptor.publicMessage;
    if (options.details !== void 0) {
      this.details = Object.freeze({ ...options.details });
    }
    this.timestamp = (/* @__PURE__ */ new Date()).toISOString();
    const errorCtor = Error;
    if (typeof errorCtor.captureStackTrace === "function") {
      errorCtor.captureStackTrace(this, new.target);
    }
  }
  /**
   * Returns an HTTP-safe JSON payload stripped of stack traces, internal details,
   * and underlying causes.
   */
  toPublicJSON() {
    return {
      error: {
        code: this.code,
        message: this.publicMessage
      }
    };
  }
};
var SeaAuthConfigError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
var SeaAuthPluginError = class extends SeaAuthError {
  pluginId;
  constructor(code, message, options = {}) {
    super(code, message, options);
    if (options.pluginId !== void 0) {
      this.pluginId = options.pluginId;
    }
  }
};
var SeaAuthValidationError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
var SeaAuthAuthenticationError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
var SeaAuthAuthorizationError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
var SeaAuthSecurityError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
var SeaAuthDatabaseError = class extends SeaAuthError {
  constructor(code, message, options) {
    super(code, message, options);
  }
};
function isSeaAuthError(value) {
  return value instanceof SeaAuthError;
}
function toSeaAuthError(value) {
  if (isSeaAuthError(value)) {
    return value;
  }
  return new SeaAuthError("INTERNAL_ERROR", "An unexpected internal error occurred.", {
    cause: value
  });
}

// src/security/cookies.ts
var SAME_SITE_MAP = Object.freeze({
  strict: "Strict",
  lax: "Lax",
  none: "None"
});
function parseCookies(cookieHeader) {
  const result = /* @__PURE__ */ Object.create(null);
  if (!cookieHeader) {
    return result;
  }
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const eqIndex = pair.indexOf("=");
    if (eqIndex <= 0) continue;
    const rawKey = pair.slice(0, eqIndex).trim();
    const rawVal = pair.slice(eqIndex + 1).trim();
    if (!rawKey || rawKey === "__proto__" || rawKey === "constructor" || rawKey === "prototype") {
      continue;
    }
    if (result[rawKey] !== void 0) continue;
    const unquoted = rawVal.length >= 2 && rawVal.startsWith('"') && rawVal.endsWith('"') ? rawVal.slice(1, -1) : rawVal;
    try {
      result[rawKey] = decodeURIComponent(unquoted);
    } catch {
      result[rawKey] = unquoted;
    }
  }
  return result;
}
function serializeSessionCookie(token, cookieConfig, maxAgeSeconds) {
  const parts = [
    `${cookieConfig.name}=${encodeURIComponent(token)}`,
    `Path=${cookieConfig.path}`,
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    `SameSite=${SAME_SITE_MAP[cookieConfig.sameSite]}`
  ];
  if (cookieConfig.domain) {
    parts.push(`Domain=${cookieConfig.domain}`);
  }
  if (cookieConfig.httpOnly) {
    parts.push("HttpOnly");
  }
  if (cookieConfig.secure) {
    parts.push("Secure");
  }
  if (cookieConfig.partitioned) {
    parts.push("Partitioned");
  }
  return parts.join("; ");
}
function serializeClearCookie(cookieConfig) {
  const parts = [
    `${cookieConfig.name}=`,
    `Path=${cookieConfig.path}`,
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    `SameSite=${SAME_SITE_MAP[cookieConfig.sameSite]}`
  ];
  if (cookieConfig.domain) {
    parts.push(`Domain=${cookieConfig.domain}`);
  }
  if (cookieConfig.httpOnly) {
    parts.push("HttpOnly");
  }
  if (cookieConfig.secure) {
    parts.push("Secure");
  }
  if (cookieConfig.partitioned) {
    parts.push("Partitioned");
  }
  return parts.join("; ");
}
function readHeader(headers, name) {
  if (!headers) return void 0;
  if (headers instanceof Headers) {
    return headers.get(name) ?? void 0;
  }
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      if (Array.isArray(value)) return value[0];
      return value;
    }
  }
  return void 0;
}
function extractSessionToken(headers, cookieName, allowBearerToken = false) {
  if (!headers) return void 0;
  const cookieHeader = readHeader(headers, "cookie");
  if (cookieHeader) {
    const parsed = parseCookies(cookieHeader);
    const cookieToken = parsed[cookieName];
    if (cookieToken && cookieToken.trim().length > 0) {
      return cookieToken.trim();
    }
  }
  if (allowBearerToken) {
    const authHeader = readHeader(headers, "authorization");
    if (authHeader) {
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (match?.[1]) {
        return match[1];
      }
    }
  }
  return void 0;
}

// src/security/crypto.ts
var import_sha2 = require("@noble/hashes/sha2.js");
var import_utils = require("@noble/hashes/utils.js");
var BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function generateRandomBytes(length) {
  if (!Number.isInteger(length) || length <= 0 || length > 65536) {
    throw new RangeError(`Invalid random byte length: ${length}`);
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}
function bytesToBase64(bytes, pad = true) {
  let result = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    const c = bytes[i + 2] ?? 0;
    const triple = a << 16 | b << 8 | c;
    result += BASE64_CHARS[triple >> 18 & 63];
    result += BASE64_CHARS[triple >> 12 & 63];
    if (i + 1 < bytes.length) {
      result += BASE64_CHARS[triple >> 6 & 63];
    } else if (pad) {
      result += "=";
    }
    if (i + 2 < bytes.length) {
      result += BASE64_CHARS[triple & 63];
    } else if (pad) {
      result += "=";
    }
  }
  return result;
}
function base64ToBytes(input) {
  const cleaned = input.replace(/=+$/, "");
  if (cleaned.length % 4 === 1) {
    throw new Error("Invalid base64 string length.");
  }
  const outputLength = Math.floor(cleaned.length * 3 / 4);
  const bytes = new Uint8Array(outputLength);
  let byteIndex = 0;
  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = BASE64_CHARS.indexOf(cleaned[i] ?? "");
    const c1 = BASE64_CHARS.indexOf(cleaned[i + 1] ?? "");
    const c2 = i + 2 < cleaned.length ? BASE64_CHARS.indexOf(cleaned[i + 2] ?? "") : 0;
    const c3 = i + 3 < cleaned.length ? BASE64_CHARS.indexOf(cleaned[i + 3] ?? "") : 0;
    if (c0 === -1 || c1 === -1 || i + 2 < cleaned.length && c2 === -1 || i + 3 < cleaned.length && c3 === -1) {
      throw new Error("Invalid base64 character.");
    }
    const triple = c0 << 18 | c1 << 12 | c2 << 6 | c3;
    if (byteIndex < outputLength) bytes[byteIndex++] = triple >> 16 & 255;
    if (byteIndex < outputLength) bytes[byteIndex++] = triple >> 8 & 255;
    if (byteIndex < outputLength) bytes[byteIndex++] = triple & 255;
  }
  return bytes;
}
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes, false).replace(/\+/g, "-").replace(/\//g, "_");
}
function generateSecureToken(byteLength = 32) {
  return bytesToBase64Url(generateRandomBytes(byteLength));
}
function generateId(prefix) {
  const randomPart = (0, import_utils.bytesToHex)(generateRandomBytes(16));
  return prefix ? `${prefix}_${randomPart}` : randomPart;
}
function sha256Hex(input) {
  const data = typeof input === "string" ? (0, import_utils.utf8ToBytes)(input) : input;
  return (0, import_utils.bytesToHex)((0, import_sha2.sha256)(data));
}
function hashTokenVerifier(rawToken) {
  return sha256Hex(rawToken);
}
function constantTimeEqual(a, b) {
  const bytesA = typeof a === "string" ? (0, import_utils.utf8ToBytes)(a) : a;
  const bytesB = typeof b === "string" ? (0, import_utils.utf8ToBytes)(b) : b;
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i += 1) {
    const byteA = i < bytesA.length ? bytesA[i] ?? 0 : 0;
    const byteB = i < bytesB.length ? bytesB[i] ?? 0 : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

// src/security/password.ts
var import_argon2 = require("@noble/hashes/argon2.js");
var import_utils2 = require("@noble/hashes/utils.js");

// src/config/duration.ts
var UNIT_SECONDS = Object.freeze({
  s: 1,
  m: 60,
  h: 3600,
  d: 86400
});
var DURATION_PATTERN = /^(\d+)(s|m|h|d)$/;
var MAX_DURATION_SECONDS = 365 * 86400;
function parseDurationToSeconds(input, bounds) {
  const minSeconds = bounds.minSeconds ?? 1;
  const maxSeconds = bounds.maxSeconds ?? MAX_DURATION_SECONDS;
  let seconds;
  if (typeof input === "number") {
    if (!Number.isFinite(input) || !Number.isInteger(input)) {
      throw new SeaAuthConfigError(
        "CONFIG_DURATION_INVALID",
        `Configuration field "${bounds.fieldName}" must be a finite integer number of seconds or a duration string (e.g., "7d", "15m").`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    seconds = input;
  } else if (typeof input === "string") {
    const trimmed = input.trim();
    const match = DURATION_PATTERN.exec(trimmed);
    if (!match || !match[1] || !match[2]) {
      throw new SeaAuthConfigError(
        "CONFIG_DURATION_INVALID",
        `Configuration field "${bounds.fieldName}" has invalid duration format "${trimmed}". Expected "<integer><s|m|h|d>" (e.g., "7d", "12h", "15m").`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    const amount = Number(match[1]);
    const unit = match[2];
    const multiplier = UNIT_SECONDS[unit];
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      throw new SeaAuthConfigError(
        "CONFIG_DURATION_INVALID",
        `Configuration field "${bounds.fieldName}" must specify a positive duration.`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    seconds = amount * multiplier;
  } else {
    throw new SeaAuthConfigError(
      "CONFIG_DURATION_INVALID",
      `Configuration field "${bounds.fieldName}" must be a number or duration string.`,
      { details: { fieldName: bounds.fieldName } }
    );
  }
  if (!Number.isSafeInteger(seconds) || seconds < minSeconds || seconds > maxSeconds) {
    throw new SeaAuthConfigError(
      "CONFIG_DURATION_INVALID",
      `Configuration field "${bounds.fieldName}" (${seconds}s) must be between ${minSeconds}s and ${maxSeconds}s.`,
      { details: { fieldName: bounds.fieldName, minSeconds, maxSeconds } }
    );
  }
  return seconds;
}

// src/config/config.ts
var MIN_SECRET_LENGTH = 32;
var OWASP_ARGON2ID_DEFAULTS = Object.freeze({
  memoryCost: 19456,
  // 19 MiB
  timeCost: 2,
  parallelism: 1,
  hashLength: 32
});
var OWASP_ARGON2ID_MINIMUMS = Object.freeze({
  memoryCost: 12288,
  // 12 MiB hard floor
  timeCost: 2,
  parallelism: 1,
  hashLength: 32
});
var CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F]/;
function detectDefaultEnvironment() {
  const proc = globalThis.process;
  const nodeEnv = proc?.env?.["NODE_ENV"];
  if (nodeEnv === "production") return "production";
  if (nodeEnv === "test") return "test";
  return "development";
}
function normalizeBasePath(raw) {
  const value = (raw ?? "/api/auth").trim();
  if (value.length === 0) {
    throw new SeaAuthConfigError(
      "CONFIG_BASEPATH_INVALID",
      'Configuration field "basePath" cannot be empty.'
    );
  }
  if (CONTROL_CHAR_REGEX.test(value) || /\s/.test(value) || value.includes("..") || value.includes("?") || value.includes("#") || value.includes("\\")) {
    throw new SeaAuthConfigError(
      "CONFIG_BASEPATH_INVALID",
      `Configuration field "basePath" ("${value}") contains disallowed characters or path traversal segments.`
    );
  }
  const withLeadingSlash = value.startsWith("/") ? value : `/${value}`;
  const collapsed = withLeadingSlash.replace(/\/{2,}/g, "/");
  return collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed;
}
function validateSecret(secret, environment) {
  if (secret === void 0) {
    if (environment === "production") {
      throw new SeaAuthConfigError(
        "CONFIG_SECRET_REQUIRED",
        'Configuration field "secret" is mandatory in production mode and must be at least 32 characters long.'
      );
    }
    return void 0;
  }
  const trimmed = secret.trim();
  if (trimmed.length < MIN_SECRET_LENGTH) {
    throw new SeaAuthConfigError(
      "CONFIG_SECRET_WEAK",
      `Configuration field "secret" must be at least ${MIN_SECRET_LENGTH} characters long.`
    );
  }
  const uniqueChars = new Set(trimmed).size;
  if (uniqueChars < 8) {
    throw new SeaAuthConfigError(
      "CONFIG_SECRET_WEAK",
      'Configuration field "secret" has insufficient character diversity. Use a cryptographically random value.'
    );
  }
  return trimmed;
}
function normalizeTrustedOrigins(origins) {
  if (!origins || origins.length === 0) {
    return Object.freeze([]);
  }
  const normalized = /* @__PURE__ */ new Set();
  for (const rawOrigin of origins) {
    if (typeof rawOrigin !== "string" || rawOrigin.trim().length === 0) {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        'Every entry in "trustedOrigins" must be a non-empty origin URL string.'
      );
    }
    const candidate = rawOrigin.trim();
    if (candidate === "*" || candidate.includes("*")) {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        `Wildcard origins ("${candidate}") are prohibited in "trustedOrigins" for CSRF and CORS safety.`
      );
    }
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        `Invalid URL in "trustedOrigins": "${candidate}". Expected an explicit http(s) origin.`
      );
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        `Unsupported protocol "${parsed.protocol}" in "trustedOrigins". Only "https:" and "http:" are allowed.`
      );
    }
    if (parsed.username !== "" || parsed.password !== "") {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        'Origins in "trustedOrigins" must not contain embedded credentials.'
      );
    }
    if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
      throw new SeaAuthConfigError(
        "CONFIG_ORIGIN_INVALID",
        `Origin "${candidate}" must not contain a path, query string, or hash fragment.`
      );
    }
    normalized.add(parsed.origin);
  }
  return Object.freeze(Array.from(normalized));
}
function resolveCookieConfig(cookie, environment) {
  const useHostPrefix = cookie?.useHostPrefix ?? false;
  const secure = cookie?.secure ?? environment === "production";
  const sameSite = cookie?.sameSite ?? "lax";
  const httpOnly = cookie?.httpOnly ?? true;
  const path = cookie?.path ?? "/";
  const domain = cookie?.domain;
  const partitioned = cookie?.partitioned ?? false;
  const rawName = (cookie?.name ?? "sea_auth_session").trim();
  if (rawName.length === 0 || !/^[a-zA-Z0-9_.-]+$/.test(rawName)) {
    throw new SeaAuthConfigError(
      "CONFIG_COOKIE_INVALID",
      `Cookie name "${rawName}" contains invalid characters.`
    );
  }
  if (sameSite === "none" && !secure) {
    throw new SeaAuthConfigError(
      "CONFIG_COOKIE_INVALID",
      'Cookie configuration with sameSite="none" requires secure=true.'
    );
  }
  if (partitioned && !secure) {
    throw new SeaAuthConfigError(
      "CONFIG_COOKIE_INVALID",
      "Cookie configuration with partitioned=true requires secure=true."
    );
  }
  if (useHostPrefix) {
    if (!secure) {
      throw new SeaAuthConfigError(
        "CONFIG_COOKIE_INVALID",
        "__Host- cookie prefix requires secure=true."
      );
    }
    if (path !== "/") {
      throw new SeaAuthConfigError(
        "CONFIG_COOKIE_INVALID",
        '__Host- cookie prefix requires path="/".'
      );
    }
    if (domain !== void 0) {
      throw new SeaAuthConfigError(
        "CONFIG_COOKIE_INVALID",
        "__Host- cookie prefix prohibits specifying a cookie domain."
      );
    }
  }
  const finalName = useHostPrefix && !rawName.startsWith("__Host-") ? `__Host-${rawName}` : rawName;
  return Object.freeze({
    name: finalName,
    path,
    domain,
    httpOnly,
    secure,
    sameSite,
    useHostPrefix,
    partitioned
  });
}
function deepFreeze(value) {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      const prop = value[key];
      if (prop !== null && typeof prop === "object" && !Object.isFrozen(prop)) {
        deepFreeze(prop);
      }
    }
  }
  return value;
}
function defineConfig(config) {
  return config;
}
function resolveConfig(input = {}) {
  const environment = input.environment ?? detectDefaultEnvironment();
  const appName = (input.appName ?? "Sea Auth").trim() || "Sea Auth";
  const basePath = normalizeBasePath(input.basePath);
  const secret = validateSecret(input.secret, environment);
  const trustedOrigins = normalizeTrustedOrigins(input.trustedOrigins);
  const minPasswordLength = input.emailAndPassword?.minPasswordLength ?? 10;
  const maxPasswordLength = input.emailAndPassword?.maxPasswordLength ?? 128;
  if (!Number.isInteger(minPasswordLength) || minPasswordLength < 8) {
    throw new SeaAuthConfigError(
      "CONFIG_PASSWORD_POLICY_INVALID",
      'Configuration field "emailAndPassword.minPasswordLength" must be an integer >= 8.'
    );
  }
  if (!Number.isInteger(maxPasswordLength) || maxPasswordLength < minPasswordLength || maxPasswordLength > 1024) {
    throw new SeaAuthConfigError(
      "CONFIG_PASSWORD_POLICY_INVALID",
      'Configuration field "emailAndPassword.maxPasswordLength" must be >= minPasswordLength and <= 1024.'
    );
  }
  const memoryCost = input.password?.argon2id?.memoryCost ?? OWASP_ARGON2ID_DEFAULTS.memoryCost;
  const timeCost = input.password?.argon2id?.timeCost ?? OWASP_ARGON2ID_DEFAULTS.timeCost;
  const parallelism = input.password?.argon2id?.parallelism ?? OWASP_ARGON2ID_DEFAULTS.parallelism;
  const hashLength = input.password?.argon2id?.hashLength ?? OWASP_ARGON2ID_DEFAULTS.hashLength;
  if (memoryCost < OWASP_ARGON2ID_MINIMUMS.memoryCost || timeCost < OWASP_ARGON2ID_MINIMUMS.timeCost || parallelism < OWASP_ARGON2ID_MINIMUMS.parallelism || hashLength < OWASP_ARGON2ID_MINIMUMS.hashLength) {
    throw new SeaAuthConfigError(
      "CONFIG_PASSWORD_POLICY_INVALID",
      `Argon2id parameters fall below OWASP minimum security floor (memoryCost >= ${OWASP_ARGON2ID_MINIMUMS.memoryCost}, timeCost >= ${OWASP_ARGON2ID_MINIMUMS.timeCost}, parallelism >= ${OWASP_ARGON2ID_MINIMUMS.parallelism}, hashLength >= ${OWASP_ARGON2ID_MINIMUMS.hashLength}).`
    );
  }
  const expiresInSeconds = parseDurationToSeconds(input.session?.expiresIn ?? "7d", {
    fieldName: "session.expiresIn",
    minSeconds: 60
  });
  const updateAgeSeconds = parseDurationToSeconds(input.session?.updateAge ?? "1d", {
    fieldName: "session.updateAge",
    minSeconds: 10,
    maxSeconds: expiresInSeconds
  });
  const absoluteMaxAgeSeconds = parseDurationToSeconds(
    input.session?.absoluteMaxAge ?? "30d",
    {
      fieldName: "session.absoluteMaxAge",
      minSeconds: expiresInSeconds
    }
  );
  const maxConcurrentSessions = input.session?.maxConcurrentSessions ?? 10;
  if (!Number.isInteger(maxConcurrentSessions) || maxConcurrentSessions < 0) {
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      'Configuration field "session.maxConcurrentSessions" must be a non-negative integer.'
    );
  }
  const rateLimitWindowSeconds = parseDurationToSeconds(input.rateLimit?.window ?? "1m", {
    fieldName: "rateLimit.window",
    minSeconds: 1,
    maxSeconds: 86400
  });
  const rateLimitMaxRequests = input.rateLimit?.maxRequests ?? 60;
  if (!Number.isInteger(rateLimitMaxRequests) || rateLimitMaxRequests < 1) {
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      'Configuration field "rateLimit.maxRequests" must be a positive integer.'
    );
  }
  const passwordMaxAgeSeconds = input.emailAndPassword?.passwordMaxAge !== void 0 ? parseDurationToSeconds(input.emailAndPassword.passwordMaxAge, {
    fieldName: "emailAndPassword.passwordMaxAge",
    minSeconds: 60
  }) : void 0;
  const emailVerificationExpiresInSeconds = parseDurationToSeconds(
    input.tokens?.emailVerificationExpiresIn ?? "24h",
    {
      fieldName: "tokens.emailVerificationExpiresIn",
      minSeconds: 60,
      maxSeconds: 7 * 86400
    }
  );
  const passwordResetExpiresInSeconds = parseDurationToSeconds(
    input.tokens?.passwordResetExpiresIn ?? "15m",
    {
      fieldName: "tokens.passwordResetExpiresIn",
      minSeconds: 60,
      maxSeconds: 24 * 3600
    }
  );
  const resolved = {
    appName,
    environment,
    basePath,
    secret,
    trustedOrigins,
    database: input.database,
    emailAndPassword: {
      enabled: input.emailAndPassword?.enabled ?? true,
      minPasswordLength,
      maxPasswordLength,
      requireUppercase: input.emailAndPassword?.requireUppercase ?? false,
      requireLowercase: input.emailAndPassword?.requireLowercase ?? false,
      requireNumber: input.emailAndPassword?.requireNumber ?? false,
      requireSymbol: input.emailAndPassword?.requireSymbol ?? false,
      passwordMaxAgeSeconds,
      requireEmailVerification: input.emailAndPassword?.requireEmailVerification ?? false,
      autoSignInAfterSignUp: input.emailAndPassword?.autoSignInAfterSignUp ?? true
    },
    password: {
      algorithm: "argon2id",
      argon2id: {
        memoryCost,
        timeCost,
        parallelism,
        hashLength
      },
      rehashOnSignIn: input.password?.rehashOnSignIn ?? true
    },
    session: {
      expiresInSeconds,
      updateAgeSeconds,
      absoluteMaxAgeSeconds,
      hashVerifier: input.session?.hashVerifier ?? true,
      maxConcurrentSessions,
      allowBearerToken: input.session?.allowBearerToken ?? false
    },
    tokens: {
      emailVerificationExpiresInSeconds,
      passwordResetExpiresInSeconds
    },
    cookie: resolveCookieConfig(input.cookie, environment),
    rateLimit: {
      enabled: input.rateLimit?.enabled ?? true,
      windowSeconds: rateLimitWindowSeconds,
      maxRequests: rateLimitMaxRequests,
      lockout: {
        enabled: input.rateLimit?.lockout?.enabled ?? true,
        maxFailedAttempts: input.rateLimit?.lockout?.maxFailedAttempts ?? 5,
        baseLockoutSeconds: input.rateLimit?.lockout?.baseLockoutSeconds ?? 60,
        maxLockoutSeconds: input.rateLimit?.lockout?.maxLockoutSeconds ?? 900,
        suspiciousThreshold: input.rateLimit?.lockout?.suspiciousThreshold ?? 15
      }
    },
    security: {
      csrfProtection: input.security?.csrfProtection ?? true,
      checkOrigin: input.security?.checkOrigin ?? true,
      allowOpenRedirects: false,
      timingMitigation: input.security?.timingMitigation ?? true
    }
  };
  return deepFreeze(resolved);
}
function redactConfig(resolved) {
  return {
    appName: resolved.appName,
    environment: resolved.environment,
    basePath: resolved.basePath,
    trustedOrigins: [...resolved.trustedOrigins],
    emailAndPassword: { ...resolved.emailAndPassword },
    password: {
      algorithm: resolved.password.algorithm,
      argon2id: { ...resolved.password.argon2id },
      rehashOnSignIn: resolved.password.rehashOnSignIn
    },
    session: { ...resolved.session },
    tokens: { ...resolved.tokens },
    cookie: { ...resolved.cookie },
    rateLimit: {
      enabled: resolved.rateLimit.enabled,
      windowSeconds: resolved.rateLimit.windowSeconds,
      maxRequests: resolved.rateLimit.maxRequests,
      lockout: { ...resolved.rateLimit.lockout }
    },
    security: { ...resolved.security },
    secret: {
      configured: resolved.secret !== void 0,
      value: resolved.secret !== void 0 ? "[REDACTED]" : null,
      meetsEntropyFloor: resolved.secret !== void 0 && resolved.secret.length >= MIN_SECRET_LENGTH
    },
    database: {
      configured: resolved.database !== void 0,
      name: resolved.database?.name ?? null,
      dialect: resolved.database?.dialect ?? null,
      supportsTransactions: Boolean(resolved.database?.supportsTransactions)
    }
  };
}

// src/security/password.ts
var SALT_LENGTH_BYTES = 16;
var ARGON2_VERSION = 19;
function parsePhcArgon2id(encoded) {
  const parts = encoded.split("$");
  if (parts.length !== 6) return null;
  if (parts[0] !== "" || parts[1] !== "argon2id") return null;
  const versionPart = parts[2];
  const paramsPart = parts[3];
  const saltPart = parts[4];
  const hashPart = parts[5];
  if (!versionPart || !paramsPart || !saltPart || !hashPart) return null;
  const versionMatch = /^v=(\d+)$/.exec(versionPart);
  if (!versionMatch || !versionMatch[1]) return null;
  const version = Number(versionMatch[1]);
  if (version !== ARGON2_VERSION) return null;
  const paramMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(paramsPart);
  if (!paramMatch || !paramMatch[1] || !paramMatch[2] || !paramMatch[3]) return null;
  const memoryCost = Number(paramMatch[1]);
  const timeCost = Number(paramMatch[2]);
  const parallelism = Number(paramMatch[3]);
  if (!Number.isSafeInteger(memoryCost) || !Number.isSafeInteger(timeCost) || !Number.isSafeInteger(parallelism) || memoryCost < 8 || timeCost < 1 || parallelism < 1) {
    return null;
  }
  try {
    const salt = base64ToBytes(saltPart);
    const hash = base64ToBytes(hashPart);
    if (salt.length < 8 || hash.length < 16) return null;
    return { version, memoryCost, timeCost, parallelism, salt, hash };
  } catch {
    return null;
  }
}
var Argon2idPasswordHasher = class {
  algorithm = "argon2id";
  params;
  constructor(params = {}) {
    const resolved = {
      memoryCost: params.memoryCost ?? OWASP_ARGON2ID_DEFAULTS.memoryCost,
      timeCost: params.timeCost ?? OWASP_ARGON2ID_DEFAULTS.timeCost,
      parallelism: params.parallelism ?? OWASP_ARGON2ID_DEFAULTS.parallelism,
      hashLength: params.hashLength ?? OWASP_ARGON2ID_DEFAULTS.hashLength
    };
    if (resolved.memoryCost < OWASP_ARGON2ID_MINIMUMS.memoryCost || resolved.timeCost < OWASP_ARGON2ID_MINIMUMS.timeCost || resolved.parallelism < OWASP_ARGON2ID_MINIMUMS.parallelism || resolved.hashLength < OWASP_ARGON2ID_MINIMUMS.hashLength) {
      throw new SeaAuthConfigError(
        "CONFIG_PASSWORD_POLICY_INVALID",
        "Argon2id hasher parameters fall below OWASP minimum security thresholds."
      );
    }
    this.params = Object.freeze(resolved);
  }
  async hash(password) {
    const salt = generateRandomBytes(SALT_LENGTH_BYTES);
    const derived = await (0, import_argon2.argon2idAsync)((0, import_utils2.utf8ToBytes)(password), salt, {
      m: this.params.memoryCost,
      t: this.params.timeCost,
      p: this.params.parallelism,
      dkLen: this.params.hashLength,
      version: ARGON2_VERSION
    });
    const saltB64 = bytesToBase64(salt, false);
    const hashB64 = bytesToBase64(derived, false);
    return `$argon2id$v=${ARGON2_VERSION}$m=${this.params.memoryCost},t=${this.params.timeCost},p=${this.params.parallelism}$${saltB64}$${hashB64}`;
  }
  async verify(password, encodedHash) {
    const parsed = parsePhcArgon2id(encodedHash);
    if (!parsed) {
      return false;
    }
    try {
      const candidate = await (0, import_argon2.argon2idAsync)((0, import_utils2.utf8ToBytes)(password), parsed.salt, {
        m: parsed.memoryCost,
        t: parsed.timeCost,
        p: parsed.parallelism,
        dkLen: parsed.hash.length,
        version: parsed.version
      });
      return constantTimeEqual(candidate, parsed.hash);
    } catch {
      return false;
    }
  }
  needsRehash(encodedHash) {
    const parsed = parsePhcArgon2id(encodedHash);
    if (!parsed) return true;
    return parsed.memoryCost !== this.params.memoryCost || parsed.timeCost !== this.params.timeCost || parsed.parallelism !== this.params.parallelism || parsed.hash.length !== this.params.hashLength;
  }
};
function createArgon2idHasher(params) {
  return new Argon2idPasswordHasher(params);
}
async function validatePasswordPolicy(password, rules) {
  if (typeof password !== "string") {
    throw new SeaAuthValidationError("VALIDATION_WEAK_PASSWORD", "Password must be a string.");
  }
  if (password.length < rules.minLength) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      `Password must be at least ${rules.minLength} characters long.`
    );
  }
  if (password.length > rules.maxLength) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      `Password must not exceed ${rules.maxLength} characters.`
    );
  }
  if (rules.requireUppercase && !/[A-Z]/.test(password)) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      "Password must include at least one uppercase letter."
    );
  }
  if (rules.requireLowercase && !/[a-z]/.test(password)) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      "Password must include at least one lowercase letter."
    );
  }
  if (rules.requireNumber && !/[0-9]/.test(password)) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      "Password must include at least one numeric digit."
    );
  }
  if (rules.requireSymbol && !/[^A-Za-z0-9\s]/.test(password)) {
    throw new SeaAuthValidationError(
      "VALIDATION_WEAK_PASSWORD",
      "Password must include at least one special character."
    );
  }
  if (rules.customValidator) {
    const customReason = await rules.customValidator(password);
    if (typeof customReason === "string" && customReason.trim().length > 0) {
      throw new SeaAuthValidationError("VALIDATION_WEAK_PASSWORD", customReason);
    }
  }
}

// src/security/rate-limiter.ts
var MemoryRateLimitStore = class {
  buckets = /* @__PURE__ */ new Map();
  maxKeys;
  constructor(maxKeys = 1e4) {
    this.maxKeys = maxKeys;
  }
  increment(key, windowSeconds, maxRequests) {
    const now = Date.now();
    this.pruneExpired(now);
    let entry = this.buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = {
        count: 0,
        resetAt: now + windowSeconds * 1e3
      };
      this.buckets.set(key, entry);
    }
    entry.count += 1;
    const allowed = entry.count <= maxRequests;
    const remaining = Math.max(0, maxRequests - entry.count);
    const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - now) / 1e3));
    return { allowed, count: entry.count, remaining, retryAfterSeconds };
  }
  reset(key) {
    this.buckets.delete(key);
  }
  pruneExpired(now) {
    if (this.buckets.size < this.maxKeys) return;
    for (const [k, entry] of this.buckets) {
      if (entry.resetAt <= now) {
        this.buckets.delete(k);
      }
    }
    if (this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== void 0) {
        this.buckets.delete(oldestKey);
      }
    }
  }
};
var BruteForceGuard = class {
  scopedFailures = /* @__PURE__ */ new Map();
  emailVelocity = /* @__PURE__ */ new Map();
  policy;
  constructor(policy = {}) {
    this.policy = Object.freeze({
      enabled: policy.enabled ?? true,
      maxFailedAttempts: policy.maxFailedAttempts ?? 5,
      baseLockoutSeconds: policy.baseLockoutSeconds ?? 60,
      maxLockoutSeconds: policy.maxLockoutSeconds ?? 900,
      suspiciousThreshold: policy.suspiciousThreshold ?? 15
    });
  }
  assertNotLocked(normalizedEmail, ipAddress) {
    if (!this.policy.enabled) return;
    const key = this.scopedKey(normalizedEmail, ipAddress);
    const state = this.scopedFailures.get(key);
    if (!state) return;
    const now = Date.now();
    if (state.lockedUntil > now) {
      const retryAfterSeconds = Math.max(1, Math.ceil((state.lockedUntil - now) / 1e3));
      throw new SeaAuthSecurityError(
        "SECURITY_ACCOUNT_LOCKED",
        `Too many failed authentication attempts for this client scope. Retry after ${retryAfterSeconds}s.`,
        { details: { retryAfterSeconds } }
      );
    }
  }
  /**
   * Records a failed login attempt and returns whether distributed credential stuffing
   * activity crossed the suspicious threshold.
   */
  recordFailure(normalizedEmail, ipAddress) {
    if (!this.policy.enabled) {
      return { locked: false, suspicious: false, attempts: 0 };
    }
    const now = Date.now();
    const key = this.scopedKey(normalizedEmail, ipAddress);
    const existing = this.scopedFailures.get(key);
    const attempts = (existing?.attempts ?? 0) + 1;
    let lockedUntil = existing?.lockedUntil ?? 0;
    let locked = false;
    if (attempts >= this.policy.maxFailedAttempts) {
      const exponent = Math.min(attempts - this.policy.maxFailedAttempts, 6);
      const cooldownSeconds = Math.min(
        this.policy.maxLockoutSeconds,
        this.policy.baseLockoutSeconds * Math.pow(2, exponent)
      );
      lockedUntil = now + cooldownSeconds * 1e3;
      locked = true;
    }
    this.scopedFailures.set(key, { attempts, lockedUntil, lastFailedAt: now });
    let velocity = this.emailVelocity.get(normalizedEmail);
    if (!velocity || velocity.windowEnd <= now) {
      velocity = { count: 0, windowEnd: now + 15 * 60 * 1e3 };
      this.emailVelocity.set(normalizedEmail, velocity);
    }
    velocity.count += 1;
    return {
      locked,
      suspicious: velocity.count >= this.policy.suspiciousThreshold,
      attempts
    };
  }
  recordSuccess(normalizedEmail, ipAddress) {
    this.scopedFailures.delete(this.scopedKey(normalizedEmail, ipAddress));
  }
  scopedKey(normalizedEmail, ipAddress) {
    return `${normalizedEmail}::${ipAddress?.trim() || "unknown-ip"}`;
  }
};

// src/security/request-guard.ts
function validateRequestOrigin(headers, trustedOrigins) {
  const secFetchSite = readHeader(headers, "sec-fetch-site")?.toLowerCase();
  const origin = readHeader(headers, "origin")?.trim();
  if (origin === "null") {
    throw new SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      'Requests with opaque "null" Origin header are rejected.'
    );
  }
  if (origin) {
    let parsedOrigin;
    try {
      parsedOrigin = new URL(origin);
    } catch {
      throw new SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        "Malformed Origin header."
      );
    }
    if (trustedOrigins.includes(parsedOrigin.origin)) {
      return;
    }
    const host = readHeader(headers, "x-forwarded-host") ?? readHeader(headers, "host");
    const proto = readHeader(headers, "x-forwarded-proto") ?? parsedOrigin.protocol.replace(/:$/, "");
    if (host) {
      const expectedOrigin = `${proto}://${host}`;
      if (parsedOrigin.origin === expectedOrigin) {
        return;
      }
    }
    throw new SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `Request origin "${parsedOrigin.origin}" is not trusted.`
    );
  }
  if (secFetchSite === "cross-site") {
    throw new SeaAuthSecurityError(
      "SECURITY_CSRF_FAILED",
      "Cross-site browser request blocked by Sec-Fetch-Site policy."
    );
  }
}
function validateRedirectUrl(redirectTo, trustedOrigins) {
  const trimmed = redirectTo.trim();
  if (trimmed.length === 0) {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      "Redirect URL cannot be empty."
    );
  }
  if (/[\u0000-\u001F\u007F\\]/.test(trimmed)) {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      "Redirect URL contains disallowed characters."
    );
  }
  if (trimmed.startsWith("/")) {
    if (trimmed.startsWith("//") || trimmed.startsWith("/\\")) {
      throw new SeaAuthSecurityError(
        "SECURITY_OPEN_REDIRECT_BLOCKED",
        "Protocol-relative redirect URLs are prohibited."
      );
    }
    return trimmed;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      "Malformed redirect URL."
    );
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      `Disallowed redirect protocol "${parsed.protocol}".`
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      "Redirect URLs must not contain embedded credentials."
    );
  }
  if (!trustedOrigins.includes(parsed.origin)) {
    throw new SeaAuthSecurityError(
      "SECURITY_OPEN_REDIRECT_BLOCKED",
      `Redirect origin "${parsed.origin}" is not in trustedOrigins.`
    );
  }
  return parsed.toString();
}
function generateCsrfToken() {
  return generateSecureToken(32);
}
function verifyCsrfToken(expectedToken, providedToken) {
  if (!expectedToken || !providedToken || expectedToken.length < 32 || !constantTimeEqual(expectedToken, providedToken)) {
    throw new SeaAuthSecurityError(
      "SECURITY_CSRF_FAILED",
      "CSRF token validation failed."
    );
  }
}

// src/auth/validators.ts
var EMAIL_PATTERN = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
var DANGEROUS_KEYS = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
function normalizeAndValidateEmail(rawEmail) {
  if (typeof rawEmail !== "string") {
    throw new SeaAuthValidationError("VALIDATION_INVALID_EMAIL", "Email must be a string.");
  }
  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 254) {
    throw new SeaAuthValidationError("VALIDATION_INVALID_EMAIL", "Email address length is invalid.");
  }
  const atIndex = normalized.indexOf("@");
  if (atIndex <= 0 || atIndex > 64) {
    throw new SeaAuthValidationError("VALIDATION_INVALID_EMAIL", "Email local part is invalid.");
  }
  if (!EMAIL_PATTERN.test(normalized)) {
    throw new SeaAuthValidationError("VALIDATION_INVALID_EMAIL", "Email address format is invalid.");
  }
  return normalized;
}
function normalizeName(rawName) {
  if (rawName === void 0 || rawName === null) {
    return null;
  }
  if (typeof rawName !== "string") {
    throw new SeaAuthValidationError("VALIDATION_FAILED", "Name must be a string.");
  }
  const trimmed = rawName.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > 120) {
    throw new SeaAuthValidationError("VALIDATION_FAILED", "Name must not exceed 120 characters.");
  }
  if (/[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new SeaAuthValidationError("VALIDATION_FAILED", "Name contains disallowed control characters.");
  }
  return trimmed;
}
function sanitizeMetadata(raw) {
  if (raw === void 0) return void 0;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new SeaAuthValidationError("VALIDATION_FAILED", "Metadata must be a plain object.");
  }
  const clean = {};
  for (const [key, value] of Object.entries(raw)) {
    if (DANGEROUS_KEYS.has(key)) {
      throw new SeaAuthValidationError(
        "VALIDATION_FAILED",
        `Disallowed metadata key "${key}".`
      );
    }
    clean[key] = value;
  }
  return Object.freeze(clean);
}
function parseDeviceInfo(userAgent) {
  if (!userAgent || userAgent.trim().length === 0) {
    return null;
  }
  const ua = userAgent.trim();
  let browser = "Unknown";
  if (/Edg\//i.test(ua)) browser = "Edge";
  else if (/OPR\//i.test(ua) || /Opera/i.test(ua)) browser = "Opera";
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = "Chrome";
  else if (/Firefox\//i.test(ua)) browser = "Firefox";
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = "Safari";
  else if (/curl\//i.test(ua)) browser = "curl";
  let os = "Unknown";
  if (/Windows NT/i.test(ua)) os = "Windows";
  else if (/iPhone|iPad|iPod/i.test(ua)) os = "iOS";
  else if (/Mac OS X/i.test(ua)) os = "macOS";
  else if (/Android/i.test(ua)) os = "Android";
  else if (/Linux/i.test(ua)) os = "Linux";
  let type = "unknown";
  if (/Mobile|iPhone|Android.*Mobile/i.test(ua)) type = "mobile";
  else if (/iPad|Tablet/i.test(ua)) type = "tablet";
  else if (/bot|crawler|spider|curl|postman/i.test(ua)) type = "cli";
  else if (os !== "Unknown" || browser !== "Unknown") type = "desktop";
  return Object.freeze({ browser, os, type });
}

// src/auth/session-manager.ts
var SessionManager = class {
  config;
  getAdapter;
  events;
  constructor(deps) {
    this.config = deps.config;
    this.getAdapter = deps.getAdapter;
    this.events = deps.events;
  }
  resolveToken(input) {
    if (input.sessionToken && input.sessionToken.trim().length > 0) {
      return input.sessionToken.trim();
    }
    return extractSessionToken(
      input.headers,
      this.config.cookie.name,
      this.config.session.allowBearerToken
    );
  }
  computeStoredVerifier(rawToken) {
    return this.config.session.hashVerifier ? hashTokenVerifier(rawToken) : rawToken;
  }
  extractClientMeta(input) {
    const ipAddress = input.ipAddress ?? readHeader(input.headers, "x-forwarded-for")?.split(",")[0]?.trim() ?? readHeader(input.headers, "x-real-ip")?.trim() ?? null;
    const userAgent = input.userAgent ?? readHeader(input.headers, "user-agent")?.trim() ?? null;
    return { ipAddress, userAgent };
  }
  /**
   * Creates a new server-side session with a fresh 256-bit CSPRNG token and enforces concurrent caps.
   */
  async createSession(options) {
    const db = this.getAdapter();
    const now = Date.now();
    const expiresAt = new Date(now + this.config.session.expiresInSeconds * 1e3);
    const absoluteExpiresAt = new Date(now + this.config.session.absoluteMaxAgeSeconds * 1e3);
    const rawToken = generateSecureToken(32);
    const tokenHash = this.computeStoredVerifier(rawToken);
    const { ipAddress, userAgent } = this.extractClientMeta(options);
    const device = parseDeviceInfo(userAgent);
    const metadata = sanitizeMetadata(options.metadata);
    const maxConcurrent = this.config.session.maxConcurrentSessions;
    if (maxConcurrent > 0) {
      const existing = await db.sessions.findByUserId(options.userId);
      const active = existing.filter(
        (s) => !s.revokedAt && s.expiresAt.getTime() > now && s.absoluteExpiresAt.getTime() > now
      );
      if (active.length >= maxConcurrent) {
        const overflowCount = active.length - maxConcurrent + 1;
        for (let i = 0; i < overflowCount; i += 1) {
          const oldest = active[i];
          if (oldest) {
            await db.sessions.delete(oldest.id);
            await this.events.emit("session:revoked", {
              sessionId: oldest.id,
              userId: oldest.userId,
              reason: "max_concurrent_sessions_exceeded",
              timestamp: Date.now()
            });
          }
        }
      }
    }
    const created = await db.sessions.create({
      id: generateId("ses"),
      userId: options.userId,
      tokenHash,
      expiresAt,
      absoluteExpiresAt,
      ipAddress,
      userAgent,
      device,
      ...metadata !== void 0 ? { metadata } : {}
    });
    const setCookie = serializeSessionCookie(
      rawToken,
      this.config.cookie,
      this.config.session.expiresInSeconds
    );
    await this.events.emit("session:created", {
      sessionId: created.id,
      userId: created.userId,
      ...ipAddress ? { ipAddress } : {},
      timestamp: Date.now()
    });
    return {
      session: toPublicSession(created, true),
      token: rawToken,
      setCookie
    };
  }
  /**
   * Validates a session token, checks revocation/sliding/absolute expiration,
   * emits suspicious context drift events if detected, and performs sliding refresh when due.
   */
  async validateSession(input) {
    const rawToken = this.resolveToken(input);
    if (!rawToken) return null;
    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) return null;
    const now = Date.now();
    if (record.revokedAt) {
      return null;
    }
    if (record.expiresAt.getTime() <= now || record.absoluteExpiresAt.getTime() <= now) {
      await db.sessions.delete(record.id);
      return null;
    }
    const user = await db.users.findById(record.userId);
    if (!user) {
      await db.sessions.delete(record.id);
      return null;
    }
    const { ipAddress, userAgent } = this.extractClientMeta(input);
    if (ipAddress && userAgent && record.ipAddress && record.userAgent && record.ipAddress !== ipAddress && record.userAgent !== userAgent) {
      await this.events.emit("security:suspicious", {
        reason: "session_context_drift",
        userId: user.id,
        ipAddress,
        timestamp: now
      });
    }
    let currentRecord = record;
    let refreshed = false;
    let setCookie;
    const elapsedSeconds = (now - record.lastActiveAt.getTime()) / 1e3;
    if (elapsedSeconds >= this.config.session.updateAgeSeconds) {
      const nextExpiryMs = Math.min(
        record.absoluteExpiresAt.getTime(),
        now + this.config.session.expiresInSeconds * 1e3
      );
      const updated = await db.sessions.update(record.id, {
        expiresAt: new Date(nextExpiryMs),
        lastActiveAt: new Date(now)
      });
      if (updated) {
        currentRecord = updated;
        refreshed = true;
        const remainingSeconds = Math.max(0, Math.floor((nextExpiryMs - now) / 1e3));
        setCookie = serializeSessionCookie(rawToken, this.config.cookie, remainingSeconds);
        await this.events.emit("session:refreshed", {
          sessionId: updated.id,
          userId: updated.userId,
          timestamp: now
        });
      }
    }
    return {
      session: toPublicSession(currentRecord, true),
      user: toPublicUser(user),
      refreshed,
      ...setCookie !== void 0 ? { setCookie } : {}
    };
  }
  /**
   * Explicitly refreshes a session and optionally rotates its cryptographic verifier token.
   */
  async refreshSession(input) {
    const rawToken = this.resolveToken(input);
    if (!rawToken) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    const now = Date.now();
    if (record.revokedAt) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_REVOKED");
    }
    if (record.expiresAt.getTime() <= now || record.absoluteExpiresAt.getTime() <= now) {
      await db.sessions.delete(record.id);
      throw new SeaAuthAuthenticationError("AUTH_SESSION_EXPIRED");
    }
    const user = await db.users.findById(record.userId);
    if (!user) {
      await db.sessions.delete(record.id);
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    const nextExpiryMs = Math.min(
      record.absoluteExpiresAt.getTime(),
      now + this.config.session.expiresInSeconds * 1e3
    );
    const remainingSeconds = Math.max(0, Math.floor((nextExpiryMs - now) / 1e3));
    const rotate = Boolean(input.rotateToken);
    const nextToken = rotate ? generateSecureToken(32) : rawToken;
    const nextVerifier = rotate ? this.computeStoredVerifier(nextToken) : record.tokenHash;
    const updated = await db.sessions.update(record.id, {
      tokenHash: nextVerifier,
      expiresAt: new Date(nextExpiryMs),
      lastActiveAt: new Date(now)
    });
    if (!updated) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    const setCookie = serializeSessionCookie(nextToken, this.config.cookie, remainingSeconds);
    await this.events.emit(rotate ? "session:rotated" : "session:refreshed", {
      sessionId: updated.id,
      userId: updated.userId,
      timestamp: now
    });
    return {
      session: toPublicSession(updated, true),
      user: toPublicUser(user),
      rotated: rotate,
      ...rotate ? { token: nextToken } : {},
      setCookie
    };
  }
  /**
   * Revokes the current session identified by cookie/token and returns a clear-cookie header.
   */
  async revokeByToken(input, reason = "sign_out") {
    const clearCookie = serializeClearCookie(this.config.cookie);
    const rawToken = this.resolveToken(input);
    if (!rawToken) {
      return { revoked: false, clearCookie };
    }
    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) {
      return { revoked: false, clearCookie };
    }
    const deleted = await db.sessions.delete(record.id);
    if (deleted) {
      await this.events.emit("session:revoked", {
        sessionId: record.id,
        userId: record.userId,
        reason,
        timestamp: Date.now()
      });
    }
    return { revoked: deleted, clearCookie };
  }
  /**
   * Revokes a specific session by ID, enforcing ownership so users can only revoke their own devices.
   */
  async revokeSessionById(sessionId, ownerUserId, reason = "user_revoked") {
    const db = this.getAdapter();
    const record = await db.sessions.findById(sessionId);
    if (!record || record.userId !== ownerUserId) {
      return false;
    }
    const deleted = await db.sessions.delete(record.id);
    if (deleted) {
      await this.events.emit("session:revoked", {
        sessionId: record.id,
        userId: record.userId,
        reason,
        timestamp: Date.now()
      });
    }
    return deleted;
  }
  /**
   * Revokes all active sessions for a user (optionally preserving the current session).
   */
  async revokeAllUserSessions(userId, reason = "revoke_all", exceptSessionId) {
    const db = this.getAdapter();
    const existing = await db.sessions.findByUserId(userId);
    const count = await db.sessions.deleteByUserId(userId, exceptSessionId);
    const now = Date.now();
    for (const s of existing) {
      if (s.id !== exceptSessionId) {
        await this.events.emit("session:revoked", {
          sessionId: s.id,
          userId,
          reason,
          timestamp: now
        });
      }
    }
    return count;
  }
  /**
   * Lists active non-expired sessions for a user with device metadata (stripped of tokenHash).
   */
  async listUserSessions(userId, currentSessionId) {
    const db = this.getAdapter();
    const now = Date.now();
    const records = await db.sessions.findByUserId(userId);
    return records.filter((s) => !s.revokedAt && s.expiresAt.getTime() > now && s.absoluteExpiresAt.getTime() > now).map((s) => toPublicSession(s, currentSessionId !== void 0 ? s.id === currentSessionId : void 0));
  }
};

// src/auth/auth-service.ts
var CoreAuthService = class {
  config;
  events;
  plugins;
  hasher;
  passwordPolicy;
  rateLimitStore;
  bruteForce;
  emailHooks;
  sessions;
  dummyHashPromise;
  constructor(deps) {
    this.config = deps.config;
    this.events = deps.events;
    this.plugins = deps.plugins;
    this.emailHooks = deps.emailHooks;
    this.hasher = deps.customHasher ?? createArgon2idHasher({
      memoryCost: deps.config.password.argon2id.memoryCost,
      timeCost: deps.config.password.argon2id.timeCost,
      parallelism: deps.config.password.argon2id.parallelism,
      hashLength: deps.config.password.argon2id.hashLength
    });
    this.passwordPolicy = Object.freeze({
      minLength: deps.config.emailAndPassword.minPasswordLength,
      maxLength: deps.config.emailAndPassword.maxPasswordLength,
      requireUppercase: deps.config.emailAndPassword.requireUppercase,
      requireLowercase: deps.config.emailAndPassword.requireLowercase,
      requireNumber: deps.config.emailAndPassword.requireNumber,
      requireSymbol: deps.config.emailAndPassword.requireSymbol,
      ...deps.customPasswordValidator !== void 0 ? { customValidator: deps.customPasswordValidator } : {}
    });
    this.rateLimitStore = deps.rateLimitStore ?? new MemoryRateLimitStore();
    this.bruteForce = new BruteForceGuard(deps.config.rateLimit.lockout);
    this.sessions = new SessionManager({
      config: deps.config,
      getAdapter: () => this.requireDatabase(),
      events: deps.events
    });
  }
  getPasswordHasher() {
    return this.hasher;
  }
  async signUp(input) {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit("signUp", ipAddress ?? "anonymous");
    const email = normalizeAndValidateEmail(input.email);
    const name = normalizeName(input.name);
    const metadata = sanitizeMetadata(input.metadata);
    const redirectTo = input.redirectTo !== void 0 ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins) : void 0;
    await validatePasswordPolicy(input.password, this.passwordPolicy);
    await this.plugins.runOnBeforeAction({
      action: "signUp",
      input: { email, name }
    });
    const existing = await db.users.findByEmail(email);
    if (existing) {
      throw new SeaAuthAuthenticationError(
        "AUTH_EMAIL_ALREADY_EXISTS",
        `Account already exists for "${email}".`
      );
    }
    const passwordHash = await this.hasher.hash(input.password);
    const now = /* @__PURE__ */ new Date();
    const user = await db.users.create({
      id: generateId("usr"),
      email,
      emailVerified: false,
      name,
      passwordHash,
      passwordUpdatedAt: now,
      ...metadata !== void 0 ? { metadata } : {}
    });
    const publicUser = toPublicUser(user);
    await this.events.emit("user:created", {
      userId: user.id,
      email: user.email,
      timestamp: Date.now()
    });
    const requiresEmailVerification = this.config.emailAndPassword.requireEmailVerification;
    if (requiresEmailVerification || this.emailHooks?.sendVerificationEmail) {
      await this.issueVerificationToken(user.id, user.email, publicUser, "email_verification", redirectTo);
    }
    let result;
    if (!requiresEmailVerification && this.config.emailAndPassword.autoSignInAfterSignUp) {
      const createdSession = await this.sessions.createSession({
        userId: user.id,
        headers: input.headers,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent
      });
      result = {
        user: publicUser,
        session: createdSession.session,
        token: createdSession.token,
        setCookie: createdSession.setCookie,
        requiresEmailVerification
      };
    } else {
      result = {
        user: publicUser,
        session: null,
        requiresEmailVerification
      };
    }
    await this.plugins.runOnAfterAction(
      { action: "signUp", input: { email } },
      { userId: user.id, requiresEmailVerification }
    );
    return result;
  }
  async signIn(input) {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit("signIn", ipAddress ?? "anonymous");
    const email = normalizeAndValidateEmail(input.email);
    if (typeof input.password !== "string" || input.password.length === 0) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    if (input.password.length > this.config.emailAndPassword.maxPasswordLength) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    this.bruteForce.assertNotLocked(email, ipAddress ?? void 0);
    await this.plugins.runOnBeforeAction({
      action: "signIn",
      input: { email }
    });
    const user = await db.users.findByEmail(email);
    if (!user || !user.passwordHash) {
      if (this.config.security.timingMitigation) {
        const dummyHash = await this.getDummyHash();
        await this.hasher.verify(input.password, dummyHash);
      }
      await this.handleFailedSignIn(email, "user_not_found", ipAddress ?? void 0);
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    const valid = await this.hasher.verify(input.password, user.passwordHash);
    if (!valid) {
      await this.handleFailedSignIn(email, "invalid_password", ipAddress ?? void 0);
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    if (this.config.emailAndPassword.requireEmailVerification && !user.emailVerified) {
      throw new SeaAuthAuthenticationError("AUTH_EMAIL_NOT_VERIFIED");
    }
    if (this.config.emailAndPassword.passwordMaxAgeSeconds !== void 0 && user.passwordUpdatedAt !== null) {
      const ageSeconds = (Date.now() - user.passwordUpdatedAt.getTime()) / 1e3;
      if (ageSeconds > this.config.emailAndPassword.passwordMaxAgeSeconds) {
        throw new SeaAuthAuthenticationError(
          "AUTH_INVALID_CREDENTIALS",
          "Password has expired and must be reset.",
          { publicMessage: "Your password has expired. Please reset your password to continue." }
        );
      }
    }
    let latestUser = user;
    let passwordRehashed = false;
    if (this.config.password.rehashOnSignIn && this.hasher.needsRehash(user.passwordHash)) {
      const upgradedHash = await this.hasher.hash(input.password);
      const updated = await db.users.update(user.id, {
        passwordHash: upgradedHash,
        passwordUpdatedAt: /* @__PURE__ */ new Date()
      });
      if (updated) {
        latestUser = updated;
        passwordRehashed = true;
      }
    }
    this.bruteForce.recordSuccess(email, ipAddress ?? void 0);
    const createdSession = await this.sessions.createSession({
      userId: latestUser.id,
      headers: input.headers,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent
    });
    const publicUser = toPublicUser(latestUser);
    const result = {
      user: publicUser,
      session: createdSession.session,
      token: createdSession.token,
      setCookie: createdSession.setCookie,
      passwordRehashed
    };
    await this.plugins.runOnAfterAction(
      { action: "signIn", input: { email } },
      { userId: latestUser.id, sessionId: createdSession.session.id }
    );
    return result;
  }
  async signOut(input) {
    this.requireDatabase();
    return this.sessions.revokeByToken(input, "sign_out");
  }
  async getSession(input) {
    this.requireDatabase();
    return this.sessions.validateSession(input);
  }
  async getUser(input) {
    const validated = await this.getSession(input);
    return validated ? validated.user : null;
  }
  async refreshSession(input) {
    this.requireDatabase();
    return this.sessions.refreshSession(input);
  }
  async listSessions(input) {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.listUserSessions(current.user.id, current.session.id);
  }
  async revokeSession(input) {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.revokeSessionById(input.sessionId, current.user.id, "user_revoked_device");
  }
  async revokeAllSessions(input) {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.revokeAllUserSessions(
      current.user.id,
      "user_revoked_all",
      input.exceptCurrent ? current.session.id : void 0
    );
  }
  async changePassword(input) {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);
    const userRecord = await db.users.findById(current.user.id);
    if (!userRecord || !userRecord.passwordHash) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    const currentMatches = await this.hasher.verify(input.currentPassword, userRecord.passwordHash);
    if (!currentMatches) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    if (input.currentPassword === input.newPassword) {
      throw new SeaAuthValidationError(
        "VALIDATION_WEAK_PASSWORD",
        "New password must be different from your current password."
      );
    }
    await validatePasswordPolicy(input.newPassword, this.passwordPolicy);
    const newHash = await this.hasher.hash(input.newPassword);
    await db.users.update(userRecord.id, {
      passwordHash: newHash,
      passwordUpdatedAt: /* @__PURE__ */ new Date()
    });
    const rotated = await this.sessions.refreshSession({
      headers: input.headers,
      sessionToken: input.sessionToken,
      rotateToken: true
    });
    const revokeOthers = input.revokeOtherSessions ?? true;
    const revokedOtherSessions = revokeOthers ? await this.sessions.revokeAllUserSessions(
      userRecord.id,
      "password_changed",
      rotated.session.id
    ) : 0;
    await this.events.emit("security:password_changed", {
      userId: userRecord.id,
      revokedOtherSessions,
      timestamp: Date.now()
    });
    return {
      session: rotated.session,
      token: rotated.token,
      setCookie: rotated.setCookie,
      revokedOtherSessions
    };
  }
  async requestPasswordReset(input) {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit("passwordReset", ipAddress ?? "anonymous");
    const email = normalizeAndValidateEmail(input.email);
    const redirectTo = input.redirectTo !== void 0 ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins) : void 0;
    const user = await db.users.findByEmail(email);
    if (user) {
      await db.verificationTokens.deleteByUserAndPurpose(user.id, "password_reset");
      await this.issueVerificationToken(
        user.id,
        user.email,
        toPublicUser(user),
        "password_reset",
        redirectTo
      );
    }
    return { accepted: true };
  }
  async resetPassword(input) {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    if (typeof input.token !== "string" || input.token.trim().length < 16) {
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    await validatePasswordPolicy(input.newPassword, this.passwordPolicy);
    const tokenHash = hashTokenVerifier(input.token.trim());
    const now = /* @__PURE__ */ new Date();
    const consumed = await db.verificationTokens.consumeByTokenHash(
      tokenHash,
      "password_reset",
      now
    );
    if (!consumed) {
      const existing = await db.verificationTokens.findByTokenHash(tokenHash, "password_reset");
      if (existing?.consumedAt) {
        throw new SeaAuthAuthenticationError("AUTH_TOKEN_REPLAYED");
      }
      if (existing && existing.expiresAt.getTime() <= now.getTime()) {
        throw new SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED");
      }
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    const newHash = await this.hasher.hash(input.newPassword);
    const updatedUser = await db.users.update(consumed.userId, {
      passwordHash: newHash,
      passwordUpdatedAt: now
    });
    if (!updatedUser) {
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    const revokedSessions = await this.sessions.revokeAllUserSessions(
      consumed.userId,
      "password_reset"
    );
    await this.events.emit("security:password_reset", {
      userId: consumed.userId,
      revokedSessions,
      timestamp: Date.now()
    });
    return { reset: true, revokedSessions };
  }
  async requestEmailVerification(input) {
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit("emailVerification", ipAddress ?? "anonymous");
    const redirectTo = input.redirectTo !== void 0 ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins) : void 0;
    let userRecord = null;
    const session = await this.sessions.validateSession(input);
    if (session) {
      userRecord = await db.users.findById(session.user.id);
    } else if (input.email) {
      const email = normalizeAndValidateEmail(input.email);
      userRecord = await db.users.findByEmail(email);
    }
    if (userRecord && !userRecord.emailVerified) {
      await db.verificationTokens.deleteByUserAndPurpose(userRecord.id, "email_verification");
      await this.issueVerificationToken(
        userRecord.id,
        userRecord.email,
        toPublicUser(userRecord),
        "email_verification",
        redirectTo
      );
    }
    return { accepted: true };
  }
  async verifyEmail(input) {
    const db = this.requireDatabase();
    if (typeof input.token !== "string" || input.token.trim().length < 16) {
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    const tokenHash = hashTokenVerifier(input.token.trim());
    const now = /* @__PURE__ */ new Date();
    const consumed = await db.verificationTokens.consumeByTokenHash(
      tokenHash,
      "email_verification",
      now
    );
    if (!consumed) {
      const existing = await db.verificationTokens.findByTokenHash(tokenHash, "email_verification");
      if (existing?.consumedAt) {
        throw new SeaAuthAuthenticationError("AUTH_TOKEN_REPLAYED");
      }
      if (existing && existing.expiresAt.getTime() <= now.getTime()) {
        throw new SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED");
      }
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    const updated = await db.users.update(consumed.userId, { emailVerified: true });
    if (!updated) {
      throw new SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
    }
    const publicUser = toPublicUser(updated);
    await this.events.emit("user:email_verified", {
      userId: updated.id,
      email: updated.email,
      timestamp: Date.now()
    });
    return { verified: true, user: publicUser };
  }
  async updateAccount(input) {
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);
    const name = input.name !== void 0 ? normalizeName(input.name) : void 0;
    const metadata = input.metadata !== void 0 ? sanitizeMetadata(input.metadata) : void 0;
    const updated = await db.users.update(current.user.id, {
      ...name !== void 0 ? { name } : {},
      ...metadata !== void 0 ? { metadata } : {}
    });
    if (!updated) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    await this.events.emit("user:updated", {
      userId: updated.id,
      timestamp: Date.now()
    });
    return toPublicUser(updated);
  }
  async deleteAccount(input) {
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);
    const userRecord = await db.users.findById(current.user.id);
    if (!userRecord || !userRecord.passwordHash) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    const passwordValid = await this.hasher.verify(input.currentPassword, userRecord.passwordHash);
    if (!passwordValid) {
      throw new SeaAuthAuthenticationError("AUTH_INVALID_CREDENTIALS");
    }
    const executeDelete = async (tx) => {
      await tx.sessions.deleteByUserId(userRecord.id);
      await tx.verificationTokens.deleteByUserAndPurpose(userRecord.id, "email_verification");
      await tx.verificationTokens.deleteByUserAndPurpose(userRecord.id, "password_reset");
      await tx.users.delete(userRecord.id);
    };
    if (db.transaction) {
      await db.transaction(executeDelete);
    } else {
      await executeDelete(db);
    }
    await this.events.emit("user:deleted", {
      userId: userRecord.id,
      timestamp: Date.now()
    });
    return {
      deleted: true,
      clearCookie: serializeClearCookie(this.config.cookie)
    };
  }
  async issueVerificationToken(userId, email, publicUser, purpose, redirectTo) {
    const db = this.requireDatabase();
    const ttlSeconds = purpose === "email_verification" ? this.config.tokens.emailVerificationExpiresInSeconds : this.config.tokens.passwordResetExpiresInSeconds;
    const rawToken = generateSecureToken(32);
    const tokenHash = hashTokenVerifier(rawToken);
    const expiresAt = new Date(Date.now() + ttlSeconds * 1e3);
    await db.verificationTokens.create({
      id: generateId("tok"),
      userId,
      identifier: email,
      purpose,
      tokenHash,
      expiresAt
    });
    const deliveryCtx = {
      user: publicUser,
      token: rawToken,
      expiresAt,
      ...redirectTo !== void 0 ? { redirectTo } : {}
    };
    if (purpose === "email_verification" && this.emailHooks?.sendVerificationEmail) {
      await this.emailHooks.sendVerificationEmail(deliveryCtx);
    } else if (purpose === "password_reset" && this.emailHooks?.sendPasswordResetEmail) {
      await this.emailHooks.sendPasswordResetEmail(deliveryCtx);
    }
  }
  async handleFailedSignIn(email, reason, ipAddress) {
    const status = this.bruteForce.recordFailure(email, ipAddress);
    const now = Date.now();
    await this.events.emit("security:login_failed", {
      email,
      reason,
      ...ipAddress ? { ipAddress } : {},
      attempts: status.attempts,
      timestamp: now
    });
    if (status.suspicious) {
      await this.events.emit("security:suspicious", {
        reason: "credential_stuffing_velocity",
        email,
        ...ipAddress ? { ipAddress } : {},
        timestamp: now
      });
    }
  }
  async enforceRateLimit(action, key) {
    if (!this.config.rateLimit.enabled) return;
    const hit = await this.rateLimitStore.increment(
      `${action}:${key}`,
      this.config.rateLimit.windowSeconds,
      this.config.rateLimit.maxRequests
    );
    if (!hit.allowed) {
      await this.events.emit("security:rate_limited", {
        action,
        key,
        retryAfterSeconds: hit.retryAfterSeconds,
        timestamp: Date.now()
      });
      throw new SeaAuthSecurityError(
        "SECURITY_RATE_LIMITED",
        `Rate limit exceeded for "${action}". Retry after ${hit.retryAfterSeconds}s.`,
        { details: { action, retryAfterSeconds: hit.retryAfterSeconds } }
      );
    }
  }
  async requireAuthenticatedSession(input) {
    const validated = await this.sessions.validateSession(input);
    if (!validated) {
      throw new SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
    }
    return validated;
  }
  assertEmailPasswordEnabled() {
    if (!this.config.emailAndPassword.enabled) {
      throw new SeaAuthConfigError(
        "CONFIG_INVALID",
        "Email and password authentication is disabled in Sea Auth configuration."
      );
    }
  }
  requireDatabase() {
    if (!isCoreDatabaseAdapter(this.config.database)) {
      throw new SeaAuthDatabaseError(
        "DATABASE_NOT_CONFIGURED",
        "A full CoreDatabaseAdapter (users, sessions, verificationTokens) is required for authentication operations."
      );
    }
    return this.config.database;
  }
  getDummyHash() {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = Promise.resolve(
        this.hasher.hash("sea-auth-timing-mitigation-dummy-secret-value")
      );
    }
    return this.dummyHashPromise;
  }
};

// src/events/event-bus.ts
var SeaAuthEventBus = class {
  listeners = /* @__PURE__ */ new Map();
  onListenerError;
  isHandlingErrorEvent = false;
  constructor(options = {}) {
    this.onListenerError = options.onListenerError;
  }
  /**
   * Registers a persistent listener for `event` and returns an unsubscribe function.
   */
  on(event, listener) {
    return this.addListener(event, listener, false);
  }
  /**
   * Registers a one-time listener for `event` that automatically unsubscribes upon invocation.
   */
  once(event, listener) {
    return this.addListener(event, listener, true);
  }
  /**
   * Removes a specific listener from `event`.
   */
  off(event, listener) {
    const bucket = this.listeners.get(event);
    if (!bucket) return;
    for (const record of bucket) {
      if (record.fn === listener) {
        bucket.delete(record);
      }
    }
    if (bucket.size === 0) {
      this.listeners.delete(event);
    }
  }
  /**
   * Emits an event to all registered listeners sequentially while isolating errors.
   */
  async emit(event, payload) {
    const bucket = this.listeners.get(event);
    if (!bucket || bucket.size === 0) {
      return { delivered: 0, errors: [] };
    }
    const snapshot = Array.from(bucket);
    let delivered = 0;
    const errors = [];
    for (const record of snapshot) {
      if (record.once) {
        bucket.delete(record);
      }
      try {
        await record.fn(payload);
        delivered += 1;
      } catch (err) {
        errors.push(err);
        this.reportListenerError(event, err);
      }
    }
    if (bucket.size === 0) {
      this.listeners.delete(event);
    }
    return { delivered, errors };
  }
  /**
   * Returns the active listener count for an event (or total across all events if omitted).
   */
  listenerCount(event) {
    if (event !== void 0) {
      return this.listeners.get(event)?.size ?? 0;
    }
    let total = 0;
    for (const bucket of this.listeners.values()) {
      total += bucket.size;
    }
    return total;
  }
  /**
   * Clears all registered listeners (used during engine shutdown).
   */
  clear() {
    this.listeners.clear();
  }
  addListener(event, fn, once) {
    let bucket = this.listeners.get(event);
    if (!bucket) {
      bucket = /* @__PURE__ */ new Set();
      this.listeners.set(event, bucket);
    }
    const record = { fn, once };
    bucket.add(record);
    return () => {
      const current = this.listeners.get(event);
      if (!current) return;
      current.delete(record);
      if (current.size === 0) {
        this.listeners.delete(event);
      }
    };
  }
  reportListenerError(event, err) {
    if (this.onListenerError) {
      try {
        this.onListenerError(event, err);
      } catch {
      }
    }
    if (event !== "plugin:error" && !this.isHandlingErrorEvent) {
      this.isHandlingErrorEvent = true;
      void this.emit("plugin:error", {
        pluginId: "event-bus",
        hook: `event:${event}`,
        error: err,
        timestamp: Date.now()
      }).finally(() => {
        this.isHandlingErrorEvent = false;
      });
    }
  }
};
function createEventBus(options) {
  return new SeaAuthEventBus(options);
}

// src/plugins/semver.ts
var SEMVER_REGEX = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
var COMPARATOR_REGEX = /^(>=|<=|>|<|\^|~|=)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
function parseSemver(version) {
  const match = SEMVER_REGEX.exec(version.trim());
  if (!match || !match[1] || !match[2] || !match[3]) {
    return null;
  }
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3])
  };
}
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}
function satisfiesComparator(current, token) {
  if (token === "*") return true;
  const match = COMPARATOR_REGEX.exec(token);
  if (!match || !match[2]) return false;
  const op = match[1] ?? "=";
  const target = parseSemver(match[2]);
  if (!target) return false;
  const cmp = compareSemver(current, target);
  switch (op) {
    case "=":
      return cmp === 0;
    case ">":
      return cmp > 0;
    case ">=":
      return cmp >= 0;
    case "<":
      return cmp < 0;
    case "<=":
      return cmp <= 0;
    case "~": {
      const upper = { major: target.major, minor: target.minor + 1, patch: 0 };
      return cmp >= 0 && compareSemver(current, upper) < 0;
    }
    case "^": {
      let upper;
      if (target.major > 0) {
        upper = { major: target.major + 1, minor: 0, patch: 0 };
      } else if (target.minor > 0) {
        upper = { major: 0, minor: target.minor + 1, patch: 0 };
      } else {
        upper = { major: 0, minor: 0, patch: target.patch + 1 };
      }
      return cmp >= 0 && compareSemver(current, upper) < 0;
    }
    default:
      return false;
  }
}
function satisfiesSemverRange(version, range) {
  const parsedVersion = parseSemver(version);
  if (!parsedVersion) return false;
  const trimmedRange = range.trim();
  if (trimmedRange.length === 0) return false;
  const orBranches = trimmedRange.split("||").map((part) => part.trim()).filter(Boolean);
  if (orBranches.length === 0) return false;
  return orBranches.some((branch) => {
    const tokens = branch.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return false;
    return tokens.every((token) => satisfiesComparator(parsedVersion, token));
  });
}

// src/plugins/plugin-manager.ts
var PLUGIN_ID_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/;
function normalizeRoutePath(basePath, routePath) {
  const trimmed = routePath.trim();
  if (trimmed.length === 0 || !trimmed.startsWith("/") || trimmed.includes("..") || /\s/.test(trimmed)) {
    throw new SeaAuthPluginError(
      "PLUGIN_INVALID",
      `Invalid plugin route path "${routePath}". Paths must start with "/" and contain no whitespace or traversal segments.`
    );
  }
  const cleanSub = trimmed === "/" ? "" : trimmed.replace(/\/+$/, "");
  const combined = `${basePath === "/" ? "" : basePath}${cleanSub}`;
  return combined.length === 0 ? "/" : combined.replace(/\/{2,}/g, "/");
}
var PluginManager = class {
  coreVersion;
  config;
  events;
  logger;
  registry = /* @__PURE__ */ new Map();
  registrationOrder = [];
  orderedPlugins = [];
  initializedIds = /* @__PURE__ */ new Set();
  extensions = /* @__PURE__ */ new Map();
  routes = /* @__PURE__ */ new Map();
  locked = false;
  constructor(options) {
    this.coreVersion = options.coreVersion;
    this.config = options.config;
    this.events = options.events;
    this.logger = options.logger;
  }
  /**
   * Registers a plugin before initialization.
   * Performs structural validation, duplicate checks, semver core compatibility, and route collision checks.
   */
  register(plugin) {
    if (this.locked) {
      throw new SeaAuthPluginError(
        "PLUGIN_INVALID",
        `Cannot register plugin "${plugin?.id ?? "unknown"}" after the engine has started initializing.`,
        { pluginId: plugin?.id }
      );
    }
    if (!plugin || typeof plugin !== "object") {
      throw new SeaAuthPluginError("PLUGIN_INVALID", "Plugin definition must be a non-null object.");
    }
    if (typeof plugin.id !== "string" || !PLUGIN_ID_REGEX.test(plugin.id)) {
      throw new SeaAuthPluginError(
        "PLUGIN_INVALID",
        `Invalid plugin id "${String(plugin.id)}". Must match ${PLUGIN_ID_REGEX.source}.`
      );
    }
    if (typeof plugin.version !== "string" || parseSemver(plugin.version) === null) {
      throw new SeaAuthPluginError(
        "PLUGIN_INVALID",
        `Plugin "${plugin.id}" must declare a valid semantic version (received "${String(plugin.version)}").`,
        { pluginId: plugin.id }
      );
    }
    if (this.registry.has(plugin.id)) {
      throw new SeaAuthPluginError(
        "PLUGIN_ALREADY_REGISTERED",
        `Plugin "${plugin.id}" is already registered.`,
        { pluginId: plugin.id }
      );
    }
    if (plugin.coreVersion !== void 0 && !satisfiesSemverRange(this.coreVersion, plugin.coreVersion)) {
      throw new SeaAuthPluginError(
        "PLUGIN_INCOMPATIBLE_CORE",
        `Plugin "${plugin.id}@${plugin.version}" requires sea-auth "${plugin.coreVersion}", but current core version is "${this.coreVersion}".`,
        { pluginId: plugin.id }
      );
    }
    const pendingRoutes = [];
    if (plugin.routes) {
      for (const route of plugin.routes) {
        const fullPath = normalizeRoutePath(this.config.basePath, route.path);
        const routeKey = `${route.method}:${fullPath}`;
        const existing = this.routes.get(routeKey);
        if (existing) {
          throw new SeaAuthPluginError(
            "PLUGIN_ROUTE_COLLISION",
            `Plugin "${plugin.id}" cannot register route "${route.method} ${fullPath}" because it is already registered by plugin "${existing.pluginId}".`,
            { pluginId: plugin.id, details: { method: route.method, fullPath, existingPluginId: existing.pluginId } }
          );
        }
        if (pendingRoutes.some((item) => item.key === routeKey)) {
          throw new SeaAuthPluginError(
            "PLUGIN_ROUTE_COLLISION",
            `Plugin "${plugin.id}" declares duplicate route "${route.method} ${fullPath}".`,
            { pluginId: plugin.id }
          );
        }
        pendingRoutes.push({
          key: routeKey,
          record: Object.freeze({
            ...route,
            pluginId: plugin.id,
            fullPath
          })
        });
      }
    }
    this.registry.set(plugin.id, plugin);
    this.registrationOrder.push(plugin.id);
    for (const item of pendingRoutes) {
      this.routes.set(item.key, item.record);
    }
    void this.events.emit("plugin:registered", {
      pluginId: plugin.id,
      version: plugin.version,
      timestamp: Date.now()
    });
  }
  /**
   * Resolves dependency graph, validates conflicts & plugin configs, builds extensions,
   * and executes `onInit` + `onReady` in deterministic topological order.
   */
  async initAll() {
    this.locked = true;
    this.validateGraphIntegrity();
    this.orderedPlugins = this.computeTopologicalOrder();
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (plugin.validateConfig) {
        try {
          plugin.validateConfig(plugin.options, this.config);
        } catch (err) {
          if (err instanceof SeaAuthPluginError) {
            throw err;
          }
          throw new SeaAuthPluginError(
            "PLUGIN_INIT_FAILED",
            `Configuration validation failed for plugin "${plugin.id}".`,
            { pluginId: plugin.id, cause: err }
          );
        }
      }
    }
    for (const plugin of this.orderedPlugins) {
      const startedAt = Date.now();
      try {
        if (plugin.extend) {
          const ext = plugin.extend(ctx);
          this.extensions.set(plugin.id, ext);
        }
        if (plugin.hooks?.onInit) {
          await plugin.hooks.onInit(ctx);
        }
        this.initializedIds.add(plugin.id);
        await this.events.emit("plugin:init", {
          pluginId: plugin.id,
          durationMs: Date.now() - startedAt,
          timestamp: Date.now()
        });
      } catch (err) {
        await this.events.emit("plugin:error", {
          pluginId: plugin.id,
          hook: "onInit",
          error: err,
          timestamp: Date.now()
        });
        await this.destroyAll();
        if (err instanceof SeaAuthPluginError) {
          throw err;
        }
        throw new SeaAuthPluginError(
          "PLUGIN_INIT_FAILED",
          `Initialization failed for plugin "${plugin.id}".`,
          { pluginId: plugin.id, cause: err }
        );
      }
    }
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onReady) continue;
      try {
        await plugin.hooks.onReady(ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, "onReady", err);
      }
    }
  }
  /**
   * Executes isolated `onRequest` hooks in topological order.
   * Returns the first `Response` returned by a plugin, or `undefined` to continue.
   */
  async runOnRequest(requestCtx) {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onRequest) continue;
      try {
        const result = await plugin.hooks.onRequest(requestCtx, ctx);
        if (result instanceof Response) {
          return result;
        }
      } catch (err) {
        await this.isolateHookError(plugin.id, "onRequest", err);
      }
    }
    return void 0;
  }
  /**
   * Executes isolated `onBeforeAction` hooks in topological order.
   */
  async runOnBeforeAction(actionCtx) {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onBeforeAction) continue;
      try {
        await plugin.hooks.onBeforeAction(actionCtx, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, "onBeforeAction", err);
      }
    }
  }
  /**
   * Executes isolated `onAfterAction` hooks in topological order.
   */
  async runOnAfterAction(actionCtx, result) {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onAfterAction) continue;
      try {
        await plugin.hooks.onAfterAction(actionCtx, result, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, "onAfterAction", err);
      }
    }
  }
  /**
   * Notifies isolated `onError` hooks.
   */
  async runOnError(error) {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onError) continue;
      try {
        await plugin.hooks.onError(error, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, "onError", err);
      }
    }
  }
  /**
   * Tears down initialized plugins in strict reverse topological order (LIFO).
   * Guarantees every initialized plugin gets cleaned up even if one throws.
   */
  async destroyAll() {
    const ctx = this.createPluginContext();
    const teardownErrors = [];
    const reverseOrder = [...this.orderedPlugins].reverse();
    for (const plugin of reverseOrder) {
      if (!this.initializedIds.has(plugin.id)) continue;
      try {
        if (plugin.hooks?.onDestroy) {
          await plugin.hooks.onDestroy(ctx);
        }
        await this.events.emit("plugin:destroy", {
          pluginId: plugin.id,
          timestamp: Date.now()
        });
      } catch (err) {
        teardownErrors.push({ pluginId: plugin.id, error: err });
        await this.isolateHookError(plugin.id, "onDestroy", err);
      } finally {
        this.initializedIds.delete(plugin.id);
      }
    }
    this.extensions.clear();
    return teardownErrors;
  }
  getExtension(pluginId) {
    return this.extensions.get(pluginId);
  }
  getPlugin(pluginId) {
    return this.registry.get(pluginId);
  }
  hasPlugin(pluginId) {
    return this.registry.has(pluginId);
  }
  getInitOrder() {
    return this.orderedPlugins.map((p) => p.id);
  }
  getRoutes() {
    return Array.from(this.routes.values());
  }
  matchRoute(method, pathname) {
    const cleanPath = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
    return this.routes.get(`${method}:${cleanPath}`);
  }
  getSummaries() {
    const list = this.orderedPlugins.length > 0 ? this.orderedPlugins : this.registrationOrder.map((id) => this.registry.get(id));
    return list.map((plugin) => ({
      id: plugin.id,
      version: plugin.version,
      dependencies: [...plugin.dependencies ?? []],
      routeCount: plugin.routes?.length ?? 0,
      initialized: this.initializedIds.has(plugin.id)
    }));
  }
  createPluginContext() {
    return Object.freeze({
      coreVersion: this.coreVersion,
      config: this.config,
      events: this.events,
      logger: this.logger,
      getExtension: (pluginId) => this.getExtension(pluginId)
    });
  }
  validateGraphIntegrity() {
    for (const plugin of this.registry.values()) {
      if (plugin.dependencies) {
        for (const depId of plugin.dependencies) {
          if (depId === plugin.id) {
            throw new SeaAuthPluginError(
              "PLUGIN_CIRCULAR_DEPENDENCY",
              `Plugin "${plugin.id}" cannot depend on itself (${plugin.id} -> ${plugin.id}).`,
              { pluginId: plugin.id }
            );
          }
          if (!this.registry.has(depId)) {
            throw new SeaAuthPluginError(
              "PLUGIN_MISSING_DEPENDENCY",
              `Plugin "${plugin.id}" requires missing dependency "${depId}".`,
              { pluginId: plugin.id, details: { missingDependency: depId } }
            );
          }
        }
      }
      if (plugin.conflicts) {
        for (const conflictId of plugin.conflicts) {
          if (this.registry.has(conflictId)) {
            throw new SeaAuthPluginError(
              "PLUGIN_CONFLICT",
              `Plugin "${plugin.id}" conflicts with registered plugin "${conflictId}".`,
              { pluginId: plugin.id, details: { conflictId } }
            );
          }
        }
      }
    }
  }
  /**
   * Kahn's algorithm for deterministic topological ordering with explicit cycle reporting.
   */
  computeTopologicalOrder() {
    const inDegree = /* @__PURE__ */ new Map();
    const dependents = /* @__PURE__ */ new Map();
    for (const id of this.registrationOrder) {
      inDegree.set(id, 0);
      dependents.set(id, []);
    }
    for (const id of this.registrationOrder) {
      const plugin = this.registry.get(id);
      const deps = new Set(plugin.dependencies ?? []);
      inDegree.set(id, deps.size);
      for (const depId of deps) {
        dependents.get(depId).push(id);
      }
    }
    const queue = [];
    for (const id of this.registrationOrder) {
      if (inDegree.get(id) === 0) {
        queue.push(id);
      }
    }
    const sorted = [];
    while (queue.length > 0) {
      const currentId = queue.shift();
      sorted.push(this.registry.get(currentId));
      for (const nextId of dependents.get(currentId) ?? []) {
        const nextDegree = (inDegree.get(nextId) ?? 1) - 1;
        inDegree.set(nextId, nextDegree);
        if (nextDegree === 0) {
          queue.push(nextId);
        }
      }
    }
    if (sorted.length !== this.registry.size) {
      const cycle = this.findCyclePath();
      throw new SeaAuthPluginError(
        "PLUGIN_CIRCULAR_DEPENDENCY",
        `Circular plugin dependency detected: ${cycle.join(" -> ")}.`,
        { details: { cycle } }
      );
    }
    return sorted;
  }
  findCyclePath() {
    const state = /* @__PURE__ */ new Map();
    const stack = [];
    const dfs = (id) => {
      state.set(id, "visiting");
      stack.push(id);
      const plugin = this.registry.get(id);
      for (const depId of plugin?.dependencies ?? []) {
        const depState = state.get(depId) ?? "unvisited";
        if (depState === "visiting") {
          const cycleStart = stack.indexOf(depId);
          return [...stack.slice(cycleStart), depId];
        }
        if (depState === "unvisited") {
          const found = dfs(depId);
          if (found) return found;
        }
      }
      stack.pop();
      state.set(id, "visited");
      return null;
    };
    for (const id of this.registrationOrder) {
      if ((state.get(id) ?? "unvisited") === "unvisited") {
        const found = dfs(id);
        if (found) return found;
      }
    }
    return Array.from(this.registry.keys());
  }
  async isolateHookError(pluginId, hook, error) {
    this.logger.error(`Isolated plugin hook error in "${pluginId}.${hook}"`, {
      pluginId,
      hook,
      message: error instanceof Error ? error.message : String(error)
    });
    await this.events.emit("plugin:error", {
      pluginId,
      hook,
      error,
      timestamp: Date.now()
    });
  }
};

// src/engine/sea-auth.ts
var NOOP_LOGGER = Object.freeze({
  debug: () => void 0,
  info: () => void 0,
  warn: () => void 0,
  error: () => void 0
});
var SeaAuthEngine = class {
  version = SEA_AUTH_VERSION;
  config;
  events;
  plugins;
  authService;
  _state = "created";
  initPromise;
  logger;
  constructor(inputConfig = {}) {
    this.logger = inputConfig.logger ?? NOOP_LOGGER;
    this.config = resolveConfig(inputConfig);
    this.events = createEventBus({
      onListenerError: (eventName, err) => {
        this.logger.error(`Event listener error on "${eventName}"`, {
          eventName,
          message: err instanceof Error ? err.message : String(err)
        });
      }
    });
    this.plugins = new PluginManager({
      coreVersion: this.version,
      config: this.config,
      events: this.events,
      logger: this.logger
    });
    if (inputConfig.plugins) {
      for (const plugin of inputConfig.plugins) {
        this.plugins.register(plugin);
      }
    }
    this.authService = new CoreAuthService({
      config: this.config,
      events: this.events,
      plugins: this.plugins,
      customHasher: inputConfig.password?.hasher,
      customPasswordValidator: inputConfig.emailAndPassword?.customPasswordValidator,
      rateLimitStore: inputConfig.rateLimit?.store,
      emailHooks: inputConfig.email
    });
  }
  get state() {
    return this._state;
  }
  get passwordHasher() {
    return this.authService.getPasswordHasher();
  }
  /**
   * Initializes the Sea Auth engine, optional database adapter, and plugin dependency graph.
   * Idempotent once `ready` and deduplicates concurrent initialization calls.
   */
  async init() {
    if (this._state === "ready") {
      return;
    }
    if (this._state === "closed" || this._state === "shutting_down") {
      throw new SeaAuthConfigError(
        "ENGINE_ALREADY_CLOSED",
        "Cannot initialize a Sea Auth engine instance that has already been closed."
      );
    }
    if (this.initPromise) {
      return this.initPromise;
    }
    this._state = "initializing";
    this.initPromise = this.performInit();
    try {
      await this.initPromise;
    } finally {
      this.initPromise = void 0;
    }
  }
  async performInit() {
    try {
      await this.events.emit("auth:init", {
        timestamp: Date.now(),
        version: this.version
      });
      if (this.config.database?.connect) {
        await this.config.database.connect();
      }
      await this.plugins.initAll();
      this._state = "ready";
      await this.events.emit("auth:ready", {
        timestamp: Date.now(),
        pluginCount: this.plugins.getInitOrder().length,
        routeCount: this.plugins.getRoutes().length
      });
    } catch (err) {
      this._state = "created";
      throw err;
    }
  }
  /**
   * Gracefully shuts down all plugins (LIFO), disconnects database adapter, and clears listeners.
   */
  async destroy() {
    if (this._state === "closed" || this._state === "shutting_down") {
      return;
    }
    this._state = "shutting_down";
    await this.events.emit("auth:shutdown", { timestamp: Date.now() });
    await this.plugins.destroyAll();
    if (this.config.database?.disconnect) {
      try {
        await this.config.database.disconnect();
      } catch (err) {
        this.logger.error("Database adapter disconnect error during shutdown", {
          message: err instanceof Error ? err.message : String(err)
        });
      }
    }
    this.events.clear();
    this._state = "closed";
  }
  // ---------------------------------------------------------------------------
  // Core Authentication API (Phase 2)
  // ---------------------------------------------------------------------------
  signUp(input) {
    this.assertNotClosed();
    return this.authService.signUp(input);
  }
  signIn(input) {
    this.assertNotClosed();
    return this.authService.signIn(input);
  }
  signOut(input) {
    this.assertNotClosed();
    return this.authService.signOut(input);
  }
  getSession(input) {
    this.assertNotClosed();
    return this.authService.getSession(input);
  }
  getUser(input) {
    this.assertNotClosed();
    return this.authService.getUser(input);
  }
  refreshSession(input) {
    this.assertNotClosed();
    return this.authService.refreshSession(input);
  }
  listSessions(input) {
    this.assertNotClosed();
    return this.authService.listSessions(input);
  }
  revokeSession(input) {
    this.assertNotClosed();
    return this.authService.revokeSession(input);
  }
  revokeAllSessions(input) {
    this.assertNotClosed();
    return this.authService.revokeAllSessions(input);
  }
  changePassword(input) {
    this.assertNotClosed();
    return this.authService.changePassword(input);
  }
  requestPasswordReset(input) {
    this.assertNotClosed();
    return this.authService.requestPasswordReset(input);
  }
  resetPassword(input) {
    this.assertNotClosed();
    return this.authService.resetPassword(input);
  }
  requestEmailVerification(input) {
    this.assertNotClosed();
    return this.authService.requestEmailVerification(input);
  }
  verifyEmail(input) {
    this.assertNotClosed();
    return this.authService.verifyEmail(input);
  }
  updateAccount(input) {
    this.assertNotClosed();
    return this.authService.updateAccount(input);
  }
  deleteAccount(input) {
    this.assertNotClosed();
    return this.authService.deleteAccount(input);
  }
  // ---------------------------------------------------------------------------
  // Routing, Extensions & Diagnostics
  // ---------------------------------------------------------------------------
  getRoutes() {
    return this.plugins.getRoutes();
  }
  matchRoute(method, pathname) {
    return this.plugins.matchRoute(method, pathname);
  }
  getExtension(pluginId) {
    return this.plugins.getExtension(pluginId);
  }
  getDiagnostics() {
    return {
      version: this.version,
      state: this._state,
      config: redactConfig(this.config),
      plugins: this.plugins.getSummaries(),
      routes: this.plugins.getRoutes().map((r) => ({
        method: r.method,
        fullPath: r.fullPath,
        pluginId: r.pluginId,
        requireAuth: Boolean(r.requireAuth)
      })),
      eventListenerCount: this.events.listenerCount()
    };
  }
  assertNotClosed() {
    if (this._state === "closed" || this._state === "shutting_down") {
      throw new SeaAuthConfigError(
        "ENGINE_ALREADY_CLOSED",
        "Cannot execute authentication operations on a closed Sea Auth engine instance."
      );
    }
  }
};
function SeaAuth(config) {
  return new SeaAuthEngine(config);
}

// src/database/memory-adapter.ts
function cloneUser(record) {
  return {
    ...record,
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime()),
    passwordUpdatedAt: record.passwordUpdatedAt ? new Date(record.passwordUpdatedAt.getTime()) : null,
    ...record.metadata !== void 0 ? { metadata: { ...record.metadata } } : {}
  };
}
function cloneSession(record) {
  return {
    ...record,
    expiresAt: new Date(record.expiresAt.getTime()),
    absoluteExpiresAt: new Date(record.absoluteExpiresAt.getTime()),
    createdAt: new Date(record.createdAt.getTime()),
    lastActiveAt: new Date(record.lastActiveAt.getTime()),
    revokedAt: record.revokedAt ? new Date(record.revokedAt.getTime()) : null,
    device: record.device ? { ...record.device } : null,
    ...record.metadata !== void 0 ? { metadata: { ...record.metadata } } : {}
  };
}
function cloneToken(record) {
  return {
    ...record,
    expiresAt: new Date(record.expiresAt.getTime()),
    createdAt: new Date(record.createdAt.getTime()),
    consumedAt: record.consumedAt ? new Date(record.consumedAt.getTime()) : null
  };
}
function cloneAccount(record) {
  return {
    ...record,
    accessTokenExpiresAt: record.accessTokenExpiresAt ? new Date(record.accessTokenExpiresAt.getTime()) : null,
    refreshTokenExpiresAt: record.refreshTokenExpiresAt ? new Date(record.refreshTokenExpiresAt.getTime()) : null,
    createdAt: new Date(record.createdAt.getTime()),
    updatedAt: new Date(record.updatedAt.getTime())
  };
}
function createMemoryAdapter() {
  const usersById = /* @__PURE__ */ new Map();
  const userIdByEmail = /* @__PURE__ */ new Map();
  const sessionsById = /* @__PURE__ */ new Map();
  const sessionIdByTokenHash = /* @__PURE__ */ new Map();
  const tokensByHash = /* @__PURE__ */ new Map();
  const accountsById = /* @__PURE__ */ new Map();
  const accountIdByProviderKey = /* @__PURE__ */ new Map();
  const providerKey = (providerId, accountId) => `${providerId}\0${accountId}`;
  const adapter = {
    name: "sea-auth-memory",
    dialect: "memory",
    supportsTransactions: true,
    healthCheck() {
      return { ok: true, latencyMs: 0 };
    },
    async transaction(fn) {
      const snapUsers = new Map(usersById);
      const snapEmails = new Map(userIdByEmail);
      const snapSessions = new Map(sessionsById);
      const snapSessionHashes = new Map(sessionIdByTokenHash);
      const snapTokens = new Map(tokensByHash);
      const snapAccounts = new Map(accountsById);
      const snapAccountKeys = new Map(accountIdByProviderKey);
      try {
        return await fn(adapter);
      } catch (err) {
        usersById.clear();
        for (const [k, v] of snapUsers) usersById.set(k, v);
        userIdByEmail.clear();
        for (const [k, v] of snapEmails) userIdByEmail.set(k, v);
        sessionsById.clear();
        for (const [k, v] of snapSessions) sessionsById.set(k, v);
        sessionIdByTokenHash.clear();
        for (const [k, v] of snapSessionHashes) sessionIdByTokenHash.set(k, v);
        tokensByHash.clear();
        for (const [k, v] of snapTokens) tokensByHash.set(k, v);
        accountsById.clear();
        for (const [k, v] of snapAccounts) accountsById.set(k, v);
        accountIdByProviderKey.clear();
        for (const [k, v] of snapAccountKeys) accountIdByProviderKey.set(k, v);
        throw err;
      }
    },
    users: {
      create(input) {
        if (userIdByEmail.has(input.email)) {
          throw new SeaAuthDatabaseError(
            "DATABASE_CONFLICT",
            "A user record with this email already exists."
          );
        }
        const now = /* @__PURE__ */ new Date();
        const record = {
          id: input.id,
          email: input.email,
          emailVerified: input.emailVerified,
          name: input.name,
          passwordHash: input.passwordHash,
          passwordUpdatedAt: input.passwordUpdatedAt,
          createdAt: now,
          updatedAt: now,
          ...input.metadata !== void 0 ? { metadata: { ...input.metadata } } : {}
        };
        usersById.set(record.id, record);
        userIdByEmail.set(record.email, record.id);
        return cloneUser(record);
      },
      findById(id) {
        const found = usersById.get(id);
        return found ? cloneUser(found) : null;
      },
      findByEmail(normalizedEmail) {
        const id = userIdByEmail.get(normalizedEmail);
        if (!id) return null;
        const found = usersById.get(id);
        return found ? cloneUser(found) : null;
      },
      update(id, data) {
        const existing = usersById.get(id);
        if (!existing) return null;
        if (data.email !== void 0 && data.email !== existing.email) {
          if (userIdByEmail.has(data.email)) {
            throw new SeaAuthDatabaseError(
              "DATABASE_CONFLICT",
              "Cannot update user email to an address already in use."
            );
          }
          userIdByEmail.delete(existing.email);
          userIdByEmail.set(data.email, id);
        }
        const updated = {
          ...existing,
          ...data.email !== void 0 ? { email: data.email } : {},
          ...data.emailVerified !== void 0 ? { emailVerified: data.emailVerified } : {},
          ...data.name !== void 0 ? { name: data.name } : {},
          ...data.passwordHash !== void 0 ? { passwordHash: data.passwordHash } : {},
          ...data.passwordUpdatedAt !== void 0 ? { passwordUpdatedAt: data.passwordUpdatedAt } : {},
          ...data.metadata !== void 0 ? { metadata: { ...data.metadata } } : {},
          updatedAt: /* @__PURE__ */ new Date()
        };
        usersById.set(id, updated);
        return cloneUser(updated);
      },
      delete(id) {
        const existing = usersById.get(id);
        if (!existing) return false;
        usersById.delete(id);
        userIdByEmail.delete(existing.email);
        return true;
      }
    },
    sessions: {
      create(input) {
        const now = /* @__PURE__ */ new Date();
        const record = {
          id: input.id,
          userId: input.userId,
          tokenHash: input.tokenHash,
          expiresAt: new Date(input.expiresAt.getTime()),
          absoluteExpiresAt: new Date(input.absoluteExpiresAt.getTime()),
          createdAt: now,
          lastActiveAt: now,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          device: input.device ? { ...input.device } : null,
          revokedAt: null,
          ...input.metadata !== void 0 ? { metadata: { ...input.metadata } } : {}
        };
        sessionsById.set(record.id, record);
        sessionIdByTokenHash.set(record.tokenHash, record.id);
        return cloneSession(record);
      },
      findById(id) {
        const found = sessionsById.get(id);
        return found ? cloneSession(found) : null;
      },
      findByTokenHash(tokenHash) {
        const id = sessionIdByTokenHash.get(tokenHash);
        if (!id) return null;
        const found = sessionsById.get(id);
        return found ? cloneSession(found) : null;
      },
      findByUserId(userId) {
        const list = [];
        for (const session of sessionsById.values()) {
          if (session.userId === userId && !session.revokedAt) {
            list.push(cloneSession(session));
          }
        }
        return list.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
      },
      update(id, data) {
        const existing = sessionsById.get(id);
        if (!existing) return null;
        if (data.tokenHash !== void 0 && data.tokenHash !== existing.tokenHash) {
          sessionIdByTokenHash.delete(existing.tokenHash);
          sessionIdByTokenHash.set(data.tokenHash, id);
        }
        const updated = {
          ...existing,
          ...data.tokenHash !== void 0 ? { tokenHash: data.tokenHash } : {},
          ...data.expiresAt !== void 0 ? { expiresAt: new Date(data.expiresAt.getTime()) } : {},
          ...data.lastActiveAt !== void 0 ? { lastActiveAt: new Date(data.lastActiveAt.getTime()) } : {},
          ...data.ipAddress !== void 0 ? { ipAddress: data.ipAddress } : {},
          ...data.userAgent !== void 0 ? { userAgent: data.userAgent } : {},
          ...data.device !== void 0 ? { device: data.device ? { ...data.device } : null } : {},
          ...data.revokedAt !== void 0 ? { revokedAt: data.revokedAt ? new Date(data.revokedAt.getTime()) : null } : {}
        };
        sessionsById.set(id, updated);
        return cloneSession(updated);
      },
      delete(id) {
        const existing = sessionsById.get(id);
        if (!existing) return false;
        sessionsById.delete(id);
        sessionIdByTokenHash.delete(existing.tokenHash);
        return true;
      },
      deleteByUserId(userId, exceptSessionId) {
        let count = 0;
        for (const [id, session] of sessionsById) {
          if (session.userId === userId && id !== exceptSessionId) {
            sessionsById.delete(id);
            sessionIdByTokenHash.delete(session.tokenHash);
            count += 1;
          }
        }
        return count;
      },
      deleteExpired(now) {
        let count = 0;
        const nowMs = now.getTime();
        for (const [id, session] of sessionsById) {
          if (session.revokedAt !== null && session.revokedAt !== void 0 || session.expiresAt.getTime() <= nowMs || session.absoluteExpiresAt.getTime() <= nowMs) {
            sessionsById.delete(id);
            sessionIdByTokenHash.delete(session.tokenHash);
            count += 1;
          }
        }
        return count;
      }
    },
    verificationTokens: {
      create(input) {
        const record = {
          id: input.id,
          userId: input.userId,
          identifier: input.identifier,
          purpose: input.purpose,
          tokenHash: input.tokenHash,
          expiresAt: new Date(input.expiresAt.getTime()),
          createdAt: /* @__PURE__ */ new Date(),
          consumedAt: null
        };
        tokensByHash.set(record.tokenHash, record);
        return cloneToken(record);
      },
      findByTokenHash(tokenHash, purpose) {
        const found = tokensByHash.get(tokenHash);
        if (!found || found.purpose !== purpose) return null;
        return cloneToken(found);
      },
      consumeByTokenHash(tokenHash, purpose, now) {
        const found = tokensByHash.get(tokenHash);
        if (!found || found.purpose !== purpose) return null;
        if (found.consumedAt !== null) return null;
        if (found.expiresAt.getTime() <= now.getTime()) return null;
        const consumed = {
          ...found,
          consumedAt: new Date(now.getTime())
        };
        tokensByHash.set(tokenHash, consumed);
        return cloneToken(consumed);
      },
      deleteByUserAndPurpose(userId, purpose) {
        let count = 0;
        for (const [hash, record] of tokensByHash) {
          if (record.userId === userId && record.purpose === purpose) {
            tokensByHash.delete(hash);
            count += 1;
          }
        }
        return count;
      },
      deleteExpired(now) {
        let count = 0;
        const nowMs = now.getTime();
        for (const [hash, record] of tokensByHash) {
          if (record.expiresAt.getTime() <= nowMs || record.consumedAt !== null) {
            tokensByHash.delete(hash);
            count += 1;
          }
        }
        return count;
      }
    },
    accounts: {
      create(input) {
        const key = providerKey(input.providerId, input.accountId);
        if (accountIdByProviderKey.has(key) || accountsById.has(input.id)) {
          throw new SeaAuthDatabaseError(
            "DATABASE_CONFLICT",
            "An account with this provider and accountId already exists."
          );
        }
        const now = /* @__PURE__ */ new Date();
        const record = {
          id: input.id,
          userId: input.userId,
          providerId: input.providerId,
          accountId: input.accountId,
          accessToken: input.accessToken ?? null,
          refreshToken: input.refreshToken ?? null,
          idToken: input.idToken ?? null,
          accessTokenExpiresAt: input.accessTokenExpiresAt ? new Date(input.accessTokenExpiresAt.getTime()) : null,
          refreshTokenExpiresAt: input.refreshTokenExpiresAt ? new Date(input.refreshTokenExpiresAt.getTime()) : null,
          scope: input.scope ?? null,
          password: input.password ?? null,
          createdAt: now,
          updatedAt: now
        };
        accountsById.set(record.id, record);
        accountIdByProviderKey.set(key, record.id);
        return cloneAccount(record);
      },
      findById(id) {
        const found = accountsById.get(id);
        return found ? cloneAccount(found) : null;
      },
      findByProviderAccount(providerId, accountId) {
        const id = accountIdByProviderKey.get(providerKey(providerId, accountId));
        if (!id) return null;
        const found = accountsById.get(id);
        return found ? cloneAccount(found) : null;
      },
      findByUserId(userId) {
        const list = [];
        for (const acct of accountsById.values()) {
          if (acct.userId === userId) list.push(cloneAccount(acct));
        }
        return list.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
      },
      update(id, data) {
        const existing = accountsById.get(id);
        if (!existing) return null;
        const updated = {
          ...existing,
          ...data.accessToken !== void 0 ? { accessToken: data.accessToken } : {},
          ...data.refreshToken !== void 0 ? { refreshToken: data.refreshToken } : {},
          ...data.idToken !== void 0 ? { idToken: data.idToken } : {},
          ...data.accessTokenExpiresAt !== void 0 ? {
            accessTokenExpiresAt: data.accessTokenExpiresAt ? new Date(data.accessTokenExpiresAt.getTime()) : null
          } : {},
          ...data.refreshTokenExpiresAt !== void 0 ? {
            refreshTokenExpiresAt: data.refreshTokenExpiresAt ? new Date(data.refreshTokenExpiresAt.getTime()) : null
          } : {},
          ...data.scope !== void 0 ? { scope: data.scope } : {},
          ...data.password !== void 0 ? { password: data.password } : {},
          updatedAt: /* @__PURE__ */ new Date()
        };
        accountsById.set(id, updated);
        return cloneAccount(updated);
      },
      delete(id) {
        const existing = accountsById.get(id);
        if (!existing) return false;
        accountsById.delete(id);
        accountIdByProviderKey.delete(providerKey(existing.providerId, existing.accountId));
        return true;
      },
      deleteByUserId(userId) {
        let count = 0;
        for (const [id, acct] of accountsById) {
          if (acct.userId === userId) {
            accountsById.delete(id);
            accountIdByProviderKey.delete(providerKey(acct.providerId, acct.accountId));
            count += 1;
          }
        }
        return count;
      }
    }
  };
  return adapter;
}

// src/plugins/types.ts
function definePlugin(plugin) {
  return plugin;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  Argon2idPasswordHasher,
  BruteForceGuard,
  CoreAuthService,
  ERROR_CATALOG,
  MAX_DURATION_SECONDS,
  MIN_SECRET_LENGTH,
  MemoryRateLimitStore,
  OWASP_ARGON2ID_DEFAULTS,
  OWASP_ARGON2ID_MINIMUMS,
  PluginManager,
  SEA_AUTH_VERSION,
  SeaAuth,
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  SeaAuthEngine,
  SeaAuthError,
  SeaAuthEventBus,
  SeaAuthPluginError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  constantTimeEqual,
  createArgon2idHasher,
  createEventBus,
  createMemoryAdapter,
  defineConfig,
  definePlugin,
  extractSessionToken,
  generateCsrfToken,
  generateId,
  generateRandomBytes,
  generateSecureToken,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  isSeaAuthError,
  normalizeAndValidateEmail,
  normalizeName,
  parseCookies,
  parseDeviceInfo,
  parseDurationToSeconds,
  parseSemver,
  readHeader,
  redactConfig,
  resolveConfig,
  sanitizeMetadata,
  satisfiesSemverRange,
  serializeClearCookie,
  serializeSessionCookie,
  sha256Hex,
  toPublicSession,
  toPublicUser,
  toSeaAuthError,
  validatePasswordPolicy,
  validateRedirectUrl,
  validateRequestOrigin,
  verifyCsrfToken
});
//# sourceMappingURL=index.cjs.map

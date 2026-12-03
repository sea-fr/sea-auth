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
  AUDIT_GENESIS_HASH: () => AUDIT_GENESIS_HASH,
  assertSafeWebhookUrl: () => assertSafeWebhookUrl,
  auditPlugin: () => auditPlugin,
  computeAuditEntryHash: () => computeAuditEntryHash,
  createMemoryAuditStore: () => createMemoryAuditStore,
  createSqlAuditStore: () => createSqlAuditStore,
  createWebhookAuditSink: () => createWebhookAuditSink,
  generateAuditSqlDdl: () => generateAuditSqlDdl,
  sanitizeAuditMetadata: () => sanitizeAuditMetadata,
  verifyAuditChain: () => verifyAuditChain,
  verifyAuditWebhookSignature: () => verifyAuditWebhookSignature
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth3 = require("sea-auth");

// src/chain.ts
var import_sea_auth = require("sea-auth");
var AUDIT_GENESIS_HASH = "GENESIS";
var SENSITIVE_KEY_PATTERN = /(password|secret|token|apikey|api_key|keyhash|key_hash|privatekey|private_key|authorization|cookie|codeverifier|code_verifier|backupcode|backup_codes|hash)/i;
function sanitizeValue(value, depth = 0) {
  if (depth > 8) return "[TRUNCATED]";
  if (value === null || value === void 0) return value;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = "[REDACTED]";
      } else {
        out[key] = sanitizeValue(val, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}
function sanitizeAuditMetadata(metadata) {
  if (!metadata || typeof metadata !== "object") {
    return Object.freeze({});
  }
  const clean = sanitizeValue(metadata, 0);
  if (!clean || typeof clean !== "object" || Array.isArray(clean)) {
    return Object.freeze({});
  }
  return Object.freeze(clean);
}
function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  const record = value;
  const sorted = {};
  for (const key of Object.keys(record).sort()) {
    if (record[key] !== void 0) {
      sorted[key] = canonicalize(record[key]);
    }
  }
  return sorted;
}
function computeAuditEntryHash(entry) {
  const payload = JSON.stringify(
    canonicalize({
      id: entry.id,
      sequence: entry.sequence,
      previousHash: entry.previousHash,
      event: entry.event,
      category: entry.category,
      severity: entry.severity,
      outcome: entry.outcome,
      timestamp: entry.timestamp,
      isoTimestamp: entry.isoTimestamp,
      actorId: entry.actorId ?? null,
      targetId: entry.targetId ?? null,
      organizationId: entry.organizationId ?? null,
      ipAddress: entry.ipAddress ?? null,
      metadata: entry.metadata
    })
  );
  return (0, import_sea_auth.sha256Hex)(payload);
}
function verifyAuditChain(entries) {
  if (entries.length === 0) {
    return { valid: true, checkedCount: 0 };
  }
  let expectedPrevHash = AUDIT_GENESIS_HASH;
  let expectedSequence = 1;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.sequence !== expectedSequence) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Expected sequence ${expectedSequence}, found ${entry.sequence}.`
      };
    }
    if (entry.previousHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Previous hash linkage mismatch at sequence ${entry.sequence}.`
      };
    }
    const { integrityHash, ...withoutHash } = entry;
    const recomputed = computeAuditEntryHash(withoutHash);
    if (recomputed !== integrityHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequence,
        reason: `Integrity digest mismatch at sequence ${entry.sequence}.`
      };
    }
    expectedPrevHash = integrityHash;
    expectedSequence += 1;
  }
  return { valid: true, checkedCount: entries.length };
}

// src/store.ts
function matchesFilter(entry, filter) {
  if (!filter) return true;
  if (filter.event !== void 0 && entry.event !== filter.event) return false;
  if (filter.category !== void 0 && entry.category !== filter.category) return false;
  if (filter.severity !== void 0 && entry.severity !== filter.severity) return false;
  if (filter.outcome !== void 0 && entry.outcome !== filter.outcome) return false;
  if (filter.actorId !== void 0 && entry.actorId !== filter.actorId) return false;
  if (filter.organizationId !== void 0 && entry.organizationId !== filter.organizationId) {
    return false;
  }
  if (filter.fromTimestamp !== void 0 && entry.timestamp < filter.fromTimestamp) return false;
  if (filter.toTimestamp !== void 0 && entry.timestamp > filter.toTimestamp) return false;
  return true;
}
function createMemoryAuditStore() {
  const entries = [];
  return {
    append(entry) {
      entries.push(entry);
    },
    getLastEntry() {
      return entries.length > 0 ? entries[entries.length - 1] ?? null : null;
    },
    query(filter) {
      const matched = entries.filter((e) => matchesFilter(e, filter));
      const offset = Math.max(0, filter?.offset ?? 0);
      const limit = filter?.limit !== void 0 ? Math.max(1, filter.limit) : matched.length;
      return matched.slice(offset, offset + limit);
    },
    count(filter) {
      if (!filter) return entries.length;
      let total = 0;
      for (const e of entries) {
        if (matchesFilter(e, filter)) total += 1;
      }
      return total;
    }
  };
}
var IDENTIFIER_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/;
function assertSafeTableName(name) {
  if (!IDENTIFIER_REGEX.test(name)) {
    throw new Error(`Invalid SQL audit table name: "${name}".`);
  }
  return name;
}
function generateAuditSqlDdl(dialect, tableName = "sea_auth_audit_logs") {
  const safeTable = assertSafeTableName(tableName);
  if (dialect === "postgres") {
    return `CREATE TABLE IF NOT EXISTS "${safeTable}" (
  "id" TEXT PRIMARY KEY,
  "sequence" INTEGER NOT NULL UNIQUE,
  "previous_hash" TEXT NOT NULL,
  "integrity_hash" TEXT NOT NULL,
  "event" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "severity" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "timestamp_ms" BIGINT NOT NULL,
  "iso_timestamp" TEXT NOT NULL,
  "actor_id" TEXT,
  "target_id" TEXT,
  "organization_id" TEXT,
  "ip_address" TEXT,
  "metadata_json" TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_event_ts" ON "${safeTable}" ("event", "timestamp_ms");
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_actor_ts" ON "${safeTable}" ("actor_id", "timestamp_ms");`;
  }
  if (dialect === "mysql") {
    return `CREATE TABLE IF NOT EXISTS \`${safeTable}\` (
  \`id\` VARCHAR(64) PRIMARY KEY,
  \`sequence\` INT NOT NULL UNIQUE,
  \`previous_hash\` VARCHAR(128) NOT NULL,
  \`integrity_hash\` VARCHAR(128) NOT NULL,
  \`event\` VARCHAR(128) NOT NULL,
  \`category\` VARCHAR(32) NOT NULL,
  \`severity\` VARCHAR(16) NOT NULL,
  \`outcome\` VARCHAR(16) NOT NULL,
  \`timestamp_ms\` BIGINT NOT NULL,
  \`iso_timestamp\` VARCHAR(40) NOT NULL,
  \`actor_id\` VARCHAR(128) NULL,
  \`target_id\` VARCHAR(128) NULL,
  \`organization_id\` VARCHAR(128) NULL,
  \`ip_address\` VARCHAR(64) NULL,
  \`metadata_json\` TEXT NOT NULL,
  INDEX \`idx_${safeTable}_event_ts\` (\`event\`, \`timestamp_ms\`),
  INDEX \`idx_${safeTable}_actor_ts\` (\`actor_id\`, \`timestamp_ms\`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`;
  }
  return `CREATE TABLE IF NOT EXISTS "${safeTable}" (
  "id" TEXT PRIMARY KEY,
  "sequence" INTEGER NOT NULL UNIQUE,
  "previous_hash" TEXT NOT NULL,
  "integrity_hash" TEXT NOT NULL,
  "event" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "severity" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "timestamp_ms" INTEGER NOT NULL,
  "iso_timestamp" TEXT NOT NULL,
  "actor_id" TEXT,
  "target_id" TEXT,
  "organization_id" TEXT,
  "ip_address" TEXT,
  "metadata_json" TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_event_ts" ON "${safeTable}" ("event", "timestamp_ms");
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_actor_ts" ON "${safeTable}" ("actor_id", "timestamp_ms");`;
}
function mapSqlRow(row) {
  let metadata = {};
  if (typeof row["metadata_json"] === "string") {
    try {
      metadata = JSON.parse(row["metadata_json"]);
    } catch {
      metadata = {};
    }
  }
  return {
    id: String(row["id"]),
    sequence: Number(row["sequence"]),
    previousHash: String(row["previous_hash"]),
    integrityHash: String(row["integrity_hash"]),
    event: String(row["event"]),
    category: String(row["category"]),
    severity: String(row["severity"]),
    outcome: String(row["outcome"]),
    timestamp: Number(row["timestamp_ms"]),
    isoTimestamp: String(row["iso_timestamp"]),
    ...typeof row["actor_id"] === "string" ? { actorId: row["actor_id"] } : {},
    ...typeof row["target_id"] === "string" ? { targetId: row["target_id"] } : {},
    ...typeof row["organization_id"] === "string" ? { organizationId: row["organization_id"] } : {},
    ...typeof row["ip_address"] === "string" ? { ipAddress: row["ip_address"] } : {},
    metadata
  };
}
function createSqlAuditStore(executor, dialect = "sqlite", tableName = "sea_auth_audit_logs") {
  const safeTable = assertSafeTableName(tableName);
  const q = (col) => dialect === "mysql" ? `\`${col}\`` : `"${col}"`;
  const ph = (index) => dialect === "postgres" ? `$${index}` : "?";
  const tbl = q(safeTable);
  return {
    async append(entry) {
      const cols = [
        "id",
        "sequence",
        "previous_hash",
        "integrity_hash",
        "event",
        "category",
        "severity",
        "outcome",
        "timestamp_ms",
        "iso_timestamp",
        "actor_id",
        "target_id",
        "organization_id",
        "ip_address",
        "metadata_json"
      ];
      const placeholders = cols.map((_, i) => ph(i + 1)).join(", ");
      const sql = `INSERT INTO ${tbl} (${cols.map(q).join(", ")}) VALUES (${placeholders})`;
      await executor.execute(sql, [
        entry.id,
        entry.sequence,
        entry.previousHash,
        entry.integrityHash,
        entry.event,
        entry.category,
        entry.severity,
        entry.outcome,
        entry.timestamp,
        entry.isoTimestamp,
        entry.actorId ?? null,
        entry.targetId ?? null,
        entry.organizationId ?? null,
        entry.ipAddress ?? null,
        JSON.stringify(entry.metadata)
      ]);
    },
    async getLastEntry() {
      const rows = await executor.query(
        `SELECT * FROM ${tbl} ORDER BY ${q("sequence")} DESC LIMIT 1`
      );
      return rows[0] ? mapSqlRow(rows[0]) : null;
    },
    async query(filter) {
      const clauses = [];
      const params = [];
      const addClause = (col, op, val) => {
        params.push(val);
        clauses.push(`${q(col)} ${op} ${ph(params.length)}`);
      };
      if (filter?.event !== void 0) addClause("event", "=", filter.event);
      if (filter?.category !== void 0) addClause("category", "=", filter.category);
      if (filter?.severity !== void 0) addClause("severity", "=", filter.severity);
      if (filter?.outcome !== void 0) addClause("outcome", "=", filter.outcome);
      if (filter?.actorId !== void 0) addClause("actor_id", "=", filter.actorId);
      if (filter?.organizationId !== void 0) {
        addClause("organization_id", "=", filter.organizationId);
      }
      if (filter?.fromTimestamp !== void 0) {
        addClause("timestamp_ms", ">=", filter.fromTimestamp);
      }
      if (filter?.toTimestamp !== void 0) {
        addClause("timestamp_ms", "<=", filter.toTimestamp);
      }
      const where = clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
      let sql = `SELECT * FROM ${tbl}${where} ORDER BY ${q("sequence")} ASC`;
      if (filter?.limit !== void 0) {
        params.push(Math.max(1, Math.min(filter.limit, 1e3)));
        sql += ` LIMIT ${ph(params.length)}`;
      }
      if (filter?.offset !== void 0 && filter.offset > 0) {
        params.push(filter.offset);
        sql += ` OFFSET ${ph(params.length)}`;
      }
      const rows = await executor.query(sql, params);
      return rows.map(mapSqlRow);
    },
    async count(filter) {
      const all = await this.query({
        ...filter?.event !== void 0 ? { event: filter.event } : {},
        ...filter?.category !== void 0 ? { category: filter.category } : {},
        ...filter?.severity !== void 0 ? { severity: filter.severity } : {},
        ...filter?.outcome !== void 0 ? { outcome: filter.outcome } : {},
        ...filter?.actorId !== void 0 ? { actorId: filter.actorId } : {},
        ...filter?.organizationId !== void 0 ? { organizationId: filter.organizationId } : {},
        ...filter?.fromTimestamp !== void 0 ? { fromTimestamp: filter.fromTimestamp } : {},
        ...filter?.toTimestamp !== void 0 ? { toTimestamp: filter.toTimestamp } : {}
      });
      return all.length;
    }
  };
}

// src/webhook.ts
var import_sea_auth2 = require("sea-auth");
var PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./
];
var SEVERITY_RANK = {
  info: 0,
  warn: 1,
  critical: 2
};
function assertSafeWebhookUrl(rawUrl, allowLocalhost = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `Invalid audit webhook URL: "${rawUrl}".`
    );
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:") {
    if (!(allowLocalhost && parsed.protocol === "http:" && isLoopback)) {
      throw new import_sea_auth2.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        `Audit webhook endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "Audit webhook URL must not contain embedded credentials."
    );
  }
  if (isLoopback && !allowLocalhost) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "Audit webhook URL cannot target loopback addresses."
    );
  }
  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new import_sea_auth2.SeaAuthSecurityError(
          "SECURITY_ORIGIN_NOT_TRUSTED",
          "Audit webhook URL cannot target private or link-local metadata networks."
        );
      }
    }
    if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:") || host === "[::]") {
      throw new import_sea_auth2.SeaAuthSecurityError(
        "SECURITY_ORIGIN_NOT_TRUSTED",
        "Audit webhook URL cannot target private IPv6 ranges."
      );
    }
  }
  return parsed;
}
async function computeHmacSha256Hex(secret, message) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function verifyAuditWebhookSignature(options) {
  const parts = options.signatureHeader.split(",").map((p) => p.trim());
  let timestamp;
  let sigHex;
  for (const part of parts) {
    if (part.startsWith("t=")) {
      const parsed = Number(part.slice(2));
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (part.startsWith("v1=")) {
      sigHex = part.slice(3);
    }
  }
  if (timestamp === void 0 || !sigHex) {
    return false;
  }
  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1e3);
  const tolerance = options.toleranceSeconds ?? 300;
  if (Math.abs(nowSec - timestamp) > tolerance) {
    return false;
  }
  const expected = await computeHmacSha256Hex(
    options.signingSecret,
    `${timestamp}.${options.payload}`
  );
  return (0, import_sea_auth2.constantTimeEqual)(sigHex, expected);
}
function createWebhookAuditSink(options) {
  const safeUrl = assertSafeWebhookUrl(options.url, options.allowLocalhost === true);
  if (!options.signingSecret || options.signingSecret.length < 16) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      "Audit webhook signingSecret must be at least 16 characters."
    );
  }
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = Math.max(500, options.timeoutMs ?? 5e3);
  const maxRetries = Math.min(Math.max(options.maxRetries ?? 1, 0), 5);
  const eventSet = options.events ? new Set(options.events) : null;
  const minRank = options.minSeverity ? SEVERITY_RANK[options.minSeverity] : 0;
  return {
    name: `webhook:${safeUrl.origin}`,
    async write(entry) {
      if (eventSet && !eventSet.has(entry.event)) {
        return;
      }
      if (SEVERITY_RANK[entry.severity] < minRank) {
        return;
      }
      const bodyText = JSON.stringify({
        type: entry.event,
        data: entry
      });
      const timestampSec = Math.floor(Date.now() / 1e3);
      const sigHex = await computeHmacSha256Hex(
        options.signingSecret,
        `${timestampSec}.${bodyText}`
      );
      const deliveryId = (0, import_sea_auth2.generateId)("whd");
      let lastErr;
      for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const res = await fetchFn(safeUrl.toString(), {
            method: "POST",
            headers: {
              "content-type": "application/json; charset=utf-8",
              "x-sea-auth-event": entry.event,
              "x-sea-auth-delivery-id": deliveryId,
              "x-sea-auth-signature": `t=${timestampSec},v1=${sigHex}`
            },
            body: bodyText,
            signal: controller.signal
          });
          clearTimeout(timer);
          if (res.ok) {
            return;
          }
          lastErr = new Error(`Webhook responded with HTTP ${res.status}.`);
          if (res.status < 500 && res.status !== 429) {
            break;
          }
        } catch (err) {
          clearTimeout(timer);
          lastErr = err;
        }
      }
      if (lastErr) {
        options.onDeliveryError?.(lastErr, entry);
        throw lastErr;
      }
    }
  };
}

// src/index.ts
var DEFAULT_SUBSCRIBED_EVENTS = [
  "user:created",
  "user:updated",
  "user:deleted",
  "user:email_verified",
  "session:created",
  "session:refreshed",
  "session:rotated",
  "session:revoked",
  "security:login_failed",
  "security:password_changed",
  "security:password_reset",
  "security:rate_limited",
  "security:suspicious",
  "api_key:created",
  "api_key:revoked",
  "api_key:rejected",
  "api_key:rotated",
  "jwt:issued",
  "jwt:rejected",
  "jwt:key_rotated",
  "saml:login_succeeded",
  "saml:login_failed",
  "saml:xsw_blocked",
  "scim:user_provisioned",
  "scim:user_updated",
  "scim:user_deprovisioned",
  "scim:group_provisioned",
  "scim:group_deleted",
  "admin:user_banned",
  "admin:user_unbanned",
  "admin:user_role_updated",
  "admin:user_deleted",
  "admin:sessions_revoked",
  "admin:impersonation_started",
  "admin:impersonation_stopped"
];
function classifyEvent(eventName, payload) {
  const ts = typeof payload["timestamp"] === "number" ? payload["timestamp"] : Date.now();
  const actorId = typeof payload["userId"] === "string" ? payload["userId"] : typeof payload["ownerId"] === "string" ? payload["ownerId"] : typeof payload["subject"] === "string" ? payload["subject"] : void 0;
  const targetId = typeof payload["keyId"] === "string" ? payload["keyId"] : typeof payload["sessionId"] === "string" ? payload["sessionId"] : typeof payload["jti"] === "string" ? payload["jti"] : void 0;
  const organizationId = typeof payload["organizationId"] === "string" ? payload["organizationId"] : void 0;
  const ipAddress = typeof payload["ipAddress"] === "string" ? payload["ipAddress"] : void 0;
  let category = "custom";
  if (eventName.startsWith("user:")) category = "auth";
  else if (eventName.startsWith("session:")) category = "session";
  else if (eventName.startsWith("security:")) category = "security";
  else if (eventName.startsWith("api_key:")) category = "api_key";
  else if (eventName.startsWith("jwt:")) category = "jwt";
  else if (eventName.startsWith("rbac:")) category = "rbac";
  else if (eventName.startsWith("saml:")) category = "saml";
  else if (eventName.startsWith("scim:")) category = "scim";
  else if (eventName.startsWith("admin:")) category = "admin";
  let severity = "info";
  let outcome = "success";
  if (eventName === "security:login_failed" || eventName === "api_key:rejected" || eventName === "jwt:rejected" || eventName === "saml:login_failed") {
    severity = "warn";
    outcome = "failure";
  } else if (eventName === "security:rate_limited" || eventName === "security:suspicious" || eventName === "saml:xsw_blocked") {
    severity = "critical";
    outcome = "blocked";
  } else if (eventName === "security:password_changed" || eventName === "security:password_reset" || eventName === "session:revoked" || eventName === "api_key:revoked" || eventName === "jwt:key_rotated" || eventName === "user:deleted" || eventName === "admin:user_banned" || eventName === "admin:user_deleted" || eventName === "admin:impersonation_started" || eventName === "scim:user_deprovisioned") {
    severity = "warn";
    outcome = "success";
  }
  return {
    category,
    severity,
    outcome,
    ...actorId !== void 0 ? { actorId } : {},
    ...targetId !== void 0 ? { targetId } : {},
    ...organizationId !== void 0 ? { organizationId } : {},
    ...ipAddress !== void 0 ? { ipAddress } : {},
    timestamp: ts
  };
}
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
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
async function resolveSessionUserId(headers, ctx) {
  const db = (0, import_sea_auth3.isCoreDatabaseAdapter)(ctx.config.database) ? ctx.config.database : void 0;
  if (!db) return null;
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies((0, import_sea_auth3.readHeader)(headers, "cookie") ?? null);
  let rawToken = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;
  if (!rawToken && ctx.config.session.allowBearerToken) {
    const authz = (0, import_sea_auth3.readHeader)(headers, "authorization");
    if (authz && authz.toLowerCase().startsWith("bearer ")) {
      rawToken = authz.slice(7).trim();
    }
  }
  if (!rawToken) return null;
  const verifier = ctx.config.session.hashVerifier ? (0, import_sea_auth3.hashTokenVerifier)(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now()) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  return user ? user.id : null;
}
function auditPlugin(options = {}) {
  const store = options.store ?? createMemoryAuditStore();
  const sinks = options.sinks ?? [];
  const tracer = options.tracer;
  const excludeSet = new Set(options.excludeEvents ?? []);
  const subscribedEvents = Array.from(
    /* @__PURE__ */ new Set([...DEFAULT_SUBSCRIBED_EVENTS, ...options.extraEvents ?? []])
  ).filter((ev) => !excludeSet.has(ev));
  const enableRoutes = options.enableRoutes !== false;
  let runtimeCtx;
  let extensionRef;
  let unsubscribers = [];
  let appendQueue = Promise.resolve();
  const activeActionSpans = /* @__PURE__ */ new WeakMap();
  function requireContext() {
    if (!runtimeCtx) {
      throw new import_sea_auth3.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "Audit plugin is not initialized.");
    }
    return runtimeCtx;
  }
  async function appendInternal(input) {
    const last = await store.getLastEntry();
    const sequence = (last?.sequence ?? 0) + 1;
    const previousHash = last?.integrityHash ?? AUDIT_GENESIS_HASH;
    const timestamp = input.timestamp ?? Date.now();
    const sanitizedMetadata = sanitizeAuditMetadata(input.metadata);
    const baseEntry = {
      id: (0, import_sea_auth3.generateId)("aud"),
      sequence,
      previousHash,
      event: input.event,
      category: input.category ?? "custom",
      severity: input.severity ?? "info",
      outcome: input.outcome ?? "success",
      timestamp,
      isoTimestamp: new Date(timestamp).toISOString(),
      ...input.actorId !== void 0 ? { actorId: input.actorId } : {},
      ...input.targetId !== void 0 ? { targetId: input.targetId } : {},
      ...input.organizationId !== void 0 ? { organizationId: input.organizationId } : {},
      ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
      metadata: sanitizedMetadata
    };
    const entry = {
      ...baseEntry,
      integrityHash: computeAuditEntryHash(baseEntry)
    };
    await store.append(entry);
    if (tracer) {
      try {
        const span = tracer.startSpan(`sea_auth.audit.${entry.event}`, {
          attributes: {
            "sea_auth.event": entry.event,
            "sea_auth.category": entry.category,
            "sea_auth.severity": entry.severity,
            "sea_auth.outcome": entry.outcome,
            "sea_auth.sequence": entry.sequence,
            ...entry.actorId !== void 0 ? { "enduser.id": entry.actorId } : {},
            ...entry.ipAddress !== void 0 ? { "net.peer.ip": entry.ipAddress } : {}
          }
        });
        span.setStatus?.({
          code: entry.outcome === "success" ? 1 : 2,
          message: entry.event
        });
        span.end();
      } catch (err) {
        options.onSinkError?.("opentelemetry", err, entry);
      }
    }
    if (options.onSpan) {
      try {
        await options.onSpan(entry);
      } catch (err) {
        options.onSinkError?.("onSpan", err, entry);
      }
    }
    for (const sink of sinks) {
      try {
        await sink.write(entry);
      } catch (err) {
        options.onSinkError?.(sink.name, err, entry);
      }
    }
    return entry;
  }
  function enqueueAppend(input) {
    const task = appendQueue.then(() => appendInternal(input));
    appendQueue = task.catch(() => void 0);
    return task;
  }
  function buildExtension(ctx) {
    runtimeCtx = ctx;
    const ext = {
      record(input) {
        requireContext();
        return enqueueAppend(input);
      },
      async query(filter) {
        requireContext();
        await appendQueue;
        return store.query(filter);
      },
      async count(filter) {
        requireContext();
        await appendQueue;
        return store.count(filter);
      },
      async verifyIntegrity() {
        requireContext();
        await appendQueue;
        const all = await store.query();
        return verifyAuditChain(all);
      }
    };
    extensionRef = ext;
    return ext;
  }
  const routes = enableRoutes ? [
    {
      method: "GET",
      path: "/audit/logs",
      requireAuth: true,
      description: "Query structured, tamper-evident security audit logs",
      handler: async (reqCtx, pluginCtx) => {
        const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
        if (!userId) {
          throw new import_sea_auth3.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const event = reqCtx.url.searchParams.get("event") ?? void 0;
        const category = reqCtx.url.searchParams.get("category") ?? void 0;
        const severity = reqCtx.url.searchParams.get("severity") ?? void 0;
        const requestedActorId = reqCtx.url.searchParams.get("actorId") ?? void 0;
        const organizationId = reqCtx.url.searchParams.get("organizationId") ?? void 0;
        const limitRaw = reqCtx.url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : 50;
        let authorized = false;
        if (options.authorizeQuery) {
          authorized = await options.authorizeQuery({
            userId,
            ...organizationId !== void 0 ? { organizationId } : {},
            ...requestedActorId !== void 0 ? { requestedActorId } : {}
          });
        } else {
          const rbac = pluginCtx.getExtension("rbac");
          if (rbac && organizationId) {
            const decision = await rbac.evaluate({
              userId,
              organizationId,
              permission: "audit:read"
            });
            authorized = decision.allowed;
          } else {
            authorized = requestedActorId === void 0 || requestedActorId === userId;
          }
        }
        if (!authorized) {
          throw new import_sea_auth3.SeaAuthAuthorizationError(
            "AUTHZ_FORBIDDEN",
            "You are not authorized to read these audit logs."
          );
        }
        const effectiveActorId = !options.authorizeQuery && !(organizationId && pluginCtx.getExtension("rbac")) ? userId : requestedActorId;
        const logs = await extensionRef.query({
          ...event !== void 0 ? { event } : {},
          ...category !== void 0 ? { category } : {},
          ...severity !== void 0 ? { severity } : {},
          ...effectiveActorId !== void 0 ? { actorId: effectiveActorId } : {},
          ...organizationId !== void 0 ? { organizationId } : {},
          limit: Number.isFinite(limit) ? Math.min(Math.max(1, limit), 500) : 50
        });
        return jsonResponse({ logs }, 200);
      }
    }
  ] : [];
  return (0, import_sea_auth3.definePlugin)({
    id: "audit",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    extend: buildExtension,
    hooks: {
      onInit(ctx) {
        const dynamicSubscribe = ctx.events.on;
        for (const eventName of subscribedEvents) {
          const unsub = dynamicSubscribe.call(ctx.events, eventName, async (payload) => {
            const record = payload && typeof payload === "object" ? payload : {};
            const meta = classifyEvent(eventName, record);
            await enqueueAppend({
              event: eventName,
              category: meta.category,
              severity: meta.severity,
              outcome: meta.outcome,
              timestamp: meta.timestamp,
              ...meta.actorId !== void 0 ? { actorId: meta.actorId } : {},
              ...meta.targetId !== void 0 ? { targetId: meta.targetId } : {},
              ...meta.organizationId !== void 0 ? { organizationId: meta.organizationId } : {},
              ...meta.ipAddress !== void 0 ? { ipAddress: meta.ipAddress } : {},
              metadata: record
            });
          });
          unsubscribers.push(unsub);
        }
      },
      onBeforeAction(actionCtx) {
        if (!tracer) return;
        const span = tracer.startSpan(`sea_auth.action.${actionCtx.action}`, {
          attributes: {
            "sea_auth.action": actionCtx.action
          }
        });
        activeActionSpans.set(actionCtx, span);
      },
      onAfterAction(actionCtx) {
        const span = activeActionSpans.get(actionCtx);
        if (span) {
          span.setStatus?.({ code: 1 });
          span.end();
          activeActionSpans.delete(actionCtx);
        }
      },
      async onDestroy() {
        for (const unsub of unsubscribers) {
          unsub();
        }
        unsubscribers = [];
        await appendQueue;
      }
    },
    routes
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  AUDIT_GENESIS_HASH,
  assertSafeWebhookUrl,
  auditPlugin,
  computeAuditEntryHash,
  createMemoryAuditStore,
  createSqlAuditStore,
  createWebhookAuditSink,
  generateAuditSqlDdl,
  sanitizeAuditMetadata,
  verifyAuditChain,
  verifyAuditWebhookSignature
});
//# sourceMappingURL=index.cjs.map

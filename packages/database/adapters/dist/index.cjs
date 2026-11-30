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
  ACCOUNT_DEFAULT_FIELDS: () => ACCOUNT_DEFAULT_FIELDS,
  CORE_TABLES: () => CORE_TABLES,
  SESSION_DEFAULT_FIELDS: () => SESSION_DEFAULT_FIELDS,
  SqlMigrationRunner: () => SqlMigrationRunner,
  USER_DEFAULT_FIELDS: () => USER_DEFAULT_FIELDS,
  VERIFICATION_DEFAULT_FIELDS: () => VERIFICATION_DEFAULT_FIELDS,
  assertSafeSqlIdentifier: () => assertSafeSqlIdentifier,
  assertStrictString: () => assertStrictString,
  generateCoreSqlMigrations: () => generateCoreSqlMigrations,
  generateCreateTableSql: () => generateCreateTableSql,
  generateDrizzleSchema: () => generateDrizzleSchema,
  generateMigrationsTableSql: () => generateMigrationsTableSql,
  generatePrismaSchema: () => generatePrismaSchema,
  mapCanonicalToExternal: () => mapCanonicalToExternal,
  mapExternalToAccount: () => mapExternalToAccount,
  mapExternalToSession: () => mapExternalToSession,
  mapExternalToUser: () => mapExternalToUser,
  mapExternalToVerification: () => mapExternalToVerification,
  mapSessionRow: () => mapSessionRow,
  mapUserRow: () => mapUserRow,
  mapVerificationTokenRow: () => mapVerificationTokenRow,
  mergeDrizzleSchema: () => mergeDrizzleSchema,
  mergePrismaSchema: () => mergePrismaSchema,
  parseJsonColumn: () => parseJsonColumn,
  resolveAllFieldMaps: () => resolveAllFieldMaps,
  resolveModelFieldMap: () => resolveModelFieldMap,
  resolveTableNames: () => resolveTableNames,
  serializeJsonColumn: () => serializeJsonColumn,
  toBoolean: () => toBoolean,
  toDate: () => toDate,
  toNullableDate: () => toNullableDate,
  validatePrismaSchemaSyntax: () => validatePrismaSchemaSyntax
});
module.exports = __toCommonJS(index_exports);

// src/schema.ts
var import_sea_auth = require("sea-auth");
var SAFE_SQL_IDENTIFIER_REGEX = /^[a-z_][a-z0-9_]{0,62}$/;
function assertSafeSqlIdentifier(value, label) {
  const trimmed = value.trim();
  if (!SAFE_SQL_IDENTIFIER_REGEX.test(trimmed)) {
    throw new import_sea_auth.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Invalid SQL identifier for ${label}: "${value}". Identifiers must match ${SAFE_SQL_IDENTIFIER_REGEX.source}.`
    );
  }
  return trimmed;
}
function resolveTableNames(options = {}) {
  const rawPrefix = options.tablePrefix === void 0 ? "sea_auth_" : options.tablePrefix;
  const prefix = rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, "tablePrefix") : "";
  const buildName = (override, baseName, label) => {
    const raw = override ? override.trim() : `${prefix}${baseName}`;
    return assertSafeSqlIdentifier(raw, label);
  };
  return Object.freeze({
    users: buildName(options.tableNames?.users, "users", "tableNames.users"),
    sessions: buildName(options.tableNames?.sessions, "sessions", "tableNames.sessions"),
    verificationTokens: buildName(
      options.tableNames?.verificationTokens,
      "verification_tokens",
      "tableNames.verificationTokens"
    ),
    migrations: buildName(
      options.tableNames?.migrations,
      "migrations",
      "tableNames.migrations"
    )
  });
}
var CORE_TABLES = Object.freeze([
  {
    key: "users",
    defaultName: "sea_auth_users",
    columns: [
      { name: "id", type: "id", primaryKey: true },
      { name: "email", type: "string", unique: true },
      { name: "email_verified", type: "boolean", defaultValue: false },
      { name: "name", type: "string", nullable: true },
      { name: "password_hash", type: "text", nullable: true },
      { name: "password_updated_at", type: "timestamp", nullable: true },
      { name: "metadata", type: "json", nullable: true },
      { name: "created_at", type: "timestamp" },
      { name: "updated_at", type: "timestamp" }
    ],
    indexes: [{ name: "idx_users_email", columns: ["email"], unique: true }]
  },
  {
    key: "sessions",
    defaultName: "sea_auth_sessions",
    columns: [
      { name: "id", type: "id", primaryKey: true },
      {
        name: "user_id",
        type: "id",
        references: { table: "users", column: "id", onDelete: "CASCADE" }
      },
      { name: "token_hash", type: "string", unique: true },
      { name: "expires_at", type: "timestamp" },
      { name: "absolute_expires_at", type: "timestamp" },
      { name: "created_at", type: "timestamp" },
      { name: "last_active_at", type: "timestamp" },
      { name: "ip_address", type: "string", nullable: true },
      { name: "user_agent", type: "text", nullable: true },
      { name: "device", type: "json", nullable: true },
      { name: "metadata", type: "json", nullable: true },
      { name: "revoked_at", type: "timestamp", nullable: true }
    ],
    indexes: [
      { name: "idx_sessions_token_hash", columns: ["token_hash"], unique: true },
      { name: "idx_sessions_user_id", columns: ["user_id"] },
      { name: "idx_sessions_expires_at", columns: ["expires_at"] }
    ]
  },
  {
    key: "verificationTokens",
    defaultName: "sea_auth_verification_tokens",
    columns: [
      { name: "id", type: "id", primaryKey: true },
      {
        name: "user_id",
        type: "id",
        references: { table: "users", column: "id", onDelete: "CASCADE" }
      },
      { name: "identifier", type: "string" },
      { name: "purpose", type: "string" },
      { name: "token_hash", type: "string", unique: true },
      { name: "expires_at", type: "timestamp" },
      { name: "created_at", type: "timestamp" },
      { name: "consumed_at", type: "timestamp", nullable: true }
    ],
    indexes: [
      { name: "idx_vtokens_token_hash", columns: ["token_hash"], unique: true },
      { name: "idx_vtokens_user_purpose", columns: ["user_id", "purpose"] },
      { name: "idx_vtokens_expires_at", columns: ["expires_at"] }
    ]
  }
]);

// src/sql-generator.ts
function quoteId(dialect, identifier) {
  const safe = assertSafeSqlIdentifier(identifier, "identifier");
  return dialect === "mysql" ? `\`${safe}\`` : `"${safe}"`;
}
function mapColumnType(dialect, colType) {
  switch (dialect) {
    case "postgres":
      switch (colType) {
        case "id":
          return "VARCHAR(128)";
        case "string":
          return "VARCHAR(255)";
        case "text":
          return "TEXT";
        case "boolean":
          return "BOOLEAN";
        case "timestamp":
          return "TIMESTAMPTZ";
        case "json":
          return "JSONB";
        case "integer":
          return "INTEGER";
      }
      break;
    case "mysql":
      switch (colType) {
        case "id":
          return "VARCHAR(128)";
        case "string":
          return "VARCHAR(255)";
        case "text":
          return "TEXT";
        case "boolean":
          return "TINYINT(1)";
        case "timestamp":
          return "DATETIME(3)";
        case "json":
          return "JSON";
        case "integer":
          return "INT";
      }
      break;
    case "sqlite":
      switch (colType) {
        case "id":
        case "string":
        case "text":
        case "timestamp":
        case "json":
          return "TEXT";
        case "boolean":
        case "integer":
          return "INTEGER";
      }
      break;
  }
}
function formatDefault(dialect, value) {
  if (typeof value === "boolean") {
    if (dialect === "postgres") return value ? "TRUE" : "FALSE";
    return value ? "1" : "0";
  }
  if (typeof value === "number") {
    return String(value);
  }
  return `'${value.replace(/'/g, "''")}'`;
}
function buildColumnSql(dialect, col, tables) {
  const parts = [
    quoteId(dialect, col.name),
    mapColumnType(dialect, col.type)
  ];
  if (col.primaryKey) {
    parts.push("PRIMARY KEY");
  } else {
    if (!col.nullable) {
      parts.push("NOT NULL");
    }
    if (col.unique) {
      parts.push("UNIQUE");
    }
  }
  if (col.defaultValue !== void 0) {
    parts.push(`DEFAULT ${formatDefault(dialect, col.defaultValue)}`);
  }
  if (col.references && dialect !== "mysql") {
    const targetTable = col.references.table === "users" ? tables.users : tables.sessions;
    const onDelete = col.references.onDelete ? ` ON DELETE ${col.references.onDelete}` : "";
    parts.push(
      `REFERENCES ${quoteId(dialect, targetTable)} (${quoteId(dialect, col.references.column)})${onDelete}`
    );
  }
  return parts.join(" ");
}
function resolveTableNameForDefinition(def, tables) {
  if (def.key === "users") return tables.users;
  if (def.key === "sessions") return tables.sessions;
  if (def.key === "verificationTokens") return tables.verificationTokens;
  if (def.key === "migrations") return tables.migrations;
  return assertSafeSqlIdentifier(def.defaultName, `table:${def.key}`);
}
function generateCreateTableSql(dialect, table, tables) {
  const tableName = resolveTableNameForDefinition(table, tables);
  const columnClauses = table.columns.map((c) => `  ${buildColumnSql(dialect, c, tables)}`);
  if (dialect === "mysql") {
    for (const col of table.columns) {
      if (!col.references) continue;
      const targetTable = col.references.table === "users" ? tables.users : tables.sessions;
      const fkName = assertSafeSqlIdentifier(`fk_${tableName}_${col.name}`.slice(0, 62), "fkName");
      const onDelete = col.references.onDelete ? ` ON DELETE ${col.references.onDelete}` : "";
      columnClauses.push(
        `  CONSTRAINT ${quoteId(dialect, fkName)} FOREIGN KEY (${quoteId(dialect, col.name)}) REFERENCES ${quoteId(dialect, targetTable)} (${quoteId(dialect, col.references.column)})${onDelete}`
      );
    }
  }
  const engineSuffix = dialect === "mysql" ? " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci" : "";
  const createTableStmt = [
    `CREATE TABLE IF NOT EXISTS ${quoteId(dialect, tableName)} (`,
    columnClauses.join(",\n"),
    `)${engineSuffix};`
  ].join("\n");
  const statements = [createTableStmt];
  if (table.indexes) {
    for (const idx of table.indexes) {
      const isImplicitUnique = idx.unique && idx.columns.length === 1 && table.columns.some((c) => c.name === idx.columns[0] && c.unique);
      if (isImplicitUnique && dialect === "mysql") continue;
      const idxName = assertSafeSqlIdentifier(`${tableName}_${idx.name}`.slice(0, 62), "indexName");
      const cols = idx.columns.map((c) => quoteId(dialect, c)).join(", ");
      const uniqueSql = idx.unique ? "UNIQUE " : "";
      if (dialect === "mysql") {
        statements.push(
          `CREATE ${uniqueSql}INDEX ${quoteId(dialect, idxName)} ON ${quoteId(dialect, tableName)} (${cols});`
        );
      } else {
        statements.push(
          `CREATE ${uniqueSql}INDEX IF NOT EXISTS ${quoteId(dialect, idxName)} ON ${quoteId(dialect, tableName)} (${cols});`
        );
      }
    }
  }
  return statements;
}
function generateMigrationsTableSql(dialect, tables) {
  const tbl = quoteId(dialect, tables.migrations);
  const tsType = mapColumnType(dialect, "timestamp");
  const suffix = dialect === "mysql" ? " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci" : "";
  return [
    `CREATE TABLE IF NOT EXISTS ${tbl} (`,
    `  ${quoteId(dialect, "version")} VARCHAR(64) PRIMARY KEY,`,
    `  ${quoteId(dialect, "name")} VARCHAR(255) NOT NULL,`,
    `  ${quoteId(dialect, "applied_at")} ${tsType} NOT NULL`,
    `)${suffix};`
  ].join("\n");
}
function generateCoreSqlMigrations(dialect, options = {}, extraTables = []) {
  const tables = resolveTableNames(options);
  const allTables = [...CORE_TABLES, ...extraTables];
  const upStatements = [];
  for (const table of allTables) {
    upStatements.push(...generateCreateTableSql(dialect, table, tables));
  }
  const downStatements = [...allTables].reverse().map((table) => {
    const name = resolveTableNameForDefinition(table, tables);
    return `DROP TABLE IF EXISTS ${quoteId(dialect, name)};`;
  });
  return Object.freeze([
    Object.freeze({
      version: "001_initial_core_auth",
      name: "Create users, sessions, and verification_tokens tables",
      up: Object.freeze(upStatements),
      down: Object.freeze(downStatements)
    })
  ]);
}

// src/migration-runner.ts
var SqlMigrationRunner = class {
  executor;
  migrationsTable;
  migrations;
  constructor(executor, options = {}) {
    this.executor = executor;
    const tables = resolveTableNames(options);
    this.migrationsTable = tables.migrations;
    this.migrations = options.migrations ?? generateCoreSqlMigrations(executor.dialect, options);
  }
  quote(id) {
    return this.executor.dialect === "mysql" ? `\`${id}\`` : `"${id}"`;
  }
  placeholder(index) {
    return this.executor.dialect === "postgres" ? `$${index}` : "?";
  }
  async ensureMigrationsTable() {
    const ddl = generateMigrationsTableSql(this.executor.dialect, {
      users: "sea_auth_users",
      sessions: "sea_auth_sessions",
      verificationTokens: "sea_auth_verification_tokens",
      migrations: this.migrationsTable
    });
    await this.executor.execute(ddl);
  }
  async getAppliedMigrations() {
    await this.ensureMigrationsTable();
    const rows = await this.executor.query(
      `SELECT ${this.quote("version")}, ${this.quote("name")}, ${this.quote("applied_at")} FROM ${this.quote(this.migrationsTable)} ORDER BY ${this.quote("version")} ASC`
    );
    return rows.map((row) => ({
      version: String(row.version),
      name: String(row.name),
      appliedAt: row.applied_at instanceof Date ? row.applied_at : new Date(String(row.applied_at))
    }));
  }
  async status() {
    const applied = await this.getAppliedMigrations();
    const appliedSet = new Set(applied.map((m) => m.version));
    const pending = this.migrations.filter((m) => !appliedSet.has(m.version));
    return { applied, pending };
  }
  /**
   * Executes all pending migrations in ascending version order.
   * Returns the list of newly applied migration versions.
   */
  async up() {
    const { pending } = await this.status();
    const newlyApplied = [];
    for (const migration of pending) {
      for (const stmt of migration.up) {
        await this.executor.execute(stmt);
      }
      const nowValue = this.executor.dialect === "sqlite" ? (/* @__PURE__ */ new Date()).toISOString() : /* @__PURE__ */ new Date();
      await this.executor.execute(
        `INSERT INTO ${this.quote(this.migrationsTable)} (${this.quote("version")}, ${this.quote("name")}, ${this.quote("applied_at")}) VALUES (${this.placeholder(1)}, ${this.placeholder(2)}, ${this.placeholder(3)})`,
        [migration.version, migration.name, nowValue]
      );
      newlyApplied.push(migration.version);
    }
    return newlyApplied;
  }
  /**
   * Rolls back the last `steps` applied migrations (default: 1).
   */
  async down(steps = 1) {
    const applied = await this.getAppliedMigrations();
    const toRevert = [...applied].reverse().slice(0, Math.max(0, steps));
    const reverted = [];
    for (const record of toRevert) {
      const def = this.migrations.find((m) => m.version === record.version);
      if (!def) continue;
      for (const stmt of def.down) {
        await this.executor.execute(stmt);
      }
      await this.executor.execute(
        `DELETE FROM ${this.quote(this.migrationsTable)} WHERE ${this.quote("version")} = ${this.placeholder(1)}`,
        [record.version]
      );
      reverted.push(record.version);
    }
    return reverted;
  }
};

// src/row-mappers.ts
var import_sea_auth2 = require("sea-auth");
function assertStrictString(value, fieldName) {
  if (typeof value !== "string") {
    throw new import_sea_auth2.SeaAuthValidationError(
      "VALIDATION_FAILED",
      `Database query parameter "${fieldName}" must be a primitive string.`
    );
  }
  return value;
}
function toDate(value) {
  if (value instanceof Date) return new Date(value.getTime());
  if (typeof value === "string" || typeof value === "number") {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }
  return /* @__PURE__ */ new Date(0);
}
function toNullableDate(value) {
  if (value === null || value === void 0) return null;
  return toDate(value);
}
function toBoolean(value) {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  if (typeof value === "string") return value === "1" || value.toLowerCase() === "true";
  return false;
}
function parseJsonColumn(value) {
  if (value === null || value === void 0) return null;
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (typeof value === "object") {
    return value;
  }
  return null;
}
function serializeJsonColumn(value) {
  if (value === null || value === void 0) return null;
  return JSON.stringify(value);
}
function mapUserRow(row) {
  const metadata = parseJsonColumn(row["metadata"]);
  return {
    id: String(row["id"]),
    email: String(row["email"]),
    emailVerified: toBoolean(row["email_verified"]),
    name: row["name"] === null || row["name"] === void 0 ? null : String(row["name"]),
    passwordHash: row["password_hash"] === null || row["password_hash"] === void 0 ? null : String(row["password_hash"]),
    passwordUpdatedAt: toNullableDate(row["password_updated_at"]),
    createdAt: toDate(row["created_at"]),
    updatedAt: toDate(row["updated_at"]),
    ...metadata !== null ? { metadata } : {}
  };
}
function mapSessionRow(row) {
  const device = parseJsonColumn(row["device"]);
  const metadata = parseJsonColumn(row["metadata"]);
  return {
    id: String(row["id"]),
    userId: String(row["user_id"]),
    tokenHash: String(row["token_hash"]),
    expiresAt: toDate(row["expires_at"]),
    absoluteExpiresAt: toDate(row["absolute_expires_at"]),
    createdAt: toDate(row["created_at"]),
    lastActiveAt: toDate(row["last_active_at"]),
    ipAddress: row["ip_address"] === null || row["ip_address"] === void 0 ? null : String(row["ip_address"]),
    userAgent: row["user_agent"] === null || row["user_agent"] === void 0 ? null : String(row["user_agent"]),
    device,
    revokedAt: toNullableDate(row["revoked_at"]),
    ...metadata !== null ? { metadata } : {}
  };
}
function mapVerificationTokenRow(row) {
  return {
    id: String(row["id"]),
    userId: String(row["user_id"]),
    identifier: String(row["identifier"]),
    purpose: String(row["purpose"]),
    tokenHash: String(row["token_hash"]),
    expiresAt: toDate(row["expires_at"]),
    createdAt: toDate(row["created_at"]),
    consumedAt: toNullableDate(row["consumed_at"])
  };
}

// src/field-mapping.ts
var import_sea_auth3 = require("sea-auth");
var USER_DEFAULT_FIELDS = Object.freeze({
  id: "id",
  email: "email",
  emailVerified: "emailVerified",
  name: "name",
  passwordHash: "passwordHash",
  passwordUpdatedAt: "passwordUpdatedAt",
  metadata: "metadata",
  createdAt: "createdAt",
  updatedAt: "updatedAt"
});
var SESSION_DEFAULT_FIELDS = Object.freeze({
  id: "id",
  userId: "userId",
  tokenHash: "tokenHash",
  expiresAt: "expiresAt",
  absoluteExpiresAt: "absoluteExpiresAt",
  createdAt: "createdAt",
  lastActiveAt: "lastActiveAt",
  ipAddress: "ipAddress",
  userAgent: "userAgent",
  device: "device",
  metadata: "metadata",
  revokedAt: "revokedAt"
});
var ACCOUNT_DEFAULT_FIELDS = Object.freeze({
  id: "id",
  userId: "userId",
  providerId: "providerId",
  accountId: "accountId",
  accessToken: "accessToken",
  refreshToken: "refreshToken",
  idToken: "idToken",
  accessTokenExpiresAt: "accessTokenExpiresAt",
  refreshTokenExpiresAt: "refreshTokenExpiresAt",
  scope: "scope",
  password: "password",
  createdAt: "createdAt",
  updatedAt: "updatedAt"
});
var VERIFICATION_DEFAULT_FIELDS = Object.freeze({
  id: "id",
  userId: "userId",
  identifier: "identifier",
  purpose: "purpose",
  tokenHash: "tokenHash",
  expiresAt: "expiresAt",
  createdAt: "createdAt",
  consumedAt: "consumedAt"
});
var SAFE_FIELD_NAME_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
var DISALLOWED_FIELD_NAMES = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
function resolveModelFieldMap(modelName, defaults, overrides) {
  const resolved = {};
  const usedTargets = /* @__PURE__ */ new Map();
  for (const key of Object.keys(defaults)) {
    const raw = overrides?.[key] ?? defaults[key];
    if (typeof raw !== "string" || !SAFE_FIELD_NAME_REGEX.test(raw.trim())) {
      throw new import_sea_auth3.SeaAuthConfigError(
        "CONFIG_INVALID",
        `Invalid field mapping for ${modelName}.${key}: "${String(raw)}". Must match ${SAFE_FIELD_NAME_REGEX.source}.`
      );
    }
    const target = raw.trim();
    if (DISALLOWED_FIELD_NAMES.has(target)) {
      throw new import_sea_auth3.SeaAuthConfigError(
        "CONFIG_INVALID",
        `Disallowed field mapping target "${target}" for ${modelName}.${key}.`
      );
    }
    const existingOwner = usedTargets.get(target);
    if (existingOwner !== void 0) {
      throw new import_sea_auth3.SeaAuthConfigError(
        "CONFIG_INVALID",
        `Conflicting field mapping on model "${modelName}": both "${existingOwner}" and "${key}" map to "${target}".`
      );
    }
    usedTargets.set(target, key);
    resolved[key] = target;
  }
  return Object.freeze(resolved);
}
function resolveAllFieldMaps(options) {
  return Object.freeze({
    user: resolveModelFieldMap("user", USER_DEFAULT_FIELDS, options?.user),
    session: resolveModelFieldMap("session", SESSION_DEFAULT_FIELDS, options?.session),
    account: resolveModelFieldMap("account", ACCOUNT_DEFAULT_FIELDS, options?.account),
    verification: resolveModelFieldMap(
      "verification",
      VERIFICATION_DEFAULT_FIELDS,
      options?.verification
    )
  });
}
function mapCanonicalToExternal(values, fieldMap) {
  const out = {};
  for (const key of Object.keys(values)) {
    const val = values[key];
    if (val !== void 0) {
      out[fieldMap[key]] = val;
    }
  }
  return out;
}
function mapExternalToUser(raw, fields) {
  const metadata = parseJsonColumn(raw[fields.metadata]);
  const rawName = raw[fields.name];
  const rawPasswordHash = raw[fields.passwordHash];
  return {
    id: String(raw[fields.id]),
    email: String(raw[fields.email]),
    emailVerified: toBoolean(raw[fields.emailVerified]),
    name: rawName === null || rawName === void 0 ? null : String(rawName),
    passwordHash: rawPasswordHash === null || rawPasswordHash === void 0 ? null : String(rawPasswordHash),
    passwordUpdatedAt: toNullableDate(raw[fields.passwordUpdatedAt]),
    createdAt: toDate(raw[fields.createdAt]),
    updatedAt: toDate(raw[fields.updatedAt]),
    ...metadata !== null ? { metadata } : {}
  };
}
function mapExternalToSession(raw, fields) {
  const device = parseJsonColumn(raw[fields.device]);
  const metadata = parseJsonColumn(raw[fields.metadata]);
  const rawIp = raw[fields.ipAddress];
  const rawUa = raw[fields.userAgent];
  return {
    id: String(raw[fields.id]),
    userId: String(raw[fields.userId]),
    tokenHash: String(raw[fields.tokenHash]),
    expiresAt: toDate(raw[fields.expiresAt]),
    absoluteExpiresAt: toDate(raw[fields.absoluteExpiresAt]),
    createdAt: toDate(raw[fields.createdAt]),
    lastActiveAt: toDate(raw[fields.lastActiveAt]),
    ipAddress: rawIp === null || rawIp === void 0 ? null : String(rawIp),
    userAgent: rawUa === null || rawUa === void 0 ? null : String(rawUa),
    device,
    revokedAt: toNullableDate(raw[fields.revokedAt]),
    ...metadata !== null ? { metadata } : {}
  };
}
function mapExternalToAccount(raw, fields) {
  const strOrNull = (val) => val === null || val === void 0 ? null : String(val);
  return {
    id: String(raw[fields.id]),
    userId: String(raw[fields.userId]),
    providerId: String(raw[fields.providerId]),
    accountId: String(raw[fields.accountId]),
    accessToken: strOrNull(raw[fields.accessToken]),
    refreshToken: strOrNull(raw[fields.refreshToken]),
    idToken: strOrNull(raw[fields.idToken]),
    accessTokenExpiresAt: toNullableDate(raw[fields.accessTokenExpiresAt]),
    refreshTokenExpiresAt: toNullableDate(raw[fields.refreshTokenExpiresAt]),
    scope: strOrNull(raw[fields.scope]),
    password: strOrNull(raw[fields.password]),
    createdAt: toDate(raw[fields.createdAt]),
    updatedAt: toDate(raw[fields.updatedAt])
  };
}
function mapExternalToVerification(raw, fields) {
  return {
    id: String(raw[fields.id]),
    userId: String(raw[fields.userId]),
    identifier: String(raw[fields.identifier]),
    purpose: String(raw[fields.purpose]),
    tokenHash: String(raw[fields.tokenHash]),
    expiresAt: toDate(raw[fields.expiresAt]),
    createdAt: toDate(raw[fields.createdAt]),
    consumedAt: toNullableDate(raw[fields.consumedAt])
  };
}

// src/orm-generators/drizzle-generator.ts
var import_sea_auth4 = require("sea-auth");
function toSnakeCase(name) {
  return name.replace(/[A-Z]/g, (m) => `_${m.toLowerCase()}`);
}
function assertSafeExportName(value, label) {
  const trimmed = value.trim();
  if (!/^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/.test(trimmed)) {
    throw new import_sea_auth4.SeaAuthConfigError("CONFIG_INVALID", `Invalid export identifier for ${label}: "${value}".`);
  }
  return trimmed;
}
function drizzleColumnExpr(provider, col, userExportName) {
  const dbCol = assertSafeSqlIdentifier(col.name, "column");
  let base;
  if (provider === "postgres") {
    switch (col.type) {
      case "id":
        base = `varchar('${dbCol}', { length: 128 })`;
        break;
      case "string":
        base = `varchar('${dbCol}', { length: 255 })`;
        break;
      case "text":
        base = `text('${dbCol}')`;
        break;
      case "boolean":
        base = `boolean('${dbCol}')`;
        break;
      case "timestamp":
        base = `timestamp('${dbCol}', { withTimezone: true, mode: 'date' })`;
        break;
      case "json":
        base = `jsonb('${dbCol}')`;
        break;
      case "integer":
        base = `integer('${dbCol}')`;
        break;
    }
  } else if (provider === "mysql") {
    switch (col.type) {
      case "id":
        base = `varchar('${dbCol}', { length: 128 })`;
        break;
      case "string":
        base = `varchar('${dbCol}', { length: 255 })`;
        break;
      case "text":
        base = `text('${dbCol}')`;
        break;
      case "boolean":
        base = `boolean('${dbCol}')`;
        break;
      case "timestamp":
        base = `datetime('${dbCol}', { fsp: 3, mode: 'date' })`;
        break;
      case "json":
        base = `json('${dbCol}')`;
        break;
      case "integer":
        base = `int('${dbCol}')`;
        break;
    }
  } else {
    switch (col.type) {
      case "id":
      case "string":
      case "text":
        base = `text('${dbCol}')`;
        break;
      case "boolean":
        base = `integer('${dbCol}', { mode: 'boolean' })`;
        break;
      case "timestamp":
        base = `integer('${dbCol}', { mode: 'timestamp_ms' })`;
        break;
      case "json":
        base = `text('${dbCol}', { mode: 'json' })`;
        break;
      case "integer":
        base = `integer('${dbCol}')`;
        break;
    }
  }
  if (col.primaryKey) {
    base += ".primaryKey()";
  } else {
    if (!col.nullable) base += ".notNull()";
    if (col.unique) base += ".unique()";
  }
  if (col.defaultValue !== void 0) {
    base += `.default(${JSON.stringify(col.defaultValue)})`;
  }
  if (col.references && col.references.table === "users") {
    const onDelete = col.references.onDelete === "CASCADE" ? `, { onDelete: 'cascade' }` : "";
    base += `.references(() => ${userExportName}.id${onDelete})`;
  }
  return base;
}
function buildCoreDrizzleBlocks(options) {
  const provider = options.provider;
  const rawPrefix = options.tablePrefix === void 0 ? "sea_auth_" : options.tablePrefix;
  const prefix = rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, "tablePrefix") : "";
  const fields = resolveAllFieldMaps(options.fields);
  const exportsMap = {
    user: assertSafeExportName(options.exportNames?.user ?? "users", "exportNames.user"),
    session: assertSafeExportName(options.exportNames?.session ?? "sessions", "exportNames.session"),
    account: assertSafeExportName(options.exportNames?.account ?? "accounts", "exportNames.account"),
    verification: assertSafeExportName(
      options.exportNames?.verification ?? "verifications",
      "exportNames.verification"
    )
  };
  const userTableSql = assertSafeSqlIdentifier(`${prefix}users`, "users");
  const sessionTableSql = assertSafeSqlIdentifier(`${prefix}sessions`, "sessions");
  const accountTableSql = assertSafeSqlIdentifier(`${prefix}accounts`, "accounts");
  const verificationTableSql = assertSafeSqlIdentifier(
    `${prefix}verification_tokens`,
    "verification_tokens"
  );
  const tableFn = provider === "postgres" ? "pgTable" : provider === "mysql" ? "mysqlTable" : "sqliteTable";
  const importLine = provider === "postgres" ? `import { boolean, index, jsonb, pgTable, text, timestamp, uniqueIndex, varchar } from 'drizzle-orm/pg-core';` : provider === "mysql" ? `import { boolean, datetime, index, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';` : `import { index, integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';`;
  const col = (jsProp, type, opts = {}) => `  ${jsProp}: ${drizzleColumnExpr(provider, { name: toSnakeCase(jsProp), type, ...opts }, exportsMap.user)},`;
  const blocks = [
    {
      exportName: exportsMap.user,
      sqlTableName: userTableSql,
      code: [
        `export const ${exportsMap.user} = ${tableFn}('${userTableSql}', {`,
        col(fields.user.id, "id", { primaryKey: true }),
        col(fields.user.email, "string", { unique: true }),
        col(fields.user.emailVerified, "boolean", { defaultValue: false }),
        col(fields.user.name, "string", { nullable: true }),
        col(fields.user.passwordHash, "text", { nullable: true }),
        col(fields.user.passwordUpdatedAt, "timestamp", { nullable: true }),
        col(fields.user.metadata, "json", { nullable: true }),
        col(fields.user.createdAt, "timestamp"),
        col(fields.user.updatedAt, "timestamp"),
        `}, (table) => [`,
        `  uniqueIndex('${userTableSql}_email_uniq').on(table.${fields.user.email}),`,
        `]);`
      ].join("\n")
    },
    {
      exportName: exportsMap.session,
      sqlTableName: sessionTableSql,
      code: [
        `export const ${exportsMap.session} = ${tableFn}('${sessionTableSql}', {`,
        col(fields.session.id, "id", { primaryKey: true }),
        col(fields.session.userId, "id", {
          references: { table: "users", column: "id", onDelete: "CASCADE" }
        }),
        col(fields.session.tokenHash, "string", { unique: true }),
        col(fields.session.expiresAt, "timestamp"),
        col(fields.session.absoluteExpiresAt, "timestamp"),
        col(fields.session.createdAt, "timestamp"),
        col(fields.session.lastActiveAt, "timestamp"),
        col(fields.session.ipAddress, "string", { nullable: true }),
        col(fields.session.userAgent, "text", { nullable: true }),
        col(fields.session.device, "json", { nullable: true }),
        col(fields.session.metadata, "json", { nullable: true }),
        col(fields.session.revokedAt, "timestamp", { nullable: true }),
        `}, (table) => [`,
        `  uniqueIndex('${sessionTableSql}_token_hash_uniq').on(table.${fields.session.tokenHash}),`,
        `  index('${sessionTableSql}_user_id_idx').on(table.${fields.session.userId}),`,
        `  index('${sessionTableSql}_expires_at_idx').on(table.${fields.session.expiresAt}),`,
        `]);`
      ].join("\n")
    },
    {
      exportName: exportsMap.account,
      sqlTableName: accountTableSql,
      code: [
        `export const ${exportsMap.account} = ${tableFn}('${accountTableSql}', {`,
        col(fields.account.id, "id", { primaryKey: true }),
        col(fields.account.userId, "id", {
          references: { table: "users", column: "id", onDelete: "CASCADE" }
        }),
        col(fields.account.providerId, "string"),
        col(fields.account.accountId, "string"),
        col(fields.account.accessToken, "text", { nullable: true }),
        col(fields.account.refreshToken, "text", { nullable: true }),
        col(fields.account.idToken, "text", { nullable: true }),
        col(fields.account.accessTokenExpiresAt, "timestamp", { nullable: true }),
        col(fields.account.refreshTokenExpiresAt, "timestamp", { nullable: true }),
        col(fields.account.scope, "text", { nullable: true }),
        col(fields.account.password, "text", { nullable: true }),
        col(fields.account.createdAt, "timestamp"),
        col(fields.account.updatedAt, "timestamp"),
        `}, (table) => [`,
        `  uniqueIndex('${accountTableSql}_provider_account_uniq').on(table.${fields.account.providerId}, table.${fields.account.accountId}),`,
        `  index('${accountTableSql}_user_id_idx').on(table.${fields.account.userId}),`,
        `]);`
      ].join("\n")
    },
    {
      exportName: exportsMap.verification,
      sqlTableName: verificationTableSql,
      code: [
        `export const ${exportsMap.verification} = ${tableFn}('${verificationTableSql}', {`,
        col(fields.verification.id, "id", { primaryKey: true }),
        col(fields.verification.userId, "id", {
          references: { table: "users", column: "id", onDelete: "CASCADE" }
        }),
        col(fields.verification.identifier, "string"),
        col(fields.verification.purpose, "string"),
        col(fields.verification.tokenHash, "string", { unique: true }),
        col(fields.verification.expiresAt, "timestamp"),
        col(fields.verification.createdAt, "timestamp"),
        col(fields.verification.consumedAt, "timestamp", { nullable: true }),
        `}, (table) => [`,
        `  uniqueIndex('${verificationTableSql}_token_hash_uniq').on(table.${fields.verification.tokenHash}),`,
        `  index('${verificationTableSql}_user_purpose_idx').on(table.${fields.verification.userId}, table.${fields.verification.purpose}),`,
        `  index('${verificationTableSql}_expires_at_idx').on(table.${fields.verification.expiresAt}),`,
        `]);`
      ].join("\n")
    }
  ];
  const sortedPlugins = [...options.pluginTables ?? []].sort((a, b) => a.key.localeCompare(b.key));
  for (const pluginTable of sortedPlugins) {
    const expName = assertSafeExportName(pluginTable.key, `pluginTable.${pluginTable.key}`);
    const sqlName = assertSafeSqlIdentifier(pluginTable.defaultName, `pluginTable.${pluginTable.key}`);
    const lines = [
      `export const ${expName} = ${tableFn}('${sqlName}', {`,
      ...pluginTable.columns.map(
        (c) => `  ${c.name}: ${drizzleColumnExpr(provider, c, exportsMap.user)},`
      ),
      `});`
    ];
    blocks.push({ exportName: expName, sqlTableName: sqlName, code: lines.join("\n") });
  }
  return { importLine, blocks };
}
function generateDrizzleSchema(options) {
  const { importLine, blocks } = buildCoreDrizzleBlocks(options);
  const header = [
    `// Generated by Sea Auth Schema Generator (ORM: Drizzle, Provider: ${options.provider})`,
    `// Migration owner: Drizzle Kit (\`npx drizzle-kit generate && npx drizzle-kit migrate\`)`,
    importLine
  ].join("\n");
  const code = `${header}

${blocks.map((b) => b.code).join("\n\n")}
`;
  return {
    orm: "drizzle",
    provider: options.provider,
    code,
    models: blocks.map((b) => b.exportName),
    warnings: [],
    conflicts: [],
    skippedModels: []
  };
}
function mergeDrizzleSchema(existingSource, options) {
  const mode = options.mode ?? "safe-append";
  if (mode === "overwrite") {
    if (!options.confirmOverwrite) {
      throw new import_sea_auth4.SeaAuthConfigError(
        "CONFIG_INVALID",
        "Refusing to overwrite existing Drizzle schema file without explicit `confirmOverwrite: true`."
      );
    }
    return generateDrizzleSchema(options);
  }
  const { importLine, blocks } = buildCoreDrizzleBlocks(options);
  const existingExports = /* @__PURE__ */ new Set();
  const exportRegex = /export\s+const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g;
  let match;
  while ((match = exportRegex.exec(existingSource)) !== null) {
    if (match[1]) existingExports.add(match[1]);
  }
  const conflicts = [];
  const toAppend = [];
  for (const block of blocks) {
    if (existingExports.has(block.exportName) || existingSource.includes(`'${block.sqlTableName}'`)) {
      conflicts.push(block.exportName);
    } else {
      toAppend.push(block);
    }
  }
  if (mode === "strict" && conflicts.length > 0) {
    throw new import_sea_auth4.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle schema generation aborted due to existing conflicting table definitions: ${conflicts.join(", ")}.`
    );
  }
  const warnings = [];
  if (conflicts.length > 0) {
    warnings.push(
      `Preserved existing Drizzle table definitions without modification: ${conflicts.join(", ")}.`
    );
  }
  if (toAppend.length === 0) {
    return {
      orm: "drizzle",
      provider: options.provider,
      code: existingSource,
      models: [],
      warnings,
      conflicts,
      skippedModels: conflicts
    };
  }
  const hasDrizzleImport = existingSource.includes(`drizzle-orm/${options.provider === "postgres" ? "pg-core" : options.provider === "mysql" ? "mysql-core" : "sqlite-core"}`);
  const prefixBlock = hasDrizzleImport ? "" : `${importLine}

`;
  const trimmedExisting = existingSource.trimEnd();
  const appendedSection = [
    `// --- Sea Auth generated models (merge-safe append) ---`,
    ...toAppend.map((b) => b.code)
  ].join("\n\n");
  const mergedCode = `${prefixBlock}${trimmedExisting}

${appendedSection}
`;
  return {
    orm: "drizzle",
    provider: options.provider,
    code: mergedCode,
    models: toAppend.map((b) => b.exportName),
    warnings,
    conflicts,
    skippedModels: conflicts
  };
}

// src/orm-generators/prisma-generator.ts
var import_sea_auth5 = require("sea-auth");
function assertSafeModelName(value, label) {
  const trimmed = value.trim();
  if (!/^[A-Z][a-zA-Z0-9_]{0,62}$/.test(trimmed)) {
    throw new import_sea_auth5.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Invalid Prisma model name for ${label}: "${value}". Expected PascalCase identifier.`
    );
  }
  return trimmed;
}
function toPrismaDatasourceProvider(provider) {
  return provider === "postgres" ? "postgresql" : provider;
}
function prismaFieldType(provider, colType, nullable) {
  let base;
  switch (colType) {
    case "id":
    case "string":
    case "text":
      base = "String";
      break;
    case "boolean":
      base = "Boolean";
      break;
    case "timestamp":
      base = "DateTime";
      break;
    case "json":
      base = provider === "sqlite" ? "String" : "Json";
      break;
    case "integer":
      base = "Int";
      break;
  }
  return nullable ? `${base}?` : base;
}
function buildPrismaModels(options) {
  const { provider } = options;
  const isMongo = provider === "mongodb";
  const rawPrefix = options.tablePrefix === void 0 ? "sea_auth_" : options.tablePrefix;
  const prefix = rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, "tablePrefix") : "";
  const fields = resolveAllFieldMaps(options.fields);
  const names = {
    user: assertSafeModelName(options.modelNames?.user ?? "User", "modelNames.user"),
    session: assertSafeModelName(options.modelNames?.session ?? "Session", "modelNames.session"),
    account: assertSafeModelName(options.modelNames?.account ?? "Account", "modelNames.account"),
    verification: assertSafeModelName(
      options.modelNames?.verification ?? "Verification",
      "modelNames.verification"
    )
  };
  const idAttr = isMongo ? '@id @map("_id")' : "@id";
  const textAttr = provider === "mysql" ? " @db.Text" : "";
  const mapLine = (base) => `  @@map("${assertSafeSqlIdentifier(`${prefix}${base}`, base)}")`;
  const userModel = {
    modelName: names.user,
    code: [
      `model ${names.user} {`,
      `  ${fields.user.id} String ${idAttr}`,
      `  ${fields.user.email} String @unique`,
      `  ${fields.user.emailVerified} Boolean @default(false)`,
      `  ${fields.user.name} String?`,
      `  ${fields.user.passwordHash} String?${textAttr}`,
      `  ${fields.user.passwordUpdatedAt} DateTime?`,
      `  ${fields.user.metadata} ${prismaFieldType(provider, "json", true)}`,
      `  ${fields.user.createdAt} DateTime @default(now())`,
      `  ${fields.user.updatedAt} DateTime @updatedAt`,
      `  sessions ${names.session}[]`,
      `  accounts ${names.account}[]`,
      `  verifications ${names.verification}[]`,
      mapLine("users"),
      `}`
    ].join("\n")
  };
  const sessionModel = {
    modelName: names.session,
    code: [
      `model ${names.session} {`,
      `  ${fields.session.id} String ${idAttr}`,
      `  ${fields.session.userId} String`,
      `  ${fields.session.tokenHash} String @unique`,
      `  ${fields.session.expiresAt} DateTime`,
      `  ${fields.session.absoluteExpiresAt} DateTime`,
      `  ${fields.session.createdAt} DateTime @default(now())`,
      `  ${fields.session.lastActiveAt} DateTime @default(now())`,
      `  ${fields.session.ipAddress} String?`,
      `  ${fields.session.userAgent} String?${textAttr}`,
      `  ${fields.session.device} ${prismaFieldType(provider, "json", true)}`,
      `  ${fields.session.metadata} ${prismaFieldType(provider, "json", true)}`,
      `  ${fields.session.revokedAt} DateTime?`,
      `  user ${names.user} @relation(fields: [${fields.session.userId}], references: [${fields.user.id}], onDelete: Cascade)`,
      `  @@index([${fields.session.userId}])`,
      `  @@index([${fields.session.expiresAt}])`,
      mapLine("sessions"),
      `}`
    ].join("\n")
  };
  const accountModel = {
    modelName: names.account,
    code: [
      `model ${names.account} {`,
      `  ${fields.account.id} String ${idAttr}`,
      `  ${fields.account.userId} String`,
      `  ${fields.account.providerId} String`,
      `  ${fields.account.accountId} String`,
      `  ${fields.account.accessToken} String?${textAttr}`,
      `  ${fields.account.refreshToken} String?${textAttr}`,
      `  ${fields.account.idToken} String?${textAttr}`,
      `  ${fields.account.accessTokenExpiresAt} DateTime?`,
      `  ${fields.account.refreshTokenExpiresAt} DateTime?`,
      `  ${fields.account.scope} String?${textAttr}`,
      `  ${fields.account.password} String?${textAttr}`,
      `  ${fields.account.createdAt} DateTime @default(now())`,
      `  ${fields.account.updatedAt} DateTime @updatedAt`,
      `  user ${names.user} @relation(fields: [${fields.account.userId}], references: [${fields.user.id}], onDelete: Cascade)`,
      `  @@unique([${fields.account.providerId}, ${fields.account.accountId}])`,
      `  @@index([${fields.account.userId}])`,
      mapLine("accounts"),
      `}`
    ].join("\n")
  };
  const verificationModel = {
    modelName: names.verification,
    code: [
      `model ${names.verification} {`,
      `  ${fields.verification.id} String ${idAttr}`,
      `  ${fields.verification.userId} String`,
      `  ${fields.verification.identifier} String`,
      `  ${fields.verification.purpose} String`,
      `  ${fields.verification.tokenHash} String @unique`,
      `  ${fields.verification.expiresAt} DateTime`,
      `  ${fields.verification.createdAt} DateTime @default(now())`,
      `  ${fields.verification.consumedAt} DateTime?`,
      `  user ${names.user} @relation(fields: [${fields.verification.userId}], references: [${fields.user.id}], onDelete: Cascade)`,
      `  @@index([${fields.verification.userId}, ${fields.verification.purpose}])`,
      `  @@index([${fields.verification.expiresAt}])`,
      mapLine("verification_tokens"),
      `}`
    ].join("\n")
  };
  const models = [userModel, sessionModel, accountModel, verificationModel];
  const sortedPlugins = [...options.pluginTables ?? []].sort((a, b) => a.key.localeCompare(b.key));
  for (const plugin of sortedPlugins) {
    const pascal = plugin.key.charAt(0).toUpperCase() + plugin.key.slice(1).replace(/_([a-z])/g, (_, c) => c.toUpperCase());
    const modelName = assertSafeModelName(pascal, `pluginTable.${plugin.key}`);
    const fieldLines = plugin.columns.map((col) => {
      const attrs = [];
      if (col.primaryKey) attrs.push(idAttr);
      else if (col.unique) attrs.push("@unique");
      if (col.defaultValue !== void 0) attrs.push(`@default(${JSON.stringify(col.defaultValue)})`);
      return `  ${col.name} ${prismaFieldType(provider, col.type, col.nullable)}${attrs.length > 0 ? ` ${attrs.join(" ")}` : ""}`;
    });
    models.push({
      modelName,
      code: [
        `model ${modelName} {`,
        ...fieldLines,
        `  @@map("${assertSafeSqlIdentifier(plugin.defaultName, `pluginTable.${plugin.key}`)}")`,
        `}`
      ].join("\n")
    });
  }
  return models;
}
function validatePrismaSchemaSyntax(schema) {
  const errors = [];
  let depth = 0;
  for (const ch of schema) {
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth < 0) {
        errors.push('Unbalanced closing brace "}" in Prisma schema.');
        break;
      }
    }
  }
  if (depth !== 0) {
    errors.push('Unclosed block "{" in Prisma schema.');
  }
  if (!/model\s+[A-Z][a-zA-Z0-9_]*\s*\{/.test(schema)) {
    errors.push("No valid Prisma model declarations found.");
  }
  return { valid: errors.length === 0, errors };
}
function generatePrismaSchema(options) {
  const models = buildPrismaModels(options);
  const migrationNote = options.provider === "mongodb" ? "// Migration owner: Prisma db push (`npx prisma db push` \u2014 MongoDB does not support Prisma Migrate)" : "// Migration owner: Prisma Migrate (`npx prisma migrate dev` / `npx prisma migrate deploy`)";
  const parts = [
    `// Generated by Sea Auth Schema Generator (ORM: Prisma, Provider: ${options.provider})`,
    migrationNote
  ];
  if (options.includeHeader) {
    parts.push(
      [
        `generator client {`,
        `  provider = "prisma-client-js"`,
        `}`,
        ``,
        `datasource db {`,
        `  provider = "${toPrismaDatasourceProvider(options.provider)}"`,
        `  url      = env("DATABASE_URL")`,
        `}`
      ].join("\n")
    );
  }
  parts.push(...models.map((m) => m.code));
  const code = `${parts.join("\n\n")}
`;
  const validation = validatePrismaSchemaSyntax(code);
  if (!validation.valid) {
    throw new import_sea_auth5.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Generated Prisma schema failed validation: ${validation.errors.join("; ")}`
    );
  }
  return {
    orm: "prisma",
    provider: options.provider,
    code,
    models: models.map((m) => m.modelName),
    warnings: options.provider === "mongodb" ? ["MongoDB requires a replica set for Prisma interactive transactions and uses `prisma db push`."] : [],
    conflicts: [],
    skippedModels: []
  };
}
function mergePrismaSchema(existingSource, options) {
  const mode = options.mode ?? "safe-append";
  if (mode === "overwrite") {
    if (!options.confirmOverwrite) {
      throw new import_sea_auth5.SeaAuthConfigError(
        "CONFIG_INVALID",
        "Refusing to overwrite existing schema.prisma without explicit `confirmOverwrite: true`."
      );
    }
    return generatePrismaSchema(options);
  }
  const models = buildPrismaModels(options);
  const existingModels = /* @__PURE__ */ new Set();
  const modelRegex = /^\s*model\s+([A-Z][a-zA-Z0-9_]*)\s*\{/gm;
  let match;
  while ((match = modelRegex.exec(existingSource)) !== null) {
    if (match[1]) existingModels.add(match[1]);
  }
  const conflicts = [];
  const toAppend = [];
  for (const model of models) {
    if (existingModels.has(model.modelName)) {
      conflicts.push(model.modelName);
    } else {
      toAppend.push(model);
    }
  }
  if (mode === "strict" && conflicts.length > 0) {
    throw new import_sea_auth5.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Prisma schema generation aborted due to conflicting existing models: ${conflicts.join(", ")}.`
    );
  }
  const warnings = [];
  if (conflicts.length > 0) {
    warnings.push(
      `Preserved existing Prisma models and custom fields without modification: ${conflicts.join(", ")}.`
    );
  }
  if (options.provider === "mongodb") {
    warnings.push(
      "MongoDB requires a replica set for Prisma interactive transactions and uses `prisma db push`."
    );
  }
  if (toAppend.length === 0) {
    return {
      orm: "prisma",
      provider: options.provider,
      code: existingSource,
      models: [],
      warnings,
      conflicts,
      skippedModels: conflicts
    };
  }
  const merged = `${existingSource.trimEnd()}

// --- Sea Auth generated models (merge-safe append) ---

${toAppend.map((m) => m.code).join("\n\n")}
`;
  return {
    orm: "prisma",
    provider: options.provider,
    code: merged,
    models: toAppend.map((m) => m.modelName),
    warnings,
    conflicts,
    skippedModels: conflicts
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  ACCOUNT_DEFAULT_FIELDS,
  CORE_TABLES,
  SESSION_DEFAULT_FIELDS,
  SqlMigrationRunner,
  USER_DEFAULT_FIELDS,
  VERIFICATION_DEFAULT_FIELDS,
  assertSafeSqlIdentifier,
  assertStrictString,
  generateCoreSqlMigrations,
  generateCreateTableSql,
  generateDrizzleSchema,
  generateMigrationsTableSql,
  generatePrismaSchema,
  mapCanonicalToExternal,
  mapExternalToAccount,
  mapExternalToSession,
  mapExternalToUser,
  mapExternalToVerification,
  mapSessionRow,
  mapUserRow,
  mapVerificationTokenRow,
  mergeDrizzleSchema,
  mergePrismaSchema,
  parseJsonColumn,
  resolveAllFieldMaps,
  resolveModelFieldMap,
  resolveTableNames,
  serializeJsonColumn,
  toBoolean,
  toDate,
  toNullableDate,
  validatePrismaSchemaSyntax
});
//# sourceMappingURL=index.cjs.map

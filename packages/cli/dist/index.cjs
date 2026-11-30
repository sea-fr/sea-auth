"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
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
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  formatCliHelp: () => formatCliHelp,
  formatDoctorReport: () => formatDoctorReport,
  formatInfoReport: () => formatInfoReport,
  isWeakOrPlaceholderSecret: () => isWeakOrPlaceholderSecret,
  parseDoctorArgs: () => parseDoctorArgs,
  parseEnvFile: () => parseEnvFile,
  parseGenerateArgs: () => parseGenerateArgs,
  parseInfoArgs: () => parseInfoArgs,
  parseInitArgs: () => parseInitArgs,
  parseMigrateArgs: () => parseMigrateArgs,
  redactConnectionString: () => redactConnectionString,
  redactEnvSummary: () => redactEnvSummary,
  redactSecretValue: () => redactSecretValue,
  resolveSafeOutputPath: () => resolveSafeOutputPath,
  runCli: () => runCli,
  runDoctorCommand: () => runDoctorCommand,
  runGenerateCommand: () => runGenerateCommand,
  runInfoCommand: () => runInfoCommand,
  runInitCommand: () => runInitCommand,
  runMigrateCommand: () => runMigrateCommand
});
module.exports = __toCommonJS(index_exports);

// src/generate.ts
var import_promises = __toESM(require("node:fs/promises"), 1);
var import_node_path2 = __toESM(require("node:path"), 1);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth2 = require("sea-auth");

// src/redaction.ts
var import_node_path = __toESM(require("node:path"), 1);
var import_sea_auth = require("sea-auth");
var SENSITIVE_KEY_PATTERN = /(secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|signing|encryption|client[_-]?secret|dsn|database[_-]?url|redis[_-]?url|mongo[_-]?uri|connection[_-]?string|cookie)/i;
var CONNECTION_URL_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
var PLACEHOLDER_SECRET_VALUES = /* @__PURE__ */ new Set([
  "changeme",
  "change-me",
  "secret",
  "my-secret",
  "my_secret",
  "replace-me",
  "replace_with_secret",
  "replace_with_32_byte_random_secret",
  "development-secret",
  "dev-secret",
  "test-secret",
  "password",
  "12345678901234567890123456789012"
]);
function resolveSafeOutputPath(cwd, outPath) {
  if (!outPath || outPath.trim().length === 0) {
    throw new import_sea_auth.SeaAuthConfigError("CONFIG_INVALID", "Output path must be a non-empty string.");
  }
  const baseDir = import_node_path.default.resolve(cwd);
  const resolved = import_node_path.default.resolve(baseDir, outPath);
  const boundaryPrefix = baseDir.endsWith(import_node_path.default.sep) ? baseDir : `${baseDir}${import_node_path.default.sep}`;
  if (resolved !== baseDir && !resolved.startsWith(boundaryPrefix)) {
    throw new import_sea_auth.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Refusing to access or write path outside working directory: "${outPath}".`
    );
  }
  return resolved;
}
function redactSecretValue(value) {
  if (value === void 0 || value.length === 0) {
    return "[UNSET]";
  }
  return `[REDACTED len=${value.length}]`;
}
function redactConnectionString(raw) {
  if (!CONNECTION_URL_PATTERN.test(raw.trim())) {
    return redactSecretValue(raw);
  }
  try {
    const parsed = new URL(raw.trim());
    const protocol = parsed.protocol;
    const host = parsed.host;
    const pathname = parsed.pathname || "";
    const hasAuth = parsed.username.length > 0 || parsed.password.length > 0;
    const authSegment = hasAuth ? "[REDACTED]@" : "";
    const queryKeys = Array.from(parsed.searchParams.keys());
    const querySuffix = queryKeys.length > 0 ? `?${queryKeys.map((k) => `${k}=${SENSITIVE_KEY_PATTERN.test(k) ? "[REDACTED]" : "[SET]"}`).join("&")}` : "";
    return `${protocol}//${authSegment}${host}${pathname}${querySuffix}`;
  } catch {
    return redactSecretValue(raw);
  }
}
function redactEnvSummary(env, keysOfInterest) {
  const keys = keysOfInterest ? [...keysOfInterest] : Object.keys(env).filter(
    (k) => k.startsWith("SEA_AUTH_") || k === "NODE_ENV" || k === "APP_URL" || k === "DATABASE_URL" || k === "REDIS_URL"
  );
  const summary = {};
  for (const key of keys.sort()) {
    const raw = env[key];
    if (raw === void 0 || raw === "") {
      summary[key] = "[UNSET]";
      continue;
    }
    if (/(database[_-]?url|redis[_-]?url|mongo[_-]?uri|dsn)/i.test(key)) {
      summary[key] = redactConnectionString(raw);
      continue;
    }
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      summary[key] = redactSecretValue(raw);
      continue;
    }
    if (CONNECTION_URL_PATTERN.test(raw)) {
      summary[key] = redactConnectionString(raw);
      continue;
    }
    summary[key] = raw;
  }
  return Object.freeze(summary);
}
function isWeakOrPlaceholderSecret(value) {
  const trimmed = value.trim();
  if (trimmed.length < 32) return true;
  const lowered = trimmed.toLowerCase();
  if (PLACEHOLDER_SECRET_VALUES.has(lowered)) return true;
  if (lowered.includes("replace_with") || lowered.includes("your_secret") || lowered.includes("example")) {
    return true;
  }
  const uniqueChars = new Set(trimmed).size;
  if (uniqueChars < 8) return true;
  return false;
}
function parseEnvFile(content) {
  const result = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim().replace(/^export\s+/, "");
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = line.slice(eqIndex + 1).trim();
    if (value.startsWith('"') && value.endsWith('"') && value.length >= 2 || value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
      value = value.slice(1, -1);
    }
    result[key] = value;
  }
  return result;
}

// src/generate.ts
var VALID_ORMS = /* @__PURE__ */ new Set(["drizzle", "prisma"]);
var VALID_DRIZZLE_PROVIDERS = /* @__PURE__ */ new Set(["postgres", "mysql", "sqlite"]);
var VALID_PRISMA_PROVIDERS = /* @__PURE__ */ new Set(["postgres", "mysql", "sqlite", "mongodb"]);
var VALID_MODES = /* @__PURE__ */ new Set(["safe-append", "strict", "overwrite"]);
function formatCliHelp() {
  return [
    "Sea Auth CLI \u2014 Developer Tooling, Schema Generation & Diagnostics",
    "",
    "Usage:",
    "  sea-auth <command> [options]",
    "",
    "Commands:",
    "  init       Scaffold src/auth.ts, src/auth-client.ts, and secret-free .env.example",
    "  generate   Generate or safely merge Drizzle ORM / Prisma ORM schemas",
    "  migrate    Inspect, export, or apply Sea Auth Core SQL migrations",
    "  doctor     Run security posture, secret entropy, and project diagnostics (redacted)",
    "  info       Display Sea Auth workspace, runtime, and strictly redacted env info",
    "",
    "Examples:",
    "  sea-auth init --framework seakit --db sqlite --plugins oauth,rbac",
    "  sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts",
    "  sea-auth generate --orm prisma --provider mongodb --out prisma/schema.prisma",
    "  sea-auth migrate --dialect postgres --action sql --out migrations/0001_sea_auth.sql",
    "  sea-auth migrate --sqlite ./data/auth.db --action up",
    "  sea-auth doctor [--json]",
    "  sea-auth info [--json]",
    "",
    "Global Options:",
    "  --help, -h       Show this help message",
    "  --version, -v    Print Sea Auth version"
  ].join("\n");
}
function normalizeProvider(raw) {
  const lowered = raw.trim().toLowerCase();
  if (lowered === "postgresql" || lowered === "pg") return "postgres";
  if (lowered === "postgres" || lowered === "mysql" || lowered === "sqlite" || lowered === "mongodb") {
    return lowered;
  }
  throw new import_sea_auth2.SeaAuthConfigError(
    "CONFIG_INVALID",
    `Unsupported provider "${raw}". Expected one of: postgres, mysql, sqlite, mongodb.`
  );
}
function parseGenerateArgs(argv) {
  const args = argv[0] === "generate" ? argv.slice(1) : [...argv];
  let orm;
  let providerRaw;
  let out;
  let tablePrefix;
  let mode;
  let force = false;
  let includeHeader = false;
  const takeValue = (index, flag) => {
    const val = args[index + 1];
    if (val === void 0 || val.startsWith("--")) {
      throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `Flag ${flag} requires a value.`);
    }
    return val;
  };
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!token) continue;
    if (token === "--orm") {
      orm = takeValue(i, "--orm").trim().toLowerCase();
      i += 1;
    } else if (token.startsWith("--orm=")) {
      orm = token.slice("--orm=".length).trim().toLowerCase();
    } else if (token === "--provider") {
      providerRaw = takeValue(i, "--provider");
      i += 1;
    } else if (token.startsWith("--provider=")) {
      providerRaw = token.slice("--provider=".length);
    } else if (token === "--out") {
      out = takeValue(i, "--out");
      i += 1;
    } else if (token.startsWith("--out=")) {
      out = token.slice("--out=".length);
    } else if (token === "--prefix") {
      tablePrefix = takeValue(i, "--prefix");
      i += 1;
    } else if (token.startsWith("--prefix=")) {
      tablePrefix = token.slice("--prefix=".length);
    } else if (token === "--mode") {
      const m = takeValue(i, "--mode").trim().toLowerCase();
      if (!VALID_MODES.has(m)) {
        throw new import_sea_auth2.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Invalid --mode "${m}". Expected safe-append, strict, or overwrite.`
        );
      }
      mode = m;
      i += 1;
    } else if (token.startsWith("--mode=")) {
      const m = token.slice("--mode=".length).trim().toLowerCase();
      if (!VALID_MODES.has(m)) {
        throw new import_sea_auth2.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Invalid --mode "${m}". Expected safe-append, strict, or overwrite.`
        );
      }
      mode = m;
    } else if (token === "--force") {
      force = true;
    } else if (token === "--include-header") {
      includeHeader = true;
    } else {
      throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `Unknown CLI argument: "${token}".`);
    }
  }
  if (!orm || !VALID_ORMS.has(orm)) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      "Missing or invalid --orm flag. Expected --orm drizzle or --orm prisma."
    );
  }
  if (!providerRaw) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      "Missing required --provider flag (postgres, mysql, sqlite, or mongodb for Prisma)."
    );
  }
  const provider = normalizeProvider(providerRaw);
  if (orm === "drizzle" && !VALID_DRIZZLE_PROVIDERS.has(provider)) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle ORM does not support provider "${provider}". Use postgres, mysql, or sqlite.`
    );
  }
  if (orm === "prisma" && !VALID_PRISMA_PROVIDERS.has(provider)) {
    throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `Prisma does not support provider "${provider}".`);
  }
  return {
    orm,
    provider,
    ...out !== void 0 ? { out } : {},
    ...tablePrefix !== void 0 ? { tablePrefix } : {},
    ...mode !== void 0 ? { mode } : {},
    force,
    includeHeader
  };
}
async function runGenerateCommand(options) {
  const cwd = options.cwd ?? process.cwd();
  const mode = options.mode ?? "safe-append";
  if (options.orm === "drizzle" && !VALID_DRIZZLE_PROVIDERS.has(options.provider)) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle ORM supports postgres, mysql, and sqlite (received "${options.provider}").`
    );
  }
  let outputPath = null;
  let existingContent = null;
  if (options.out !== void 0) {
    outputPath = resolveSafeOutputPath(cwd, options.out);
    try {
      existingContent = await import_promises.default.readFile(outputPath, "utf8");
    } catch (err) {
      const code = err.code;
      if (code !== "ENOENT") {
        throw err;
      }
      existingContent = null;
    }
  }
  const mergedExisting = existingContent !== null;
  const generated = options.orm === "drizzle" ? mergedExisting ? (0, import_adapters.mergeDrizzleSchema)(existingContent, {
    provider: options.provider,
    ...options.tablePrefix !== void 0 ? { tablePrefix: options.tablePrefix } : {},
    mode,
    confirmOverwrite: options.force === true
  }) : (0, import_adapters.generateDrizzleSchema)({
    provider: options.provider,
    ...options.tablePrefix !== void 0 ? { tablePrefix: options.tablePrefix } : {}
  }) : mergedExisting ? (0, import_adapters.mergePrismaSchema)(existingContent, {
    provider: options.provider,
    ...options.tablePrefix !== void 0 ? { tablePrefix: options.tablePrefix } : {},
    ...options.includeHeader !== void 0 ? { includeHeader: options.includeHeader } : {},
    mode,
    confirmOverwrite: options.force === true
  }) : (0, import_adapters.generatePrismaSchema)({
    provider: options.provider,
    ...options.tablePrefix !== void 0 ? { tablePrefix: options.tablePrefix } : {},
    includeHeader: options.includeHeader === true
  });
  if (outputPath !== null) {
    await import_promises.default.mkdir(import_node_path2.default.dirname(outputPath), { recursive: true });
    await import_promises.default.writeFile(outputPath, generated.code, "utf8");
  }
  return {
    orm: options.orm,
    provider: options.provider,
    code: generated.code,
    outputPath,
    wroteFile: outputPath !== null,
    mergedExisting,
    models: generated.models,
    warnings: generated.warnings,
    conflicts: generated.conflicts,
    skippedModels: generated.skippedModels
  };
}

// src/commands/init.ts
var import_promises2 = __toESM(require("node:fs/promises"), 1);
var import_node_path3 = __toESM(require("node:path"), 1);
var import_sea_auth3 = require("sea-auth");
var VALID_FRAMEWORKS = /* @__PURE__ */ new Set([
  "seakit",
  "express",
  "hono",
  "fastify",
  "elysia",
  "nextjs",
  "nuxt",
  "sveltekit",
  "standalone"
]);
var VALID_DATABASES = /* @__PURE__ */ new Set([
  "sqlite",
  "postgres",
  "mysql",
  "mongodb",
  "drizzle",
  "prisma"
]);
var VALID_PLUGINS = /* @__PURE__ */ new Set([
  "oauth",
  "magic-link",
  "otp",
  "two-factor",
  "passkey",
  "rbac"
]);
function parseInitArgs(argv) {
  const args = argv[0] === "init" ? argv.slice(1) : [...argv];
  let framework = "seakit";
  let database = "sqlite";
  let plugins = [];
  let out;
  let clientOut;
  let includeClient = true;
  let force = false;
  const takeValue = (index, flag) => {
    const val = args[index + 1];
    if (val === void 0 || val.startsWith("--")) {
      throw new import_sea_auth3.SeaAuthConfigError("CONFIG_INVALID", `Flag ${flag} requires a value.`);
    }
    return val;
  };
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!token) continue;
    if (token === "--framework" || token.startsWith("--framework=")) {
      const val = (token === "--framework" ? takeValue(i, "--framework") : token.slice("--framework=".length)).trim().toLowerCase();
      if (token === "--framework") i += 1;
      if (!VALID_FRAMEWORKS.has(val)) {
        throw new import_sea_auth3.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Unsupported --framework "${val}". Expected one of: ${[...VALID_FRAMEWORKS].join(", ")}.`
        );
      }
      framework = val;
    } else if (token === "--db" || token.startsWith("--db=") || token === "--database" || token.startsWith("--database=")) {
      const rawFlag = token.startsWith("--database") ? "--database" : "--db";
      const val = (token === rawFlag ? takeValue(i, rawFlag) : token.slice(`${rawFlag}=`.length)).trim().toLowerCase();
      if (token === rawFlag) i += 1;
      const normalized = val === "pg" || val === "postgresql" ? "postgres" : val;
      if (!VALID_DATABASES.has(normalized)) {
        throw new import_sea_auth3.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Unsupported ${rawFlag} "${val}". Expected one of: ${[...VALID_DATABASES].join(", ")}.`
        );
      }
      database = normalized;
    } else if (token === "--plugins" || token.startsWith("--plugins=")) {
      const raw = token === "--plugins" ? takeValue(i, "--plugins") : token.slice("--plugins=".length);
      if (token === "--plugins") i += 1;
      const parsed = raw.split(",").map((p) => p.trim().toLowerCase()).filter(Boolean);
      for (const p of parsed) {
        if (!VALID_PLUGINS.has(p)) {
          throw new import_sea_auth3.SeaAuthConfigError(
            "CONFIG_INVALID",
            `Unsupported plugin "${p}". Expected one of: ${[...VALID_PLUGINS].join(", ")}.`
          );
        }
      }
      plugins = [...new Set(parsed)];
    } else if (token === "--out" || token.startsWith("--out=")) {
      out = token === "--out" ? takeValue(i, "--out") : token.slice("--out=".length);
      if (token === "--out") i += 1;
    } else if (token === "--client-out" || token.startsWith("--client-out=")) {
      clientOut = token === "--client-out" ? takeValue(i, "--client-out") : token.slice("--client-out=".length);
      if (token === "--client-out") i += 1;
    } else if (token === "--no-client") {
      includeClient = false;
    } else if (token === "--force") {
      force = true;
    } else {
      throw new import_sea_auth3.SeaAuthConfigError("CONFIG_INVALID", `Unknown init argument: "${token}".`);
    }
  }
  return {
    framework,
    database,
    plugins,
    ...out !== void 0 ? { out } : {},
    ...clientOut !== void 0 ? { clientOut } : {},
    includeClient,
    force
  };
}
function buildAuthConfigTemplate(framework, database, plugins) {
  const imports = ["import { SeaAuth, createMemoryAdapter } from 'sea-auth';"];
  if (database === "sqlite") {
    imports.push("// import { createSqliteAdapter } from '@sea-auth/sqlite';");
  } else if (database === "postgres") {
    imports.push("// import { createPostgresAdapter } from '@sea-auth/postgres';");
  } else if (database === "mysql") {
    imports.push("// import { createMysqlAdapter } from '@sea-auth/mysql';");
  } else if (database === "mongodb") {
    imports.push("// import { createMongoAdapter } from '@sea-auth/mongodb';");
  } else if (database === "drizzle") {
    imports.push("// import { createDrizzleAdapter } from '@sea-auth/drizzle';");
  } else if (database === "prisma") {
    imports.push("// import { createPrismaAdapter } from '@sea-auth/prisma';");
  }
  if (framework === "seakit") {
    imports.push("// import { createSeaAuthHandle } from '@sea-auth/seakit';");
  } else if (framework !== "standalone") {
    imports.push(`// Official adapter: @sea-auth/${framework}`);
  }
  const pluginComments = plugins.length > 0 ? plugins.map((p) => `    // Configure @sea-auth/${p} plugin here`).join("\n") : "    // Add plugins such as @sea-auth/oauth, @sea-auth/two-factor, @sea-auth/passkey, or @sea-auth/rbac";
  return [
    ...imports,
    "",
    "const secret = process.env.SEA_AUTH_SECRET;",
    "if (!secret || secret.length < 32) {",
    "  throw new Error('SEA_AUTH_SECRET must be set to a cryptographically random string (>= 32 chars).');",
    "}",
    "",
    "export const auth = SeaAuth({",
    "  secret,",
    "  basePath: '/api/auth',",
    "  trustedOrigins: [process.env.APP_URL ?? 'http://localhost:3000'],",
    "  database: createMemoryAdapter(), // Replace with your configured database adapter in production",
    "  plugins: [",
    pluginComments,
    "  ],",
    "});",
    ""
  ].join("\n");
}
function buildClientTemplate() {
  return [
    "import { createAuthClient } from '@sea-auth/client';",
    "",
    "export const authClient = createAuthClient({",
    "  basePath: '/api/auth',",
    "  credentials: 'include',",
    "});",
    ""
  ].join("\n");
}
function buildEnvExampleEntries(database, plugins) {
  const entries = [
    ["SEA_AUTH_SECRET", ""],
    ["APP_URL", "http://localhost:3000"]
  ];
  if (database !== "sqlite") {
    entries.push(["DATABASE_URL", ""]);
  }
  if (plugins.includes("oauth")) {
    entries.push(["GOOGLE_CLIENT_ID", ""]);
    entries.push(["GOOGLE_CLIENT_SECRET", ""]);
  }
  return entries;
}
async function fileExists(filePath) {
  try {
    await import_promises2.default.access(filePath);
    return true;
  } catch {
    return false;
  }
}
async function runInitCommand(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const framework = options.framework ?? "seakit";
  const database = options.database ?? "sqlite";
  const plugins = options.plugins ?? [];
  const includeClient = options.includeClient !== false;
  const force = options.force === true;
  const authPath = resolveSafeOutputPath(cwd, options.out ?? "src/auth.ts");
  const clientPath = resolveSafeOutputPath(cwd, options.clientOut ?? "src/auth-client.ts");
  const envExamplePath = resolveSafeOutputPath(cwd, ".env.example");
  const createdFiles = [];
  const updatedFiles = [];
  const skippedFiles = [];
  if (await fileExists(authPath) && !force) {
    skippedFiles.push(import_node_path3.default.relative(cwd, authPath));
  } else {
    await import_promises2.default.mkdir(import_node_path3.default.dirname(authPath), { recursive: true });
    await import_promises2.default.writeFile(authPath, buildAuthConfigTemplate(framework, database, plugins), "utf8");
    createdFiles.push(import_node_path3.default.relative(cwd, authPath));
  }
  if (includeClient) {
    if (await fileExists(clientPath) && !force) {
      skippedFiles.push(import_node_path3.default.relative(cwd, clientPath));
    } else {
      await import_promises2.default.mkdir(import_node_path3.default.dirname(clientPath), { recursive: true });
      await import_promises2.default.writeFile(clientPath, buildClientTemplate(), "utf8");
      createdFiles.push(import_node_path3.default.relative(cwd, clientPath));
    }
  }
  const requiredEnv = buildEnvExampleEntries(database, plugins);
  if (await fileExists(envExamplePath)) {
    const existing = await import_promises2.default.readFile(envExamplePath, "utf8");
    const missingLines = [];
    for (const [key, defaultVal] of requiredEnv) {
      const keyRegex = new RegExp(`^\\s*${key}\\s*=`, "m");
      if (!keyRegex.test(existing)) {
        missingLines.push(`${key}=${defaultVal}`);
      }
    }
    if (missingLines.length > 0) {
      const separator = existing.endsWith("\n") ? "\n" : "\n\n";
      const addition = `# Sea Auth environment variables
${missingLines.join("\n")}
`;
      await import_promises2.default.writeFile(envExamplePath, `${existing}${separator}${addition}`, "utf8");
      updatedFiles.push(import_node_path3.default.relative(cwd, envExamplePath));
    } else {
      skippedFiles.push(import_node_path3.default.relative(cwd, envExamplePath));
    }
  } else {
    const content = [
      "# Sea Auth environment variables (fill in locally; never commit real secrets)",
      ...requiredEnv.map(([key, val]) => `${key}=${val}`),
      ""
    ].join("\n");
    await import_promises2.default.writeFile(envExamplePath, content, "utf8");
    createdFiles.push(import_node_path3.default.relative(cwd, envExamplePath));
  }
  const nextSteps = [
    "Generate a 32+ byte random SEA_AUTH_SECRET and place it in your local environment or secret manager.",
    database === "drizzle" || database === "prisma" ? `Run \`sea-auth generate --orm ${database} --provider postgres --out ...\` to emit your ORM schema.` : `Run \`sea-auth migrate --dialect ${database === "mongodb" ? "postgres" : database} --action plan\` to inspect SQL migrations.`,
    "Run `sea-auth doctor` to verify security posture and configuration before deployment."
  ];
  return {
    framework,
    database,
    plugins,
    createdFiles,
    updatedFiles,
    skippedFiles,
    nextSteps
  };
}

// src/commands/migrate.ts
var import_promises3 = __toESM(require("node:fs/promises"), 1);
var import_node_path4 = __toESM(require("node:path"), 1);
var import_adapters2 = require("@sea-auth/adapters");
var import_sea_auth4 = require("sea-auth");
var VALID_DIALECTS = /* @__PURE__ */ new Set(["postgres", "sqlite", "mysql"]);
var VALID_ACTIONS = /* @__PURE__ */ new Set(["plan", "sql", "up", "down", "status"]);
function parseMigrateArgs(argv) {
  const args = argv[0] === "migrate" ? argv.slice(1) : [...argv];
  let dialect = "postgres";
  let action = "plan";
  let tablePrefix;
  let out;
  let sqlitePath;
  let force = false;
  const takeValue = (index, flag) => {
    const val = args[index + 1];
    if (val === void 0 || val.startsWith("--")) {
      throw new import_sea_auth4.SeaAuthConfigError("CONFIG_INVALID", `Flag ${flag} requires a value.`);
    }
    return val;
  };
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!token) continue;
    if (token === "--dialect" || token.startsWith("--dialect=")) {
      const raw = (token === "--dialect" ? takeValue(i, "--dialect") : token.slice("--dialect=".length)).trim().toLowerCase();
      if (token === "--dialect") i += 1;
      const normalized = raw === "pg" || raw === "postgresql" ? "postgres" : raw;
      if (!VALID_DIALECTS.has(normalized)) {
        throw new import_sea_auth4.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Unsupported --dialect "${raw}". Expected postgres, sqlite, or mysql.`
        );
      }
      dialect = normalized;
    } else if (token === "--action" || token.startsWith("--action=")) {
      const raw = (token === "--action" ? takeValue(i, "--action") : token.slice("--action=".length)).trim().toLowerCase();
      if (token === "--action") i += 1;
      if (!VALID_ACTIONS.has(raw)) {
        throw new import_sea_auth4.SeaAuthConfigError(
          "CONFIG_INVALID",
          `Unsupported --action "${raw}". Expected plan, sql, up, down, or status.`
        );
      }
      action = raw;
    } else if (token === "--prefix" || token.startsWith("--prefix=")) {
      tablePrefix = token === "--prefix" ? takeValue(i, "--prefix") : token.slice("--prefix=".length);
      if (token === "--prefix") i += 1;
    } else if (token === "--out" || token.startsWith("--out=")) {
      out = token === "--out" ? takeValue(i, "--out") : token.slice("--out=".length);
      if (token === "--out") i += 1;
    } else if (token === "--sqlite" || token.startsWith("--sqlite=")) {
      sqlitePath = token === "--sqlite" ? takeValue(i, "--sqlite") : token.slice("--sqlite=".length);
      if (token === "--sqlite") i += 1;
      dialect = "sqlite";
    } else if (token === "--force") {
      force = true;
    } else {
      throw new import_sea_auth4.SeaAuthConfigError("CONFIG_INVALID", `Unknown migrate argument: "${token}".`);
    }
  }
  return {
    dialect,
    action,
    ...tablePrefix !== void 0 ? { tablePrefix } : {},
    ...out !== void 0 ? { out } : {},
    ...sqlitePath !== void 0 ? { sqlitePath } : {},
    force
  };
}
function renderSqlBundle(dialect, migrations) {
  const sections = [
    `-- Sea Auth Core SQL Migrations (${dialect})`,
    "-- Generated deterministically by @sea-auth/cli",
    ""
  ];
  for (const mig of migrations) {
    sections.push(`-- Migration ${mig.version}: ${mig.name}`);
    for (const stmt of mig.up) {
      sections.push(`${stmt.trim().replace(/;+$/, "")};`);
    }
    sections.push("");
  }
  return sections.join("\n");
}
async function createNodeSqliteExecutor(dbFilePath) {
  const sqliteModule = await import("node:sqlite");
  if (dbFilePath !== ":memory:") {
    await import_promises3.default.mkdir(import_node_path4.default.dirname(dbFilePath), { recursive: true });
  }
  const db = new sqliteModule.DatabaseSync(dbFilePath);
  db.exec("PRAGMA foreign_keys = ON;");
  const executor = {
    dialect: "sqlite",
    async execute(sql, params) {
      if (params && params.length > 0) {
        db.prepare(sql).run(...params);
      } else {
        db.exec(sql);
      }
    },
    async query(sql, params) {
      const stmt = db.prepare(sql);
      const rows = params && params.length > 0 ? stmt.all(...params) : stmt.all();
      return rows;
    }
  };
  return {
    executor,
    close: () => db.close()
  };
}
async function runMigrateCommand(options) {
  const cwd = options.cwd ?? process.cwd();
  const action = options.action ?? "plan";
  const tableOptions = options.tablePrefix !== void 0 ? { tablePrefix: options.tablePrefix } : {};
  const migrations = (0, import_adapters2.generateCoreSqlMigrations)(options.dialect, tableOptions);
  const sql = renderSqlBundle(options.dialect, migrations);
  let outputPath = null;
  let wroteFile = false;
  if (options.out !== void 0) {
    outputPath = resolveSafeOutputPath(cwd, options.out);
    let exists = false;
    try {
      await import_promises3.default.access(outputPath);
      exists = true;
    } catch {
      exists = false;
    }
    if (exists && !options.force) {
      throw new import_sea_auth4.SeaAuthConfigError(
        "CONFIG_INVALID",
        `Migration file "${options.out}" already exists. Pass --force to overwrite.`
      );
    }
    await import_promises3.default.mkdir(import_node_path4.default.dirname(outputPath), { recursive: true });
    await import_promises3.default.writeFile(outputPath, sql, "utf8");
    wroteFile = true;
  }
  let applied = [];
  let pending = migrations.map((m) => m.version);
  let reverted = null;
  if (action === "up" || action === "down" || action === "status") {
    if (options.dialect !== "sqlite" || !options.sqlitePath) {
      throw new import_sea_auth4.SeaAuthConfigError(
        "CONFIG_INVALID",
        `Live \`migrate --action ${action}\` requires \`--sqlite <path-inside-cwd>\` (or use \`--action sql --out ...\` for Postgres/MySQL).`
      );
    }
    const dbLocation = options.sqlitePath === ":memory:" ? ":memory:" : resolveSafeOutputPath(cwd, options.sqlitePath);
    const { executor, close } = await createNodeSqliteExecutor(dbLocation);
    try {
      const runner = new import_adapters2.SqlMigrationRunner(executor, {
        ...tableOptions,
        migrations
      });
      if (action === "up") {
        await runner.up();
      } else if (action === "down") {
        const revertedVersions = await runner.down(1);
        reverted = revertedVersions[0] ?? null;
      }
      const status = await runner.status();
      applied = status.applied.map((a) => a.version);
      pending = status.pending.map((p) => p.version);
    } finally {
      close();
    }
  }
  return {
    dialect: options.dialect,
    action,
    migrations: migrations.map((m) => m.version),
    applied,
    pending,
    reverted,
    sql,
    outputPath,
    wroteFile
  };
}

// src/commands/doctor.ts
var import_promises4 = __toESM(require("node:fs/promises"), 1);
var import_node_path5 = __toESM(require("node:path"), 1);
var import_sea_auth5 = require("sea-auth");
function parseDoctorArgs(argv) {
  const args = argv[0] === "doctor" ? argv.slice(1) : [...argv];
  let json = false;
  for (const token of args) {
    if (token === "--json") {
      json = true;
    } else {
      throw new import_sea_auth5.SeaAuthConfigError("CONFIG_INVALID", `Unknown doctor argument: "${token}".`);
    }
  }
  return { json };
}
async function readTextIfExists(filePath) {
  try {
    return await import_promises4.default.readFile(filePath, "utf8");
  } catch {
    return null;
  }
}
async function readMergedEnv(cwd, overrideEnv) {
  const merged = {};
  const dotEnv = await readTextIfExists(import_node_path5.default.join(cwd, ".env"));
  if (dotEnv !== null) {
    Object.assign(merged, parseEnvFile(dotEnv));
  }
  const dotEnvLocal = await readTextIfExists(import_node_path5.default.join(cwd, ".env.local"));
  if (dotEnvLocal !== null) {
    Object.assign(merged, parseEnvFile(dotEnvLocal));
  }
  const runtimeEnv = overrideEnv ?? process.env;
  for (const [k, v] of Object.entries(runtimeEnv)) {
    if (v !== void 0) {
      merged[k] = v;
    }
  }
  return merged;
}
async function runDoctorCommand(options = {}) {
  const cwd = import_node_path5.default.resolve(options.cwd ?? process.cwd());
  const env = await readMergedEnv(cwd, options.env);
  const checks = [];
  const majorNode = Number.parseInt(process.versions.node.split(".")[0] ?? "0", 10);
  checks.push({
    id: "runtime-node-version",
    category: "runtime",
    status: majorNode >= 20 ? "pass" : "fail",
    title: "Node.js Runtime Version",
    message: majorNode >= 20 ? `Node.js v${process.versions.node} satisfies Sea Auth >=20.0.0 requirement.` : `Node.js v${process.versions.node} is unsupported; Sea Auth requires Node.js >=20.0.0.`,
    ...majorNode < 20 ? { remediation: "Upgrade Node.js to LTS v20 or v22." } : {}
  });
  const pkgRaw = await readTextIfExists(import_node_path5.default.join(cwd, "package.json"));
  if (pkgRaw !== null) {
    try {
      const pkg = JSON.parse(pkgRaw);
      const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
      const seaPkgs = Object.keys(allDeps).filter(
        (name) => name === "sea-auth" || name.startsWith("@sea-auth/")
      );
      checks.push({
        id: "packages-installed",
        category: "packages",
        status: seaPkgs.length > 0 ? "pass" : "warn",
        title: "Sea Auth Package Dependencies",
        message: seaPkgs.length > 0 ? `Detected ${seaPkgs.length} Sea Auth package(s): ${seaPkgs.sort().join(", ")}.` : "No `sea-auth` or `@sea-auth/*` dependencies declared in package.json.",
        ...seaPkgs.length === 0 ? { remediation: "Install `sea-auth` and your database/framework adapter." } : {}
      });
    } catch {
      checks.push({
        id: "packages-installed",
        category: "packages",
        status: "fail",
        title: "package.json Validity",
        message: "Could not parse package.json as valid JSON.",
        remediation: "Fix syntax errors in package.json."
      });
    }
  } else {
    checks.push({
      id: "packages-installed",
      category: "packages",
      status: "warn",
      title: "package.json Discovery",
      message: "No package.json found in the current working directory.",
      remediation: "Run `sea-auth doctor` from your project root."
    });
  }
  const secret = env["SEA_AUTH_SECRET"];
  if (!secret || secret.trim().length === 0) {
    checks.push({
      id: "security-secret-strength",
      category: "security",
      status: "fail",
      title: "SEA_AUTH_SECRET Configuration",
      message: "SEA_AUTH_SECRET is not set ([UNSET]).",
      remediation: "Set SEA_AUTH_SECRET to a cryptographically random value (>= 32 characters)."
    });
  } else if (isWeakOrPlaceholderSecret(secret)) {
    checks.push({
      id: "security-secret-strength",
      category: "security",
      status: "fail",
      title: "SEA_AUTH_SECRET Configuration",
      message: `SEA_AUTH_SECRET is too weak or looks like a placeholder (len=${secret.length}, value redacted).`,
      remediation: "Replace SEA_AUTH_SECRET with >= 32 bytes of CSPRNG entropy (e.g. `openssl rand -base64 32`)."
    });
  } else {
    checks.push({
      id: "security-secret-strength",
      category: "security",
      status: "pass",
      title: "SEA_AUTH_SECRET Configuration",
      message: `SEA_AUTH_SECRET is configured with sufficient entropy (len=${secret.length}, [REDACTED]).`
    });
  }
  const leakedClientVars = Object.keys(env).filter(
    (key) => /^(VITE_|NEXT_PUBLIC_|PUBLIC_|NUXT_PUBLIC_)/i.test(key) && /(SEA_AUTH_SECRET|CLIENT_SECRET|DATABASE_URL|PRIVATE_KEY)/i.test(key) && Boolean(env[key])
  );
  checks.push({
    id: "security-client-env-leak",
    category: "security",
    status: leakedClientVars.length === 0 ? "pass" : "fail",
    title: "Client-Exposed Secret Guard",
    message: leakedClientVars.length === 0 ? "No server-only auth secrets are prefixed with public browser env prefixes." : `Server-only secret variable(s) exposed with public browser prefix: ${leakedClientVars.join(", ")} (values redacted).`,
    ...leakedClientVars.length > 0 ? {
      remediation: "Remove public prefixes (VITE_/NEXT_PUBLIC_/PUBLIC_) from secret keys and rotate exposed credentials."
    } : {}
  });
  const nodeEnv = (env["NODE_ENV"] ?? "development").toLowerCase();
  const appUrl = env["SEA_AUTH_BASE_URL"] ?? env["APP_URL"];
  if (nodeEnv === "production") {
    const isHttps = typeof appUrl === "string" && appUrl.trim().toLowerCase().startsWith("https://");
    checks.push({
      id: "security-production-https",
      category: "security",
      status: isHttps ? "pass" : "fail",
      title: "Production HTTPS Enforcement",
      message: isHttps ? "Production APP_URL / SEA_AUTH_BASE_URL uses HTTPS." : "Production mode detected without an https:// APP_URL or SEA_AUTH_BASE_URL.",
      ...!isHttps ? { remediation: "Set APP_URL to your https:// origin so Secure cookies and CSRF checks work properly." } : {}
    });
  } else {
    checks.push({
      id: "security-production-https",
      category: "security",
      status: "pass",
      title: "Runtime Environment Mode",
      message: `Running in "${nodeEnv}" mode.`
    });
  }
  const gitignore = await readTextIfExists(import_node_path5.default.join(cwd, ".gitignore"));
  const ignoresEnv = gitignore !== null && /(^|\n)\s*\.env(\.local|\*)?\s*($|\n)/m.test(gitignore);
  checks.push({
    id: "security-gitignore-env",
    category: "security",
    status: ignoresEnv ? "pass" : "warn",
    title: ".gitignore Environment File Protection",
    message: ignoresEnv ? ".gitignore excludes .env files from version control." : ".gitignore does not explicitly exclude .env / .env.local files.",
    ...!ignoresEnv ? { remediation: "Add `.env` and `.env.local` to your project `.gitignore`." } : {}
  });
  const candidateConfigs = [
    "src/auth.ts",
    "src/lib/auth.ts",
    "src/server/auth.ts",
    "auth.ts"
  ];
  const foundConfigs = [];
  for (const rel of candidateConfigs) {
    if (await readTextIfExists(import_node_path5.default.join(cwd, rel)) !== null) {
      foundConfigs.push(rel);
    }
  }
  checks.push({
    id: "config-auth-entry",
    category: "config",
    status: foundConfigs.length > 0 ? "pass" : "warn",
    title: "Sea Auth Configuration File",
    message: foundConfigs.length > 0 ? `Found Sea Auth entrypoint(s): ${foundConfigs.join(", ")}.` : "No standard Sea Auth entrypoint (e.g. src/auth.ts) detected.",
    ...foundConfigs.length === 0 ? { remediation: "Run `sea-auth init` to scaffold src/auth.ts and .env.example." } : {}
  });
  const passed = checks.filter((c) => c.status === "pass").length;
  const warnings = checks.filter((c) => c.status === "warn").length;
  const failures = checks.filter((c) => c.status === "fail").length;
  return {
    ok: failures === 0,
    passed,
    warnings,
    failures,
    checks
  };
}
function formatDoctorReport(report) {
  const lines = [
    "Sea Auth Doctor \u2014 Project & Security Diagnostics",
    ""
  ];
  for (const check of report.checks) {
    const tag = check.status === "pass" ? "[PASS]" : check.status === "warn" ? "[WARN]" : "[FAIL]";
    lines.push(`${tag} ${check.title}`);
    lines.push(`       ${check.message}`);
    if (check.remediation) {
      lines.push(`       Fix: ${check.remediation}`);
    }
  }
  lines.push("");
  lines.push(
    `Summary: ${report.passed} passed, ${report.warnings} warning(s), ${report.failures} failure(s)`
  );
  return lines.join("\n");
}

// src/commands/info.ts
var import_promises5 = __toESM(require("node:fs/promises"), 1);
var import_node_path6 = __toESM(require("node:path"), 1);
var import_sea_auth6 = require("sea-auth");
function parseInfoArgs(argv) {
  const args = argv[0] === "info" ? argv.slice(1) : [...argv];
  let json = false;
  for (const token of args) {
    if (token === "--json") {
      json = true;
    } else {
      throw new import_sea_auth6.SeaAuthConfigError("CONFIG_INVALID", `Unknown info argument: "${token}".`);
    }
  }
  return { json };
}
async function readTextIfExists2(filePath) {
  try {
    return await import_promises5.default.readFile(filePath, "utf8");
  } catch {
    return null;
  }
}
async function runInfoCommand(options = {}) {
  const cwd = import_node_path6.default.resolve(options.cwd ?? process.cwd());
  const installedPackages = {};
  const detectedFrameworks = [];
  const detectedDatabases = [];
  const pkgRaw = await readTextIfExists2(import_node_path6.default.join(cwd, "package.json"));
  if (pkgRaw !== null) {
    try {
      const pkg = JSON.parse(pkgRaw);
      const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
      for (const [name, version] of Object.entries(allDeps).sort(([a], [b]) => a.localeCompare(b))) {
        if (name === "sea-auth" || name.startsWith("@sea-auth/")) {
          installedPackages[name] = version;
        }
      }
      const frameworkChecks = [
        ["@sea/kit", "Seakit"],
        ["@sea-auth/seakit", "Seakit"],
        ["express", "Express"],
        ["hono", "Hono"],
        ["fastify", "Fastify"],
        ["elysia", "Elysia"],
        ["next", "Next.js"],
        ["nuxt", "Nuxt"],
        ["@sveltejs/kit", "SvelteKit"]
      ];
      for (const [dep, label] of frameworkChecks) {
        if (allDeps[dep] && !detectedFrameworks.includes(label)) {
          detectedFrameworks.push(label);
        }
      }
      const dbChecks = [
        ["drizzle-orm", "Drizzle ORM"],
        ["@prisma/client", "Prisma ORM"],
        ["pg", "PostgreSQL"],
        ["mysql2", "MySQL"],
        ["mongodb", "MongoDB"],
        ["better-sqlite3", "SQLite"],
        ["ioredis", "Redis"],
        ["@sea-auth/sqlite", "SQLite"],
        ["@sea-auth/postgres", "PostgreSQL"],
        ["@sea-auth/mysql", "MySQL"],
        ["@sea-auth/mongodb", "MongoDB"],
        ["@sea-auth/redis", "Redis"]
      ];
      for (const [dep, label] of dbChecks) {
        if (allDeps[dep] && !detectedDatabases.includes(label)) {
          detectedDatabases.push(label);
        }
      }
    } catch {
    }
  }
  const candidateFiles = [
    "src/auth.ts",
    "src/auth-client.ts",
    "src/lib/auth.ts",
    "prisma/schema.prisma",
    "src/db/auth-schema.ts",
    ".env.example"
  ];
  const detectedFiles = [];
  for (const rel of candidateFiles) {
    if (await readTextIfExists2(import_node_path6.default.join(cwd, rel)) !== null) {
      detectedFiles.push(rel);
    }
  }
  const mergedEnv = {};
  const dotEnv = await readTextIfExists2(import_node_path6.default.join(cwd, ".env"));
  if (dotEnv !== null) {
    Object.assign(mergedEnv, parseEnvFile(dotEnv));
  }
  const runtimeEnv = options.env ?? process.env;
  for (const [k, v] of Object.entries(runtimeEnv)) {
    if (v !== void 0) {
      mergedEnv[k] = v;
    }
  }
  const redactedEnvironment = redactEnvSummary(mergedEnv);
  return {
    seaAuthCoreVersion: import_sea_auth6.SEA_AUTH_VERSION,
    cliVersion: "0.1.0",
    runtime: {
      node: process.versions.node,
      platform: process.platform,
      arch: process.arch
    },
    installedPackages: Object.freeze(installedPackages),
    detectedFrameworks,
    detectedDatabases,
    detectedFiles,
    redactedEnvironment
  };
}
function formatInfoReport(report) {
  const pkgEntries = Object.entries(report.installedPackages);
  const envEntries = Object.entries(report.redactedEnvironment);
  return [
    "Sea Auth Environment & Workspace Info",
    "",
    `Core Version : ${report.seaAuthCoreVersion}`,
    `CLI Version  : ${report.cliVersion}`,
    `Runtime      : Node.js v${report.runtime.node} (${report.runtime.platform}/${report.runtime.arch})`,
    `Frameworks   : ${report.detectedFrameworks.length > 0 ? report.detectedFrameworks.join(", ") : "none detected"}`,
    `Databases    : ${report.detectedDatabases.length > 0 ? report.detectedDatabases.join(", ") : "none detected"}`,
    `Files        : ${report.detectedFiles.length > 0 ? report.detectedFiles.join(", ") : "none detected"}`,
    "",
    "Installed Sea Auth Packages:",
    ...pkgEntries.length > 0 ? pkgEntries.map(([name, ver]) => `  - ${name}: ${ver}`) : ["  (none declared in package.json)"],
    "",
    "Environment (Strictly Redacted):",
    ...envEntries.length > 0 ? envEntries.map(([k, v]) => `  - ${k}=${v}`) : ["  (no SEA_AUTH_* or database variables configured)"]
  ].join("\n");
}

// src/runner.ts
var import_sea_auth7 = require("sea-auth");
var DEFAULT_IO = {
  stdout: (chunk) => {
    process.stdout.write(chunk);
  },
  stderr: (chunk) => {
    process.stderr.write(chunk);
  }
};
async function runCli(argv, io = DEFAULT_IO) {
  const command = argv[0];
  if (!command || command === "--help" || command === "-h" || command === "help") {
    io.stdout(`${formatCliHelp()}
`);
    return { exitCode: 0 };
  }
  if (command === "--version" || command === "-v" || command === "version") {
    io.stdout(`sea-auth v${import_sea_auth7.SEA_AUTH_VERSION}
`);
    return { exitCode: 0 };
  }
  if (argv.includes("--help") || argv.includes("-h")) {
    io.stdout(`${formatCliHelp()}
`);
    return { exitCode: 0 };
  }
  try {
    switch (command) {
      case "init": {
        const parsed = parseInitArgs(argv);
        const result = await runInitCommand({
          ...parsed,
          ...io.cwd !== void 0 ? { cwd: io.cwd } : {}
        });
        io.stdout(
          `[sea-auth] Initialized Sea Auth (${result.framework} \xB7 ${result.database})
`
        );
        if (result.createdFiles.length > 0) {
          io.stdout(`[sea-auth] Created: ${result.createdFiles.join(", ")}
`);
        }
        if (result.updatedFiles.length > 0) {
          io.stdout(`[sea-auth] Updated: ${result.updatedFiles.join(", ")}
`);
        }
        if (result.skippedFiles.length > 0) {
          io.stdout(`[sea-auth] Skipped existing: ${result.skippedFiles.join(", ")}
`);
        }
        for (const step of result.nextSteps) {
          io.stdout(`  -> ${step}
`);
        }
        return { exitCode: 0 };
      }
      case "generate": {
        const parsed = parseGenerateArgs(argv);
        const result = await runGenerateCommand({
          ...parsed,
          ...io.cwd !== void 0 ? { cwd: io.cwd } : {}
        });
        if (!result.wroteFile) {
          io.stdout(result.code);
          return { exitCode: 0 };
        }
        const action = result.mergedExisting ? "Merged" : "Generated";
        io.stdout(
          `[sea-auth] ${action} ${result.orm} (${result.provider}) schema at ${result.outputPath}
`
        );
        if (result.models.length > 0) {
          io.stdout(`[sea-auth] Models emitted: ${result.models.join(", ")}
`);
        }
        if (result.skippedModels.length > 0) {
          io.stdout(
            `[sea-auth] Preserved existing models (skipped): ${result.skippedModels.join(", ")}
`
          );
        }
        for (const warning of result.warnings) {
          io.stderr(`[sea-auth] Warning: ${warning}
`);
        }
        return { exitCode: 0 };
      }
      case "migrate": {
        const parsed = parseMigrateArgs(argv);
        const result = await runMigrateCommand({
          ...parsed,
          ...io.cwd !== void 0 ? { cwd: io.cwd } : {}
        });
        if (result.action === "sql" && !result.wroteFile) {
          io.stdout(result.sql);
          return { exitCode: 0 };
        }
        io.stdout(
          `[sea-auth] Migrate (${result.dialect} \xB7 action=${result.action}): ${result.migrations.length} migration(s) defined
`
        );
        if (result.applied.length > 0) {
          io.stdout(`[sea-auth] Applied: ${result.applied.join(", ")}
`);
        }
        if (result.pending.length > 0) {
          io.stdout(`[sea-auth] Pending: ${result.pending.join(", ")}
`);
        }
        if (result.reverted) {
          io.stdout(`[sea-auth] Reverted: ${result.reverted}
`);
        }
        if (result.wroteFile && result.outputPath) {
          io.stdout(`[sea-auth] Wrote SQL migration bundle to ${result.outputPath}
`);
        }
        return { exitCode: 0 };
      }
      case "doctor": {
        const parsed = parseDoctorArgs(argv);
        const report = await runDoctorCommand({
          ...parsed,
          ...io.cwd !== void 0 ? { cwd: io.cwd } : {},
          ...io.env !== void 0 ? { env: io.env } : {}
        });
        io.stdout(
          parsed.json ? `${JSON.stringify(report, null, 2)}
` : `${formatDoctorReport(report)}
`
        );
        return { exitCode: report.ok ? 0 : 1 };
      }
      case "info": {
        const parsed = parseInfoArgs(argv);
        const report = await runInfoCommand({
          ...parsed,
          ...io.cwd !== void 0 ? { cwd: io.cwd } : {},
          ...io.env !== void 0 ? { env: io.env } : {}
        });
        io.stdout(
          parsed.json ? `${JSON.stringify(report, null, 2)}
` : `${formatInfoReport(report)}
`
        );
        return { exitCode: 0 };
      }
      default: {
        io.stderr(`Unknown command "${command}".

${formatCliHelp()}
`);
        return { exitCode: 1 };
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`[sea-auth] Error: ${message}
`);
    return { exitCode: 1 };
  }
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  formatCliHelp,
  formatDoctorReport,
  formatInfoReport,
  isWeakOrPlaceholderSecret,
  parseDoctorArgs,
  parseEnvFile,
  parseGenerateArgs,
  parseInfoArgs,
  parseInitArgs,
  parseMigrateArgs,
  redactConnectionString,
  redactEnvSummary,
  redactSecretValue,
  resolveSafeOutputPath,
  runCli,
  runDoctorCommand,
  runGenerateCommand,
  runInfoCommand,
  runInitCommand,
  runMigrateCommand
});
//# sourceMappingURL=index.cjs.map

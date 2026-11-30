import { SeaAuthConfigError } from 'sea-auth';
import {
  resolveAllFieldMaps,
  type OrmFieldMappingOptions,
} from '../field-mapping';
import {
  assertSafeSqlIdentifier,
  type SchemaColumnDefinition,
  type SchemaTableDefinition,
} from '../schema';

export type PrismaSchemaProvider = 'postgres' | 'mysql' | 'sqlite' | 'mongodb';

export interface PrismaSchemaGeneratorOptions {
  readonly provider: PrismaSchemaProvider;
  /** Include datasource and generator client blocks. Default: false (models only for easy append). */
  readonly includeHeader?: boolean;
  /** Optional SQL table prefix used in `@@map(...)` directives. */
  readonly tablePrefix?: string;
  /** Custom PascalCase Prisma model names. */
  readonly modelNames?: {
    readonly user?: string;
    readonly session?: string;
    readonly account?: string;
    readonly verification?: string;
  };
  /** Custom Prisma model field names. */
  readonly fields?: OrmFieldMappingOptions;
  /** Optional plugin-defined tables to emit as Prisma models. */
  readonly pluginTables?: readonly SchemaTableDefinition[];
}

export interface PrismaSchemaMergeOptions extends PrismaSchemaGeneratorOptions {
  readonly mode?: 'safe-append' | 'strict' | 'overwrite';
  readonly confirmOverwrite?: boolean;
}

export interface GeneratedPrismaSchemaResult {
  readonly orm: 'prisma';
  readonly provider: PrismaSchemaProvider;
  readonly code: string;
  readonly models: readonly string[];
  readonly warnings: readonly string[];
  readonly conflicts: readonly string[];
  readonly skippedModels: readonly string[];
}

function assertSafeModelName(value: string, label: string): string {
  const trimmed = value.trim();
  if (!/^[A-Z][a-zA-Z0-9_]{0,62}$/.test(trimmed)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Invalid Prisma model name for ${label}: "${value}". Expected PascalCase identifier.`
    );
  }
  return trimmed;
}

function toPrismaDatasourceProvider(provider: PrismaSchemaProvider): string {
  return provider === 'postgres' ? 'postgresql' : provider;
}

function prismaFieldType(
  provider: PrismaSchemaProvider,
  colType: SchemaColumnDefinition['type'],
  nullable?: boolean
): string {
  let base: string;
  switch (colType) {
    case 'id':
    case 'string':
    case 'text':
      base = 'String';
      break;
    case 'boolean':
      base = 'Boolean';
      break;
    case 'timestamp':
      base = 'DateTime';
      break;
    case 'json':
      base = provider === 'sqlite' ? 'String' : 'Json';
      break;
    case 'integer':
      base = 'Int';
      break;
  }
  return nullable ? `${base}?` : base;
}

interface GeneratedPrismaModel {
  readonly modelName: string;
  readonly code: string;
}

function buildPrismaModels(options: PrismaSchemaGeneratorOptions): readonly GeneratedPrismaModel[] {
  const { provider } = options;
  const isMongo = provider === 'mongodb';
  const rawPrefix = options.tablePrefix === undefined ? 'sea_auth_' : options.tablePrefix;
  const prefix =
    rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, 'tablePrefix') : '';

  const fields = resolveAllFieldMaps(options.fields);
  const names = {
    user: assertSafeModelName(options.modelNames?.user ?? 'User', 'modelNames.user'),
    session: assertSafeModelName(options.modelNames?.session ?? 'Session', 'modelNames.session'),
    account: assertSafeModelName(options.modelNames?.account ?? 'Account', 'modelNames.account'),
    verification: assertSafeModelName(
      options.modelNames?.verification ?? 'Verification',
      'modelNames.verification'
    ),
  };

  const idAttr = isMongo ? '@id @map("_id")' : '@id';
  const textAttr = provider === 'mysql' ? ' @db.Text' : '';
  const mapLine = (base: string) =>
    `  @@map("${assertSafeSqlIdentifier(`${prefix}${base}`, base)}")`;

  const userModel: GeneratedPrismaModel = {
    modelName: names.user,
    code: [
      `model ${names.user} {`,
      `  ${fields.user.id} String ${idAttr}`,
      `  ${fields.user.email} String @unique`,
      `  ${fields.user.emailVerified} Boolean @default(false)`,
      `  ${fields.user.name} String?`,
      `  ${fields.user.passwordHash} String?${textAttr}`,
      `  ${fields.user.passwordUpdatedAt} DateTime?`,
      `  ${fields.user.metadata} ${prismaFieldType(provider, 'json', true)}`,
      `  ${fields.user.createdAt} DateTime @default(now())`,
      `  ${fields.user.updatedAt} DateTime @updatedAt`,
      `  sessions ${names.session}[]`,
      `  accounts ${names.account}[]`,
      `  verifications ${names.verification}[]`,
      mapLine('users'),
      `}`,
    ].join('\n'),
  };

  const sessionModel: GeneratedPrismaModel = {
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
      `  ${fields.session.device} ${prismaFieldType(provider, 'json', true)}`,
      `  ${fields.session.metadata} ${prismaFieldType(provider, 'json', true)}`,
      `  ${fields.session.revokedAt} DateTime?`,
      `  user ${names.user} @relation(fields: [${fields.session.userId}], references: [${fields.user.id}], onDelete: Cascade)`,
      `  @@index([${fields.session.userId}])`,
      `  @@index([${fields.session.expiresAt}])`,
      mapLine('sessions'),
      `}`,
    ].join('\n'),
  };

  const accountModel: GeneratedPrismaModel = {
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
      mapLine('accounts'),
      `}`,
    ].join('\n'),
  };

  const verificationModel: GeneratedPrismaModel = {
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
      mapLine('verification_tokens'),
      `}`,
    ].join('\n'),
  };

  const models: GeneratedPrismaModel[] = [userModel, sessionModel, accountModel, verificationModel];

  const sortedPlugins = [...(options.pluginTables ?? [])].sort((a, b) => a.key.localeCompare(b.key));
  for (const plugin of sortedPlugins) {
    const pascal =
      plugin.key.charAt(0).toUpperCase() + plugin.key.slice(1).replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
    const modelName = assertSafeModelName(pascal, `pluginTable.${plugin.key}`);
    const fieldLines = plugin.columns.map((col) => {
      const attrs: string[] = [];
      if (col.primaryKey) attrs.push(idAttr);
      else if (col.unique) attrs.push('@unique');
      if (col.defaultValue !== undefined) attrs.push(`@default(${JSON.stringify(col.defaultValue)})`);
      return `  ${col.name} ${prismaFieldType(provider, col.type, col.nullable)}${attrs.length > 0 ? ` ${attrs.join(' ')}` : ''}`;
    });
    models.push({
      modelName,
      code: [
        `model ${modelName} {`,
        ...fieldLines,
        `  @@map("${assertSafeSqlIdentifier(plugin.defaultName, `pluginTable.${plugin.key}`)}")`,
        `}`,
      ].join('\n'),
    });
  }

  return models;
}

/**
 * Performs structural validation on generated Prisma schema output (balanced braces & key invariants).
 */
export function validatePrismaSchemaSyntax(schema: string): {
  readonly valid: boolean;
  readonly errors: readonly string[];
} {
  const errors: string[] = [];
  let depth = 0;
  for (const ch of schema) {
    if (ch === '{') depth += 1;
    else if (ch === '}') {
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
    errors.push('No valid Prisma model declarations found.');
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Generates deterministic Prisma schema models for PostgreSQL, MySQL, SQLite, or MongoDB.
 */
export function generatePrismaSchema(
  options: PrismaSchemaGeneratorOptions
): GeneratedPrismaSchemaResult {
  const models = buildPrismaModels(options);
  const migrationNote =
    options.provider === 'mongodb'
      ? '// Migration owner: Prisma db push (`npx prisma db push` — MongoDB does not support Prisma Migrate)'
      : '// Migration owner: Prisma Migrate (`npx prisma migrate dev` / `npx prisma migrate deploy`)';

  const parts: string[] = [
    `// Generated by Sea Auth Schema Generator (ORM: Prisma, Provider: ${options.provider})`,
    migrationNote,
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
        `}`,
      ].join('\n')
    );
  }

  parts.push(...models.map((m) => m.code));
  const code = `${parts.join('\n\n')}\n`;

  const validation = validatePrismaSchemaSyntax(code);
  if (!validation.valid) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Generated Prisma schema failed validation: ${validation.errors.join('; ')}`
    );
  }

  return {
    orm: 'prisma',
    provider: options.provider,
    code,
    models: models.map((m) => m.modelName),
    warnings:
      options.provider === 'mongodb'
        ? ['MongoDB requires a replica set for Prisma interactive transactions and uses `prisma db push`.']
        : [],
    conflicts: [],
    skippedModels: [],
  };
}

/**
 * Merge-safe Prisma schema generator. Parses existing `model <Name> { ... }` blocks,
 * detects conflicts, preserves user-defined models & custom fields, and refuses overwrites
 * unless `confirmOverwrite: true` is explicitly passed.
 */
export function mergePrismaSchema(
  existingSource: string,
  options: PrismaSchemaMergeOptions
): GeneratedPrismaSchemaResult {
  const mode = options.mode ?? 'safe-append';
  if (mode === 'overwrite') {
    if (!options.confirmOverwrite) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        'Refusing to overwrite existing schema.prisma without explicit `confirmOverwrite: true`.'
      );
    }
    return generatePrismaSchema(options);
  }

  const models = buildPrismaModels(options);
  const existingModels = new Set<string>();
  const modelRegex = /^\s*model\s+([A-Z][a-zA-Z0-9_]*)\s*\{/gm;
  let match: RegExpExecArray | null;
  while ((match = modelRegex.exec(existingSource)) !== null) {
    if (match[1]) existingModels.add(match[1]);
  }

  const conflicts: string[] = [];
  const toAppend: GeneratedPrismaModel[] = [];

  for (const model of models) {
    if (existingModels.has(model.modelName)) {
      conflicts.push(model.modelName);
    } else {
      toAppend.push(model);
    }
  }

  if (mode === 'strict' && conflicts.length > 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Prisma schema generation aborted due to conflicting existing models: ${conflicts.join(', ')}.`
    );
  }

  const warnings: string[] = [];
  if (conflicts.length > 0) {
    warnings.push(
      `Preserved existing Prisma models and custom fields without modification: ${conflicts.join(', ')}.`
    );
  }
  if (options.provider === 'mongodb') {
    warnings.push(
      'MongoDB requires a replica set for Prisma interactive transactions and uses `prisma db push`.'
    );
  }

  if (toAppend.length === 0) {
    return {
      orm: 'prisma',
      provider: options.provider,
      code: existingSource,
      models: [],
      warnings,
      conflicts,
      skippedModels: conflicts,
    };
  }

  const merged = `${existingSource.trimEnd()}\n\n// --- Sea Auth generated models (merge-safe append) ---\n\n${toAppend.map((m) => m.code).join('\n\n')}\n`;

  return {
    orm: 'prisma',
    provider: options.provider,
    code: merged,
    models: toAppend.map((m) => m.modelName),
    warnings,
    conflicts,
    skippedModels: conflicts,
  };
}

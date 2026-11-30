import { SeaAuthConfigError } from 'sea-auth';
import {
  resolveAllFieldMaps,
  type OrmFieldMappingOptions,
} from '../field-mapping';
import {
  assertSafeSqlIdentifier,
  type SchemaColumnDefinition,
  type SchemaTableDefinition,
  type SqlDialect,
} from '../schema';

export type DrizzleSchemaProvider = SqlDialect;

export interface DrizzleSchemaGeneratorOptions {
  readonly provider: DrizzleSchemaProvider;
  /** Optional SQL table prefix (default: "sea_auth_"). Pass "" for unprefixed tables. */
  readonly tablePrefix?: string;
  /** Custom TypeScript export names for generated Drizzle table constants. */
  readonly exportNames?: {
    readonly user?: string;
    readonly session?: string;
    readonly account?: string;
    readonly verification?: string;
  };
  /** Custom JS property/field mappings. */
  readonly fields?: OrmFieldMappingOptions;
  /** Optional additional plugin-defined tables to include deterministically. */
  readonly pluginTables?: readonly SchemaTableDefinition[];
}

export interface SchemaMergeOptions extends DrizzleSchemaGeneratorOptions {
  /** Merge behavior when target file already has tables. Default: "safe-append". */
  readonly mode?: 'safe-append' | 'strict' | 'overwrite';
  /** Must be explicitly true when mode === "overwrite". */
  readonly confirmOverwrite?: boolean;
}

export interface GeneratedSchemaResult {
  readonly orm: 'drizzle';
  readonly provider: DrizzleSchemaProvider;
  readonly code: string;
  readonly models: readonly string[];
  readonly warnings: readonly string[];
  readonly conflicts: readonly string[];
  readonly skippedModels: readonly string[];
}

function toSnakeCase(name: string): string {
  return name.replace(/[A-Z]/g, (m) => `_${m.toLowerCase()}`);
}

function assertSafeExportName(value: string, label: string): string {
  const trimmed = value.trim();
  if (!/^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/.test(trimmed)) {
    throw new SeaAuthConfigError('CONFIG_INVALID', `Invalid export identifier for ${label}: "${value}".`);
  }
  return trimmed;
}

function drizzleColumnExpr(
  provider: DrizzleSchemaProvider,
  col: SchemaColumnDefinition,
  userExportName: string
): string {
  const dbCol = assertSafeSqlIdentifier(col.name, 'column');
  let base: string;

  if (provider === 'postgres') {
    switch (col.type) {
      case 'id':
        base = `varchar('${dbCol}', { length: 128 })`;
        break;
      case 'string':
        base = `varchar('${dbCol}', { length: 255 })`;
        break;
      case 'text':
        base = `text('${dbCol}')`;
        break;
      case 'boolean':
        base = `boolean('${dbCol}')`;
        break;
      case 'timestamp':
        base = `timestamp('${dbCol}', { withTimezone: true, mode: 'date' })`;
        break;
      case 'json':
        base = `jsonb('${dbCol}')`;
        break;
      case 'integer':
        base = `integer('${dbCol}')`;
        break;
    }
  } else if (provider === 'mysql') {
    switch (col.type) {
      case 'id':
        base = `varchar('${dbCol}', { length: 128 })`;
        break;
      case 'string':
        base = `varchar('${dbCol}', { length: 255 })`;
        break;
      case 'text':
        base = `text('${dbCol}')`;
        break;
      case 'boolean':
        base = `boolean('${dbCol}')`;
        break;
      case 'timestamp':
        base = `datetime('${dbCol}', { fsp: 3, mode: 'date' })`;
        break;
      case 'json':
        base = `json('${dbCol}')`;
        break;
      case 'integer':
        base = `int('${dbCol}')`;
        break;
    }
  } else {
    switch (col.type) {
      case 'id':
      case 'string':
      case 'text':
        base = `text('${dbCol}')`;
        break;
      case 'boolean':
        base = `integer('${dbCol}', { mode: 'boolean' })`;
        break;
      case 'timestamp':
        base = `integer('${dbCol}', { mode: 'timestamp_ms' })`;
        break;
      case 'json':
        base = `text('${dbCol}', { mode: 'json' })`;
        break;
      case 'integer':
        base = `integer('${dbCol}')`;
        break;
    }
  }

  if (col.primaryKey) {
    base += '.primaryKey()';
  } else {
    if (!col.nullable) base += '.notNull()';
    if (col.unique) base += '.unique()';
  }

  if (col.defaultValue !== undefined) {
    base += `.default(${JSON.stringify(col.defaultValue)})`;
  }

  if (col.references && col.references.table === 'users') {
    const onDelete = col.references.onDelete === 'CASCADE' ? `, { onDelete: 'cascade' }` : '';
    base += `.references(() => ${userExportName}.id${onDelete})`;
  }

  return base;
}

interface GeneratedTableBlock {
  readonly exportName: string;
  readonly sqlTableName: string;
  readonly code: string;
}

function buildCoreDrizzleBlocks(options: DrizzleSchemaGeneratorOptions): {
  readonly importLine: string;
  readonly blocks: readonly GeneratedTableBlock[];
} {
  const provider = options.provider;
  const rawPrefix = options.tablePrefix === undefined ? 'sea_auth_' : options.tablePrefix;
  const prefix =
    rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, 'tablePrefix') : '';

  const fields = resolveAllFieldMaps(options.fields);
  const exportsMap = {
    user: assertSafeExportName(options.exportNames?.user ?? 'users', 'exportNames.user'),
    session: assertSafeExportName(options.exportNames?.session ?? 'sessions', 'exportNames.session'),
    account: assertSafeExportName(options.exportNames?.account ?? 'accounts', 'exportNames.account'),
    verification: assertSafeExportName(
      options.exportNames?.verification ?? 'verifications',
      'exportNames.verification'
    ),
  };

  const userTableSql = assertSafeSqlIdentifier(`${prefix}users`, 'users');
  const sessionTableSql = assertSafeSqlIdentifier(`${prefix}sessions`, 'sessions');
  const accountTableSql = assertSafeSqlIdentifier(`${prefix}accounts`, 'accounts');
  const verificationTableSql = assertSafeSqlIdentifier(
    `${prefix}verification_tokens`,
    'verification_tokens'
  );

  const tableFn =
    provider === 'postgres' ? 'pgTable' : provider === 'mysql' ? 'mysqlTable' : 'sqliteTable';
  const importLine =
    provider === 'postgres'
      ? `import { boolean, index, jsonb, pgTable, text, timestamp, uniqueIndex, varchar } from 'drizzle-orm/pg-core';`
      : provider === 'mysql'
        ? `import { boolean, datetime, index, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';`
        : `import { index, integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';`;

  const col = (
    jsProp: string,
    type: SchemaColumnDefinition['type'],
    opts: Omit<SchemaColumnDefinition, 'name' | 'type'> = {}
  ): string =>
    `  ${jsProp}: ${drizzleColumnExpr(provider, { name: toSnakeCase(jsProp), type, ...opts }, exportsMap.user)},`;

  const blocks: GeneratedTableBlock[] = [
    {
      exportName: exportsMap.user,
      sqlTableName: userTableSql,
      code: [
        `export const ${exportsMap.user} = ${tableFn}('${userTableSql}', {`,
        col(fields.user.id, 'id', { primaryKey: true }),
        col(fields.user.email, 'string', { unique: true }),
        col(fields.user.emailVerified, 'boolean', { defaultValue: false }),
        col(fields.user.name, 'string', { nullable: true }),
        col(fields.user.passwordHash, 'text', { nullable: true }),
        col(fields.user.passwordUpdatedAt, 'timestamp', { nullable: true }),
        col(fields.user.metadata, 'json', { nullable: true }),
        col(fields.user.createdAt, 'timestamp'),
        col(fields.user.updatedAt, 'timestamp'),
        `}, (table) => [`,
        `  uniqueIndex('${userTableSql}_email_uniq').on(table.${fields.user.email}),`,
        `]);`,
      ].join('\n'),
    },
    {
      exportName: exportsMap.session,
      sqlTableName: sessionTableSql,
      code: [
        `export const ${exportsMap.session} = ${tableFn}('${sessionTableSql}', {`,
        col(fields.session.id, 'id', { primaryKey: true }),
        col(fields.session.userId, 'id', {
          references: { table: 'users', column: 'id', onDelete: 'CASCADE' },
        }),
        col(fields.session.tokenHash, 'string', { unique: true }),
        col(fields.session.expiresAt, 'timestamp'),
        col(fields.session.absoluteExpiresAt, 'timestamp'),
        col(fields.session.createdAt, 'timestamp'),
        col(fields.session.lastActiveAt, 'timestamp'),
        col(fields.session.ipAddress, 'string', { nullable: true }),
        col(fields.session.userAgent, 'text', { nullable: true }),
        col(fields.session.device, 'json', { nullable: true }),
        col(fields.session.metadata, 'json', { nullable: true }),
        col(fields.session.revokedAt, 'timestamp', { nullable: true }),
        `}, (table) => [`,
        `  uniqueIndex('${sessionTableSql}_token_hash_uniq').on(table.${fields.session.tokenHash}),`,
        `  index('${sessionTableSql}_user_id_idx').on(table.${fields.session.userId}),`,
        `  index('${sessionTableSql}_expires_at_idx').on(table.${fields.session.expiresAt}),`,
        `]);`,
      ].join('\n'),
    },
    {
      exportName: exportsMap.account,
      sqlTableName: accountTableSql,
      code: [
        `export const ${exportsMap.account} = ${tableFn}('${accountTableSql}', {`,
        col(fields.account.id, 'id', { primaryKey: true }),
        col(fields.account.userId, 'id', {
          references: { table: 'users', column: 'id', onDelete: 'CASCADE' },
        }),
        col(fields.account.providerId, 'string'),
        col(fields.account.accountId, 'string'),
        col(fields.account.accessToken, 'text', { nullable: true }),
        col(fields.account.refreshToken, 'text', { nullable: true }),
        col(fields.account.idToken, 'text', { nullable: true }),
        col(fields.account.accessTokenExpiresAt, 'timestamp', { nullable: true }),
        col(fields.account.refreshTokenExpiresAt, 'timestamp', { nullable: true }),
        col(fields.account.scope, 'text', { nullable: true }),
        col(fields.account.password, 'text', { nullable: true }),
        col(fields.account.createdAt, 'timestamp'),
        col(fields.account.updatedAt, 'timestamp'),
        `}, (table) => [`,
        `  uniqueIndex('${accountTableSql}_provider_account_uniq').on(table.${fields.account.providerId}, table.${fields.account.accountId}),`,
        `  index('${accountTableSql}_user_id_idx').on(table.${fields.account.userId}),`,
        `]);`,
      ].join('\n'),
    },
    {
      exportName: exportsMap.verification,
      sqlTableName: verificationTableSql,
      code: [
        `export const ${exportsMap.verification} = ${tableFn}('${verificationTableSql}', {`,
        col(fields.verification.id, 'id', { primaryKey: true }),
        col(fields.verification.userId, 'id', {
          references: { table: 'users', column: 'id', onDelete: 'CASCADE' },
        }),
        col(fields.verification.identifier, 'string'),
        col(fields.verification.purpose, 'string'),
        col(fields.verification.tokenHash, 'string', { unique: true }),
        col(fields.verification.expiresAt, 'timestamp'),
        col(fields.verification.createdAt, 'timestamp'),
        col(fields.verification.consumedAt, 'timestamp', { nullable: true }),
        `}, (table) => [`,
        `  uniqueIndex('${verificationTableSql}_token_hash_uniq').on(table.${fields.verification.tokenHash}),`,
        `  index('${verificationTableSql}_user_purpose_idx').on(table.${fields.verification.userId}, table.${fields.verification.purpose}),`,
        `  index('${verificationTableSql}_expires_at_idx').on(table.${fields.verification.expiresAt}),`,
        `]);`,
      ].join('\n'),
    },
  ];

  // Append plugin-specific tables deterministically sorted by key
  const sortedPlugins = [...(options.pluginTables ?? [])].sort((a, b) => a.key.localeCompare(b.key));
  for (const pluginTable of sortedPlugins) {
    const expName = assertSafeExportName(pluginTable.key, `pluginTable.${pluginTable.key}`);
    const sqlName = assertSafeSqlIdentifier(pluginTable.defaultName, `pluginTable.${pluginTable.key}`);
    const lines = [
      `export const ${expName} = ${tableFn}('${sqlName}', {`,
      ...pluginTable.columns.map(
        (c) => `  ${c.name}: ${drizzleColumnExpr(provider, c, exportsMap.user)},`
      ),
      `});`,
    ];
    blocks.push({ exportName: expName, sqlTableName: sqlName, code: lines.join('\n') });
  }

  return { importLine, blocks };
}

/**
 * Generates a deterministic, valid Drizzle ORM TypeScript schema for PostgreSQL, MySQL, or SQLite.
 */
export function generateDrizzleSchema(
  options: DrizzleSchemaGeneratorOptions
): GeneratedSchemaResult {
  const { importLine, blocks } = buildCoreDrizzleBlocks(options);
  const header = [
    `// Generated by Sea Auth Schema Generator (ORM: Drizzle, Provider: ${options.provider})`,
    `// Migration owner: Drizzle Kit (\`npx drizzle-kit generate && npx drizzle-kit migrate\`)`,
    importLine,
  ].join('\n');

  const code = `${header}\n\n${blocks.map((b) => b.code).join('\n\n')}\n`;

  return {
    orm: 'drizzle',
    provider: options.provider,
    code,
    models: blocks.map((b) => b.exportName),
    warnings: [],
    conflicts: [],
    skippedModels: [],
  };
}

/**
 * Merge-safe Drizzle schema generator. Detects existing exports/tables, preserves user-defined fields,
 * reports conflicts, and refuses destructive overwrites unless `confirmOverwrite: true` is passed.
 */
export function mergeDrizzleSchema(
  existingSource: string,
  options: SchemaMergeOptions
): GeneratedSchemaResult {
  const mode = options.mode ?? 'safe-append';

  if (mode === 'overwrite') {
    if (!options.confirmOverwrite) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        'Refusing to overwrite existing Drizzle schema file without explicit `confirmOverwrite: true`.'
      );
    }
    return generateDrizzleSchema(options);
  }

  const { importLine, blocks } = buildCoreDrizzleBlocks(options);
  const existingExports = new Set<string>();
  const exportRegex = /export\s+const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g;
  let match: RegExpExecArray | null;
  while ((match = exportRegex.exec(existingSource)) !== null) {
    if (match[1]) existingExports.add(match[1]);
  }

  const conflicts: string[] = [];
  const toAppend: GeneratedTableBlock[] = [];

  for (const block of blocks) {
    if (existingExports.has(block.exportName) || existingSource.includes(`'${block.sqlTableName}'`)) {
      conflicts.push(block.exportName);
    } else {
      toAppend.push(block);
    }
  }

  if (mode === 'strict' && conflicts.length > 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Drizzle schema generation aborted due to existing conflicting table definitions: ${conflicts.join(', ')}.`
    );
  }

  const warnings: string[] = [];
  if (conflicts.length > 0) {
    warnings.push(
      `Preserved existing Drizzle table definitions without modification: ${conflicts.join(', ')}.`
    );
  }

  if (toAppend.length === 0) {
    return {
      orm: 'drizzle',
      provider: options.provider,
      code: existingSource,
      models: [],
      warnings,
      conflicts,
      skippedModels: conflicts,
    };
  }

  const hasDrizzleImport = existingSource.includes(`drizzle-orm/${options.provider === 'postgres' ? 'pg-core' : options.provider === 'mysql' ? 'mysql-core' : 'sqlite-core'}`);
  const prefixBlock = hasDrizzleImport ? '' : `${importLine}\n\n`;
  const trimmedExisting = existingSource.trimEnd();
  const appendedSection = [
    `// --- Sea Auth generated models (merge-safe append) ---`,
    ...toAppend.map((b) => b.code),
  ].join('\n\n');

  const mergedCode = `${prefixBlock}${trimmedExisting}\n\n${appendedSection}\n`;

  return {
    orm: 'drizzle',
    provider: options.provider,
    code: mergedCode,
    models: toAppend.map((b) => b.exportName),
    warnings,
    conflicts,
    skippedModels: conflicts,
  };
}

import { SeaAuthConfigError } from 'sea-auth';

export type SqlDialect = 'postgres' | 'sqlite' | 'mysql';

export type SchemaColumnType =
  | 'id'
  | 'string'
  | 'text'
  | 'boolean'
  | 'timestamp'
  | 'json'
  | 'integer';

export interface SchemaColumnDefinition {
  readonly name: string;
  readonly type: SchemaColumnType;
  readonly primaryKey?: boolean;
  readonly nullable?: boolean;
  readonly unique?: boolean;
  readonly defaultValue?: string | number | boolean;
  readonly references?: {
    readonly table: 'users' | 'sessions';
    readonly column: string;
    readonly onDelete?: 'CASCADE' | 'SET NULL' | 'RESTRICT';
  };
}

export interface SchemaIndexDefinition {
  readonly name: string;
  readonly columns: readonly string[];
  readonly unique?: boolean;
}

export interface SchemaTableDefinition {
  readonly key: 'users' | 'sessions' | 'verificationTokens' | 'migrations' | string;
  readonly defaultName: string;
  readonly columns: readonly SchemaColumnDefinition[];
  readonly indexes?: readonly SchemaIndexDefinition[];
}

export interface TableNameOptions {
  /** Optional prefix prepended to every Sea Auth table (e.g., "sa_"). Must match /^[a-z_][a-z0-9_]*$/. */
  readonly tablePrefix?: string;
  readonly tableNames?: {
    readonly users?: string;
    readonly sessions?: string;
    readonly verificationTokens?: string;
    readonly migrations?: string;
  };
}

export interface ResolvedTableNames {
  readonly users: string;
  readonly sessions: string;
  readonly verificationTokens: string;
  readonly migrations: string;
}

const SAFE_SQL_IDENTIFIER_REGEX = /^[a-z_][a-z0-9_]{0,62}$/;

/**
 * Strictly validates SQL table/prefix identifiers to prevent identifier-based SQL injection.
 */
export function assertSafeSqlIdentifier(value: string, label: string): string {
  const trimmed = value.trim();
  if (!SAFE_SQL_IDENTIFIER_REGEX.test(trimmed)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Invalid SQL identifier for ${label}: "${value}". Identifiers must match ${SAFE_SQL_IDENTIFIER_REGEX.source}.`
    );
  }
  return trimmed;
}

/**
 * Resolves and validates canonical SQL/NoSQL collection & table names.
 */
export function resolveTableNames(options: TableNameOptions = {}): ResolvedTableNames {
  const rawPrefix = options.tablePrefix === undefined ? 'sea_auth_' : options.tablePrefix;
  const prefix =
    rawPrefix.trim().length > 0 ? assertSafeSqlIdentifier(rawPrefix, 'tablePrefix') : '';

  const buildName = (override: string | undefined, baseName: string, label: string): string => {
    const raw = override ? override.trim() : `${prefix}${baseName}`;
    return assertSafeSqlIdentifier(raw, label);
  };

  return Object.freeze({
    users: buildName(options.tableNames?.users, 'users', 'tableNames.users'),
    sessions: buildName(options.tableNames?.sessions, 'sessions', 'tableNames.sessions'),
    verificationTokens: buildName(
      options.tableNames?.verificationTokens,
      'verification_tokens',
      'tableNames.verificationTokens'
    ),
    migrations: buildName(
      options.tableNames?.migrations,
      'migrations',
      'tableNames.migrations'
    ),
  });
}

/**
 * Canonical Sea Auth Core schema definition (version 001).
 * Plugins in Phase 5+ can append additional `SchemaTableDefinition` records cleanly.
 */
export const CORE_TABLES: readonly SchemaTableDefinition[] = Object.freeze([
  {
    key: 'users',
    defaultName: 'sea_auth_users',
    columns: [
      { name: 'id', type: 'id', primaryKey: true },
      { name: 'email', type: 'string', unique: true },
      { name: 'email_verified', type: 'boolean', defaultValue: false },
      { name: 'name', type: 'string', nullable: true },
      { name: 'password_hash', type: 'text', nullable: true },
      { name: 'password_updated_at', type: 'timestamp', nullable: true },
      { name: 'metadata', type: 'json', nullable: true },
      { name: 'created_at', type: 'timestamp' },
      { name: 'updated_at', type: 'timestamp' },
    ],
    indexes: [{ name: 'idx_users_email', columns: ['email'], unique: true }],
  },
  {
    key: 'sessions',
    defaultName: 'sea_auth_sessions',
    columns: [
      { name: 'id', type: 'id', primaryKey: true },
      {
        name: 'user_id',
        type: 'id',
        references: { table: 'users', column: 'id', onDelete: 'CASCADE' },
      },
      { name: 'token_hash', type: 'string', unique: true },
      { name: 'expires_at', type: 'timestamp' },
      { name: 'absolute_expires_at', type: 'timestamp' },
      { name: 'created_at', type: 'timestamp' },
      { name: 'last_active_at', type: 'timestamp' },
      { name: 'ip_address', type: 'string', nullable: true },
      { name: 'user_agent', type: 'text', nullable: true },
      { name: 'device', type: 'json', nullable: true },
      { name: 'metadata', type: 'json', nullable: true },
      { name: 'revoked_at', type: 'timestamp', nullable: true },
    ],
    indexes: [
      { name: 'idx_sessions_token_hash', columns: ['token_hash'], unique: true },
      { name: 'idx_sessions_user_id', columns: ['user_id'] },
      { name: 'idx_sessions_expires_at', columns: ['expires_at'] },
    ],
  },
  {
    key: 'verificationTokens',
    defaultName: 'sea_auth_verification_tokens',
    columns: [
      { name: 'id', type: 'id', primaryKey: true },
      {
        name: 'user_id',
        type: 'id',
        references: { table: 'users', column: 'id', onDelete: 'CASCADE' },
      },
      { name: 'identifier', type: 'string' },
      { name: 'purpose', type: 'string' },
      { name: 'token_hash', type: 'string', unique: true },
      { name: 'expires_at', type: 'timestamp' },
      { name: 'created_at', type: 'timestamp' },
      { name: 'consumed_at', type: 'timestamp', nullable: true },
    ],
    indexes: [
      { name: 'idx_vtokens_token_hash', columns: ['token_hash'], unique: true },
      { name: 'idx_vtokens_user_purpose', columns: ['user_id', 'purpose'] },
      { name: 'idx_vtokens_expires_at', columns: ['expires_at'] },
    ],
  },
]);

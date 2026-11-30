import {
  resolveAllFieldMaps,
  type FieldMap,
  type ResolvedOrmFieldMaps,
} from '@sea-auth/adapters';
import type { Column } from 'drizzle-orm';
import { SeaAuthConfigError } from 'sea-auth';
import type { DrizzleAdapterOptions, DrizzleTableLike } from '../types/index';

export interface ResolvedDrizzleTables {
  readonly user: DrizzleTableLike;
  readonly session: DrizzleTableLike;
  readonly verification: DrizzleTableLike;
  readonly account?: DrizzleTableLike;
  readonly custom: Readonly<Record<string, DrizzleTableLike>>;
}

export interface ResolvedDrizzleMapping {
  readonly tables: ResolvedDrizzleTables;
  readonly fields: ResolvedOrmFieldMaps;
}

function isObjectRecord(value: unknown): value is DrizzleTableLike {
  return value !== null && typeof value === 'object';
}

function discoverTable(
  schema: Record<string, unknown> | undefined,
  candidates: readonly string[]
): DrizzleTableLike | undefined {
  if (!schema) return undefined;
  for (const name of candidates) {
    const found = schema[name];
    if (isObjectRecord(found)) return found;
  }
  return undefined;
}

/**
 * Validates that every mapped canonical field exists as a real column property on the Drizzle table.
 * Prevents misconfigured custom field mappings from failing silently or bypassing security columns.
 */
function assertTableHasMappedColumns<TKeys extends string>(
  modelName: string,
  table: DrizzleTableLike,
  fieldMap: FieldMap<TKeys>
): void {
  const record = table as Record<string, unknown>;
  const missing: string[] = [];
  for (const canonicalKey of Object.keys(fieldMap) as TKeys[]) {
    const targetCol = fieldMap[canonicalKey];
    const colValue = record[targetCol];
    if (colValue === undefined || colValue === null || typeof colValue !== 'object') {
      missing.push(`${canonicalKey} -> "${targetCol}"`);
    }
  }

  if (missing.length > 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Drizzle table for "${modelName}" is missing required mapped column(s): ${missing.join(', ')}.`
    );
  }
}

export function getDrizzleColumn(
  table: DrizzleTableLike,
  fieldName: string,
  modelName: string
): Column {
  const col = (table as Record<string, unknown>)[fieldName];
  if (!col || typeof col !== 'object') {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Drizzle column "${fieldName}" does not exist on mapped "${modelName}" table.`
    );
  }
  return col as Column;
}

export function resolveDrizzleMapping(options: DrizzleAdapterOptions): ResolvedDrizzleMapping {
  const fields = resolveAllFieldMaps(options.fields);
  const schema = options.schema;
  const explicit = options.tables;

  const user = explicit?.user ?? discoverTable(schema, ['user', 'users', 'seaAuthUsers']);
  const session =
    explicit?.session ?? discoverTable(schema, ['session', 'sessions', 'seaAuthSessions']);
  const verification =
    explicit?.verification ??
    discoverTable(schema, [
      'verification',
      'verifications',
      'verificationToken',
      'verificationTokens',
      'seaAuthVerificationTokens',
    ]);
  const account =
    explicit?.account ?? discoverTable(schema, ['account', 'accounts', 'seaAuthAccounts']);

  if (!user) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Drizzle adapter requires a mapped "user" table (pass `tables.user` or include `users`/`user` in `schema`).'
    );
  }
  if (!session) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Drizzle adapter requires a mapped "session" table (pass `tables.session` or include `sessions`/`session` in `schema`).'
    );
  }
  if (!verification) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Drizzle adapter requires a mapped "verification" table (pass `tables.verification` or include `verifications`/`verificationTokens` in `schema`).'
    );
  }

  assertTableHasMappedColumns('user', user, fields.user);
  assertTableHasMappedColumns('session', session, fields.session);
  assertTableHasMappedColumns('verification', verification, fields.verification);
  if (account) {
    assertTableHasMappedColumns('account', account, fields.account);
  }

  const custom: Record<string, DrizzleTableLike> = {};
  if (explicit) {
    for (const [key, tbl] of Object.entries(explicit)) {
      if (
        key !== 'user' &&
        key !== 'session' &&
        key !== 'account' &&
        key !== 'verification' &&
        isObjectRecord(tbl)
      ) {
        custom[key] = tbl;
      }
    }
  }

  return {
    fields,
    tables: Object.freeze({
      user,
      session,
      verification,
      ...(account !== undefined ? { account } : {}),
      custom: Object.freeze(custom),
    }),
  };
}

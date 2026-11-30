import {
  SeaAuthConfigError,
  type AccountRecord,
  type DeviceInfo,
  type SessionRecord,
  type UserRecord,
  type VerificationTokenPurpose,
  type VerificationTokenRecord,
} from 'sea-auth';
import { parseJsonColumn, toBoolean, toDate, toNullableDate } from './row-mappers';

export type UserFieldKey =
  | 'id'
  | 'email'
  | 'emailVerified'
  | 'name'
  | 'passwordHash'
  | 'passwordUpdatedAt'
  | 'metadata'
  | 'createdAt'
  | 'updatedAt';

export type SessionFieldKey =
  | 'id'
  | 'userId'
  | 'tokenHash'
  | 'expiresAt'
  | 'absoluteExpiresAt'
  | 'createdAt'
  | 'lastActiveAt'
  | 'ipAddress'
  | 'userAgent'
  | 'device'
  | 'metadata'
  | 'revokedAt';

export type AccountFieldKey =
  | 'id'
  | 'userId'
  | 'providerId'
  | 'accountId'
  | 'accessToken'
  | 'refreshToken'
  | 'idToken'
  | 'accessTokenExpiresAt'
  | 'refreshTokenExpiresAt'
  | 'scope'
  | 'password'
  | 'createdAt'
  | 'updatedAt';

export type VerificationFieldKey =
  | 'id'
  | 'userId'
  | 'identifier'
  | 'purpose'
  | 'tokenHash'
  | 'expiresAt'
  | 'createdAt'
  | 'consumedAt';

export type FieldMap<TKeys extends string> = Readonly<Record<TKeys, string>>;

export interface OrmFieldMappingOptions {
  readonly user?: Partial<Record<UserFieldKey, string>>;
  readonly session?: Partial<Record<SessionFieldKey, string>>;
  readonly account?: Partial<Record<AccountFieldKey, string>>;
  readonly verification?: Partial<Record<VerificationFieldKey, string>>;
}

export interface ResolvedOrmFieldMaps {
  readonly user: FieldMap<UserFieldKey>;
  readonly session: FieldMap<SessionFieldKey>;
  readonly account: FieldMap<AccountFieldKey>;
  readonly verification: FieldMap<VerificationFieldKey>;
}

export const USER_DEFAULT_FIELDS: FieldMap<UserFieldKey> = Object.freeze({
  id: 'id',
  email: 'email',
  emailVerified: 'emailVerified',
  name: 'name',
  passwordHash: 'passwordHash',
  passwordUpdatedAt: 'passwordUpdatedAt',
  metadata: 'metadata',
  createdAt: 'createdAt',
  updatedAt: 'updatedAt',
});

export const SESSION_DEFAULT_FIELDS: FieldMap<SessionFieldKey> = Object.freeze({
  id: 'id',
  userId: 'userId',
  tokenHash: 'tokenHash',
  expiresAt: 'expiresAt',
  absoluteExpiresAt: 'absoluteExpiresAt',
  createdAt: 'createdAt',
  lastActiveAt: 'lastActiveAt',
  ipAddress: 'ipAddress',
  userAgent: 'userAgent',
  device: 'device',
  metadata: 'metadata',
  revokedAt: 'revokedAt',
});

export const ACCOUNT_DEFAULT_FIELDS: FieldMap<AccountFieldKey> = Object.freeze({
  id: 'id',
  userId: 'userId',
  providerId: 'providerId',
  accountId: 'accountId',
  accessToken: 'accessToken',
  refreshToken: 'refreshToken',
  idToken: 'idToken',
  accessTokenExpiresAt: 'accessTokenExpiresAt',
  refreshTokenExpiresAt: 'refreshTokenExpiresAt',
  scope: 'scope',
  password: 'password',
  createdAt: 'createdAt',
  updatedAt: 'updatedAt',
});

export const VERIFICATION_DEFAULT_FIELDS: FieldMap<VerificationFieldKey> = Object.freeze({
  id: 'id',
  userId: 'userId',
  identifier: 'identifier',
  purpose: 'purpose',
  tokenHash: 'tokenHash',
  expiresAt: 'expiresAt',
  createdAt: 'createdAt',
  consumedAt: 'consumedAt',
});

const SAFE_FIELD_NAME_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
const DISALLOWED_FIELD_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Validates and merges a model's field map, rejecting empty names, prototype-pollution keys,
 * invalid identifiers, and duplicate target field mappings.
 */
export function resolveModelFieldMap<TKeys extends string>(
  modelName: string,
  defaults: FieldMap<TKeys>,
  overrides?: Partial<Record<TKeys, string>>
): FieldMap<TKeys> {
  const resolved: Record<string, string> = {};
  const usedTargets = new Map<string, string>();

  for (const key of Object.keys(defaults) as TKeys[]) {
    const raw = overrides?.[key] ?? defaults[key];
    if (typeof raw !== 'string' || !SAFE_FIELD_NAME_REGEX.test(raw.trim())) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        `Invalid field mapping for ${modelName}.${key}: "${String(raw)}". Must match ${SAFE_FIELD_NAME_REGEX.source}.`
      );
    }
    const target = raw.trim();
    if (DISALLOWED_FIELD_NAMES.has(target)) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        `Disallowed field mapping target "${target}" for ${modelName}.${key}.`
      );
    }
    const existingOwner = usedTargets.get(target);
    if (existingOwner !== undefined) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        `Conflicting field mapping on model "${modelName}": both "${existingOwner}" and "${key}" map to "${target}".`
      );
    }
    usedTargets.set(target, key);
    resolved[key] = target;
  }

  return Object.freeze(resolved) as FieldMap<TKeys>;
}

/**
 * Resolves and validates all four canonical ORM model field mappings at adapter initialization.
 */
export function resolveAllFieldMaps(
  options?: OrmFieldMappingOptions
): ResolvedOrmFieldMaps {
  return Object.freeze({
    user: resolveModelFieldMap('user', USER_DEFAULT_FIELDS, options?.user),
    session: resolveModelFieldMap('session', SESSION_DEFAULT_FIELDS, options?.session),
    account: resolveModelFieldMap('account', ACCOUNT_DEFAULT_FIELDS, options?.account),
    verification: resolveModelFieldMap(
      'verification',
      VERIFICATION_DEFAULT_FIELDS,
      options?.verification
    ),
  });
}

/**
 * Maps a canonical partial/full object to external ORM field names, omitting `undefined` keys.
 */
export function mapCanonicalToExternal<TKeys extends string>(
  values: Partial<Record<TKeys, unknown>>,
  fieldMap: FieldMap<TKeys>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(values) as TKeys[]) {
    const val = values[key];
    if (val !== undefined) {
      out[fieldMap[key]] = val;
    }
  }
  return out;
}

export function mapExternalToUser(
  raw: Readonly<Record<string, unknown>>,
  fields: FieldMap<UserFieldKey>
): UserRecord {
  const metadata = parseJsonColumn<Readonly<Record<string, unknown>>>(raw[fields.metadata]);
  const rawName = raw[fields.name];
  const rawPasswordHash = raw[fields.passwordHash];
  return {
    id: String(raw[fields.id]),
    email: String(raw[fields.email]),
    emailVerified: toBoolean(raw[fields.emailVerified]),
    name: rawName === null || rawName === undefined ? null : String(rawName),
    passwordHash:
      rawPasswordHash === null || rawPasswordHash === undefined ? null : String(rawPasswordHash),
    passwordUpdatedAt: toNullableDate(raw[fields.passwordUpdatedAt]),
    createdAt: toDate(raw[fields.createdAt]),
    updatedAt: toDate(raw[fields.updatedAt]),
    ...(metadata !== null ? { metadata } : {}),
  };
}

export function mapExternalToSession(
  raw: Readonly<Record<string, unknown>>,
  fields: FieldMap<SessionFieldKey>
): SessionRecord {
  const device = parseJsonColumn<DeviceInfo>(raw[fields.device]);
  const metadata = parseJsonColumn<Readonly<Record<string, unknown>>>(raw[fields.metadata]);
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
    ipAddress: rawIp === null || rawIp === undefined ? null : String(rawIp),
    userAgent: rawUa === null || rawUa === undefined ? null : String(rawUa),
    device,
    revokedAt: toNullableDate(raw[fields.revokedAt]),
    ...(metadata !== null ? { metadata } : {}),
  };
}

export function mapExternalToAccount(
  raw: Readonly<Record<string, unknown>>,
  fields: FieldMap<AccountFieldKey>
): AccountRecord {
  const strOrNull = (val: unknown): string | null =>
    val === null || val === undefined ? null : String(val);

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
    updatedAt: toDate(raw[fields.updatedAt]),
  };
}

export function mapExternalToVerification(
  raw: Readonly<Record<string, unknown>>,
  fields: FieldMap<VerificationFieldKey>
): VerificationTokenRecord {
  return {
    id: String(raw[fields.id]),
    userId: String(raw[fields.userId]),
    identifier: String(raw[fields.identifier]),
    purpose: String(raw[fields.purpose]) as VerificationTokenPurpose,
    tokenHash: String(raw[fields.tokenHash]),
    expiresAt: toDate(raw[fields.expiresAt]),
    createdAt: toDate(raw[fields.createdAt]),
    consumedAt: toNullableDate(raw[fields.consumedAt]),
  };
}

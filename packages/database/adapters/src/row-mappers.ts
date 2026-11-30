import {
  SeaAuthValidationError,
  type DeviceInfo,
  type SessionRecord,
  type UserRecord,
  type VerificationTokenPurpose,
  type VerificationTokenRecord,
} from 'sea-auth';

/**
 * Ensures query filter inputs are strictly primitive strings — blocks NoSQL operator injection
 * payloads like `{ $gt: "" }` or `{ $ne: null }`.
 */
export function assertStrictString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string') {
    throw new SeaAuthValidationError(
      'VALIDATION_FAILED',
      `Database query parameter "${fieldName}" must be a primitive string.`
    );
  }
  return value;
}

export function toDate(value: unknown): Date {
  if (value instanceof Date) return new Date(value.getTime());
  if (typeof value === 'string' || typeof value === 'number') {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }
  return new Date(0);
}

export function toNullableDate(value: unknown): Date | null {
  if (value === null || value === undefined) return null;
  return toDate(value);
}

export function toBoolean(value: unknown): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'string') return value === '1' || value.toLowerCase() === 'true';
  return false;
}

export function parseJsonColumn<T>(value: unknown): T | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') {
    try {
      return JSON.parse(value) as T;
    } catch {
      return null;
    }
  }
  if (typeof value === 'object') {
    return value as T;
  }
  return null;
}

export function serializeJsonColumn(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return JSON.stringify(value);
}

export function mapUserRow(row: Readonly<Record<string, unknown>>): UserRecord {
  const metadata = parseJsonColumn<Readonly<Record<string, unknown>>>(row['metadata']);
  return {
    id: String(row['id']),
    email: String(row['email']),
    emailVerified: toBoolean(row['email_verified']),
    name: row['name'] === null || row['name'] === undefined ? null : String(row['name']),
    passwordHash:
      row['password_hash'] === null || row['password_hash'] === undefined
        ? null
        : String(row['password_hash']),
    passwordUpdatedAt: toNullableDate(row['password_updated_at']),
    createdAt: toDate(row['created_at']),
    updatedAt: toDate(row['updated_at']),
    ...(metadata !== null ? { metadata } : {}),
  };
}

export function mapSessionRow(row: Readonly<Record<string, unknown>>): SessionRecord {
  const device = parseJsonColumn<DeviceInfo>(row['device']);
  const metadata = parseJsonColumn<Readonly<Record<string, unknown>>>(row['metadata']);
  return {
    id: String(row['id']),
    userId: String(row['user_id']),
    tokenHash: String(row['token_hash']),
    expiresAt: toDate(row['expires_at']),
    absoluteExpiresAt: toDate(row['absolute_expires_at']),
    createdAt: toDate(row['created_at']),
    lastActiveAt: toDate(row['last_active_at']),
    ipAddress:
      row['ip_address'] === null || row['ip_address'] === undefined
        ? null
        : String(row['ip_address']),
    userAgent:
      row['user_agent'] === null || row['user_agent'] === undefined
        ? null
        : String(row['user_agent']),
    device,
    revokedAt: toNullableDate(row['revoked_at']),
    ...(metadata !== null ? { metadata } : {}),
  };
}

export function mapVerificationTokenRow(
  row: Readonly<Record<string, unknown>>
): VerificationTokenRecord {
  return {
    id: String(row['id']),
    userId: String(row['user_id']),
    identifier: String(row['identifier']),
    purpose: String(row['purpose']) as VerificationTokenPurpose,
    tokenHash: String(row['token_hash']),
    expiresAt: toDate(row['expires_at']),
    createdAt: toDate(row['created_at']),
    consumedAt: toNullableDate(row['consumed_at']),
  };
}

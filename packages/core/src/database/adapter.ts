import type {
  AccountRecord,
  DatabaseAdapterContract,
  DeviceInfo,
  MaybePromise,
  PublicSession,
  PublicUser,
  SessionRecord,
  UserRecord,
  VerificationTokenPurpose,
  VerificationTokenRecord,
} from '../types/common';

export interface CreateUserInput {
  readonly id: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly name: string | null;
  readonly passwordHash: string | null;
  readonly passwordUpdatedAt: Date | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface UpdateUserInput {
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly name?: string | null;
  readonly passwordHash?: string | null;
  readonly passwordUpdatedAt?: Date | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface CreateSessionInput {
  readonly id: string;
  readonly userId: string;
  readonly tokenHash: string;
  readonly expiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly ipAddress?: string | null;
  readonly userAgent?: string | null;
  readonly device?: DeviceInfo | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface UpdateSessionInput {
  readonly tokenHash?: string;
  readonly expiresAt?: Date;
  readonly lastActiveAt?: Date;
  readonly ipAddress?: string | null;
  readonly userAgent?: string | null;
  readonly device?: DeviceInfo | null;
  readonly revokedAt?: Date | null;
}

export interface CreateVerificationTokenInput {
  readonly id: string;
  readonly userId: string;
  readonly identifier: string;
  readonly purpose: VerificationTokenPurpose;
  readonly tokenHash: string;
  readonly expiresAt: Date;
}

export interface CreateAccountInput {
  readonly id: string;
  readonly userId: string;
  readonly providerId: string;
  readonly accountId: string;
  readonly accessToken?: string | null;
  readonly refreshToken?: string | null;
  readonly idToken?: string | null;
  readonly accessTokenExpiresAt?: Date | null;
  readonly refreshTokenExpiresAt?: Date | null;
  readonly scope?: string | null;
  readonly password?: string | null;
}

export interface UpdateAccountRecordInput {
  readonly accessToken?: string | null;
  readonly refreshToken?: string | null;
  readonly idToken?: string | null;
  readonly accessTokenExpiresAt?: Date | null;
  readonly refreshTokenExpiresAt?: Date | null;
  readonly scope?: string | null;
  readonly password?: string | null;
}

export interface UserRepository {
  create(input: CreateUserInput): MaybePromise<UserRecord>;
  findById(id: string): MaybePromise<UserRecord | null>;
  findByEmail(normalizedEmail: string): MaybePromise<UserRecord | null>;
  update(id: string, data: UpdateUserInput): MaybePromise<UserRecord | null>;
  delete(id: string): MaybePromise<boolean>;
}

export interface SessionRepository {
  create(input: CreateSessionInput): MaybePromise<SessionRecord>;
  findById(id: string): MaybePromise<SessionRecord | null>;
  findByTokenHash(tokenHash: string): MaybePromise<SessionRecord | null>;
  findByUserId(userId: string): MaybePromise<readonly SessionRecord[]>;
  update(id: string, data: UpdateSessionInput): MaybePromise<SessionRecord | null>;
  delete(id: string): MaybePromise<boolean>;
  deleteByUserId(userId: string, exceptSessionId?: string): MaybePromise<number>;
  deleteExpired(now: Date): MaybePromise<number>;
}

export interface VerificationTokenRepository {
  create(input: CreateVerificationTokenInput): MaybePromise<VerificationTokenRecord>;
  findByTokenHash(
    tokenHash: string,
    purpose: VerificationTokenPurpose
  ): MaybePromise<VerificationTokenRecord | null>;
  /**
   * Atomically marks a valid unconsumed token as consumed and returns it.
   * Returns `null` if missing, already consumed, or mismatched purpose.
   * Critical defense against concurrent token replay attacks.
   */
  consumeByTokenHash(
    tokenHash: string,
    purpose: VerificationTokenPurpose,
    now: Date
  ): MaybePromise<VerificationTokenRecord | null>;
  deleteByUserAndPurpose(
    userId: string,
    purpose: VerificationTokenPurpose
  ): MaybePromise<number>;
  deleteExpired(now: Date): MaybePromise<number>;
}

export interface AccountRepository {
  create(input: CreateAccountInput): MaybePromise<AccountRecord>;
  findById(id: string): MaybePromise<AccountRecord | null>;
  findByProviderAccount(providerId: string, accountId: string): MaybePromise<AccountRecord | null>;
  findByUserId(userId: string): MaybePromise<readonly AccountRecord[]>;
  update(id: string, data: UpdateAccountRecordInput): MaybePromise<AccountRecord | null>;
  delete(id: string): MaybePromise<boolean>;
  deleteByUserId(userId: string): MaybePromise<number>;
}

/**
 * Full database-agnostic persistence contract implemented by every Sea Auth adapter
 * (Memory in Core; PostgreSQL, SQLite, MySQL, MongoDB, Redis in Phase 3; Drizzle & Prisma in Phase 3.1).
 */
export interface CoreDatabaseAdapter extends DatabaseAdapterContract {
  readonly users: UserRepository;
  readonly sessions: SessionRepository;
  readonly verificationTokens: VerificationTokenRepository;
  /** Optional linked-account repository (implemented by Memory, Drizzle, Prisma, and future OAuth plugins). */
  readonly accounts?: AccountRepository;
  transaction?<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T>;
}

/**
 * Type guard checking whether a configured DatabaseAdapterContract implements the full
 * CoreDatabaseAdapter repositories required for authentication operations.
 */
export function isCoreDatabaseAdapter(
  adapter: DatabaseAdapterContract | undefined
): adapter is CoreDatabaseAdapter {
  if (!adapter || typeof adapter !== 'object') return false;
  const candidate = adapter as Partial<CoreDatabaseAdapter>;
  return (
    candidate.users !== undefined &&
    candidate.sessions !== undefined &&
    candidate.verificationTokens !== undefined
  );
}

/**
 * Strips sensitive fields (`passwordHash`) from a `UserRecord` before returning to callers.
 */
export function toPublicUser(user: UserRecord): PublicUser {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerified,
    name: user.name,
    createdAt: new Date(user.createdAt.getTime()),
    updatedAt: new Date(user.updatedAt.getTime()),
    ...(user.passwordUpdatedAt !== undefined
      ? { passwordUpdatedAt: user.passwordUpdatedAt ? new Date(user.passwordUpdatedAt.getTime()) : null }
      : {}),
    ...(user.metadata !== undefined ? { metadata: { ...user.metadata } } : {}),
  };
}

/**
 * Strips the hashed verifier (`tokenHash`) from a `SessionRecord` before exposing session metadata.
 */
export function toPublicSession(
  session: SessionRecord,
  isCurrent?: boolean
): PublicSession {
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
    ...(session.metadata !== undefined ? { metadata: { ...session.metadata } } : {}),
    ...(isCurrent !== undefined ? { isCurrent } : {}),
  };
}

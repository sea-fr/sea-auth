import type { EmailHooksConfig, ResolvedSeaAuthConfig } from '../config/config';
import {
  isCoreDatabaseAdapter,
  toPublicUser,
  type CoreDatabaseAdapter,
} from '../database/adapter';
import {
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
} from '../errors/sea-auth-error';
import type { SeaAuthEventBus } from '../events/event-bus';
import type { PluginManager } from '../plugins/plugin-manager';
import { serializeClearCookie, type HeadersInput } from '../security/cookies';
import { generateId, generateSecureToken, hashTokenVerifier } from '../security/crypto';
import {
  createArgon2idHasher,
  validatePasswordPolicy,
  type PasswordHasher,
  type PasswordPolicyRules,
} from '../security/password';
import {
  BruteForceGuard,
  MemoryRateLimitStore,
  type RateLimitStore,
} from '../security/rate-limiter';
import { validateRedirectUrl } from '../security/request-guard';
import type {
  DeepReadonly,
  MaybePromise,
  PublicSession,
  PublicUser,
} from '../types/common';
import {
  SessionManager,
  type RefreshSessionInput,
  type RefreshedSessionResult,
  type SessionLookupInput,
  type ValidatedSessionResult,
} from './session-manager';
import { normalizeAndValidateEmail, normalizeName, sanitizeMetadata } from './validators';

export interface SignUpInput {
  readonly email: string;
  readonly password: string;
  readonly name?: string | null | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly redirectTo?: string | undefined;
  readonly headers?: HeadersInput | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
}

export interface SignUpResult {
  readonly user: PublicUser;
  readonly session: PublicSession | null;
  readonly token?: string;
  readonly setCookie?: string;
  readonly requiresEmailVerification: boolean;
}

export interface SignInInput {
  readonly email: string;
  readonly password: string;
  readonly headers?: HeadersInput | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
}

export interface SignInResult {
  readonly user: PublicUser;
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
  readonly passwordRehashed: boolean;
}

export interface SignOutResult {
  readonly revoked: boolean;
  readonly clearCookie: string;
}

export interface ChangePasswordInput extends SessionLookupInput {
  readonly currentPassword: string;
  readonly newPassword: string;
  /** Revokes all other active device sessions on password change. Default: true. */
  readonly revokeOtherSessions?: boolean | undefined;
}

export interface ChangePasswordResult {
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
  readonly revokedOtherSessions: number;
}

export interface RequestPasswordResetInput {
  readonly email: string;
  readonly redirectTo?: string | undefined;
  readonly ipAddress?: string | undefined;
  readonly headers?: HeadersInput | undefined;
}

export interface RequestPasswordResetResult {
  /** Always true to prevent account email enumeration. */
  readonly accepted: true;
}

export interface ResetPasswordInput {
  readonly token: string;
  readonly newPassword: string;
}

export interface ResetPasswordResult {
  readonly reset: true;
  readonly revokedSessions: number;
}

export interface RequestEmailVerificationInput extends SessionLookupInput {
  readonly email?: string | undefined;
  readonly redirectTo?: string | undefined;
}

export interface VerifyEmailInput {
  readonly token: string;
}

export interface VerifyEmailResult {
  readonly verified: true;
  readonly user: PublicUser;
}

export interface UpdateAccountInput extends SessionLookupInput {
  readonly name?: string | null | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface DeleteAccountInput extends SessionLookupInput {
  readonly currentPassword: string;
}

export interface DeleteAccountResult {
  readonly deleted: true;
  readonly clearCookie: string;
}

export interface RevokeSessionInput extends SessionLookupInput {
  readonly sessionId: string;
}

export interface RevokeAllSessionsInput extends SessionLookupInput {
  readonly exceptCurrent?: boolean | undefined;
}

export interface AuthServiceDeps {
  readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  readonly events: SeaAuthEventBus;
  readonly plugins: PluginManager;
  readonly customHasher?: PasswordHasher | undefined;
  readonly customPasswordValidator?: ((password: string) => MaybePromise<string | void>) | undefined;
  readonly rateLimitStore?: RateLimitStore | undefined;
  readonly emailHooks?: EmailHooksConfig | undefined;
}

/**
 * Core Authentication Service implementing user lifecycle, Argon2id password security,
 * server-side hashed sessions, single-use verification/reset tokens, rate limiting,
 * brute force protection, and timing attack mitigation.
 */
export class CoreAuthService {
  private readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  private readonly events: SeaAuthEventBus;
  private readonly plugins: PluginManager;
  private readonly hasher: PasswordHasher;
  private readonly passwordPolicy: PasswordPolicyRules;
  private readonly rateLimitStore: RateLimitStore;
  private readonly bruteForce: BruteForceGuard;
  private readonly emailHooks: EmailHooksConfig | undefined;
  public readonly sessions: SessionManager;

  private dummyHashPromise: Promise<string> | undefined;

  public constructor(deps: AuthServiceDeps) {
    this.config = deps.config;
    this.events = deps.events;
    this.plugins = deps.plugins;
    this.emailHooks = deps.emailHooks;

    this.hasher =
      deps.customHasher ??
      createArgon2idHasher({
        memoryCost: deps.config.password.argon2id.memoryCost,
        timeCost: deps.config.password.argon2id.timeCost,
        parallelism: deps.config.password.argon2id.parallelism,
        hashLength: deps.config.password.argon2id.hashLength,
      });

    this.passwordPolicy = Object.freeze({
      minLength: deps.config.emailAndPassword.minPasswordLength,
      maxLength: deps.config.emailAndPassword.maxPasswordLength,
      requireUppercase: deps.config.emailAndPassword.requireUppercase,
      requireLowercase: deps.config.emailAndPassword.requireLowercase,
      requireNumber: deps.config.emailAndPassword.requireNumber,
      requireSymbol: deps.config.emailAndPassword.requireSymbol,
      ...(deps.customPasswordValidator !== undefined
        ? { customValidator: deps.customPasswordValidator }
        : {}),
    });

    this.rateLimitStore = deps.rateLimitStore ?? new MemoryRateLimitStore();
    this.bruteForce = new BruteForceGuard(deps.config.rateLimit.lockout);

    this.sessions = new SessionManager({
      config: deps.config,
      getAdapter: () => this.requireDatabase(),
      events: deps.events,
    });
  }

  public getPasswordHasher(): PasswordHasher {
    return this.hasher;
  }

  public async signUp(input: SignUpInput): Promise<SignUpResult> {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit('signUp', ipAddress ?? 'anonymous');

    const email = normalizeAndValidateEmail(input.email);
    const name = normalizeName(input.name);
    const metadata = sanitizeMetadata(input.metadata);
    const redirectTo =
      input.redirectTo !== undefined
        ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins)
        : undefined;

    await validatePasswordPolicy(input.password, this.passwordPolicy);

    await this.plugins.runOnBeforeAction({
      action: 'signUp',
      input: { email, name },
    });

    const existing = await db.users.findByEmail(email);
    if (existing) {
      throw new SeaAuthAuthenticationError(
        'AUTH_EMAIL_ALREADY_EXISTS',
        `Account already exists for "${email}".`
      );
    }

    const passwordHash = await this.hasher.hash(input.password);
    const now = new Date();
    const user = await db.users.create({
      id: generateId('usr'),
      email,
      emailVerified: false,
      name,
      passwordHash,
      passwordUpdatedAt: now,
      ...(metadata !== undefined ? { metadata } : {}),
    });

    const publicUser = toPublicUser(user);

    await this.events.emit('user:created', {
      userId: user.id,
      email: user.email,
      timestamp: Date.now(),
    });

    const requiresEmailVerification = this.config.emailAndPassword.requireEmailVerification;
    if (requiresEmailVerification || this.emailHooks?.sendVerificationEmail) {
      await this.issueVerificationToken(user.id, user.email, publicUser, 'email_verification', redirectTo);
    }

    let result: SignUpResult;
    if (!requiresEmailVerification && this.config.emailAndPassword.autoSignInAfterSignUp) {
      const createdSession = await this.sessions.createSession({
        userId: user.id,
        headers: input.headers,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
      });
      result = {
        user: publicUser,
        session: createdSession.session,
        token: createdSession.token,
        setCookie: createdSession.setCookie,
        requiresEmailVerification,
      };
    } else {
      result = {
        user: publicUser,
        session: null,
        requiresEmailVerification,
      };
    }

    await this.plugins.runOnAfterAction(
      { action: 'signUp', input: { email } },
      { userId: user.id, requiresEmailVerification }
    );

    return result;
  }

  public async signIn(input: SignInInput): Promise<SignInResult> {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit('signIn', ipAddress ?? 'anonymous');

    const email = normalizeAndValidateEmail(input.email);
    if (typeof input.password !== 'string' || input.password.length === 0) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    // Reject oversized password early to prevent hashing DoS
    if (input.password.length > this.config.emailAndPassword.maxPasswordLength) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    this.bruteForce.assertNotLocked(email, ipAddress ?? undefined);

    await this.plugins.runOnBeforeAction({
      action: 'signIn',
      input: { email },
    });

    const user = await db.users.findByEmail(email);

    if (!user || !user.passwordHash) {
      // Mitigate timing-based email enumeration by performing equivalent Argon2id work
      if (this.config.security.timingMitigation) {
        const dummyHash = await this.getDummyHash();
        await this.hasher.verify(input.password, dummyHash);
      }
      await this.handleFailedSignIn(email, 'user_not_found', ipAddress ?? undefined);
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    const valid = await this.hasher.verify(input.password, user.passwordHash);
    if (!valid) {
      await this.handleFailedSignIn(email, 'invalid_password', ipAddress ?? undefined);
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    if (this.config.emailAndPassword.requireEmailVerification && !user.emailVerified) {
      throw new SeaAuthAuthenticationError('AUTH_EMAIL_NOT_VERIFIED');
    }

    // Enforce optional password expiration policy
    if (
      this.config.emailAndPassword.passwordMaxAgeSeconds !== undefined &&
      user.passwordUpdatedAt !== null
    ) {
      const ageSeconds = (Date.now() - user.passwordUpdatedAt.getTime()) / 1000;
      if (ageSeconds > this.config.emailAndPassword.passwordMaxAgeSeconds) {
        throw new SeaAuthAuthenticationError(
          'AUTH_INVALID_CREDENTIALS',
          'Password has expired and must be reset.',
          { publicMessage: 'Your password has expired. Please reset your password to continue.' }
        );
      }
    }

    // Transparent Argon2id parameter upgrade rehash
    let latestUser = user;
    let passwordRehashed = false;
    if (this.config.password.rehashOnSignIn && this.hasher.needsRehash(user.passwordHash)) {
      const upgradedHash = await this.hasher.hash(input.password);
      const updated = await db.users.update(user.id, {
        passwordHash: upgradedHash,
        passwordUpdatedAt: new Date(),
      });
      if (updated) {
        latestUser = updated;
        passwordRehashed = true;
      }
    }

    this.bruteForce.recordSuccess(email, ipAddress ?? undefined);

    const createdSession = await this.sessions.createSession({
      userId: latestUser.id,
      headers: input.headers,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });

    const publicUser = toPublicUser(latestUser);
    const result: SignInResult = {
      user: publicUser,
      session: createdSession.session,
      token: createdSession.token,
      setCookie: createdSession.setCookie,
      passwordRehashed,
    };

    await this.plugins.runOnAfterAction(
      { action: 'signIn', input: { email } },
      { userId: latestUser.id, sessionId: createdSession.session.id }
    );

    return result;
  }

  public async signOut(input: SessionLookupInput): Promise<SignOutResult> {
    this.requireDatabase();
    return this.sessions.revokeByToken(input, 'sign_out');
  }

  public async getSession(input: SessionLookupInput): Promise<ValidatedSessionResult | null> {
    this.requireDatabase();
    return this.sessions.validateSession(input);
  }

  public async getUser(input: SessionLookupInput): Promise<PublicUser | null> {
    const validated = await this.getSession(input);
    return validated ? validated.user : null;
  }

  public async refreshSession(input: RefreshSessionInput): Promise<RefreshedSessionResult> {
    this.requireDatabase();
    return this.sessions.refreshSession(input);
  }

  public async listSessions(input: SessionLookupInput): Promise<readonly PublicSession[]> {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.listUserSessions(current.user.id, current.session.id);
  }

  public async revokeSession(input: RevokeSessionInput): Promise<boolean> {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.revokeSessionById(input.sessionId, current.user.id, 'user_revoked_device');
  }

  public async revokeAllSessions(input: RevokeAllSessionsInput): Promise<number> {
    const current = await this.requireAuthenticatedSession(input);
    return this.sessions.revokeAllUserSessions(
      current.user.id,
      'user_revoked_all',
      input.exceptCurrent ? current.session.id : undefined
    );
  }

  public async changePassword(input: ChangePasswordInput): Promise<ChangePasswordResult> {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);

    const userRecord = await db.users.findById(current.user.id);
    if (!userRecord || !userRecord.passwordHash) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    const currentMatches = await this.hasher.verify(input.currentPassword, userRecord.passwordHash);
    if (!currentMatches) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    if (input.currentPassword === input.newPassword) {
      throw new SeaAuthValidationError(
        'VALIDATION_WEAK_PASSWORD',
        'New password must be different from your current password.'
      );
    }

    await validatePasswordPolicy(input.newPassword, this.passwordPolicy);

    const newHash = await this.hasher.hash(input.newPassword);
    await db.users.update(userRecord.id, {
      passwordHash: newHash,
      passwordUpdatedAt: new Date(),
    });

    // Rotate current session token on credential privilege change
    const rotated = await this.sessions.refreshSession({
      headers: input.headers,
      sessionToken: input.sessionToken,
      rotateToken: true,
    });

    const revokeOthers = input.revokeOtherSessions ?? true;
    const revokedOtherSessions = revokeOthers
      ? await this.sessions.revokeAllUserSessions(
          userRecord.id,
          'password_changed',
          rotated.session.id
        )
      : 0;

    await this.events.emit('security:password_changed', {
      userId: userRecord.id,
      revokedOtherSessions,
      timestamp: Date.now(),
    });

    return {
      session: rotated.session,
      token: rotated.token!,
      setCookie: rotated.setCookie,
      revokedOtherSessions,
    };
  }

  public async requestPasswordReset(
    input: RequestPasswordResetInput
  ): Promise<RequestPasswordResetResult> {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit('passwordReset', ipAddress ?? 'anonymous');

    const email = normalizeAndValidateEmail(input.email);
    const redirectTo =
      input.redirectTo !== undefined
        ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins)
        : undefined;

    const user = await db.users.findByEmail(email);
    if (user) {
      // Invalidate any previously pending reset tokens for this user
      await db.verificationTokens.deleteByUserAndPurpose(user.id, 'password_reset');
      await this.issueVerificationToken(
        user.id,
        user.email,
        toPublicUser(user),
        'password_reset',
        redirectTo
      );
    }

    // Identical response regardless of account existence (anti-enumeration)
    return { accepted: true };
  }

  public async resetPassword(input: ResetPasswordInput): Promise<ResetPasswordResult> {
    this.assertEmailPasswordEnabled();
    const db = this.requireDatabase();

    if (typeof input.token !== 'string' || input.token.trim().length < 16) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    await validatePasswordPolicy(input.newPassword, this.passwordPolicy);

    const tokenHash = hashTokenVerifier(input.token.trim());
    const now = new Date();
    const consumed = await db.verificationTokens.consumeByTokenHash(
      tokenHash,
      'password_reset',
      now
    );

    if (!consumed) {
      // Distinguish replay/expiry safely internally while returning consistent public error
      const existing = await db.verificationTokens.findByTokenHash(tokenHash, 'password_reset');
      if (existing?.consumedAt) {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_REPLAYED');
      }
      if (existing && existing.expiresAt.getTime() <= now.getTime()) {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED');
      }
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    const newHash = await this.hasher.hash(input.newPassword);
    const updatedUser = await db.users.update(consumed.userId, {
      passwordHash: newHash,
      passwordUpdatedAt: now,
    });

    if (!updatedUser) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    // Revoke ALL active sessions across every device on password reset
    const revokedSessions = await this.sessions.revokeAllUserSessions(
      consumed.userId,
      'password_reset'
    );

    await this.events.emit('security:password_reset', {
      userId: consumed.userId,
      revokedSessions,
      timestamp: Date.now(),
    });

    return { reset: true, revokedSessions };
  }

  public async requestEmailVerification(
    input: RequestEmailVerificationInput
  ): Promise<{ readonly accepted: true }> {
    const db = this.requireDatabase();
    const { ipAddress } = this.sessions.extractClientMeta(input);
    await this.enforceRateLimit('emailVerification', ipAddress ?? 'anonymous');

    const redirectTo =
      input.redirectTo !== undefined
        ? validateRedirectUrl(input.redirectTo, this.config.trustedOrigins)
        : undefined;

    let userRecord = null;
    const session = await this.sessions.validateSession(input);
    if (session) {
      userRecord = await db.users.findById(session.user.id);
    } else if (input.email) {
      const email = normalizeAndValidateEmail(input.email);
      userRecord = await db.users.findByEmail(email);
    }

    if (userRecord && !userRecord.emailVerified) {
      await db.verificationTokens.deleteByUserAndPurpose(userRecord.id, 'email_verification');
      await this.issueVerificationToken(
        userRecord.id,
        userRecord.email,
        toPublicUser(userRecord),
        'email_verification',
        redirectTo
      );
    }

    return { accepted: true };
  }

  public async verifyEmail(input: VerifyEmailInput): Promise<VerifyEmailResult> {
    const db = this.requireDatabase();

    if (typeof input.token !== 'string' || input.token.trim().length < 16) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    const tokenHash = hashTokenVerifier(input.token.trim());
    const now = new Date();
    const consumed = await db.verificationTokens.consumeByTokenHash(
      tokenHash,
      'email_verification',
      now
    );

    if (!consumed) {
      const existing = await db.verificationTokens.findByTokenHash(tokenHash, 'email_verification');
      if (existing?.consumedAt) {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_REPLAYED');
      }
      if (existing && existing.expiresAt.getTime() <= now.getTime()) {
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED');
      }
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    const updated = await db.users.update(consumed.userId, { emailVerified: true });
    if (!updated) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID');
    }

    const publicUser = toPublicUser(updated);
    await this.events.emit('user:email_verified', {
      userId: updated.id,
      email: updated.email,
      timestamp: Date.now(),
    });

    return { verified: true, user: publicUser };
  }

  public async updateAccount(input: UpdateAccountInput): Promise<PublicUser> {
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);

    const name = input.name !== undefined ? normalizeName(input.name) : undefined;
    const metadata = input.metadata !== undefined ? sanitizeMetadata(input.metadata) : undefined;

    const updated = await db.users.update(current.user.id, {
      ...(name !== undefined ? { name } : {}),
      ...(metadata !== undefined ? { metadata } : {}),
    });

    if (!updated) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }

    await this.events.emit('user:updated', {
      userId: updated.id,
      timestamp: Date.now(),
    });

    return toPublicUser(updated);
  }

  public async deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult> {
    const db = this.requireDatabase();
    const current = await this.requireAuthenticatedSession(input);

    const userRecord = await db.users.findById(current.user.id);
    if (!userRecord || !userRecord.passwordHash) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    const passwordValid = await this.hasher.verify(input.currentPassword, userRecord.passwordHash);
    if (!passwordValid) {
      throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
    }

    const executeDelete = async (tx: CoreDatabaseAdapter) => {
      await tx.sessions.deleteByUserId(userRecord.id);
      await tx.verificationTokens.deleteByUserAndPurpose(userRecord.id, 'email_verification');
      await tx.verificationTokens.deleteByUserAndPurpose(userRecord.id, 'password_reset');
      await tx.users.delete(userRecord.id);
    };

    if (db.transaction) {
      await db.transaction(executeDelete);
    } else {
      await executeDelete(db);
    }

    await this.events.emit('user:deleted', {
      userId: userRecord.id,
      timestamp: Date.now(),
    });

    return {
      deleted: true,
      clearCookie: serializeClearCookie(this.config.cookie),
    };
  }

  private async issueVerificationToken(
    userId: string,
    email: string,
    publicUser: PublicUser,
    purpose: 'email_verification' | 'password_reset',
    redirectTo?: string
  ): Promise<void> {
    const db = this.requireDatabase();
    const ttlSeconds =
      purpose === 'email_verification'
        ? this.config.tokens.emailVerificationExpiresInSeconds
        : this.config.tokens.passwordResetExpiresInSeconds;

    const rawToken = generateSecureToken(32);
    const tokenHash = hashTokenVerifier(rawToken);
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    await db.verificationTokens.create({
      id: generateId('tok'),
      userId,
      identifier: email,
      purpose,
      tokenHash,
      expiresAt,
    });

    const deliveryCtx = {
      user: publicUser,
      token: rawToken,
      expiresAt,
      ...(redirectTo !== undefined ? { redirectTo } : {}),
    };

    if (purpose === 'email_verification' && this.emailHooks?.sendVerificationEmail) {
      await this.emailHooks.sendVerificationEmail(deliveryCtx);
    } else if (purpose === 'password_reset' && this.emailHooks?.sendPasswordResetEmail) {
      await this.emailHooks.sendPasswordResetEmail(deliveryCtx);
    }
  }

  private async handleFailedSignIn(
    email: string,
    reason: string,
    ipAddress?: string
  ): Promise<void> {
    const status = this.bruteForce.recordFailure(email, ipAddress);
    const now = Date.now();
    await this.events.emit('security:login_failed', {
      email,
      reason,
      ...(ipAddress ? { ipAddress } : {}),
      attempts: status.attempts,
      timestamp: now,
    });
    if (status.suspicious) {
      await this.events.emit('security:suspicious', {
        reason: 'credential_stuffing_velocity',
        email,
        ...(ipAddress ? { ipAddress } : {}),
        timestamp: now,
      });
    }
  }

  private async enforceRateLimit(action: string, key: string): Promise<void> {
    if (!this.config.rateLimit.enabled) return;
    const hit = await this.rateLimitStore.increment(
      `${action}:${key}`,
      this.config.rateLimit.windowSeconds,
      this.config.rateLimit.maxRequests
    );
    if (!hit.allowed) {
      await this.events.emit('security:rate_limited', {
        action,
        key,
        retryAfterSeconds: hit.retryAfterSeconds,
        timestamp: Date.now(),
      });
      throw new SeaAuthSecurityError(
        'SECURITY_RATE_LIMITED',
        `Rate limit exceeded for "${action}". Retry after ${hit.retryAfterSeconds}s.`,
        { details: { action, retryAfterSeconds: hit.retryAfterSeconds } }
      );
    }
  }

  private async requireAuthenticatedSession(
    input: SessionLookupInput
  ): Promise<ValidatedSessionResult> {
    const validated = await this.sessions.validateSession(input);
    if (!validated) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }
    return validated;
  }

  private assertEmailPasswordEnabled(): void {
    if (!this.config.emailAndPassword.enabled) {
      throw new SeaAuthConfigError(
        'CONFIG_INVALID',
        'Email and password authentication is disabled in Sea Auth configuration.'
      );
    }
  }

  private requireDatabase(): CoreDatabaseAdapter {
    if (!isCoreDatabaseAdapter(this.config.database)) {
      throw new SeaAuthDatabaseError(
        'DATABASE_NOT_CONFIGURED',
        'A full CoreDatabaseAdapter (users, sessions, verificationTokens) is required for authentication operations.'
      );
    }
    return this.config.database;
  }

  private getDummyHash(): Promise<string> {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = Promise.resolve(
        this.hasher.hash('sea-auth-timing-mitigation-dummy-secret-value')
      );
    }
    return this.dummyHashPromise;
  }
}

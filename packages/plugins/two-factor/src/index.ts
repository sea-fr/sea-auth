import {
  MemoryRateLimitStore,
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  constantTimeEqual,
  definePlugin,
  generateRandomBytes,
  generateSecureToken,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  sha256Hex,
  toPublicUser,
  type CoreDatabaseAdapter,
  type MaybePromise,
  type PluginContext,
  type PublicSession,
  type PublicUser,
  type RateLimitStore,
  type SeaAuthPlugin,
} from 'sea-auth';
import {
  buildTotpUri,
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpSecret,
  verifyTotp,
  type TotpAlgorithm,
} from './totp';

export {
  buildTotpUri,
  decodeBase32,
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  generateHotp,
  generateTotp,
  generateTotpSecret,
  verifyTotp,
  type TotpAlgorithm,
  type TotpOptions,
} from './totp';

export interface TwoFactorRecord {
  readonly userId: string;
  readonly encryptedSecret: string;
  readonly enabled: boolean;
  readonly lastUsedStep: number | null;
  readonly backupCodeHashes: readonly string[];
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface TwoFactorChallengeRecord {
  readonly tokenHash: string;
  readonly userId: string;
  readonly expiresAt: Date;
}

export interface TwoFactorStore {
  get(userId: string): MaybePromise<TwoFactorRecord | null>;
  save(record: TwoFactorRecord): MaybePromise<void>;
  delete(userId: string): MaybePromise<void>;
  saveChallenge(record: TwoFactorChallengeRecord): MaybePromise<void>;
  consumeChallenge(tokenHash: string, now: Date): MaybePromise<TwoFactorChallengeRecord | null>;
}

export interface TwoFactorPluginOptions {
  /** Issuer label displayed in authenticator apps (e.g. `"Sea Auth"`). Defaults to `auth.config.appName`. */
  readonly issuer?: string;
  readonly digits?: 6 | 8;
  readonly period?: number;
  readonly algorithm?: TotpAlgorithm;
  /** Clock-skew tolerance in time steps (`+/- window`). Default: `1` (+/- 30s). */
  readonly window?: number;
  /** Number of single-use backup recovery codes issued on enrollment. Default: `10`. */
  readonly backupCodeCount?: number;
  /** Pending two-step login challenge lifetime in seconds. Default: `300`. */
  readonly challengeTtlSeconds?: number;
  /** Max failed 2FA verification attempts per 15 minutes before rate-limit lockout. Default: `5`. */
  readonly maxFailedAttempts?: number;
  readonly store?: TwoFactorStore;
  readonly rateLimitStore?: RateLimitStore;
}

export interface TwoFactorSetupResult {
  readonly secret: string;
  readonly uri: string;
}

export interface TwoFactorVerifyResult {
  readonly verified: true;
  readonly method: 'totp' | 'backup_code';
  readonly remainingBackupCodes: number;
}

export interface TwoFactorChallengeVerifyResult extends TwoFactorVerifyResult {
  readonly user: PublicUser;
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
}

export interface TwoFactorStatus {
  readonly enabled: boolean;
  readonly remainingBackupCodes: number;
}

export type TwoFactorExtension = {
  setup(userId: string, accountName?: string): Promise<TwoFactorSetupResult>;
  confirmSetup(userId: string, code: string): Promise<{ readonly enabled: true; readonly backupCodes: readonly string[] }>;
  verifyCode(userId: string, code: string): Promise<TwoFactorVerifyResult>;
  createChallenge(userId: string): Promise<{ readonly challengeToken: string; readonly expiresAt: Date }>;
  verifyChallenge(input: {
    readonly challengeToken: string;
    readonly code: string;
    readonly ipAddress?: string;
    readonly userAgent?: string;
  }): Promise<TwoFactorChallengeVerifyResult>;
  regenerateBackupCodes(userId: string, currentCode: string): Promise<{ readonly backupCodes: readonly string[] }>;
  disable(userId: string, currentCode: string): Promise<{ readonly disabled: true }>;
  getStatus(userId: string): Promise<TwoFactorStatus>;
};

const BACKUP_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // excludes ambiguous 0/O/1/I

function generateBackupCodes(count: number): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const bytes = generateRandomBytes(8);
    let raw = '';
    for (const b of bytes) {
      raw += BACKUP_ALPHABET[b % BACKUP_ALPHABET.length];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

function normalizeBackupCode(input: string): string {
  return input.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashBackupCode(secret: string, userId: string, rawCode: string): string {
  return sha256Hex(`sea-auth:2fa:backup:${secret}:${userId}:${normalizeBackupCode(rawCode)}`);
}

export function createMemoryTwoFactorStore(): TwoFactorStore {
  const records = new Map<string, TwoFactorRecord>();
  const challenges = new Map<string, TwoFactorChallengeRecord>();

  return {
    get: (userId) => records.get(userId) ?? null,
    save: (record) => {
      records.set(record.userId, record);
    },
    delete: (userId) => {
      records.delete(userId);
    },
    saveChallenge: (record) => {
      challenges.set(record.tokenHash, record);
    },
    consumeChallenge: (tokenHash, now) => {
      const existing = challenges.get(tokenHash);
      if (!existing) return null;
      challenges.delete(tokenHash);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    },
  };
}

/**
 * Official RFC 6238 Two-Factor Authentication (TOTP + Hashed Backup Recovery Codes) plugin for Sea Auth.
 */
export function twoFactorPlugin(
  options: TwoFactorPluginOptions = {}
): SeaAuthPlugin<'two-factor', TwoFactorPluginOptions, TwoFactorExtension> {
  const store = options.store ?? createMemoryTwoFactorStore();
  const rateLimitStore = options.rateLimitStore ?? new MemoryRateLimitStore();
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const algorithm = options.algorithm ?? 'SHA-1';
  const windowSize = options.window ?? 1;
  const backupCodeCount = options.backupCodeCount ?? 10;
  const challengeTtlSeconds = options.challengeTtlSeconds ?? 300;
  const maxFailedAttempts = options.maxFailedAttempts ?? 5;

  let runtimeCtx: PluginContext | undefined;
  let sessionManager: SessionManager | undefined;
  let extensionRef: TwoFactorExtension | undefined;

  function requireRuntime(): { ctx: PluginContext; db: CoreDatabaseAdapter; sessions: SessionManager; masterSecret: string } {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'Two-Factor plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db)) {
      throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'Two-Factor plugin requires a CoreDatabaseAdapter.');
    }
    const masterSecret = runtimeCtx.config.secret ?? 'sea-auth-dev-2fa-encryption-secret';
    return { ctx: runtimeCtx, db, sessions: sessionManager, masterSecret };
  }

  async function requireAuthenticatedUserId(headers: Headers): Promise<{ userId: string; email: string }> {
    const { sessions } = requireRuntime();
    const current = await sessions.validateSession({ headers });
    if (!current) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }
    return { userId: current.user.id, email: current.user.email };
  }

  function createExtension(ctx: PluginContext): TwoFactorExtension {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'Two-Factor plugin requires a CoreDatabaseAdapter.');
        }
        return db;
      },
      events: ctx.events,
    });

    const ext: TwoFactorExtension = {
      async setup(userId: string, accountName?: string): Promise<TwoFactorSetupResult> {
        const { db, masterSecret } = requireRuntime();
        const user = await db.users.findById(userId);
        if (!user) {
          throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
        }

        const secret = generateTotpSecret(20);
        const encryptedSecret = await encryptTotpSecret(secret, masterSecret);
        const now = new Date();

        await store.save({
          userId,
          encryptedSecret,
          enabled: false,
          lastUsedStep: null,
          backupCodeHashes: [],
          createdAt: now,
          updatedAt: now,
        });

        const uri = buildTotpUri({
          issuer: options.issuer ?? ctx.config.appName,
          accountName: accountName ?? user.email,
          secret,
          digits,
          period,
          algorithm,
        });

        return { secret, uri };
      },

      async confirmSetup(userId: string, code: string) {
        const { masterSecret } = requireRuntime();
        const record = await store.get(userId);
        if (!record) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Two-factor setup has not been initiated.');
        }

        const secret = await decryptTotpSecret(record.encryptedSecret, masterSecret);
        const check = await verifyTotp(secret, code, { digits, period, algorithm, window: windowSize });
        if (!check.valid || check.step === undefined) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid authenticator verification code.');
        }

        const backupCodes = generateBackupCodes(backupCodeCount);
        const backupCodeHashes = backupCodes.map((c) => hashBackupCode(masterSecret, userId, c));

        await store.save({
          ...record,
          enabled: true,
          lastUsedStep: check.step,
          backupCodeHashes,
          updatedAt: new Date(),
        });

        return { enabled: true as const, backupCodes };
      },

      async verifyCode(userId: string, code: string): Promise<TwoFactorVerifyResult> {
        const { masterSecret } = requireRuntime();
        const record = await store.get(userId);
        if (!record || !record.enabled) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Two-factor authentication is not enabled.');
        }

        const rateKey = `2fa:verify:${userId}`;
        const secret = await decryptTotpSecret(record.encryptedSecret, masterSecret);

        // 1. Try RFC 6238 TOTP verification with strict replay prevention
        const totpCheck = await verifyTotp(secret, code, { digits, period, algorithm, window: windowSize });
        if (totpCheck.valid && totpCheck.step !== undefined) {
          if (record.lastUsedStep !== null && totpCheck.step <= record.lastUsedStep) {
            throw new SeaAuthAuthenticationError(
              'AUTH_TOKEN_REPLAYED',
              'This verification code has already been used. Wait for the next code.'
            );
          }

          await store.save({
            ...record,
            lastUsedStep: totpCheck.step,
            updatedAt: new Date(),
          });
          await rateLimitStore.reset(rateKey);

          return {
            verified: true,
            method: 'totp',
            remainingBackupCodes: record.backupCodeHashes.length,
          };
        }

        // 2. Try single-use hashed backup recovery code
        const candidateHash = hashBackupCode(masterSecret, userId, code);
        let matchedIdx = -1;
        for (let i = 0; i < record.backupCodeHashes.length; i += 1) {
          if (constantTimeEqual(candidateHash, record.backupCodeHashes[i]!)) {
            matchedIdx = i;
          }
        }

        if (matchedIdx !== -1) {
          const remaining = record.backupCodeHashes.filter((_, idx) => idx !== matchedIdx);
          await store.save({
            ...record,
            backupCodeHashes: remaining,
            updatedAt: new Date(),
          });
          await rateLimitStore.reset(rateKey);

          return {
            verified: true,
            method: 'backup_code',
            remainingBackupCodes: remaining.length,
          };
        }

        // 3. Record failed attempt for brute-force protection
        const hit = await rateLimitStore.increment(rateKey, 900, maxFailedAttempts - 1);
        if (!hit.allowed) {
          throw new SeaAuthSecurityError('SECURITY_RATE_LIMITED');
        }
        throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid two-factor authentication code.');
      },

      async createChallenge(userId: string) {
        const record = await store.get(userId);
        if (!record || !record.enabled) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Two-factor authentication is not enabled.');
        }
        const challengeToken = generateSecureToken(32);
        const expiresAt = new Date(Date.now() + challengeTtlSeconds * 1000);
        await store.saveChallenge({
          tokenHash: hashTokenVerifier(challengeToken),
          userId,
          expiresAt,
        });
        return { challengeToken, expiresAt };
      },

      async verifyChallenge(input) {
        const { db, sessions } = requireRuntime();
        const challenge = await store.consumeChallenge(hashTokenVerifier(input.challengeToken), new Date());
        if (!challenge) {
          throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Two-factor challenge is invalid or expired.');
        }

        const verified = await ext.verifyCode(challenge.userId, input.code);
        const userRecord = await db.users.findById(challenge.userId);
        if (!userRecord) {
          throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
        }

        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
          metadata: { authMethod: 'two-factor', twoFactorVerified: true, twoFactorMethod: verified.method },
        });

        return {
          ...verified,
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
        };
      },

      async regenerateBackupCodes(userId: string, currentCode: string) {
        const { masterSecret } = requireRuntime();
        await ext.verifyCode(userId, currentCode);
        const record = await store.get(userId);
        if (!record) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Two-factor authentication is not enabled.');
        }
        const backupCodes = generateBackupCodes(backupCodeCount);
        const backupCodeHashes = backupCodes.map((c) => hashBackupCode(masterSecret, userId, c));
        await store.save({
          ...record,
          backupCodeHashes,
          updatedAt: new Date(),
        });
        return { backupCodes };
      },

      async disable(userId: string, currentCode: string) {
        await ext.verifyCode(userId, currentCode);
        await store.delete(userId);
        return { disabled: true as const };
      },

      async getStatus(userId: string): Promise<TwoFactorStatus> {
        const record = await store.get(userId);
        return {
          enabled: record?.enabled === true,
          remainingBackupCodes: record?.enabled ? record.backupCodeHashes.length : 0,
        };
      },
    };

    extensionRef = ext;
    return ext;
  }

  return definePlugin({
    id: 'two-factor',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    extend: createExtension,
    routes: [
      {
        method: 'POST',
        path: '/two-factor/setup',
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId, email } = await requireAuthenticatedUserId(reqCtx.headers);
          const result = await extensionRef!.setup(userId, email);
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/two-factor/verify-setup',
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId } = await requireAuthenticatedUserId(reqCtx.headers);
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (typeof body['code'] !== 'string') {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Field "code" is required.');
          }
          const result = await extensionRef!.confirmSetup(userId, body['code']);
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/two-factor/verify',
        handler: async (reqCtx) => {
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (typeof body['challengeToken'] !== 'string' || typeof body['code'] !== 'string') {
            throw new SeaAuthValidationError(
              'VALIDATION_FAILED',
              'Fields "challengeToken" and "code" are required.'
            );
          }
          const result = await extensionRef!.verifyChallenge({
            challengeToken: body['challengeToken'],
            code: body['code'],
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
            ...(reqCtx.userAgent !== undefined ? { userAgent: reqCtx.userAgent } : {}),
          });
          return new Response(
            JSON.stringify({
              verified: true,
              method: result.method,
              remainingBackupCodes: result.remainingBackupCodes,
              user: result.user,
              session: result.session,
            }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json; charset=utf-8',
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            }
          );
        },
      },
      {
        method: 'POST',
        path: '/two-factor/disable',
        requireAuth: true,
        handler: async (reqCtx) => {
          const { userId } = await requireAuthenticatedUserId(reqCtx.headers);
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (typeof body['code'] !== 'string') {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Field "code" is required.');
          }
          const result = await extensionRef!.disable(userId, body['code']);
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
    ],
  });
}

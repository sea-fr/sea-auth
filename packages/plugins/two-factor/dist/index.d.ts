import { type MaybePromise, type PublicSession, type PublicUser, type RateLimitStore, type SeaAuthPlugin } from 'sea-auth';
import { type TotpAlgorithm } from './totp';
export { buildTotpUri, decodeBase32, decryptTotpSecret, encodeBase32, encryptTotpSecret, generateHotp, generateTotp, generateTotpSecret, verifyTotp, type TotpAlgorithm, type TotpOptions, } from './totp';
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
    confirmSetup(userId: string, code: string): Promise<{
        readonly enabled: true;
        readonly backupCodes: readonly string[];
    }>;
    verifyCode(userId: string, code: string): Promise<TwoFactorVerifyResult>;
    createChallenge(userId: string): Promise<{
        readonly challengeToken: string;
        readonly expiresAt: Date;
    }>;
    verifyChallenge(input: {
        readonly challengeToken: string;
        readonly code: string;
        readonly ipAddress?: string;
        readonly userAgent?: string;
    }): Promise<TwoFactorChallengeVerifyResult>;
    regenerateBackupCodes(userId: string, currentCode: string): Promise<{
        readonly backupCodes: readonly string[];
    }>;
    disable(userId: string, currentCode: string): Promise<{
        readonly disabled: true;
    }>;
    getStatus(userId: string): Promise<TwoFactorStatus>;
};
export declare function createMemoryTwoFactorStore(): TwoFactorStore;
/**
 * Official RFC 6238 Two-Factor Authentication (TOTP + Hashed Backup Recovery Codes) plugin for Sea Auth.
 */
export declare function twoFactorPlugin(options?: TwoFactorPluginOptions): SeaAuthPlugin<'two-factor', TwoFactorPluginOptions, TwoFactorExtension>;
//# sourceMappingURL=index.d.ts.map
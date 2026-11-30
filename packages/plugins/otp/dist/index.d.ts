import { type MaybePromise, type PublicSession, type PublicUser, type RateLimitStore, type SeaAuthPlugin } from 'sea-auth';
export type OtpChannel = 'email' | 'phone';
export type OtpPurpose = 'sign_in' | 'verify_contact' | 'step_up';
export interface OtpChallengeRecord {
    readonly id: string;
    readonly channel: OtpChannel;
    readonly identifier: string;
    readonly purpose: OtpPurpose;
    readonly salt: string;
    readonly codeHash: string;
    readonly attempts: number;
    readonly maxAttempts: number;
    readonly expiresAt: Date;
    readonly createdAt: Date;
    readonly consumedAt: Date | null;
}
export interface OtpStore {
    save(record: OtpChallengeRecord): MaybePromise<void>;
    findLatest(channel: OtpChannel, identifier: string, purpose: OtpPurpose): MaybePromise<OtpChallengeRecord | null>;
    incrementAttempts(id: string): MaybePromise<OtpChallengeRecord | null>;
    markConsumed(id: string, now: Date): MaybePromise<boolean>;
    deleteActive(channel: OtpChannel, identifier: string, purpose: OtpPurpose): MaybePromise<void>;
}
export interface OtpDeliveryContext {
    readonly channel: OtpChannel;
    readonly identifier: string;
    readonly code: string;
    readonly purpose: OtpPurpose;
    readonly expiresAt: Date;
}
export interface OtpPluginOptions {
    readonly sendEmailOtp?: (ctx: OtpDeliveryContext) => MaybePromise<void>;
    readonly sendPhoneOtp?: (ctx: OtpDeliveryContext) => MaybePromise<void>;
    /** Number of numeric digits in OTP code (4–10). Default: `6`. */
    readonly digits?: number;
    /** OTP TTL in seconds. Default: `300` (5 minutes). */
    readonly expiresInSeconds?: number;
    /** Max incorrect attempts before invalidation. Default: `5`. */
    readonly maxAttempts?: number;
    /** Minimum cooldown between consecutive sends to the same identifier. Default: `30` seconds. */
    readonly resendCooldownSeconds?: number;
    /** Auto-create user on verified OTP sign-in. Default: `true`. */
    readonly autoCreateUser?: boolean;
    readonly store?: OtpStore;
    readonly rateLimitStore?: RateLimitStore;
    readonly maxSendsPerHour?: number;
}
export interface SendOtpInput {
    readonly channel: OtpChannel;
    readonly identifier: string;
    readonly purpose?: OtpPurpose;
    readonly ipAddress?: string;
}
export interface VerifyOtpInput {
    readonly channel: OtpChannel;
    readonly identifier: string;
    readonly code: string;
    readonly purpose?: OtpPurpose;
    readonly ipAddress?: string;
    readonly userAgent?: string;
}
export interface VerifyOtpResult {
    readonly verified: true;
    readonly user?: PublicUser;
    readonly session?: PublicSession;
    readonly token?: string;
    readonly setCookie?: string;
    readonly isNewUser?: boolean;
}
export type OtpExtension = {
    send(input: SendOtpInput): Promise<{
        readonly accepted: true;
    }>;
    verify(input: VerifyOtpInput): Promise<VerifyOtpResult>;
};
/**
 * Normalizes and validates an international E.164 phone number (e.g. `+628123456789`).
 */
export declare function normalizeAndValidatePhone(raw: string): string;
/**
 * Generates an unbiased numeric OTP using rejection sampling over CSPRNG bytes.
 */
export declare function generateNumericOtp(digits?: number): string;
export declare function createMemoryOtpStore(): OtpStore;
/**
 * Official Email OTP & Phone OTP plugin for Sea Auth.
 */
export declare function otpPlugin(options: OtpPluginOptions): SeaAuthPlugin<'otp', OtpPluginOptions, OtpExtension>;
/** Convenience preset configuring Email OTP only. */
export declare function emailOtpPlugin(options: Omit<OtpPluginOptions, 'sendPhoneOtp'> & Required<Pick<OtpPluginOptions, 'sendEmailOtp'>>): SeaAuthPlugin<"otp", OtpPluginOptions, OtpExtension>;
/** Convenience preset configuring Phone OTP only. */
export declare function phoneOtpPlugin(options: Omit<OtpPluginOptions, 'sendEmailOtp'> & Required<Pick<OtpPluginOptions, 'sendPhoneOtp'>>): SeaAuthPlugin<"otp", OtpPluginOptions, OtpExtension>;
//# sourceMappingURL=index.d.ts.map
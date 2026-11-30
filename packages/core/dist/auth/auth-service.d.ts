import type { EmailHooksConfig, ResolvedSeaAuthConfig } from '../config/config';
import type { SeaAuthEventBus } from '../events/event-bus';
import type { PluginManager } from '../plugins/plugin-manager';
import { type HeadersInput } from '../security/cookies';
import { type PasswordHasher } from '../security/password';
import { type RateLimitStore } from '../security/rate-limiter';
import type { DeepReadonly, MaybePromise, PublicSession, PublicUser } from '../types/common';
import { SessionManager, type RefreshSessionInput, type RefreshedSessionResult, type SessionLookupInput, type ValidatedSessionResult } from './session-manager';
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
export declare class CoreAuthService {
    private readonly config;
    private readonly events;
    private readonly plugins;
    private readonly hasher;
    private readonly passwordPolicy;
    private readonly rateLimitStore;
    private readonly bruteForce;
    private readonly emailHooks;
    readonly sessions: SessionManager;
    private dummyHashPromise;
    constructor(deps: AuthServiceDeps);
    getPasswordHasher(): PasswordHasher;
    signUp(input: SignUpInput): Promise<SignUpResult>;
    signIn(input: SignInInput): Promise<SignInResult>;
    signOut(input: SessionLookupInput): Promise<SignOutResult>;
    getSession(input: SessionLookupInput): Promise<ValidatedSessionResult | null>;
    getUser(input: SessionLookupInput): Promise<PublicUser | null>;
    refreshSession(input: RefreshSessionInput): Promise<RefreshedSessionResult>;
    listSessions(input: SessionLookupInput): Promise<readonly PublicSession[]>;
    revokeSession(input: RevokeSessionInput): Promise<boolean>;
    revokeAllSessions(input: RevokeAllSessionsInput): Promise<number>;
    changePassword(input: ChangePasswordInput): Promise<ChangePasswordResult>;
    requestPasswordReset(input: RequestPasswordResetInput): Promise<RequestPasswordResetResult>;
    resetPassword(input: ResetPasswordInput): Promise<ResetPasswordResult>;
    requestEmailVerification(input: RequestEmailVerificationInput): Promise<{
        readonly accepted: true;
    }>;
    verifyEmail(input: VerifyEmailInput): Promise<VerifyEmailResult>;
    updateAccount(input: UpdateAccountInput): Promise<PublicUser>;
    deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult>;
    private issueVerificationToken;
    private handleFailedSignIn;
    private enforceRateLimit;
    private requireAuthenticatedSession;
    private assertEmailPasswordEnabled;
    private requireDatabase;
    private getDummyHash;
}
//# sourceMappingURL=auth-service.d.ts.map
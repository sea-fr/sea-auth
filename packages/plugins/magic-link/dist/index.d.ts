import { type MaybePromise, type PublicSession, type PublicUser, type RateLimitStore, type SeaAuthPlugin } from 'sea-auth';
export interface MagicLinkTokenRecord {
    readonly id: string;
    readonly email: string;
    readonly name?: string | null;
    readonly tokenHash: string;
    readonly redirectTo?: string;
    readonly expiresAt: Date;
    readonly consumedAt: Date | null;
}
export interface MagicLinkStore {
    create(record: MagicLinkTokenRecord): MaybePromise<void>;
    /** Atomically marks a valid unconsumed token as consumed and returns it, or `null` if invalid/expired/replayed. */
    consumeByTokenHash(tokenHash: string, now: Date): MaybePromise<MagicLinkTokenRecord | null>;
    findByTokenHash(tokenHash: string): MaybePromise<MagicLinkTokenRecord | null>;
    deleteByEmail(email: string): MaybePromise<void>;
}
export interface MagicLinkDeliveryContext {
    readonly email: string;
    readonly token: string;
    readonly url: string;
    readonly expiresAt: Date;
    readonly redirectTo?: string;
}
export interface MagicLinkPluginOptions {
    /** Required callback responsible for delivering the magic link email to the user. */
    readonly sendMagicLink: (ctx: MagicLinkDeliveryContext) => MaybePromise<void>;
    /** Base verification URL used to build `ctx.url` (e.g. `https://app.example.com/api/auth/magic-link/verify`). */
    readonly verifyUrl?: string;
    /** Token lifetime in seconds. Default: `900` (15 minutes). */
    readonly expiresInSeconds?: number;
    /** Automatically create a new user account when email is not yet registered. Default: `true`. */
    readonly autoCreateUser?: boolean;
    readonly store?: MagicLinkStore;
    readonly rateLimitStore?: RateLimitStore;
    /** Max magic-link requests per email+IP window. Default: `5` per 15 minutes. */
    readonly maxRequestsPerWindow?: number;
    readonly rateLimitWindowSeconds?: number;
}
export interface RequestMagicLinkInput {
    readonly email: string;
    readonly name?: string | null;
    readonly redirectTo?: string;
    readonly ipAddress?: string;
}
export interface VerifyMagicLinkInput {
    readonly token: string;
    readonly ipAddress?: string;
    readonly userAgent?: string;
}
export interface VerifyMagicLinkResult {
    readonly user: PublicUser;
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
    readonly isNewUser: boolean;
    readonly redirectTo?: string;
}
export type MagicLinkExtension = {
    request(input: RequestMagicLinkInput): Promise<{
        readonly accepted: true;
    }>;
    verify(input: VerifyMagicLinkInput): Promise<VerifyMagicLinkResult>;
};
export declare function createMemoryMagicLinkStore(): MagicLinkStore;
/**
 * Official Passwordless Magic Link plugin for Sea Auth.
 */
export declare function magicLinkPlugin(options: MagicLinkPluginOptions): SeaAuthPlugin<'magic-link', MagicLinkPluginOptions, MagicLinkExtension>;
//# sourceMappingURL=index.d.ts.map
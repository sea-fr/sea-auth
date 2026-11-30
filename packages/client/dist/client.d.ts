import type { AuthClientResult, ChangePasswordInput, ChangePasswordResponse, ClientFetchTransport, ClientUser, DeleteAccountInput, ForgotPasswordInput, HealthResponse, ListSessionsResponse, MagicLinkRequestInput, OtpSendEmailInput, OtpSendPhoneInput, OtpVerifyEmailInput, OtpVerifyPhoneInput, PluginExtensionMap, RbacAddMemberInput, RbacCheckInput, RbacCreateOrganizationInput, RefreshSessionResponse, RequestOptions, ResetPasswordInput, RevokeAllSessionsResponse, RevokeSessionResponse, SeaAuthClientOptions, SeaAuthClientPlugin, SessionListener, SessionResponse, SessionSnapshot, SignInInput, SignInResponse, SignOutResponse, SignUpInput, SignUpResponse, TwoFactorDisableInput, TwoFactorVerifyInput, UpdateAccountInput } from './types';
export interface ReactiveSessionStore {
    readonly getSnapshot: () => SessionSnapshot;
    readonly subscribe: (listener: SessionListener) => () => void;
    readonly refresh: (options?: RequestOptions) => Promise<AuthClientResult<SessionResponse>>;
}
export interface SeaAuthClient<TPlugins extends readonly SeaAuthClientPlugin[] = readonly []> {
    readonly $fetch: ClientFetchTransport['request'];
    readonly buildUrl: ClientFetchTransport['buildUrl'];
    readonly setBearerToken: ClientFetchTransport['setBearerToken'];
    readonly getBearerToken: ClientFetchTransport['getBearerToken'];
    /** Framework-agnostic reactive session store (compatible with React useSyncExternalStore, Svelte, Vue, Solid). */
    readonly session: ReactiveSessionStore;
    readonly health: (options?: RequestOptions) => Promise<AuthClientResult<HealthResponse>>;
    readonly signUp: (input: SignUpInput, options?: RequestOptions) => Promise<AuthClientResult<SignUpResponse>>;
    readonly signIn: (input: SignInInput, options?: RequestOptions) => Promise<AuthClientResult<SignInResponse>>;
    readonly signOut: (options?: RequestOptions) => Promise<AuthClientResult<SignOutResponse>>;
    readonly getSession: (options?: RequestOptions) => Promise<AuthClientResult<SessionResponse>>;
    readonly refreshSession: (input?: {
        readonly rotateToken?: boolean;
    }, options?: RequestOptions) => Promise<AuthClientResult<RefreshSessionResponse>>;
    readonly listSessions: (options?: RequestOptions) => Promise<AuthClientResult<ListSessionsResponse>>;
    readonly revokeSession: (sessionId: string, options?: RequestOptions) => Promise<AuthClientResult<RevokeSessionResponse>>;
    readonly revokeAllSessions: (input?: {
        readonly exceptCurrent?: boolean;
    }, options?: RequestOptions) => Promise<AuthClientResult<RevokeAllSessionsResponse>>;
    readonly updateAccount: (input: UpdateAccountInput, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly deleteAccount: (input: DeleteAccountInput, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly deleted: boolean;
    }>>;
    readonly changePassword: (input: ChangePasswordInput, options?: RequestOptions) => Promise<AuthClientResult<ChangePasswordResponse>>;
    readonly forgotPassword: (input: ForgotPasswordInput, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly accepted: boolean;
    }>>;
    readonly resetPassword: (input: ResetPasswordInput, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly reset: boolean;
        readonly revokedSessions?: number;
    }>>;
    readonly requestEmailVerification: (input?: {
        readonly email?: string;
        readonly redirectTo?: string;
    }, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly accepted: boolean;
    }>>;
    readonly verifyEmail: (input: {
        readonly token: string;
    }, options?: RequestOptions) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly oauth: {
        readonly getAuthorizationUrl: (provider: string, params?: {
            readonly redirectTo?: string;
        }) => string;
    };
    readonly magicLink: {
        readonly request: (input: MagicLinkRequestInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verify: (input: {
            readonly token: string;
        }, options?: RequestOptions) => Promise<AuthClientResult<SignInResponse>>;
    };
    readonly otp: {
        readonly sendEmail: (input: OtpSendEmailInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verifyEmail: (input: OtpVerifyEmailInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly sendPhone: (input: OtpSendPhoneInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verifyPhone: (input: OtpVerifyPhoneInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
    };
    readonly twoFactor: {
        readonly setup: (options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verifySetup: (input: {
            readonly code: string;
        }, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verify: (input: TwoFactorVerifyInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly disable: (input: TwoFactorDisableInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
    };
    readonly passkey: {
        readonly getRegistrationOptions: (options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verifyRegistration: (input: Readonly<Record<string, unknown>>, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly getAuthenticationOptions: (input?: {
            readonly email?: string;
        }, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly verifyAuthentication: (input: Readonly<Record<string, unknown>>, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly list: (options?: RequestOptions) => Promise<AuthClientResult<{
            readonly passkeys: readonly Record<string, unknown>[];
        }>>;
    };
    readonly rbac: {
        readonly listOrganizations: (options?: RequestOptions) => Promise<AuthClientResult<{
            readonly organizations: readonly Record<string, unknown>[];
        }>>;
        readonly createOrganization: (input: RbacCreateOrganizationInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly check: (input: RbacCheckInput, options?: RequestOptions) => Promise<AuthClientResult<{
            readonly decision: Record<string, unknown>;
        }>>;
        readonly addMember: (input: RbacAddMemberInput, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
        readonly acceptInvitation: (input: {
            readonly token: string;
        }, options?: RequestOptions) => Promise<AuthClientResult<Record<string, unknown>>>;
    };
    /** Registered custom client plugins keyed by plugin id. */
    readonly ext: PluginExtensionMap<TPlugins>;
}
/**
 * Helper for creating strictly typed custom `@sea-auth/client` plugins.
 */
export declare function createClientPlugin<TId extends string, TExtension extends Readonly<Record<string, unknown>>>(plugin: SeaAuthClientPlugin<TId, TExtension>): SeaAuthClientPlugin<TId, TExtension>;
/**
 * Unwraps an `AuthClientResult<T>` into `T`, throwing `SeaAuthClientError` on failure.
 */
export declare function unwrapResult<T>(result: AuthClientResult<T>): T;
/**
 * Creates a typed, cookie-first, SSR-safe Sea Auth Fetch client.
 */
export declare function createAuthClient<const TPlugins extends readonly SeaAuthClientPlugin[] = readonly []>(options?: SeaAuthClientOptions<TPlugins>): SeaAuthClient<TPlugins>;
//# sourceMappingURL=client.d.ts.map
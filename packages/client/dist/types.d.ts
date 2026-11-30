import type { SeaAuthClientError } from './errors';
export type ClientHttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type HeaderRecord = Readonly<Record<string, string>>;
export type HeadersInput = Headers | HeaderRecord | readonly (readonly [string, string])[];
export type HeadersFactory = () => HeadersInput | Promise<HeadersInput>;
export interface ClientUser {
    readonly id: string;
    readonly email: string;
    readonly emailVerified: boolean;
    readonly name: string | null;
    readonly metadata: Readonly<Record<string, unknown>>;
    readonly createdAt: string;
    readonly updatedAt: string;
}
export interface ClientSession {
    readonly id: string;
    readonly userId: string;
    readonly expiresAt: string;
    readonly absoluteExpiresAt?: string;
    readonly createdAt: string;
    readonly updatedAt: string;
    readonly ipAddress?: string | null;
    readonly userAgent?: string | null;
    readonly device?: Readonly<Record<string, unknown>> | null;
}
export interface SessionSnapshot {
    readonly status: 'idle' | 'loading' | 'authenticated' | 'unauthenticated';
    readonly user: ClientUser | null;
    readonly session: ClientSession | null;
    readonly error: SeaAuthClientError | null;
    readonly updatedAt: number | null;
}
export type SessionListener = (snapshot: SessionSnapshot) => void;
export interface RequestOptions {
    readonly headers?: HeadersInput;
    readonly query?: Readonly<Record<string, string | number | boolean | undefined>>;
    readonly signal?: AbortSignal;
    readonly timeoutMs?: number;
    readonly credentials?: RequestCredentials;
    readonly throwOnError?: boolean;
}
export interface ClientRequestContext {
    readonly url: string;
    readonly method: ClientHttpMethod;
    readonly headers: Headers;
    readonly credentials: RequestCredentials;
}
export type AuthClientSuccess<T> = {
    readonly data: T;
    readonly error: null;
    readonly response: Response;
};
export type AuthClientFailure = {
    readonly data: null;
    readonly error: SeaAuthClientError;
    readonly response: Response | null;
};
export type AuthClientResult<T> = AuthClientSuccess<T> | AuthClientFailure;
export interface ClientFetchTransport {
    request<T>(method: ClientHttpMethod, path: string, body?: unknown, options?: RequestOptions): Promise<AuthClientResult<T>>;
    buildUrl(path: string, query?: Readonly<Record<string, string | number | boolean | undefined>>): string;
    setBearerToken(token: string | null): void;
    getBearerToken(): string | null;
}
export interface SeaAuthClientPlugin<TId extends string = string, TExtension extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>> {
    readonly id: TId;
    readonly create: (transport: ClientFetchTransport) => TExtension;
}
export interface SeaAuthClientOptions<TPlugins extends readonly SeaAuthClientPlugin[] = readonly SeaAuthClientPlugin[]> {
    /**
     * Optional origin/base URL (e.g. `'https://auth.example.com'`).
     * Omit in browser apps to issue same-origin relative requests (e.g. `'/api/auth/session'`).
     * Required in SSR / Node.js when calling a remote origin unless a custom `fetch` handles relative URLs.
     */
    readonly baseURL?: string;
    /**
     * Mounted Sea Auth base path. Defaults to `'/api/auth'`.
     */
    readonly basePath?: string;
    /**
     * Fetch credentials mode. Defaults to `'include'` for cookie-first authentication.
     */
    readonly credentials?: RequestCredentials;
    /**
     * Static headers or an async/sync factory invoked per request (ideal for SSR cookie forwarding or CSRF tokens).
     */
    readonly headers?: HeadersInput | HeadersFactory;
    /**
     * Custom Web Standard `fetch` implementation (ideal for SvelteKit/Seakit `event.fetch`, SSR, or tests).
     */
    readonly fetch?: typeof fetch;
    /**
     * Default request timeout in milliseconds. Defaults to `15000`.
     */
    readonly timeoutMs?: number;
    /**
     * When `true`, methods throw `SeaAuthClientError` instead of returning `{ data: null, error }`.
     * Defaults to `false` (ergonomic `{ data, error }` tuple).
     */
    readonly throwOnError?: boolean;
    /**
     * Optional lifecycle hooks for logging, telemetry, or request mutation.
     */
    readonly onRequest?: (ctx: ClientRequestContext) => void | Promise<void>;
    readonly onResponse?: (response: Response, ctx: ClientRequestContext) => void | Promise<void>;
    readonly onError?: (error: SeaAuthClientError, ctx: ClientRequestContext) => void | Promise<void>;
    /**
     * Optional extensible client plugins attached under `client.ext[plugin.id]`.
     */
    readonly plugins?: TPlugins;
}
export interface HealthResponse {
    readonly ok: boolean;
    readonly state: string;
    readonly version: string;
}
export interface SignUpInput {
    readonly email: string;
    readonly password: string;
    readonly name?: string | null;
    readonly metadata?: Readonly<Record<string, unknown>>;
    readonly redirectTo?: string;
}
export interface SignUpResponse {
    readonly user: ClientUser;
    readonly session: ClientSession | null;
    readonly requiresEmailVerification: boolean;
    readonly token?: string;
}
export interface SignInInput {
    readonly email: string;
    readonly password: string;
}
export interface SignInResponse {
    readonly user: ClientUser;
    readonly session: ClientSession;
    readonly token?: string;
}
export interface SignOutResponse {
    readonly revoked: boolean;
}
export interface SessionResponse {
    readonly session: ClientSession | null;
    readonly user: ClientUser | null;
    readonly refreshed?: boolean;
}
export interface RefreshSessionResponse {
    readonly session: ClientSession;
    readonly user: ClientUser;
    readonly rotated: boolean;
    readonly token?: string;
}
export interface ListSessionsResponse {
    readonly sessions: readonly ClientSession[];
}
export interface RevokeSessionResponse {
    readonly revoked: boolean;
}
export interface RevokeAllSessionsResponse {
    readonly revokedCount: number;
}
export interface ChangePasswordInput {
    readonly currentPassword: string;
    readonly newPassword: string;
    readonly revokeOtherSessions?: boolean;
}
export interface ChangePasswordResponse {
    readonly session: ClientSession;
    readonly revokedOtherSessions: number;
    readonly token?: string;
}
export interface ForgotPasswordInput {
    readonly email: string;
    readonly redirectTo?: string;
}
export interface ResetPasswordInput {
    readonly token: string;
    readonly newPassword: string;
}
export interface UpdateAccountInput {
    readonly name?: string | null;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
export interface DeleteAccountInput {
    readonly currentPassword: string;
}
export interface MagicLinkRequestInput {
    readonly email: string;
    readonly redirectTo?: string;
}
export interface OtpSendEmailInput {
    readonly email: string;
    readonly purpose?: string;
}
export interface OtpVerifyEmailInput {
    readonly email: string;
    readonly code: string;
    readonly purpose?: string;
}
export interface OtpSendPhoneInput {
    readonly phone: string;
    readonly purpose?: string;
}
export interface OtpVerifyPhoneInput {
    readonly phone: string;
    readonly code: string;
    readonly purpose?: string;
}
export interface TwoFactorVerifyInput {
    readonly challengeToken: string;
    readonly code?: string;
    readonly backupCode?: string;
}
export interface TwoFactorDisableInput {
    readonly currentPassword: string;
    readonly code?: string;
    readonly backupCode?: string;
}
export interface RbacCheckInput {
    readonly permission: string;
    readonly organizationId?: string;
    readonly teamId?: string;
    readonly resource?: Readonly<{
        readonly id?: string;
        readonly type?: string;
        readonly organizationId?: string;
        readonly ownerId?: string;
        readonly attributes?: Readonly<Record<string, unknown>>;
    }>;
}
export interface RbacCreateOrganizationInput {
    readonly name: string;
    readonly slug?: string;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
export interface RbacAddMemberInput {
    readonly organizationId: string;
    readonly userId: string;
    readonly roles: readonly string[];
}
export type PluginExtensionMap<TPlugins extends readonly SeaAuthClientPlugin[]> = {
    readonly [P in TPlugins[number] as P['id']]: ReturnType<P['create']>;
};
//# sourceMappingURL=types.d.ts.map
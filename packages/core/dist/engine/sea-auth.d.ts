import { type ChangePasswordInput, type ChangePasswordResult, type DeleteAccountInput, type DeleteAccountResult, type RequestEmailVerificationInput, type RequestPasswordResetInput, type RequestPasswordResetResult, type ResetPasswordInput, type ResetPasswordResult, type RevokeAllSessionsInput, type RevokeSessionInput, type SignInInput, type SignInResult, type SignOutResult, type SignUpInput, type SignUpResult, type UpdateAccountInput, type VerifyEmailInput, type VerifyEmailResult } from '../auth/auth-service';
import type { RefreshSessionInput, RefreshedSessionResult, SessionLookupInput, ValidatedSessionResult } from '../auth/session-manager';
import { type RedactedSeaAuthConfig, type ResolvedSeaAuthConfig, type SeaAuthConfig } from '../config/config';
import { type SeaAuthEventBus } from '../events/event-bus';
import { PluginManager, type PluginSummary } from '../plugins/plugin-manager';
import type { AnySeaAuthPlugin, RegisteredPluginRoute } from '../plugins/types';
import type { PasswordHasher } from '../security/password';
import type { DeepReadonly, HttpMethod, PublicSession, PublicUser } from '../types/common';
export type EngineState = 'created' | 'initializing' | 'ready' | 'shutting_down' | 'closed';
export interface SeaAuthDiagnostics {
    readonly version: string;
    readonly state: EngineState;
    readonly config: RedactedSeaAuthConfig;
    readonly plugins: readonly PluginSummary[];
    readonly routes: readonly {
        readonly method: HttpMethod;
        readonly fullPath: string;
        readonly pluginId: string;
        readonly requireAuth: boolean;
    }[];
    readonly eventListenerCount: number;
}
/**
 * Core Sea Auth Engine instance.
 * Isolated per instance with zero global mutable state.
 */
export declare class SeaAuthEngine<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]> {
    readonly version: string;
    readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
    readonly events: SeaAuthEventBus;
    readonly plugins: PluginManager;
    private readonly authService;
    private _state;
    private initPromise;
    private readonly logger;
    constructor(inputConfig?: SeaAuthConfig<TPlugins>);
    get state(): EngineState;
    get passwordHasher(): PasswordHasher;
    /**
     * Initializes the Sea Auth engine, optional database adapter, and plugin dependency graph.
     * Idempotent once `ready` and deduplicates concurrent initialization calls.
     */
    init(): Promise<void>;
    private performInit;
    /**
     * Gracefully shuts down all plugins (LIFO), disconnects database adapter, and clears listeners.
     */
    destroy(): Promise<void>;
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
    getRoutes(): readonly RegisteredPluginRoute[];
    matchRoute(method: HttpMethod, pathname: string): RegisteredPluginRoute | undefined;
    getExtension<T = unknown>(pluginId: string): T | undefined;
    getDiagnostics(): SeaAuthDiagnostics;
    private assertNotClosed;
}
/**
 * Primary ergonomic factory for instantiating a Sea Auth Core Engine.
 */
export declare function SeaAuth<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]>(config?: SeaAuthConfig<TPlugins>): SeaAuthEngine<TPlugins>;
//# sourceMappingURL=sea-auth.d.ts.map
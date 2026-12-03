import type { AuthClientResult, ClientSession, ClientUser, RbacAddMemberInput, RbacCheckInput, RbacCreateOrganizationInput, SeaAuthClient, SeaAuthClientError, SessionResponse, SessionSnapshot, SignInInput, SignInResponse, SignOutResponse, SignUpInput, SignUpResponse, UpdateAccountInput } from '@sea-auth/client';
/**
 * Structural Vue `Ref<T>` interface with lightweight subscriber notification.
 * Compatible with Vue `Ref<T>`, Nuxt SSR state hydration, and zero-dependency consumers.
 */
export interface SeaAuthReactiveRef<T> {
    readonly value: T;
    readonly subscribe: (listener: (value: T) => void) => () => void;
}
export interface VueAppLike {
    provide: <T>(key: symbol | string, value: T) => unknown;
    config?: {
        globalProperties: Record<string, unknown>;
    };
}
export interface VuePluginLike {
    install: (app: VueAppLike) => void;
}
export interface VueOrganizationRecord {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly roles: readonly string[];
    readonly metadata: Readonly<Record<string, unknown>>;
    readonly createdAt?: string;
}
export interface VuePermissionDecision {
    readonly allowed: boolean;
    readonly reason: string;
    readonly matchedRole?: string;
    readonly matchedPolicy?: string;
}
export interface VueSeaAuthOptions {
    readonly client: SeaAuthClient;
    readonly initialUser?: ClientUser | null;
    readonly initialSession?: ClientSession | null;
    readonly initialOrganizations?: readonly VueOrganizationRecord[];
    readonly initialActiveOrganizationId?: string | null;
    readonly autoFetch?: boolean;
    readonly autoFetchOrganizations?: boolean;
    /**
     * Optional Vue runtime hooks (`{ inject, provide, onUnmounted }`) when binding inside setup().
     */
    readonly vue?: VueRuntimeHooks;
}
export interface VueRuntimeHooks {
    readonly inject?: <T>(key: symbol | string) => T | undefined;
    readonly provide?: <T>(key: symbol | string, value: T) => void;
    readonly onUnmounted?: (fn: () => void) => void;
}
export interface VueSeaAuthInstance {
    readonly client: SeaAuthClient;
    readonly snapshot: SeaAuthReactiveRef<SessionSnapshot>;
    readonly session: SeaAuthReactiveRef<ClientSession | null>;
    readonly user: SeaAuthReactiveRef<ClientUser | null>;
    readonly status: SeaAuthReactiveRef<SessionSnapshot['status']>;
    readonly error: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly isPending: SeaAuthReactiveRef<boolean>;
    readonly isAuthenticated: SeaAuthReactiveRef<boolean>;
    readonly organizations: SeaAuthReactiveRef<readonly VueOrganizationRecord[]>;
    readonly activeOrganizationId: SeaAuthReactiveRef<string | null>;
    readonly activeOrganization: SeaAuthReactiveRef<VueOrganizationRecord | null>;
    readonly orgPending: SeaAuthReactiveRef<boolean>;
    readonly orgError: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly refreshSession: () => Promise<AuthClientResult<SessionResponse>>;
    readonly refreshOrganizations: () => Promise<readonly VueOrganizationRecord[]>;
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly createOrganization: (input: RbacCreateOrganizationInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly addMember: (input: RbacAddMemberInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly destroy: () => void;
}
export interface VueUseSessionResult {
    readonly status: SeaAuthReactiveRef<SessionSnapshot['status']>;
    readonly data: SeaAuthReactiveRef<SessionSnapshot>;
    readonly session: SeaAuthReactiveRef<ClientSession | null>;
    readonly user: SeaAuthReactiveRef<ClientUser | null>;
    readonly error: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly isPending: SeaAuthReactiveRef<boolean>;
    readonly isAuthenticated: SeaAuthReactiveRef<boolean>;
    readonly refresh: () => Promise<AuthClientResult<SessionResponse>>;
    readonly signIn: (input: SignInInput) => Promise<AuthClientResult<SignInResponse>>;
    readonly signUp: (input: SignUpInput) => Promise<AuthClientResult<SignUpResponse>>;
    readonly signOut: () => Promise<AuthClientResult<SignOutResponse>>;
}
export interface VueUseUserResult {
    readonly user: SeaAuthReactiveRef<ClientUser | null>;
    readonly isAuthenticated: SeaAuthReactiveRef<boolean>;
    readonly isPending: SeaAuthReactiveRef<boolean>;
    readonly error: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly updateAccount: (input: UpdateAccountInput) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly verifyEmail: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly refresh: () => Promise<AuthClientResult<SessionResponse>>;
}
export interface VueUseOrganizationResult {
    readonly organizations: SeaAuthReactiveRef<readonly VueOrganizationRecord[]>;
    readonly activeOrganization: SeaAuthReactiveRef<VueOrganizationRecord | null>;
    readonly activeOrganizationId: SeaAuthReactiveRef<string | null>;
    readonly isPending: SeaAuthReactiveRef<boolean>;
    readonly error: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly refresh: () => Promise<readonly VueOrganizationRecord[]>;
    readonly createOrganization: (input: RbacCreateOrganizationInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly addMember: (input: RbacAddMemberInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<Record<string, unknown>>>;
}
export interface VuePermissionInput extends RbacCheckInput {
    readonly enabled?: boolean;
}
export interface VueUsePermissionResult {
    readonly allowed: SeaAuthReactiveRef<boolean>;
    readonly isPending: SeaAuthReactiveRef<boolean>;
    readonly error: SeaAuthReactiveRef<SeaAuthClientError | null>;
    readonly decision: SeaAuthReactiveRef<VuePermissionDecision | null>;
    readonly recheck: () => Promise<VuePermissionDecision | null>;
    readonly stop: () => void;
}
//# sourceMappingURL=types.d.ts.map
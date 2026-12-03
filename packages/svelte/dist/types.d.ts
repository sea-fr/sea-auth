import type { AuthClientResult, ClientSession, ClientUser, RbacAddMemberInput, RbacCheckInput, RbacCreateOrganizationInput, SeaAuthClient, SeaAuthClientError, SessionResponse, SessionSnapshot, SignInInput, SignInResponse, SignOutResponse, SignUpInput, SignUpResponse, UpdateAccountInput } from '@sea-auth/client';
export type SvelteSubscriber<T> = (value: T) => void;
export type SvelteUnsubscriber = () => void;
export interface SvelteReadable<T> {
    subscribe(run: SvelteSubscriber<T>): SvelteUnsubscriber;
    readonly current: T;
}
export interface SvelteSessionState {
    readonly status: SessionSnapshot['status'];
    readonly user: ClientUser | null;
    readonly session: ClientSession | null;
    readonly error: SeaAuthClientError | null;
    readonly isPending: boolean;
    readonly isAuthenticated: boolean;
    readonly updatedAt: number | null;
}
export interface SvelteUserState {
    readonly user: ClientUser | null;
    readonly isAuthenticated: boolean;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
}
export interface SvelteOrganizationRecord {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly roles: readonly string[];
    readonly metadata: Readonly<Record<string, unknown>>;
    readonly createdAt?: string;
}
export interface SvelteOrganizationState {
    readonly organizations: readonly SvelteOrganizationRecord[];
    readonly activeOrganizationId: string | null;
    readonly activeOrganization: SvelteOrganizationRecord | null;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
}
export interface SveltePermissionDecision {
    readonly allowed: boolean;
    readonly reason: string;
    readonly matchedRole?: string;
    readonly matchedPolicy?: string;
}
export interface SveltePermissionState {
    readonly allowed: boolean;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
    readonly decision: SveltePermissionDecision | null;
}
export interface SvelteAuthOptions {
    readonly initialUser?: ClientUser | null;
    readonly initialSession?: ClientSession | null;
    readonly initialOrganizations?: readonly SvelteOrganizationRecord[];
    readonly initialActiveOrganizationId?: string | null;
    readonly autoFetch?: boolean;
    readonly autoFetchOrganizations?: boolean;
}
export interface SvelteSessionStore extends SvelteReadable<SvelteSessionState> {
    readonly refresh: () => Promise<AuthClientResult<SessionResponse>>;
    readonly signIn: (input: SignInInput) => Promise<AuthClientResult<SignInResponse>>;
    readonly signUp: (input: SignUpInput) => Promise<AuthClientResult<SignUpResponse>>;
    readonly signOut: () => Promise<AuthClientResult<SignOutResponse>>;
    readonly destroy: () => void;
}
export interface SvelteUserStore extends SvelteReadable<SvelteUserState> {
    readonly updateAccount: (input: UpdateAccountInput) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly verifyEmail: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<{
        readonly user: ClientUser;
    }>>;
    readonly refresh: () => Promise<AuthClientResult<SessionResponse>>;
    readonly destroy: () => void;
}
export interface SvelteOrganizationStore extends SvelteReadable<SvelteOrganizationState> {
    readonly refresh: () => Promise<readonly SvelteOrganizationRecord[]>;
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly createOrganization: (input: RbacCreateOrganizationInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly addMember: (input: RbacAddMemberInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly destroy: () => void;
}
export interface SveltePermissionInput extends RbacCheckInput {
    readonly enabled?: boolean;
}
export interface SveltePermissionStore extends SvelteReadable<SveltePermissionState> {
    readonly recheck: () => Promise<SveltePermissionDecision | null>;
    readonly destroy: () => void;
}
export interface SvelteAuthBundle {
    readonly client: SeaAuthClient;
    readonly session: SvelteSessionStore;
    readonly user: SvelteUserStore;
    readonly organization: SvelteOrganizationStore;
    readonly createPermission: (input: SveltePermissionInput) => SveltePermissionStore;
    readonly destroy: () => void;
}
//# sourceMappingURL=types.d.ts.map
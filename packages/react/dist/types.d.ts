import type { ReactNode } from 'react';
import type { AuthClientResult, ClientSession, ClientUser, RbacAddMemberInput, RbacCheckInput, RbacCreateOrganizationInput, SeaAuthClient, SeaAuthClientError, SessionResponse, SessionSnapshot, SignInInput, SignInResponse, SignOutResponse, SignUpInput, SignUpResponse, UpdateAccountInput } from '@sea-auth/client';
export interface SeaAuthOrganization {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly roles: readonly string[];
    readonly metadata: Readonly<Record<string, unknown>>;
    readonly createdAt?: string;
}
export interface OrganizationState {
    readonly organizations: readonly SeaAuthOrganization[];
    readonly activeOrganizationId: string | null;
    readonly activeOrganization: SeaAuthOrganization | null;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
}
export interface SeaAuthProviderProps {
    readonly client: SeaAuthClient;
    readonly children: ReactNode;
    /**
     * Optional initial session passed from SSR (e.g. Next.js Server Components) for zero-flash hydration.
     */
    readonly initialSession?: ClientSession | null;
    /**
     * Optional initial user passed from SSR for zero-flash hydration.
     */
    readonly initialUser?: ClientUser | null;
    /**
     * Optional preloaded multi-tenant organizations for zero-flash workspace switching.
     */
    readonly initialOrganizations?: readonly SeaAuthOrganization[];
    /**
     * Optional initially active organization id.
     */
    readonly initialActiveOrganizationId?: string | null;
    /**
     * Automatically fetch `/session` on client mount when session snapshot is `idle`. Defaults to `true`.
     */
    readonly autoFetch?: boolean;
    /**
     * Automatically fetch `/rbac/organizations` when an authenticated user is present. Defaults to `false`.
     */
    readonly autoFetchOrganizations?: boolean;
    /**
     * Optional callback invoked whenever the active organization switches.
     */
    readonly onActiveOrganizationChange?: (organization: SeaAuthOrganization | null) => void;
}
export interface SeaAuthContextValue {
    readonly client: SeaAuthClient;
    readonly getServerSnapshot: () => SessionSnapshot;
    readonly getClientSnapshot: () => SessionSnapshot;
    readonly organizationState: OrganizationState;
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly refreshOrganizations: () => Promise<readonly SeaAuthOrganization[]>;
    readonly createOrganization: (input: RbacCreateOrganizationInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly addMember: (input: RbacAddMemberInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<Record<string, unknown>>>;
}
export interface UseSeaAuthResult {
    readonly client: SeaAuthClient;
    readonly session: SessionSnapshot;
    readonly user: ClientUser | null;
    readonly isAuthenticated: boolean;
    readonly isPending: boolean;
    readonly activeOrganization: SeaAuthOrganization | null;
    readonly organizations: readonly SeaAuthOrganization[];
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly refreshOrganizations: () => Promise<readonly SeaAuthOrganization[]>;
    readonly refreshSession: () => Promise<AuthClientResult<SessionResponse>>;
}
export interface UseSessionResult {
    readonly status: SessionSnapshot['status'];
    readonly data: SessionSnapshot;
    readonly session: ClientSession | null;
    readonly user: ClientUser | null;
    readonly error: SeaAuthClientError | null;
    readonly isPending: boolean;
    readonly isAuthenticated: boolean;
    readonly refresh: () => Promise<AuthClientResult<SessionResponse>>;
    readonly signIn: (input: SignInInput) => Promise<AuthClientResult<SignInResponse>>;
    readonly signUp: (input: SignUpInput) => Promise<AuthClientResult<SignUpResponse>>;
    readonly signOut: () => Promise<AuthClientResult<SignOutResponse>>;
}
export interface UseUserResult {
    readonly user: ClientUser | null;
    readonly isAuthenticated: boolean;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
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
export interface UseOrganizationResult {
    readonly organizations: readonly SeaAuthOrganization[];
    readonly activeOrganization: SeaAuthOrganization | null;
    readonly activeOrganizationId: string | null;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
    readonly setActiveOrganization: (organizationId: string | null) => void;
    readonly refresh: () => Promise<readonly SeaAuthOrganization[]>;
    readonly createOrganization: (input: RbacCreateOrganizationInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly addMember: (input: RbacAddMemberInput) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (input: {
        readonly token: string;
    }) => Promise<AuthClientResult<Record<string, unknown>>>;
}
export interface UsePermissionInput extends RbacCheckInput {
    /**
     * When `false`, skips remote evaluation and keeps `allowed: false`. Defaults to `true`.
     */
    readonly enabled?: boolean;
}
export interface PermissionDecision {
    readonly allowed: boolean;
    readonly reason: string;
    readonly matchedRole?: string;
    readonly matchedPolicy?: string;
}
export interface UsePermissionResult {
    readonly allowed: boolean;
    readonly isPending: boolean;
    readonly error: SeaAuthClientError | null;
    readonly decision: PermissionDecision | null;
    readonly recheck: () => Promise<PermissionDecision | null>;
}
//# sourceMappingURL=types.d.ts.map
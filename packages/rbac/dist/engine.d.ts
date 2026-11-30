import { type CompiledRole } from './permissions';
import type { AuthorizationCheckRequest, AuthorizationDecision, OrganizationInvitationRecord, OrganizationMembershipRecord, OrganizationRecord, PolicyDefinition, RbacStore, ResourceContext, RoleMap, TeamMembershipRecord, TeamRecord } from './types';
export interface CreateRbacOptions<TPermission extends string = string> {
    /** Role registry (supports `inherits` DAG and explicit `deny`). Defaults to `DEFAULT_SAAS_ROLES`. */
    readonly roles?: RoleMap<TPermission>;
    /** Dynamic ABAC / resource policies evaluated alongside RBAC roles. */
    readonly policies?: readonly PolicyDefinition<TPermission>[];
    /** Storage adapter for organizations, teams, memberships, system roles, and invitations. */
    readonly store?: RbacStore;
    /** Role name assigned to organization creators and protected by last-owner guard. Default: `'owner'`. */
    readonly ownerRole?: string;
    /**
     * Whether global system roles (`setSystemRoles`) can satisfy tenant-scoped checks.
     * Default: `false` (strict multi-tenant isolation).
     */
    readonly allowGlobalRolesInTenant?: boolean;
    /** Default organization invitation TTL in seconds. Default: `604800` (7 days). */
    readonly invitationTtlSeconds?: number;
}
export interface CreateOrganizationInput {
    readonly name: string;
    readonly slug?: string;
    readonly ownerUserId: string;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
export interface AddMemberInput {
    readonly organizationId: string;
    readonly userId: string;
    readonly roles: readonly string[];
    /** Optional acting user ID to enforce permission + anti-privilege-escalation rank checks. */
    readonly actorId?: string;
    readonly directPermissions?: readonly string[];
    readonly deniedPermissions?: readonly string[];
}
export interface UpdateMemberRolesInput {
    readonly organizationId: string;
    readonly userId: string;
    readonly roles: readonly string[];
    readonly actorId?: string;
}
export interface RemoveMemberInput {
    readonly organizationId: string;
    readonly userId: string;
    readonly actorId?: string;
}
export interface CreateTeamInput {
    readonly organizationId: string;
    readonly name: string;
    readonly slug?: string;
    readonly description?: string;
    readonly actorId?: string;
}
export interface AddTeamMemberInput {
    readonly organizationId: string;
    readonly teamId: string;
    readonly userId: string;
    readonly roles?: readonly string[];
    readonly actorId?: string;
}
export interface CreateInvitationInput {
    readonly organizationId: string;
    readonly email: string;
    readonly roles: readonly string[];
    readonly invitedByUserId: string;
    readonly expiresInSeconds?: number;
}
export interface AcceptInvitationInput {
    readonly token: string;
    readonly userId: string;
    readonly userEmail: string;
}
export interface SeakitCheckerOptions {
    readonly organizationId?: string;
    readonly resolveContext?: (user: {
        readonly id: string;
    }, session: {
        readonly id: string;
        readonly metadata?: Readonly<Record<string, unknown>>;
    }, permission: string) => {
        readonly organizationId?: string;
        readonly teamId?: string;
        readonly resource?: ResourceContext;
    };
}
/**
 * Standalone, zero-dependency, multi-tenant RBAC + ABAC Authorization Engine.
 */
export declare class RbacEngine<TPermission extends string = string> {
    readonly store: RbacStore;
    private readonly roles;
    private readonly policies;
    private readonly ownerRole;
    private readonly allowGlobalRolesInTenant;
    private readonly invitationTtlSeconds;
    constructor(options?: CreateRbacOptions<TPermission>);
    getRole(roleName: string): CompiledRole<TPermission> | undefined;
    listRoles(): readonly CompiledRole<TPermission>[];
    private assertRolesExist;
    private maxRoleRank;
    private enforceActorManagementGuard;
    /**
     * Evaluates an authorization check with full decision trace.
     * Security invariants:
     * - Fail-closed default (`allowed: false`).
     * - Strict multi-tenant isolation (`resource.organizationId` mismatch ALWAYS denies).
     * - Explicit deny precedence (`direct deny` / `role deny` / `policy deny` ALWAYS override any allow).
     * - Policy errors fail closed (`policy_error`).
     */
    evaluate<TResource extends ResourceContext = ResourceContext>(request: AuthorizationCheckRequest<TPermission, TResource>): Promise<AuthorizationDecision<TPermission>>;
    can<TResource extends ResourceContext = ResourceContext>(request: AuthorizationCheckRequest<TPermission, TResource>): Promise<boolean>;
    canAll<TResource extends ResourceContext = ResourceContext>(base: Omit<AuthorizationCheckRequest<TPermission, TResource>, 'permission'>, permissions: readonly TPermission[]): Promise<boolean>;
    canAny<TResource extends ResourceContext = ResourceContext>(base: Omit<AuthorizationCheckRequest<TPermission, TResource>, 'permission'>, permissions: readonly TPermission[]): Promise<boolean>;
    assertCan<TResource extends ResourceContext = ResourceContext>(request: AuthorizationCheckRequest<TPermission, TResource>): Promise<AuthorizationDecision<TPermission>>;
    createOrganization(input: CreateOrganizationInput): Promise<{
        readonly organization: OrganizationRecord;
        readonly ownerMembership: OrganizationMembershipRecord;
    }>;
    getOrganization(organizationId: string): Promise<OrganizationRecord | null>;
    getOrganizationBySlug(slug: string): Promise<OrganizationRecord | null>;
    updateOrganization(organizationId: string, patch: {
        readonly name?: string;
        readonly slug?: string;
        readonly metadata?: Readonly<Record<string, unknown>>;
    }, actorId?: string): Promise<OrganizationRecord>;
    deleteOrganization(organizationId: string, actorId?: string): Promise<boolean>;
    listUserOrganizations(userId: string): Promise<ReadonlyArray<{
        readonly organization: OrganizationRecord;
        readonly membership: OrganizationMembershipRecord;
    }>>;
    addMember(input: AddMemberInput): Promise<OrganizationMembershipRecord>;
    getMembership(organizationId: string, userId: string): Promise<OrganizationMembershipRecord | null>;
    listMembers(organizationId: string): Promise<readonly OrganizationMembershipRecord[]>;
    updateMemberRoles(input: UpdateMemberRolesInput): Promise<OrganizationMembershipRecord>;
    setMemberPermissions(input: {
        readonly organizationId: string;
        readonly userId: string;
        readonly directPermissions?: readonly TPermission[];
        readonly deniedPermissions?: readonly TPermission[];
        readonly actorId?: string;
    }): Promise<OrganizationMembershipRecord>;
    removeMember(input: RemoveMemberInput): Promise<boolean>;
    createTeam(input: CreateTeamInput): Promise<TeamRecord>;
    getTeam(teamId: string): Promise<TeamRecord | null>;
    listTeams(organizationId: string): Promise<readonly TeamRecord[]>;
    addTeamMember(input: AddTeamMemberInput): Promise<TeamMembershipRecord>;
    removeTeamMember(teamId: string, userId: string): Promise<boolean>;
    listTeamMembers(teamId: string): Promise<readonly TeamMembershipRecord[]>;
    deleteTeam(organizationId: string, teamId: string, actorId?: string): Promise<boolean>;
    createInvitation(input: CreateInvitationInput): Promise<{
        readonly invitation: Omit<OrganizationInvitationRecord, 'tokenHash'>;
        readonly token: string;
    }>;
    acceptInvitation(input: AcceptInvitationInput): Promise<OrganizationMembershipRecord>;
    revokeInvitation(invitationId: string): Promise<boolean>;
    setSystemRoles(userId: string, roles: readonly string[]): Promise<void>;
    getSystemRoles(userId: string): Promise<readonly string[]>;
    /**
     * Produces a checker function directly compatible with `@sea-auth/seakit`'s
     * `requirePermission(event, permission, { check })`.
     */
    toSeakitChecker(options?: SeakitCheckerOptions): (user: {
        readonly id: string;
    }, session: {
        readonly id: string;
        readonly metadata?: Readonly<Record<string, unknown>>;
    }, permission: string) => Promise<boolean>;
}
/**
 * Creates a standalone, type-safe `RbacEngine` instance.
 */
export declare function createRbac<TPermission extends string = string>(options?: CreateRbacOptions<TPermission>): RbacEngine<TPermission>;
//# sourceMappingURL=engine.d.ts.map
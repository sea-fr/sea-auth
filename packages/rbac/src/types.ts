export type MaybePromise<T> = T | Promise<T>;

/**
 * Resource -> allowed actions schema map.
 * Example: `{ project: ['create', 'read', 'update', 'delete'], billing: ['read', 'manage'] } as const`
 */
export type ResourceStatements = Readonly<Record<string, readonly string[]>>;

/**
 * Strongly typed permission string union inferred from `ResourceStatements`.
 * Supports exact `"resource:action"`, resource wildcard `"resource:*"`, and global wildcard `"*"`.
 */
export type PermissionOf<TStatements extends ResourceStatements> =
  | '*'
  | {
      [R in keyof TStatements & string]: `${R}:*` | `${R}:${TStatements[R][number]}`;
    }[keyof TStatements & string];

/**
 * Role definition supporting explicit allow, explicit deny (always wins),
 * DAG inheritance, and optional numeric hierarchy rank for escalation guards.
 */
export interface RoleDefinition<TPermission extends string = string> {
  readonly name: string;
  readonly description?: string;
  /** Higher rank represents greater authority (e.g., owner: 100, admin: 80, member: 40, viewer: 10). */
  readonly rank?: number;
  readonly inherits?: readonly string[];
  readonly permissions: readonly TPermission[];
  readonly deny?: readonly TPermission[];
}

export type RoleMap<TPermission extends string = string> = Readonly<Record<string, RoleDefinition<TPermission>>>;

export interface ResourceContext {
  readonly type?: string;
  readonly id?: string;
  readonly ownerId?: string;
  readonly organizationId?: string;
  readonly teamId?: string;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export interface PolicyEvaluationContext<
  TPermission extends string = string,
  TResource extends ResourceContext = ResourceContext,
> {
  readonly userId: string;
  readonly permission: TPermission;
  readonly organizationId?: string;
  readonly teamId?: string;
  readonly roles: readonly string[];
  readonly systemRoles: readonly string[];
  readonly resource?: TResource;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

/**
 * Policy verdict:
 * - `'allow'`: explicitly grants permission (unless overridden by a `'deny'` rule or policy).
 * - `'deny'`: explicitly rejects permission (unconditionally overrides all allows).
 * - `'abstain'`: policy does not apply to this request.
 */
export type PolicyVerdict = 'allow' | 'deny' | 'abstain';

export interface PolicyDefinition<
  TPermission extends string = string,
  TResource extends ResourceContext = ResourceContext,
> {
  readonly id: string;
  readonly description?: string;
  /** Optional permission filter patterns (e.g. `['project:update', 'project:delete']` or `['*']`). */
  readonly permissions?: readonly TPermission[];
  readonly evaluate: (
    ctx: PolicyEvaluationContext<TPermission, TResource>
  ) => MaybePromise<PolicyVerdict>;
}

export interface OrganizationRecord {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface OrganizationMembershipRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly userId: string;
  readonly roles: readonly string[];
  /** Optional fine-grained direct grants for this member inside this organization. */
  readonly directPermissions?: readonly string[];
  /** Optional fine-grained explicit denies (always override role & direct grants). */
  readonly deniedPermissions?: readonly string[];
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface TeamRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly slug: string;
  readonly description?: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface TeamMembershipRecord {
  readonly id: string;
  readonly teamId: string;
  readonly organizationId: string;
  readonly userId: string;
  readonly roles: readonly string[];
  readonly createdAt: Date;
}

export interface OrganizationInvitationRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly email: string;
  readonly roles: readonly string[];
  readonly invitedByUserId: string;
  readonly tokenHash: string;
  readonly expiresAt: Date;
  readonly acceptedAt: Date | null;
  readonly createdAt: Date;
}

/**
 * Storage-agnostic persistence interface for organizations, teams, memberships,
 * global system roles, and hashed invitations.
 */
export interface RbacStore {
  // Organizations
  createOrganization(org: OrganizationRecord): MaybePromise<OrganizationRecord>;
  getOrganizationById(id: string): MaybePromise<OrganizationRecord | null>;
  getOrganizationBySlug(slug: string): MaybePromise<OrganizationRecord | null>;
  updateOrganization(
    id: string,
    patch: Partial<Pick<OrganizationRecord, 'name' | 'slug' | 'metadata' | 'updatedAt'>>
  ): MaybePromise<OrganizationRecord | null>;
  deleteOrganization(id: string): MaybePromise<boolean>;

  // Organization Memberships
  saveMembership(membership: OrganizationMembershipRecord): MaybePromise<OrganizationMembershipRecord>;
  getMembership(organizationId: string, userId: string): MaybePromise<OrganizationMembershipRecord | null>;
  listMembershipsByOrganization(organizationId: string): MaybePromise<readonly OrganizationMembershipRecord[]>;
  listMembershipsByUser(userId: string): MaybePromise<readonly OrganizationMembershipRecord[]>;
  deleteMembership(organizationId: string, userId: string): MaybePromise<boolean>;

  // Teams (always strictly scoped to an Organization)
  createTeam(team: TeamRecord): MaybePromise<TeamRecord>;
  getTeamById(teamId: string): MaybePromise<TeamRecord | null>;
  listTeamsByOrganization(organizationId: string): MaybePromise<readonly TeamRecord[]>;
  deleteTeam(teamId: string): MaybePromise<boolean>;

  // Team Memberships
  saveTeamMembership(record: TeamMembershipRecord): MaybePromise<TeamMembershipRecord>;
  getTeamMembership(teamId: string, userId: string): MaybePromise<TeamMembershipRecord | null>;
  listTeamMembershipsByTeam(teamId: string): MaybePromise<readonly TeamMembershipRecord[]>;
  listTeamMembershipsByUser(organizationId: string, userId: string): MaybePromise<readonly TeamMembershipRecord[]>;
  deleteTeamMembership(teamId: string, userId: string): MaybePromise<boolean>;

  // Global System Roles (explicitly isolated from tenant roles)
  setSystemRoles(userId: string, roles: readonly string[]): MaybePromise<void>;
  getSystemRoles(userId: string): MaybePromise<readonly string[]>;

  // Hashed Single-Use Organization Invitations
  saveInvitation(invitation: OrganizationInvitationRecord): MaybePromise<OrganizationInvitationRecord>;
  consumeInvitationByTokenHash(tokenHash: string, now: Date): MaybePromise<OrganizationInvitationRecord | null>;
  findInvitationByTokenHash(tokenHash: string): MaybePromise<OrganizationInvitationRecord | null>;
  deleteInvitation(id: string): MaybePromise<boolean>;
}

export interface AuthorizationCheckRequest<
  TPermission extends string = string,
  TResource extends ResourceContext = ResourceContext,
> {
  readonly userId: string;
  readonly permission: TPermission;
  /** Tenant context for organization-scoped authorization. */
  readonly organizationId?: string;
  /** Optional team context (must belong to `organizationId`). */
  readonly teamId?: string;
  /** Optional explicit roles override for pure stateless RBAC evaluation without store lookups. */
  readonly roles?: readonly string[];
  /** Optional resource metadata for ABAC policies and cross-tenant isolation enforcement. */
  readonly resource?: TResource;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export type DecisionReason =
  | 'role_allowed'
  | 'direct_permission_allowed'
  | 'policy_allowed'
  | 'explicit_role_denied'
  | 'direct_permission_denied'
  | 'policy_denied'
  | 'policy_error'
  | 'cross_tenant_denied'
  | 'team_tenant_mismatch'
  | 'not_a_member'
  | 'default_denied';

export interface AuthorizationDecision<TPermission extends string = string> {
  readonly allowed: boolean;
  readonly permission: TPermission;
  readonly reason: DecisionReason;
  readonly organizationId?: string;
  readonly teamId?: string;
  readonly matchedRole?: string;
  readonly matchedPolicy?: string;
  readonly evaluatedAt: string;
}

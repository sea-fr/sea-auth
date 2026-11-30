import { RbacAuthorizationError, RbacConfigurationError, RbacError } from './errors';
import {
  compileRoleRegistry,
  DEFAULT_SAAS_ROLES,
  matchesPermission,
  parsePermission,
  type CompiledRole,
} from './permissions';
import {
  createMemoryRbacStore,
  generateEntityId,
  generateOpaqueToken,
  normalizeSlug,
  sha256HexAsync,
} from './store';
import type {
  AuthorizationCheckRequest,
  AuthorizationDecision,
  OrganizationInvitationRecord,
  OrganizationMembershipRecord,
  OrganizationRecord,
  PolicyDefinition,
  RbacStore,
  ResourceContext,
  RoleMap,
  TeamMembershipRecord,
  TeamRecord,
} from './types';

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
  readonly resolveContext?: (
    user: { readonly id: string },
    session: { readonly id: string; readonly metadata?: Readonly<Record<string, unknown>> },
    permission: string
  ) => { readonly organizationId?: string; readonly teamId?: string; readonly resource?: ResourceContext };
}

/**
 * Standalone, zero-dependency, multi-tenant RBAC + ABAC Authorization Engine.
 */
export class RbacEngine<TPermission extends string = string> {
  public readonly store: RbacStore;
  private readonly roles: ReadonlyMap<string, CompiledRole<TPermission>>;
  private readonly policies: readonly PolicyDefinition<TPermission>[];
  private readonly ownerRole: string;
  private readonly allowGlobalRolesInTenant: boolean;
  private readonly invitationTtlSeconds: number;

  public constructor(options: CreateRbacOptions<TPermission> = {}) {
    const roleMap = (options.roles ?? (DEFAULT_SAAS_ROLES as unknown as RoleMap<TPermission>));
    this.roles = compileRoleRegistry(roleMap);
    this.policies = [...(options.policies ?? [])];
    this.store = options.store ?? createMemoryRbacStore();
    this.ownerRole = options.ownerRole ?? 'owner';
    this.allowGlobalRolesInTenant = options.allowGlobalRolesInTenant === true;
    this.invitationTtlSeconds = options.invitationTtlSeconds ?? 7 * 24 * 3600;
  }

  public getRole(roleName: string): CompiledRole<TPermission> | undefined {
    return this.roles.get(roleName);
  }

  public listRoles(): readonly CompiledRole<TPermission>[] {
    return Array.from(this.roles.values());
  }

  private assertRolesExist(roleNames: readonly string[]): void {
    if (roleNames.length === 0) {
      throw new RbacConfigurationError('AUTHZ_CONFIG_INVALID', 'At least one role must be specified.');
    }
    for (const r of roleNames) {
      if (!this.roles.has(r)) {
        throw new RbacConfigurationError('AUTHZ_CONFIG_INVALID', `Unknown role "${r}".`);
      }
    }
  }

  private maxRoleRank(roleNames: readonly string[]): number {
    let max = -Infinity;
    for (const r of roleNames) {
      const compiled = this.roles.get(r);
      if (compiled && compiled.rank > max) {
        max = compiled.rank;
      }
    }
    return max;
  }

  private async enforceActorManagementGuard(
    actorId: string,
    organizationId: string,
    requiredPermission: string,
    targetRolesToAssign?: readonly string[]
  ): Promise<void> {
    const decision = await this.evaluate({
      userId: actorId,
      permission: requiredPermission as TPermission,
      organizationId,
    });
    if (!decision.allowed) {
      throw new RbacAuthorizationError(
        'AUTHZ_FORBIDDEN',
        `Actor "${actorId}" lacks "${requiredPermission}" in organization "${organizationId}".`
      );
    }

    if (targetRolesToAssign && targetRolesToAssign.length > 0) {
      const actorMembership = await this.store.getMembership(organizationId, actorId);
      const actorSystemRoles = this.allowGlobalRolesInTenant ? await this.store.getSystemRoles(actorId) : [];
      const actorRoles = [...(actorMembership?.roles ?? []), ...actorSystemRoles];
      const actorMaxRank = this.maxRoleRank(actorRoles);
      const targetMaxRank = this.maxRoleRank(targetRolesToAssign);

      if (targetMaxRank > actorMaxRank) {
        throw new RbacAuthorizationError(
          'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED',
          `Actor "${actorId}" cannot assign roles exceeding their own rank (${actorMaxRank} < ${targetMaxRank}).`
        );
      }
    }
  }

  /**
   * Evaluates an authorization check with full decision trace.
   * Security invariants:
   * - Fail-closed default (`allowed: false`).
   * - Strict multi-tenant isolation (`resource.organizationId` mismatch ALWAYS denies).
   * - Explicit deny precedence (`direct deny` / `role deny` / `policy deny` ALWAYS override any allow).
   * - Policy errors fail closed (`policy_error`).
   */
  public async evaluate<TResource extends ResourceContext = ResourceContext>(
    request: AuthorizationCheckRequest<TPermission, TResource>
  ): Promise<AuthorizationDecision<TPermission>> {
    const evaluatedAt = new Date().toISOString();
    parsePermission(request.permission);

    const resourceOrgId = request.resource?.organizationId;
    const requestedOrgId = request.organizationId;

    // 1. Strict multi-tenant boundary check
    if (resourceOrgId !== undefined && requestedOrgId !== undefined && resourceOrgId !== requestedOrgId) {
      return {
        allowed: false,
        permission: request.permission,
        reason: 'cross_tenant_denied',
        organizationId: requestedOrgId,
        ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
        evaluatedAt,
      };
    }

    // Automatically scope to resource.organizationId so omitting organizationId never bypasses tenant isolation
    const effectiveOrgId = requestedOrgId ?? resourceOrgId;

    const systemRoles = await this.store.getSystemRoles(request.userId);
    const activeRoles = new Set<string>(request.roles ?? []);
    const directAllows: string[] = [];
    const directDenies: string[] = [];

    if (effectiveOrgId !== undefined) {
      const membership = await this.store.getMembership(effectiveOrgId, request.userId);

      // Verify team strictly belongs to effectiveOrgId when teamId is provided
      if (request.teamId !== undefined) {
        const team = await this.store.getTeamById(request.teamId);
        if (!team || team.organizationId !== effectiveOrgId) {
          return {
            allowed: false,
            permission: request.permission,
            reason: 'team_tenant_mismatch',
            organizationId: effectiveOrgId,
            teamId: request.teamId,
            evaluatedAt,
          };
        }

        if (membership) {
          const teamMembership = await this.store.getTeamMembership(request.teamId, request.userId);
          if (teamMembership) {
            for (const r of teamMembership.roles) activeRoles.add(r);
          }
        }
      }

      if (membership) {
        for (const r of membership.roles) activeRoles.add(r);
        if (membership.directPermissions) directAllows.push(...membership.directPermissions);
        if (membership.deniedPermissions) directDenies.push(...membership.deniedPermissions);
      } else if (this.allowGlobalRolesInTenant && systemRoles.length > 0) {
        for (const r of systemRoles) activeRoles.add(r);
      } else if (!request.roles || request.roles.length === 0) {
        return {
          allowed: false,
          permission: request.permission,
          reason: 'not_a_member',
          organizationId: effectiveOrgId,
          ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
          evaluatedAt,
        };
      }

      if (this.allowGlobalRolesInTenant) {
        for (const r of systemRoles) activeRoles.add(r);
      }
    } else {
      // Global (non-tenant) check uses system roles + optional stateless roles
      for (const r of systemRoles) activeRoles.add(r);
    }

    const effectiveRolesList = Array.from(activeRoles);

    // 2. Explicit direct member DENY check (highest precedence)
    for (const deniedPattern of directDenies) {
      if (matchesPermission(deniedPattern, request.permission)) {
        return {
          allowed: false,
          permission: request.permission,
          reason: 'direct_permission_denied',
          ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
          ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
          evaluatedAt,
        };
      }
    }

    // 3. Explicit role DENY check across all active roles
    for (const roleName of effectiveRolesList) {
      const compiled = this.roles.get(roleName);
      if (!compiled) continue;
      for (const deniedPattern of compiled.deny) {
        if (matchesPermission(deniedPattern, request.permission)) {
          return {
            allowed: false,
            permission: request.permission,
            reason: 'explicit_role_denied',
            matchedRole: roleName,
            ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
            ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
            evaluatedAt,
          };
        }
      }
    }

    // 4. Evaluate dynamic ABAC policies (explicit 'deny' ALWAYS overrides role allows; errors fail closed)
    let policyAllowedId: string | undefined;
    for (const policy of this.policies) {
      const applies =
        !policy.permissions ||
        policy.permissions.length === 0 ||
        policy.permissions.some((pattern) => matchesPermission(pattern, request.permission));

      if (!applies) continue;

      try {
        const verdict = await policy.evaluate({
          userId: request.userId,
          permission: request.permission,
          ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
          ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
          roles: effectiveRolesList,
          systemRoles,
          ...(request.resource !== undefined ? { resource: request.resource } : {}),
          ...(request.attributes !== undefined ? { attributes: request.attributes } : {}),
        });

        if (verdict === 'deny') {
          return {
            allowed: false,
            permission: request.permission,
            reason: 'policy_denied',
            matchedPolicy: policy.id,
            ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
            ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
            evaluatedAt,
          };
        }

        if (verdict === 'allow' && policyAllowedId === undefined) {
          policyAllowedId = policy.id;
        }
      } catch {
        // Fail closed on unexpected policy failure
        return {
          allowed: false,
          permission: request.permission,
          reason: 'policy_error',
          matchedPolicy: policy.id,
          ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
          ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
          evaluatedAt,
        };
      }
    }

    // 5. Direct permission ALLOW check
    for (const allowPattern of directAllows) {
      if (matchesPermission(allowPattern, request.permission)) {
        return {
          allowed: true,
          permission: request.permission,
          reason: 'direct_permission_allowed',
          ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
          ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
          evaluatedAt,
        };
      }
    }

    // 6. Role ALLOW check
    for (const roleName of effectiveRolesList) {
      const compiled = this.roles.get(roleName);
      if (!compiled) continue;
      for (const allowPattern of compiled.allow) {
        if (matchesPermission(allowPattern, request.permission)) {
          return {
            allowed: true,
            permission: request.permission,
            reason: 'role_allowed',
            matchedRole: roleName,
            ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
            ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
            evaluatedAt,
          };
        }
      }
    }

    // 7. Policy explicit ALLOW fallback (e.g., resource owner ABAC rule)
    if (policyAllowedId !== undefined) {
      return {
        allowed: true,
        permission: request.permission,
        reason: 'policy_allowed',
        matchedPolicy: policyAllowedId,
        ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
        ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
        evaluatedAt,
      };
    }

    // 8. Fail-closed default DENY
    return {
      allowed: false,
      permission: request.permission,
      reason: 'default_denied',
      ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
      ...(request.teamId !== undefined ? { teamId: request.teamId } : {}),
      evaluatedAt,
    };
  }

  public async can<TResource extends ResourceContext = ResourceContext>(
    request: AuthorizationCheckRequest<TPermission, TResource>
  ): Promise<boolean> {
    const decision = await this.evaluate(request);
    return decision.allowed;
  }

  public async canAll<TResource extends ResourceContext = ResourceContext>(
    base: Omit<AuthorizationCheckRequest<TPermission, TResource>, 'permission'>,
    permissions: readonly TPermission[]
  ): Promise<boolean> {
    if (permissions.length === 0) return false;
    for (const permission of permissions) {
      if (!(await this.can({ ...base, permission }))) return false;
    }
    return true;
  }

  public async canAny<TResource extends ResourceContext = ResourceContext>(
    base: Omit<AuthorizationCheckRequest<TPermission, TResource>, 'permission'>,
    permissions: readonly TPermission[]
  ): Promise<boolean> {
    for (const permission of permissions) {
      if (await this.can({ ...base, permission })) return true;
    }
    return false;
  }

  public async assertCan<TResource extends ResourceContext = ResourceContext>(
    request: AuthorizationCheckRequest<TPermission, TResource>
  ): Promise<AuthorizationDecision<TPermission>> {
    const decision = await this.evaluate(request);
    if (!decision.allowed) {
      const code =
        decision.reason === 'cross_tenant_denied' || decision.reason === 'team_tenant_mismatch'
          ? 'AUTHZ_TENANT_ISOLATION_VIOLATION'
          : 'AUTHZ_FORBIDDEN';
      throw new RbacAuthorizationError(
        code,
        `Permission "${request.permission}" denied (${decision.reason}).`,
        { details: { reason: decision.reason, permission: request.permission } }
      );
    }
    return decision;
  }

  // ---------------------------------------------------------------------------
  // Organizations (Multi-Tenant Management)
  // ---------------------------------------------------------------------------

  public async createOrganization(input: CreateOrganizationInput): Promise<{
    readonly organization: OrganizationRecord;
    readonly ownerMembership: OrganizationMembershipRecord;
  }> {
    const cleanName = input.name.trim();
    if (cleanName.length < 2 || cleanName.length > 120) {
      throw new RbacError('AUTHZ_CONFIG_INVALID', 'Organization name must be between 2 and 120 characters.', {
        status: 400,
      });
    }
    this.assertRolesExist([this.ownerRole]);

    const slug = normalizeSlug(input.slug ?? cleanName);
    const now = new Date();
    const org = await this.store.createOrganization({
      id: generateEntityId('org'),
      name: cleanName,
      slug,
      ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
      createdAt: now,
      updatedAt: now,
    });

    const ownerMembership = await this.store.saveMembership({
      id: generateEntityId('mem'),
      organizationId: org.id,
      userId: input.ownerUserId,
      roles: [this.ownerRole],
      createdAt: now,
      updatedAt: now,
    });

    return { organization: org, ownerMembership };
  }

  public async getOrganization(organizationId: string): Promise<OrganizationRecord | null> {
    return this.store.getOrganizationById(organizationId);
  }

  public async getOrganizationBySlug(slug: string): Promise<OrganizationRecord | null> {
    return this.store.getOrganizationBySlug(normalizeSlug(slug));
  }

  public async updateOrganization(
    organizationId: string,
    patch: { readonly name?: string; readonly slug?: string; readonly metadata?: Readonly<Record<string, unknown>> },
    actorId?: string
  ): Promise<OrganizationRecord> {
    if (actorId !== undefined) {
      await this.enforceActorManagementGuard(actorId, organizationId, 'organization:update');
    }
    const updated = await this.store.updateOrganization(organizationId, {
      ...(patch.name !== undefined ? { name: patch.name.trim() } : {}),
      ...(patch.slug !== undefined ? { slug: normalizeSlug(patch.slug) } : {}),
      ...(patch.metadata !== undefined ? { metadata: patch.metadata } : {}),
      updatedAt: new Date(),
    });
    if (!updated) {
      throw new RbacError('AUTHZ_NOT_FOUND', `Organization "${organizationId}" was not found.`);
    }
    return updated;
  }

  public async deleteOrganization(organizationId: string, actorId?: string): Promise<boolean> {
    if (actorId !== undefined) {
      await this.enforceActorManagementGuard(actorId, organizationId, 'organization:delete');
    }
    return this.store.deleteOrganization(organizationId);
  }

  public async listUserOrganizations(userId: string): Promise<
    ReadonlyArray<{
      readonly organization: OrganizationRecord;
      readonly membership: OrganizationMembershipRecord;
    }>
  > {
    const memberships = await this.store.listMembershipsByUser(userId);
    const out: Array<{ organization: OrganizationRecord; membership: OrganizationMembershipRecord }> = [];
    for (const membership of memberships) {
      const organization = await this.store.getOrganizationById(membership.organizationId);
      if (organization) {
        out.push({ organization, membership });
      }
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Organization Memberships
  // ---------------------------------------------------------------------------

  public async addMember(input: AddMemberInput): Promise<OrganizationMembershipRecord> {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError('AUTHZ_NOT_FOUND', `Organization "${input.organizationId}" was not found.`);
    }
    this.assertRolesExist(input.roles);

    if (input.actorId !== undefined) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, 'member:invite', input.roles);
    }

    for (const p of input.directPermissions ?? []) parsePermission(p);
    for (const p of input.deniedPermissions ?? []) parsePermission(p);

    const existing = await this.store.getMembership(input.organizationId, input.userId);
    const now = new Date();
    return this.store.saveMembership({
      id: existing?.id ?? generateEntityId('mem'),
      organizationId: input.organizationId,
      userId: input.userId,
      roles: [...new Set(input.roles)],
      ...(input.directPermissions !== undefined ? { directPermissions: [...input.directPermissions] } : {}),
      ...(input.deniedPermissions !== undefined ? { deniedPermissions: [...input.deniedPermissions] } : {}),
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    });
  }

  public async getMembership(organizationId: string, userId: string): Promise<OrganizationMembershipRecord | null> {
    return this.store.getMembership(organizationId, userId);
  }

  public async listMembers(organizationId: string): Promise<readonly OrganizationMembershipRecord[]> {
    return this.store.listMembershipsByOrganization(organizationId);
  }

  public async updateMemberRoles(input: UpdateMemberRolesInput): Promise<OrganizationMembershipRecord> {
    this.assertRolesExist(input.roles);
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) {
      throw new RbacError('AUTHZ_NOT_FOUND', 'Target user is not a member of this organization.');
    }

    if (input.actorId !== undefined) {
      // Actor cannot modify someone with a higher role OR assign a role higher than their own
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        'member:update_role',
        [...existing.roles, ...input.roles]
      );
    }

    // Protect last owner from being demoted
    const wasOwner = existing.roles.includes(this.ownerRole);
    const willBeOwner = input.roles.includes(this.ownerRole);
    if (wasOwner && !willBeOwner) {
      const allMembers = await this.store.listMembershipsByOrganization(input.organizationId);
      const ownerCount = allMembers.filter((m) => m.roles.includes(this.ownerRole)).length;
      if (ownerCount <= 1) {
        throw new RbacError('AUTHZ_LAST_OWNER_PROTECTED');
      }
    }

    return this.store.saveMembership({
      ...existing,
      roles: [...new Set(input.roles)],
      updatedAt: new Date(),
    });
  }

  public async setMemberPermissions(input: {
    readonly organizationId: string;
    readonly userId: string;
    readonly directPermissions?: readonly TPermission[];
    readonly deniedPermissions?: readonly TPermission[];
    readonly actorId?: string;
  }): Promise<OrganizationMembershipRecord> {
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) {
      throw new RbacError('AUTHZ_NOT_FOUND', 'Target user is not a member of this organization.');
    }
    if (input.actorId !== undefined) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, 'member:update_role');
    }
    for (const p of input.directPermissions ?? []) parsePermission(p);
    for (const p of input.deniedPermissions ?? []) parsePermission(p);

    return this.store.saveMembership({
      ...existing,
      ...(input.directPermissions !== undefined ? { directPermissions: [...input.directPermissions] } : {}),
      ...(input.deniedPermissions !== undefined ? { deniedPermissions: [...input.deniedPermissions] } : {}),
      updatedAt: new Date(),
    });
  }

  public async removeMember(input: RemoveMemberInput): Promise<boolean> {
    const existing = await this.store.getMembership(input.organizationId, input.userId);
    if (!existing) return false;

    if (input.actorId !== undefined && input.actorId !== input.userId) {
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        'member:remove',
        existing.roles
      );
    }

    // Protect sole organization owner from removal
    if (existing.roles.includes(this.ownerRole)) {
      const allMembers = await this.store.listMembershipsByOrganization(input.organizationId);
      const ownerCount = allMembers.filter((m) => m.roles.includes(this.ownerRole)).length;
      if (ownerCount <= 1) {
        throw new RbacError('AUTHZ_LAST_OWNER_PROTECTED');
      }
    }

    return this.store.deleteMembership(input.organizationId, input.userId);
  }

  // ---------------------------------------------------------------------------
  // Teams (Strictly Scoped to Parent Organization)
  // ---------------------------------------------------------------------------

  public async createTeam(input: CreateTeamInput): Promise<TeamRecord> {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError('AUTHZ_NOT_FOUND', `Organization "${input.organizationId}" was not found.`);
    }
    if (input.actorId !== undefined) {
      await this.enforceActorManagementGuard(input.actorId, input.organizationId, 'team:create');
    }

    const cleanName = input.name.trim();
    const now = new Date();
    return this.store.createTeam({
      id: generateEntityId('team'),
      organizationId: input.organizationId,
      name: cleanName,
      slug: normalizeSlug(input.slug ?? cleanName),
      ...(input.description !== undefined ? { description: input.description.trim() } : {}),
      createdAt: now,
      updatedAt: now,
    });
  }

  public async getTeam(teamId: string): Promise<TeamRecord | null> {
    return this.store.getTeamById(teamId);
  }

  public async listTeams(organizationId: string): Promise<readonly TeamRecord[]> {
    return this.store.listTeamsByOrganization(organizationId);
  }

  public async addTeamMember(input: AddTeamMemberInput): Promise<TeamMembershipRecord> {
    const team = await this.store.getTeamById(input.teamId);
    if (!team || team.organizationId !== input.organizationId) {
      throw new RbacAuthorizationError(
        'AUTHZ_TENANT_ISOLATION_VIOLATION',
        'Team does not belong to the specified organization.'
      );
    }

    if (input.actorId !== undefined) {
      await this.enforceActorManagementGuard(
        input.actorId,
        input.organizationId,
        'team:manage_members',
        input.roles
      );
    }

    // Strict tenant invariant: user MUST be an active member of the parent organization first!
    const orgMembership = await this.store.getMembership(input.organizationId, input.userId);
    if (!orgMembership) {
      throw new RbacAuthorizationError(
        'AUTHZ_TENANT_ISOLATION_VIOLATION',
        'Cannot add a non-member of the organization to a team.'
      );
    }

    const roles = input.roles ?? [];
    if (roles.length > 0) {
      this.assertRolesExist(roles);
    }

    return this.store.saveTeamMembership({
      id: generateEntityId('tmem'),
      teamId: input.teamId,
      organizationId: input.organizationId,
      userId: input.userId,
      roles: [...new Set(roles)],
      createdAt: new Date(),
    });
  }

  public async removeTeamMember(teamId: string, userId: string): Promise<boolean> {
    return this.store.deleteTeamMembership(teamId, userId);
  }

  public async listTeamMembers(teamId: string): Promise<readonly TeamMembershipRecord[]> {
    return this.store.listTeamMembershipsByTeam(teamId);
  }

  public async deleteTeam(organizationId: string, teamId: string, actorId?: string): Promise<boolean> {
    const team = await this.store.getTeamById(teamId);
    if (!team || team.organizationId !== organizationId) {
      throw new RbacAuthorizationError(
        'AUTHZ_TENANT_ISOLATION_VIOLATION',
        'Team does not belong to the specified organization.'
      );
    }
    if (actorId !== undefined) {
      await this.enforceActorManagementGuard(actorId, organizationId, 'team:delete');
    }
    return this.store.deleteTeam(teamId);
  }

  // ---------------------------------------------------------------------------
  // Hashed Single-Use Organization Invitations
  // ---------------------------------------------------------------------------

  public async createInvitation(input: CreateInvitationInput): Promise<{
    readonly invitation: Omit<OrganizationInvitationRecord, 'tokenHash'>;
    readonly token: string;
  }> {
    const org = await this.store.getOrganizationById(input.organizationId);
    if (!org) {
      throw new RbacError('AUTHZ_NOT_FOUND', `Organization "${input.organizationId}" was not found.`);
    }
    this.assertRolesExist(input.roles);
    await this.enforceActorManagementGuard(
      input.invitedByUserId,
      input.organizationId,
      'member:invite',
      input.roles
    );

    const normalizedEmail = input.email.trim().toLowerCase();
    const token = generateOpaqueToken(32);
    const tokenHash = await sha256HexAsync(token);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (input.expiresInSeconds ?? this.invitationTtlSeconds) * 1000);

    const saved = await this.store.saveInvitation({
      id: generateEntityId('inv'),
      organizationId: input.organizationId,
      email: normalizedEmail,
      roles: [...new Set(input.roles)],
      invitedByUserId: input.invitedByUserId,
      tokenHash,
      expiresAt,
      acceptedAt: null,
      createdAt: now,
    });

    const { tokenHash: _redacted, ...publicInvitation } = saved;
    return { invitation: publicInvitation, token };
  }

  public async acceptInvitation(input: AcceptInvitationInput): Promise<OrganizationMembershipRecord> {
    const tokenHash = await sha256HexAsync(input.token.trim());
    const now = new Date();

    const peek = await this.store.findInvitationByTokenHash(tokenHash);
    if (!peek) {
      throw new RbacError('AUTHZ_INVITATION_INVALID');
    }
    if (peek.acceptedAt !== null) {
      throw new RbacError('AUTHZ_INVITATION_INVALID', 'This invitation has already been accepted.');
    }
    if (peek.expiresAt.getTime() <= now.getTime()) {
      throw new RbacError('AUTHZ_INVITATION_EXPIRED');
    }
    if (peek.email !== input.userEmail.trim().toLowerCase()) {
      throw new RbacAuthorizationError(
        'AUTHZ_FORBIDDEN',
        'Authenticated email address does not match the invitation recipient.'
      );
    }

    const consumed = await this.store.consumeInvitationByTokenHash(tokenHash, now);
    if (!consumed) {
      throw new RbacError('AUTHZ_INVITATION_INVALID');
    }

    return this.addMember({
      organizationId: consumed.organizationId,
      userId: input.userId,
      roles: consumed.roles,
    });
  }

  public async revokeInvitation(invitationId: string): Promise<boolean> {
    return this.store.deleteInvitation(invitationId);
  }

  // ---------------------------------------------------------------------------
  // Global System Roles & Framework Adapters
  // ---------------------------------------------------------------------------

  public async setSystemRoles(userId: string, roles: readonly string[]): Promise<void> {
    if (roles.length > 0) {
      this.assertRolesExist(roles);
    }
    await this.store.setSystemRoles(userId, [...new Set(roles)]);
  }

  public async getSystemRoles(userId: string): Promise<readonly string[]> {
    return this.store.getSystemRoles(userId);
  }

  /**
   * Produces a checker function directly compatible with `@sea-auth/seakit`'s
   * `requirePermission(event, permission, { check })`.
   */
  public toSeakitChecker(options: SeakitCheckerOptions = {}) {
    return async (
      user: { readonly id: string },
      session: { readonly id: string; readonly metadata?: Readonly<Record<string, unknown>> },
      permission: string
    ): Promise<boolean> => {
      const resolved = options.resolveContext?.(user, session, permission);
      const orgId = resolved?.organizationId ?? options.organizationId;
      return this.can({
        userId: user.id,
        permission: permission as TPermission,
        ...(orgId !== undefined ? { organizationId: orgId } : {}),
        ...(resolved?.teamId !== undefined ? { teamId: resolved.teamId } : {}),
        ...(resolved?.resource !== undefined ? { resource: resolved.resource } : {}),
      });
    };
  }
}

/**
 * Creates a standalone, type-safe `RbacEngine` instance.
 */
export function createRbac<TPermission extends string = string>(
  options: CreateRbacOptions<TPermission> = {}
): RbacEngine<TPermission> {
  return new RbacEngine<TPermission>(options);
}

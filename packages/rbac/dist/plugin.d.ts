import type { SeaAuthPlugin } from 'sea-auth';
import { RbacEngine, type CreateRbacOptions } from './engine';
export interface RbacPluginOptions<TPermission extends string = string> extends CreateRbacOptions<TPermission> {
    /** Optional pre-configured standalone `RbacEngine` instance to bridge into Sea Auth. */
    readonly rbac?: RbacEngine<TPermission>;
    /** Whether to mount authenticated RBAC HTTP routes under `basePath`. Default: `true`. */
    readonly enableRoutes?: boolean;
}
export type RbacExtension<TPermission extends string = string> = {
    readonly engine: RbacEngine<TPermission>;
    readonly can: RbacEngine<TPermission>['can'];
    readonly canAll: RbacEngine<TPermission>['canAll'];
    readonly canAny: RbacEngine<TPermission>['canAny'];
    readonly assertCan: RbacEngine<TPermission>['assertCan'];
    readonly evaluate: RbacEngine<TPermission>['evaluate'];
    readonly createOrganization: RbacEngine<TPermission>['createOrganization'];
    readonly getOrganization: RbacEngine<TPermission>['getOrganization'];
    readonly listUserOrganizations: RbacEngine<TPermission>['listUserOrganizations'];
    readonly addMember: RbacEngine<TPermission>['addMember'];
    readonly updateMemberRoles: RbacEngine<TPermission>['updateMemberRoles'];
    readonly removeMember: RbacEngine<TPermission>['removeMember'];
    readonly createTeam: RbacEngine<TPermission>['createTeam'];
    readonly addTeamMember: RbacEngine<TPermission>['addTeamMember'];
    readonly createInvitation: RbacEngine<TPermission>['createInvitation'];
    readonly acceptInvitation: RbacEngine<TPermission>['acceptInvitation'];
    readonly toSeakitChecker: RbacEngine<TPermission>['toSeakitChecker'];
};
/**
 * Optional Sea Auth plugin bridge for `@sea-auth/rbac`.
 * Zero runtime dependency on `sea-auth` so `@sea-auth/rbac` remains 100% standalone when needed.
 */
export declare function rbacPlugin<TPermission extends string = string>(options?: RbacPluginOptions<TPermission>): SeaAuthPlugin<'rbac', RbacPluginOptions<TPermission>, RbacExtension<TPermission>>;
//# sourceMappingURL=plugin.d.ts.map
import { SeaAuthError, type SeaAuthPlugin } from 'sea-auth';
import { type ScimExtension, type ScimPluginOptions } from './types';
declare module 'sea-auth' {
    interface SeaAuthCustomEvents {
        'scim:user_provisioned': {
            readonly organizationId: string;
            readonly userId: string;
            readonly userName: string;
            readonly timestamp: number;
        };
        'scim:user_updated': {
            readonly organizationId: string;
            readonly userId: string;
            readonly active: boolean;
            readonly timestamp: number;
        };
        'scim:user_deprovisioned': {
            readonly organizationId: string;
            readonly userId: string;
            readonly revokedSessions: number;
            readonly timestamp: number;
        };
        'scim:group_provisioned': {
            readonly organizationId: string;
            readonly groupId: string;
            readonly displayName: string;
            readonly timestamp: number;
        };
        'scim:group_deleted': {
            readonly organizationId: string;
            readonly groupId: string;
            readonly timestamp: number;
        };
    }
}
export { compileScimFilter, type ScimFilterResourceKind, type ScimPredicate } from './filter';
export { createMemoryScimStore } from './store';
export { SCIM_ERROR_SCHEMA, SCIM_GROUP_SCHEMA, SCIM_LIST_SCHEMA, SCIM_PATCH_SCHEMA, SCIM_RESOURCE_TYPE_SCHEMA, SCIM_SCHEMA_DEF_SCHEMA, SCIM_SERVICE_PROVIDER_SCHEMA, SCIM_USER_SCHEMA, type CreateScimTokenInput, type CreateScimTokenResult, type ScimEmail, type ScimExtension, type ScimGroupLinkRecord, type ScimGroupMemberRef, type ScimGroupResource, type ScimListResponse, type ScimName, type ScimPatchOperation, type ScimPatchRequest, type ScimPluginOptions, type ScimQueryParams, type ScimRbacBridge, type ScimResourceMeta, type ScimStore, type ScimTenantTokenRecord, type ScimUserLinkRecord, type ScimUserResource, } from './types';
export declare class ScimProtocolError extends SeaAuthError {
    readonly scimType?: string;
    constructor(status: number, detail: string, scimType?: string);
}
/**
 * SCIM 2.0 (RFC 7643 / 7644) Enterprise Provisioning plugin integrated with @sea-auth/rbac.
 */
export declare function scimPlugin(options?: ScimPluginOptions): SeaAuthPlugin<'scim', ScimPluginOptions, ScimExtension>;
//# sourceMappingURL=index.d.ts.map
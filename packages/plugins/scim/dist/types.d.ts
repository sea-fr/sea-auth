import type { MaybePromise } from 'sea-auth';
export declare const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
export declare const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
export declare const SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
export declare const SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
export declare const SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
export declare const SCIM_SERVICE_PROVIDER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
export declare const SCIM_RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
export declare const SCIM_SCHEMA_DEF_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";
export interface ScimEmail {
    readonly value: string;
    readonly type?: string;
    readonly primary?: boolean;
}
export interface ScimName {
    readonly formatted?: string;
    readonly givenName?: string;
    readonly familyName?: string;
}
export interface ScimResourceMeta {
    readonly resourceType: 'User' | 'Group';
    readonly created: string;
    readonly lastModified: string;
    readonly location?: string;
}
export interface ScimUserResource {
    readonly schemas: readonly string[];
    readonly id: string;
    readonly externalId?: string;
    readonly userName: string;
    readonly name?: ScimName;
    readonly displayName?: string;
    readonly emails?: readonly ScimEmail[];
    readonly active: boolean;
    readonly groups?: readonly {
        readonly value: string;
        readonly display?: string;
    }[];
    readonly meta: ScimResourceMeta;
}
export interface ScimGroupMemberRef {
    readonly value: string;
    readonly display?: string;
    readonly $ref?: string;
}
export interface ScimGroupResource {
    readonly schemas: readonly string[];
    readonly id: string;
    readonly externalId?: string;
    readonly displayName: string;
    readonly members: readonly ScimGroupMemberRef[];
    readonly meta: ScimResourceMeta;
}
export interface ScimListResponse<T> {
    readonly schemas: readonly [typeof SCIM_LIST_SCHEMA];
    readonly totalResults: number;
    readonly startIndex: number;
    readonly itemsPerPage: number;
    readonly Resources: readonly T[];
}
export interface ScimPatchOperation {
    readonly op: 'add' | 'replace' | 'remove';
    readonly path?: string;
    readonly value?: unknown;
}
export interface ScimPatchRequest {
    readonly schemas?: readonly string[];
    readonly Operations: readonly ScimPatchOperation[];
}
export interface ScimTenantTokenRecord {
    readonly id: string;
    readonly organizationId: string;
    readonly name: string;
    readonly tokenPrefix: string;
    readonly tokenHash: string;
    readonly revokedAt: Date | null;
    readonly expiresAt: Date | null;
    readonly createdAt: Date;
}
export interface ScimUserLinkRecord {
    readonly id: string;
    readonly organizationId: string;
    readonly userId: string;
    readonly externalId?: string;
    readonly userName: string;
    readonly active: boolean;
    readonly displayName?: string;
    readonly givenName?: string;
    readonly familyName?: string;
    readonly createdAt: Date;
    readonly updatedAt: Date;
}
export interface ScimGroupLinkRecord {
    readonly teamId: string;
    readonly organizationId: string;
    readonly externalId?: string;
    readonly updatedAt: Date;
}
export interface ScimStore {
    saveToken(record: ScimTenantTokenRecord): MaybePromise<ScimTenantTokenRecord>;
    findTokenByHash(tokenHash: string): MaybePromise<ScimTenantTokenRecord | null>;
    findTokenById(id: string): MaybePromise<ScimTenantTokenRecord | null>;
    listTokensByOrganization(organizationId: string): MaybePromise<readonly ScimTenantTokenRecord[]>;
    revokeToken(id: string, revokedAt: Date): MaybePromise<boolean>;
    saveUserLink(link: ScimUserLinkRecord): MaybePromise<ScimUserLinkRecord>;
    findUserLink(organizationId: string, userId: string): MaybePromise<ScimUserLinkRecord | null>;
    findUserLinkByUserName(organizationId: string, userName: string): MaybePromise<ScimUserLinkRecord | null>;
    listUserLinks(organizationId: string): MaybePromise<readonly ScimUserLinkRecord[]>;
    deleteUserLink(organizationId: string, userId: string): MaybePromise<boolean>;
    saveGroupLink(link: ScimGroupLinkRecord): MaybePromise<ScimGroupLinkRecord>;
    findGroupLink(organizationId: string, teamId: string): MaybePromise<ScimGroupLinkRecord | null>;
    deleteGroupLink(organizationId: string, teamId: string): MaybePromise<boolean>;
}
export interface ScimQueryParams {
    readonly filter?: string;
    readonly startIndex?: number;
    readonly count?: number;
}
export interface ScimRbacBridge {
    getOrganization(organizationId: string): MaybePromise<{
        readonly id: string;
        readonly name: string;
    } | null>;
    addMember(input: {
        readonly organizationId: string;
        readonly userId: string;
        readonly roles: readonly string[];
    }): MaybePromise<unknown>;
    removeMember(input: {
        readonly organizationId: string;
        readonly userId: string;
    }): MaybePromise<boolean>;
    getMembership(organizationId: string, userId: string): MaybePromise<{
        readonly organizationId: string;
        readonly userId: string;
    } | null>;
    createTeam(input: {
        readonly organizationId: string;
        readonly name: string;
    }): MaybePromise<{
        readonly id: string;
        readonly organizationId: string;
        readonly name: string;
        readonly createdAt: Date;
        readonly updatedAt: Date;
    }>;
    getTeam(teamId: string): MaybePromise<{
        readonly id: string;
        readonly organizationId: string;
        readonly name: string;
        readonly createdAt: Date;
        readonly updatedAt: Date;
    } | null>;
    listTeams(organizationId: string): MaybePromise<readonly {
        readonly id: string;
        readonly organizationId: string;
        readonly name: string;
        readonly createdAt: Date;
        readonly updatedAt: Date;
    }[]>;
    deleteTeam(organizationId: string, teamId: string): MaybePromise<boolean>;
    addTeamMember(input: {
        readonly organizationId: string;
        readonly teamId: string;
        readonly userId: string;
    }): MaybePromise<unknown>;
    removeTeamMember(teamId: string, userId: string): MaybePromise<boolean>;
    listTeamMembers(teamId: string): MaybePromise<readonly {
        readonly teamId: string;
        readonly organizationId: string;
        readonly userId: string;
    }[]>;
    readonly store?: {
        listTeamMembershipsByUser(organizationId: string, userId: string): MaybePromise<readonly {
            readonly teamId: string;
        }[]>;
    };
}
export interface ScimPluginOptions {
    readonly store?: ScimStore;
    readonly rbac?: ScimRbacBridge;
    readonly baseUrl?: string;
    readonly defaultMemberRoles?: readonly string[];
    readonly autoRevokeSessionsOnDeprovision?: boolean;
    readonly enableRoutes?: boolean;
}
export interface CreateScimTokenInput {
    readonly organizationId: string;
    readonly name: string;
    readonly expiresInSeconds?: number;
}
export interface CreateScimTokenResult {
    readonly token: string;
    readonly record: Omit<ScimTenantTokenRecord, 'tokenHash'>;
}
export type ScimExtension = {
    createTenantToken(input: CreateScimTokenInput): Promise<CreateScimTokenResult>;
    revokeTenantToken(tokenId: string): Promise<boolean>;
    listTenantTokens(organizationId: string): Promise<readonly Omit<ScimTenantTokenRecord, 'tokenHash'>[]>;
    authenticateBearerToken(bearerToken: string): Promise<{
        readonly organizationId: string;
        readonly tokenId: string;
    }>;
    getServiceProviderConfig(): Record<string, unknown>;
    getSchemas(): Record<string, unknown>;
    getResourceTypes(): Record<string, unknown>;
    listUsers(organizationId: string, query?: ScimQueryParams): Promise<ScimListResponse<ScimUserResource>>;
    getUser(organizationId: string, userId: string): Promise<ScimUserResource>;
    createUser(organizationId: string, payload: Record<string, unknown>): Promise<ScimUserResource>;
    replaceUser(organizationId: string, userId: string, payload: Record<string, unknown>): Promise<ScimUserResource>;
    patchUser(organizationId: string, userId: string, patch: ScimPatchRequest): Promise<ScimUserResource>;
    deleteUser(organizationId: string, userId: string): Promise<void>;
    listGroups(organizationId: string, query?: ScimQueryParams): Promise<ScimListResponse<ScimGroupResource>>;
    getGroup(organizationId: string, groupId: string): Promise<ScimGroupResource>;
    createGroup(organizationId: string, payload: Record<string, unknown>): Promise<ScimGroupResource>;
    replaceGroup(organizationId: string, groupId: string, payload: Record<string, unknown>): Promise<ScimGroupResource>;
    patchGroup(organizationId: string, groupId: string, patch: ScimPatchRequest): Promise<ScimGroupResource>;
    deleteGroup(organizationId: string, groupId: string): Promise<void>;
};
//# sourceMappingURL=types.d.ts.map
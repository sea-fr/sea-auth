import { type SeaAuthPlugin } from 'sea-auth';
import type { ApiKeyOwnerType, ApiKeyRejectionReason, ApiKeysExtension, ApiKeysPluginOptions } from './types';
declare module 'sea-auth' {
    interface SeaAuthCustomEvents {
        'api_key:created': {
            readonly keyId: string;
            readonly ownerType: ApiKeyOwnerType;
            readonly ownerId: string;
            readonly organizationId?: string;
            readonly keyPrefix: string;
            readonly scopes: readonly string[];
            readonly timestamp: number;
        };
        'api_key:verified': {
            readonly keyId: string;
            readonly ownerType: ApiKeyOwnerType;
            readonly ownerId: string;
            readonly organizationId?: string;
            readonly timestamp: number;
        };
        'api_key:rejected': {
            readonly keyId?: string;
            readonly reason: ApiKeyRejectionReason;
            readonly keyPrefix?: string;
            readonly timestamp: number;
        };
        'api_key:revoked': {
            readonly keyId: string;
            readonly ownerId: string;
            readonly timestamp: number;
        };
        'api_key:rotated': {
            readonly previousKeyId: string;
            readonly newKeyId: string;
            readonly ownerId: string;
            readonly timestamp: number;
        };
    }
}
export { assertValidPrefix, extractApiKeyFromHeaders, hasAllApiKeyScopes, matchesApiKeyScope, normalizeScopes, } from './scopes';
export { createMemoryApiKeyStore, toPublicApiKey } from './store';
export type { ApiKeyOwnerType, ApiKeyRecord, ApiKeyRejectionReason, ApiKeysExtension, ApiKeysPluginOptions, ApiKeyStore, CreateApiKeyInput, CreateApiKeyResult, ListApiKeysInput, PublicApiKeyRecord, RbacDecisionLike, RbacEvaluatorLike, RevokeApiKeyInput, RotateApiKeyInput, VerifyApiKeyInput, VerifyApiKeyResult, } from './types';
/**
 * Official Personal Access Tokens & Service Account API Keys plugin for Sea Auth.
 */
export declare function apiKeysPlugin(options?: ApiKeysPluginOptions): SeaAuthPlugin<'api-keys', ApiKeysPluginOptions, ApiKeysExtension>;
//# sourceMappingURL=index.d.ts.map
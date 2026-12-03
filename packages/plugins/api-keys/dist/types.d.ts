import type { MaybePromise, RateLimitStore } from 'sea-auth';
export type ApiKeyOwnerType = 'user' | 'service_account';
export interface ApiKeyRecord {
    readonly id: string;
    readonly name: string;
    readonly ownerType: ApiKeyOwnerType;
    readonly ownerId: string;
    readonly organizationId?: string;
    /** Non-sensitive key prefix shown in UI logs (e.g. `sa_live_9f8a1b2c`). */
    readonly keyPrefix: string;
    /** Last 4 characters of the raw key for visual recognition only. */
    readonly lastFour: string;
    /** SHA-256 hex digest of the full raw key. Raw key is never persisted. */
    readonly keyHash: string;
    readonly scopes: readonly string[];
    readonly metadata?: Readonly<Record<string, unknown>>;
    readonly rateLimitPerMinute?: number;
    readonly expiresAt: Date | null;
    readonly revokedAt: Date | null;
    readonly lastUsedAt: Date | null;
    readonly createdAt: Date;
}
export interface PublicApiKeyRecord {
    readonly id: string;
    readonly name: string;
    readonly ownerType: ApiKeyOwnerType;
    readonly ownerId: string;
    readonly organizationId?: string;
    readonly keyPrefix: string;
    readonly lastFour: string;
    readonly scopes: readonly string[];
    readonly metadata?: Readonly<Record<string, unknown>>;
    readonly rateLimitPerMinute?: number;
    readonly expiresAt: Date | null;
    readonly revokedAt: Date | null;
    readonly lastUsedAt: Date | null;
    readonly createdAt: Date;
}
export interface ApiKeyStore {
    create(record: ApiKeyRecord): MaybePromise<void>;
    findByKeyHash(keyHash: string): MaybePromise<ApiKeyRecord | null>;
    findById(id: string): MaybePromise<ApiKeyRecord | null>;
    listByOwner(ownerType: ApiKeyOwnerType, ownerId: string): MaybePromise<readonly ApiKeyRecord[]>;
    revoke(id: string, revokedAt: Date): MaybePromise<boolean>;
    touchLastUsed(id: string, lastUsedAt: Date): MaybePromise<void>;
}
export interface RbacDecisionLike {
    readonly allowed: boolean;
    readonly reason?: string;
}
export interface RbacEvaluatorLike {
    evaluate(request: {
        readonly userId: string;
        readonly permission: string;
        readonly organizationId?: string;
        readonly resource?: Readonly<Record<string, unknown>>;
    }): MaybePromise<RbacDecisionLike>;
}
export interface ApiKeysPluginOptions {
    /** Key prefix for generated keys (must match `/^[a-z0-9_]{2,24}$/`). Default: `'sa_live_'`. */
    readonly prefix?: string;
    /** Random secret byte length appended after prefix. Default: `32` (256-bit). */
    readonly secretBytes?: number;
    /** Maximum keys allowed per owner before creation is rejected. Default: `50`. */
    readonly maxKeysPerOwner?: number;
    /** Default requests per minute allowed per API key. Default: `120`. */
    readonly defaultRateLimitPerMinute?: number;
    /** Custom persistence store (defaults to in-memory store). */
    readonly store?: ApiKeyStore;
    /** Distributed rate-limit store (e.g. `@sea-auth/redis` or `@sea-auth/upstash`). */
    readonly rateLimitStore?: RateLimitStore;
    /** Optional standalone `@sea-auth/rbac` instance when not registered as a plugin. */
    readonly rbac?: RbacEvaluatorLike;
    /**
     * When true and `@sea-auth/rbac` is available, user-owned API keys require both the key scope
     * AND live RBAC permission evaluation for the owning user. Default: `true`.
     */
    readonly enforceRbac?: boolean;
    /**
     * When true, HTTP `POST /api-keys` validates that a user holds requested scopes in `organizationId`
     * via `@sea-auth/rbac` at creation time. Default: `true`.
     */
    readonly verifyScopesOnCreate?: boolean;
    /** Whether to mount REST routes under `basePath`. Default: `true`. */
    readonly enableRoutes?: boolean;
}
export interface CreateApiKeyInput {
    readonly name: string;
    readonly ownerType?: ApiKeyOwnerType;
    readonly ownerId: string;
    readonly organizationId?: string;
    readonly prefix?: string;
    readonly scopes?: readonly string[];
    readonly expiresInSeconds?: number | null;
    readonly rateLimitPerMinute?: number;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
export interface CreateApiKeyResult {
    readonly apiKey: PublicApiKeyRecord;
    /** Plaintext key returned ONCE upon creation. Never persisted in clear text. */
    readonly key: string;
}
export interface VerifyApiKeyInput {
    readonly key: string;
    readonly requiredPermissions?: readonly string[];
    readonly organizationId?: string;
    readonly resource?: Readonly<Record<string, unknown>>;
    readonly rbac?: RbacEvaluatorLike;
    readonly skipRateLimit?: boolean;
}
export type ApiKeyRejectionReason = 'invalid_format' | 'not_found' | 'revoked' | 'expired' | 'organization_mismatch' | 'insufficient_scope' | 'rbac_denied' | 'rate_limited';
export type VerifyApiKeyResult = {
    readonly valid: true;
    readonly apiKey: PublicApiKeyRecord;
    readonly rateLimitRemaining?: number;
} | {
    readonly valid: false;
    readonly reason: ApiKeyRejectionReason;
    readonly message: string;
    readonly apiKey?: PublicApiKeyRecord;
    readonly retryAfterSeconds?: number;
};
export interface RevokeApiKeyInput {
    readonly id: string;
    readonly ownerId?: string;
    readonly ownerType?: ApiKeyOwnerType;
}
export interface RotateApiKeyInput {
    readonly id: string;
    readonly ownerId: string;
    readonly ownerType?: ApiKeyOwnerType;
    readonly expiresInSeconds?: number | null;
}
export interface ListApiKeysInput {
    readonly ownerId: string;
    readonly ownerType?: ApiKeyOwnerType;
}
export type ApiKeysExtension = {
    createKey(input: CreateApiKeyInput): Promise<CreateApiKeyResult>;
    verifyKey(input: VerifyApiKeyInput): Promise<VerifyApiKeyResult>;
    authenticateRequest(request: Request | Headers, options?: Omit<VerifyApiKeyInput, 'key'>): Promise<VerifyApiKeyResult>;
    listKeys(input: ListApiKeysInput): Promise<readonly PublicApiKeyRecord[]>;
    revokeKey(input: RevokeApiKeyInput): Promise<boolean>;
    rotateKey(input: RotateApiKeyInput): Promise<CreateApiKeyResult>;
};
//# sourceMappingURL=types.d.ts.map
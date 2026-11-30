import { type AccountRecord, type SessionRecord, type UserRecord, type VerificationTokenRecord } from 'sea-auth';
export type UserFieldKey = 'id' | 'email' | 'emailVerified' | 'name' | 'passwordHash' | 'passwordUpdatedAt' | 'metadata' | 'createdAt' | 'updatedAt';
export type SessionFieldKey = 'id' | 'userId' | 'tokenHash' | 'expiresAt' | 'absoluteExpiresAt' | 'createdAt' | 'lastActiveAt' | 'ipAddress' | 'userAgent' | 'device' | 'metadata' | 'revokedAt';
export type AccountFieldKey = 'id' | 'userId' | 'providerId' | 'accountId' | 'accessToken' | 'refreshToken' | 'idToken' | 'accessTokenExpiresAt' | 'refreshTokenExpiresAt' | 'scope' | 'password' | 'createdAt' | 'updatedAt';
export type VerificationFieldKey = 'id' | 'userId' | 'identifier' | 'purpose' | 'tokenHash' | 'expiresAt' | 'createdAt' | 'consumedAt';
export type FieldMap<TKeys extends string> = Readonly<Record<TKeys, string>>;
export interface OrmFieldMappingOptions {
    readonly user?: Partial<Record<UserFieldKey, string>>;
    readonly session?: Partial<Record<SessionFieldKey, string>>;
    readonly account?: Partial<Record<AccountFieldKey, string>>;
    readonly verification?: Partial<Record<VerificationFieldKey, string>>;
}
export interface ResolvedOrmFieldMaps {
    readonly user: FieldMap<UserFieldKey>;
    readonly session: FieldMap<SessionFieldKey>;
    readonly account: FieldMap<AccountFieldKey>;
    readonly verification: FieldMap<VerificationFieldKey>;
}
export declare const USER_DEFAULT_FIELDS: FieldMap<UserFieldKey>;
export declare const SESSION_DEFAULT_FIELDS: FieldMap<SessionFieldKey>;
export declare const ACCOUNT_DEFAULT_FIELDS: FieldMap<AccountFieldKey>;
export declare const VERIFICATION_DEFAULT_FIELDS: FieldMap<VerificationFieldKey>;
/**
 * Validates and merges a model's field map, rejecting empty names, prototype-pollution keys,
 * invalid identifiers, and duplicate target field mappings.
 */
export declare function resolveModelFieldMap<TKeys extends string>(modelName: string, defaults: FieldMap<TKeys>, overrides?: Partial<Record<TKeys, string>>): FieldMap<TKeys>;
/**
 * Resolves and validates all four canonical ORM model field mappings at adapter initialization.
 */
export declare function resolveAllFieldMaps(options?: OrmFieldMappingOptions): ResolvedOrmFieldMaps;
/**
 * Maps a canonical partial/full object to external ORM field names, omitting `undefined` keys.
 */
export declare function mapCanonicalToExternal<TKeys extends string>(values: Partial<Record<TKeys, unknown>>, fieldMap: FieldMap<TKeys>): Record<string, unknown>;
export declare function mapExternalToUser(raw: Readonly<Record<string, unknown>>, fields: FieldMap<UserFieldKey>): UserRecord;
export declare function mapExternalToSession(raw: Readonly<Record<string, unknown>>, fields: FieldMap<SessionFieldKey>): SessionRecord;
export declare function mapExternalToAccount(raw: Readonly<Record<string, unknown>>, fields: FieldMap<AccountFieldKey>): AccountRecord;
export declare function mapExternalToVerification(raw: Readonly<Record<string, unknown>>, fields: FieldMap<VerificationFieldKey>): VerificationTokenRecord;
//# sourceMappingURL=field-mapping.d.ts.map
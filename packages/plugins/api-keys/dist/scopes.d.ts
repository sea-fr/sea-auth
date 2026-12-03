export declare function assertValidPrefix(prefix: string): string;
export declare function normalizeScopes(scopes: readonly string[] | undefined): readonly string[];
/**
 * Matches an API key granted scope against a required permission (`"resource:action"`).
 * Supports `"*"` super-scope and `"resource:*"` resource wildcard.
 */
export declare function matchesApiKeyScope(grantedScope: string, requiredPermission: string): boolean;
export declare function hasAllApiKeyScopes(grantedScopes: readonly string[], requiredPermissions: readonly string[]): boolean;
/**
 * Extracts a presented API key from either `X-API-Key` or `Authorization: Bearer <key>`.
 */
export declare function extractApiKeyFromHeaders(input: Request | Headers, headerNames?: readonly string[]): string | null;
//# sourceMappingURL=scopes.d.ts.map
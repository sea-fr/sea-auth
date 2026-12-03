const PREFIX_REGEX = /^[a-z0-9_]{2,24}$/;
const SCOPE_REGEX = /^(\*|[a-z0-9_.-]+:(\*|[a-z0-9_.-]+))$/i;

export function assertValidPrefix(prefix: string): string {
  const trimmed = prefix.trim();
  if (!PREFIX_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid API key prefix "${prefix}". Prefix must match ${PREFIX_REGEX.source} (e.g. "sa_live_").`
    );
  }
  return trimmed;
}

export function normalizeScopes(scopes: readonly string[] | undefined): readonly string[] {
  if (!scopes || scopes.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of scopes) {
    if (typeof raw !== 'string') continue;
    const scope = raw.trim();
    if (!scope || !SCOPE_REGEX.test(scope)) {
      throw new Error(
        `Invalid API key scope "${raw}". Expected "resource:action", "resource:*", or "*".`
      );
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      normalized.push(scope);
    }
  }
  return Object.freeze(normalized);
}

/**
 * Matches an API key granted scope against a required permission (`"resource:action"`).
 * Supports `"*"` super-scope and `"resource:*"` resource wildcard.
 */
export function matchesApiKeyScope(grantedScope: string, requiredPermission: string): boolean {
  if (grantedScope === '*') return true;
  if (grantedScope === requiredPermission) return true;

  const grantedColon = grantedScope.indexOf(':');
  const requiredColon = requiredPermission.indexOf(':');
  if (grantedColon <= 0 || requiredColon <= 0) {
    return false;
  }

  const grantedResource = grantedScope.slice(0, grantedColon);
  const grantedAction = grantedScope.slice(grantedColon + 1);
  const requiredResource = requiredPermission.slice(0, requiredColon);
  const requiredAction = requiredPermission.slice(requiredColon + 1);

  if (grantedResource !== requiredResource) {
    return false;
  }
  return grantedAction === '*' || grantedAction === requiredAction;
}

export function hasAllApiKeyScopes(
  grantedScopes: readonly string[],
  requiredPermissions: readonly string[]
): boolean {
  if (requiredPermissions.length === 0) return true;
  if (grantedScopes.length === 0) return false;
  return requiredPermissions.every((required) =>
    grantedScopes.some((granted) => matchesApiKeyScope(granted, required))
  );
}

/**
 * Extracts a presented API key from either `X-API-Key` or `Authorization: Bearer <key>`.
 */
export function extractApiKeyFromHeaders(
  input: Request | Headers,
  headerNames: readonly string[] = ['x-api-key', 'authorization']
): string | null {
  const headers = input instanceof Headers ? input : input.headers;

  for (const name of headerNames) {
    const raw = headers.get(name);
    if (!raw) continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (name.toLowerCase() === 'authorization') {
      if (trimmed.toLowerCase().startsWith('bearer ')) {
        const bearerToken = trimmed.slice(7).trim();
        if (bearerToken.length > 0) return bearerToken;
      }
      continue;
    }

    return trimmed;
  }

  return null;
}

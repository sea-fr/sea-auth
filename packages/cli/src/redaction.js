import path from 'node:path';
import { SeaAuthConfigError } from 'sea-auth';
const SENSITIVE_KEY_PATTERN = /(secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|signing|encryption|client[_-]?secret|dsn|database[_-]?url|redis[_-]?url|mongo[_-]?uri|connection[_-]?string|cookie)/i;
const CONNECTION_URL_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
const PLACEHOLDER_SECRET_VALUES = new Set([
    'changeme',
    'change-me',
    'secret',
    'my-secret',
    'my_secret',
    'replace-me',
    'replace_with_secret',
    'replace_with_32_byte_random_secret',
    'development-secret',
    'dev-secret',
    'test-secret',
    'password',
    '12345678901234567890123456789012',
]);
/**
 * Resolves an output path strictly confined inside `cwd`, blocking path traversal (`..` / absolute escapes).
 */
export function resolveSafeOutputPath(cwd, outPath) {
    if (!outPath || outPath.trim().length === 0) {
        throw new SeaAuthConfigError('CONFIG_INVALID', 'Output path must be a non-empty string.');
    }
    const baseDir = path.resolve(cwd);
    const resolved = path.resolve(baseDir, outPath);
    const boundaryPrefix = baseDir.endsWith(path.sep) ? baseDir : `${baseDir}${path.sep}`;
    if (resolved !== baseDir && !resolved.startsWith(boundaryPrefix)) {
        throw new SeaAuthConfigError('CONFIG_INVALID', `Refusing to access or write path outside working directory: "${outPath}".`);
    }
    return resolved;
}
/**
 * Returns a redacted placeholder for a sensitive value without ever leaking raw characters.
 */
export function redactSecretValue(value) {
    if (value === undefined || value.length === 0) {
        return '[UNSET]';
    }
    return `[REDACTED len=${value.length}]`;
}
/**
 * Redacts credentials (userinfo, query tokens/passwords) from database or service connection URLs.
 */
export function redactConnectionString(raw) {
    if (!CONNECTION_URL_PATTERN.test(raw.trim())) {
        return redactSecretValue(raw);
    }
    try {
        const parsed = new URL(raw.trim());
        const protocol = parsed.protocol;
        const host = parsed.host;
        const pathname = parsed.pathname || '';
        const hasAuth = parsed.username.length > 0 || parsed.password.length > 0;
        const authSegment = hasAuth ? '[REDACTED]@' : '';
        const queryKeys = Array.from(parsed.searchParams.keys());
        const querySuffix = queryKeys.length > 0
            ? `?${queryKeys.map((k) => `${k}=${SENSITIVE_KEY_PATTERN.test(k) ? '[REDACTED]' : '[SET]'}`).join('&')}`
            : '';
        return `${protocol}//${authSegment}${host}${pathname}${querySuffix}`;
    }
    catch {
        return redactSecretValue(raw);
    }
}
/**
 * Redacts all sensitive values in an environment dictionary for safe display in `info` / `doctor`.
 */
export function redactEnvSummary(env, keysOfInterest) {
    const keys = keysOfInterest
        ? [...keysOfInterest]
        : Object.keys(env).filter((k) => k.startsWith('SEA_AUTH_') ||
            k === 'NODE_ENV' ||
            k === 'APP_URL' ||
            k === 'DATABASE_URL' ||
            k === 'REDIS_URL');
    const summary = {};
    for (const key of keys.sort()) {
        const raw = env[key];
        if (raw === undefined || raw === '') {
            summary[key] = '[UNSET]';
            continue;
        }
        if (/(database[_-]?url|redis[_-]?url|mongo[_-]?uri|dsn)/i.test(key)) {
            summary[key] = redactConnectionString(raw);
            continue;
        }
        if (SENSITIVE_KEY_PATTERN.test(key)) {
            summary[key] = redactSecretValue(raw);
            continue;
        }
        if (CONNECTION_URL_PATTERN.test(raw)) {
            summary[key] = redactConnectionString(raw);
            continue;
        }
        summary[key] = raw;
    }
    return Object.freeze(summary);
}
/**
 * Checks whether a configured secret value looks like a weak/placeholder string.
 */
export function isWeakOrPlaceholderSecret(value) {
    const trimmed = value.trim();
    if (trimmed.length < 32)
        return true;
    const lowered = trimmed.toLowerCase();
    if (PLACEHOLDER_SECRET_VALUES.has(lowered))
        return true;
    if (lowered.includes('replace_with') || lowered.includes('your_secret') || lowered.includes('example')) {
        return true;
    }
    const uniqueChars = new Set(trimmed).size;
    if (uniqueChars < 8)
        return true;
    return false;
}
/**
 * Safe, read-only `.env` file parser (never executes shell interpolation or code).
 */
export function parseEnvFile(content) {
    const result = {};
    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#'))
            continue;
        const eqIndex = line.indexOf('=');
        if (eqIndex <= 0)
            continue;
        const key = line.slice(0, eqIndex).trim().replace(/^export\s+/, '');
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key))
            continue;
        let value = line.slice(eqIndex + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
            (value.startsWith("'") && value.endsWith("'") && value.length >= 2)) {
            value = value.slice(1, -1);
        }
        result[key] = value;
    }
    return result;
}
//# sourceMappingURL=redaction.js.map
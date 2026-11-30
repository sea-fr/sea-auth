/**
 * Resolves an output path strictly confined inside `cwd`, blocking path traversal (`..` / absolute escapes).
 */
export declare function resolveSafeOutputPath(cwd: string, outPath: string): string;
/**
 * Returns a redacted placeholder for a sensitive value without ever leaking raw characters.
 */
export declare function redactSecretValue(value: string | undefined): string;
/**
 * Redacts credentials (userinfo, query tokens/passwords) from database or service connection URLs.
 */
export declare function redactConnectionString(raw: string): string;
/**
 * Redacts all sensitive values in an environment dictionary for safe display in `info` / `doctor`.
 */
export declare function redactEnvSummary(env: Readonly<Record<string, string | undefined>>, keysOfInterest?: readonly string[]): Readonly<Record<string, string>>;
/**
 * Checks whether a configured secret value looks like a weak/placeholder string.
 */
export declare function isWeakOrPlaceholderSecret(value: string): boolean;
/**
 * Safe, read-only `.env` file parser (never executes shell interpolation or code).
 */
export declare function parseEnvFile(content: string): Record<string, string>;
//# sourceMappingURL=redaction.d.ts.map
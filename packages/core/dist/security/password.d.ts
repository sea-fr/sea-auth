import type { MaybePromise } from '../types/common';
export interface Argon2idParams {
    /** Memory cost in KiB (OWASP baseline: 19456 = 19 MiB). */
    readonly memoryCost: number;
    /** Iteration count (OWASP baseline: 2). */
    readonly timeCost: number;
    /** Degree of parallelism (OWASP baseline: 1). */
    readonly parallelism: number;
    /** Output hash length in bytes (OWASP baseline: 32). */
    readonly hashLength: number;
}
export interface PasswordHasher {
    readonly algorithm: string;
    hash(password: string): MaybePromise<string>;
    verify(password: string, encodedHash: string): MaybePromise<boolean>;
    needsRehash(encodedHash: string): boolean;
}
export interface PasswordPolicyRules {
    readonly minLength: number;
    readonly maxLength: number;
    readonly requireUppercase: boolean;
    readonly requireLowercase: boolean;
    readonly requireNumber: boolean;
    readonly requireSymbol: boolean;
    readonly customValidator?: (password: string) => MaybePromise<string | void>;
}
/**
 * Default OWASP-aligned Argon2id password hasher backed by audited `@noble/hashes/argon2`.
 * Outputs standard PHC format compatible with native argon2 implementations.
 */
export declare class Argon2idPasswordHasher implements PasswordHasher {
    readonly algorithm: 'argon2id';
    private readonly params;
    constructor(params?: Partial<Argon2idParams>);
    hash(password: string): Promise<string>;
    verify(password: string, encodedHash: string): Promise<boolean>;
    needsRehash(encodedHash: string): boolean;
}
export declare function createArgon2idHasher(params?: Partial<Argon2idParams>): Argon2idPasswordHasher;
/**
 * Validates a plaintext password against the configured Sea Auth password policy.
 * Enforces maxLength to prevent memory/CPU DoS during hashing.
 */
export declare function validatePasswordPolicy(password: string, rules: PasswordPolicyRules): Promise<void>;
//# sourceMappingURL=password.d.ts.map
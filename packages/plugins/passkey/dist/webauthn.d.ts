export type PasskeyAlgorithm = -7 | -257;
export interface ParsedClientData {
    readonly type: string;
    readonly challenge: string;
    readonly origin: string;
    readonly crossOrigin?: boolean;
}
export interface ParsedAuthenticatorData {
    readonly rpIdHash: Uint8Array;
    readonly flags: number;
    readonly userPresent: boolean;
    readonly userVerified: boolean;
    readonly backupEligible: boolean;
    readonly backupState: boolean;
    readonly signCount: number;
}
export declare function base64UrlToBytes(input: string): Uint8Array;
/**
 * Verifies W3C WebAuthn `clientDataJSON` bytes against expected ceremony type, challenge, and origin allowlist.
 */
export declare function verifyClientDataJSON(params: {
    readonly clientDataJSONBase64Url: string;
    readonly expectedType: 'webauthn.create' | 'webauthn.get';
    readonly expectedChallenge: string;
    readonly expectedOrigins: readonly string[];
}): {
    readonly rawBytes: Uint8Array;
    readonly parsed: ParsedClientData;
};
/**
 * Parses and validates W3C WebAuthn binary `authenticatorData` (`rpIdHash` + `flags` + `signCount`).
 */
export declare function verifyAuthenticatorData(params: {
    readonly authenticatorDataBase64Url: string;
    readonly expectedRpId: string;
    readonly requireUserVerification: boolean;
}): Promise<{
    readonly rawBytes: Uint8Array;
    readonly parsed: ParsedAuthenticatorData;
}>;
/**
 * Converts ASN.1 DER encoded ECDSA P-256 signature (used by WebAuthn authenticators)
 * into IEEE P1363 raw 64-byte `(r || s)` format expected by Web Crypto `ECDSA`.
 */
export declare function normalizeEcdsaP256Signature(signature: Uint8Array): Uint8Array;
/**
 * Cryptographically verifies a WebAuthn assertion signature over `authenticatorData || SHA-256(clientDataJSON)`
 * using Web Crypto API (`ES256` P-256 or `RS256` RSASSA-PKCS1-v1_5).
 */
export declare function verifyWebAuthnAssertionSignature(params: {
    readonly publicKeySpkiBase64Url: string;
    readonly algorithm: PasskeyAlgorithm;
    readonly authenticatorDataBytes: Uint8Array;
    readonly clientDataBytes: Uint8Array;
    readonly signatureBase64Url: string;
}): Promise<boolean>;
//# sourceMappingURL=webauthn.d.ts.map
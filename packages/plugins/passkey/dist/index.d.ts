import { type MaybePromise, type PublicSession, type PublicUser, type SeaAuthPlugin } from 'sea-auth';
import { type PasskeyAlgorithm } from './webauthn';
export { base64UrlToBytes, normalizeEcdsaP256Signature, verifyAuthenticatorData, verifyClientDataJSON, verifyWebAuthnAssertionSignature, type ParsedAuthenticatorData, type ParsedClientData, type PasskeyAlgorithm, } from './webauthn';
export interface PasskeyCredentialRecord {
    readonly id: string;
    readonly credentialId: string;
    readonly userId: string;
    readonly publicKeySpki: string;
    readonly algorithm: PasskeyAlgorithm;
    readonly signCount: number;
    readonly deviceName: string;
    readonly transports: readonly string[];
    readonly backupEligible: boolean;
    readonly backupState: boolean;
    readonly createdAt: Date;
    readonly lastUsedAt: Date | null;
}
export interface PasskeyChallengeRecord {
    readonly id: string;
    readonly challenge: string;
    readonly ceremony: 'registration' | 'authentication';
    readonly userId?: string;
    readonly expiresAt: Date;
}
export interface PasskeyStore {
    saveChallenge(record: PasskeyChallengeRecord): MaybePromise<void>;
    consumeChallenge(id: string, now: Date): MaybePromise<PasskeyChallengeRecord | null>;
    saveCredential(record: PasskeyCredentialRecord): MaybePromise<void>;
    findCredentialById(credentialId: string): MaybePromise<PasskeyCredentialRecord | null>;
    listCredentialsByUser(userId: string): MaybePromise<readonly PasskeyCredentialRecord[]>;
    updateCredential(credentialId: string, patch: Partial<Pick<PasskeyCredentialRecord, 'signCount' | 'deviceName' | 'lastUsedAt' | 'backupState'>>): MaybePromise<PasskeyCredentialRecord | null>;
    deleteCredential(credentialId: string, userId: string): MaybePromise<boolean>;
}
export interface PasskeyPluginOptions {
    /** Relying Party ID (domain without scheme/port, e.g. `"example.com"` or `"localhost"`). */
    readonly rpId: string;
    /** Human-readable Relying Party display name. */
    readonly rpName: string;
    /** Allowed exact WebAuthn origins (e.g. `["https://app.example.com"]`). Defaults to `auth.config.trustedOrigins`. */
    readonly expectedOrigins?: readonly string[];
    readonly userVerification?: 'required' | 'preferred' | 'discouraged';
    /** Challenge TTL in seconds. Default: `300` (5 minutes). */
    readonly challengeTtlSeconds?: number;
    readonly store?: PasskeyStore;
}
export interface PublicPasskeySummary {
    readonly id: string;
    readonly credentialId: string;
    readonly deviceName: string;
    readonly algorithm: PasskeyAlgorithm;
    readonly transports: readonly string[];
    readonly backupEligible: boolean;
    readonly backupState: boolean;
    readonly createdAt: Date;
    readonly lastUsedAt: Date | null;
}
export interface RegistrationVerificationInput {
    readonly userId: string;
    readonly challengeId: string;
    readonly credentialId: string;
    readonly publicKeySpki: string;
    readonly algorithm: PasskeyAlgorithm;
    readonly clientDataJSON: string;
    readonly authenticatorData: string;
    readonly deviceName?: string;
    readonly transports?: readonly string[];
}
export interface AuthenticationVerificationInput {
    readonly challengeId: string;
    readonly credentialId: string;
    readonly clientDataJSON: string;
    readonly authenticatorData: string;
    readonly signature: string;
    readonly ipAddress?: string;
    readonly userAgent?: string;
}
export interface PasskeyAuthenticationResult {
    readonly user: PublicUser;
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
    readonly passkey: PublicPasskeySummary;
}
export type PasskeyExtension = {
    generateRegistrationOptions(input: {
        readonly userId: string;
        readonly userName?: string;
        readonly userDisplayName?: string;
    }): Promise<{
        readonly challengeId: string;
        readonly options: {
            readonly challenge: string;
            readonly rp: {
                readonly id: string;
                readonly name: string;
            };
            readonly user: {
                readonly id: string;
                readonly name: string;
                readonly displayName: string;
            };
            readonly pubKeyCredParams: ReadonlyArray<{
                readonly type: 'public-key';
                readonly alg: PasskeyAlgorithm;
            }>;
            readonly timeout: number;
            readonly attestation: 'none';
            readonly authenticatorSelection: {
                readonly residentKey: 'preferred';
                readonly userVerification: 'required' | 'preferred' | 'discouraged';
            };
            readonly excludeCredentials: ReadonlyArray<{
                readonly type: 'public-key';
                readonly id: string;
            }>;
        };
    }>;
    verifyRegistration(input: RegistrationVerificationInput): Promise<PublicPasskeySummary>;
    generateAuthenticationOptions(input?: {
        readonly userId?: string;
    }): Promise<{
        readonly challengeId: string;
        readonly options: {
            readonly challenge: string;
            readonly rpId: string;
            readonly timeout: number;
            readonly userVerification: 'required' | 'preferred' | 'discouraged';
            readonly allowCredentials: ReadonlyArray<{
                readonly type: 'public-key';
                readonly id: string;
            }>;
        };
    }>;
    verifyAuthentication(input: AuthenticationVerificationInput): Promise<PasskeyAuthenticationResult>;
    listPasskeys(userId: string): Promise<readonly PublicPasskeySummary[]>;
    renamePasskey(userId: string, credentialId: string, deviceName: string): Promise<PublicPasskeySummary | null>;
    deletePasskey(userId: string, credentialId: string): Promise<boolean>;
};
export declare function createMemoryPasskeyStore(): PasskeyStore;
/**
 * Official WebAuthn / FIDO2 Passkey & Device Management plugin for Sea Auth.
 */
export declare function passkeyPlugin(options: PasskeyPluginOptions): SeaAuthPlugin<'passkey', PasskeyPluginOptions, PasskeyExtension>;
//# sourceMappingURL=index.d.ts.map
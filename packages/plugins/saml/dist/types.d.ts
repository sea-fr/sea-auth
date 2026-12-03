import type { MaybePromise, PublicSession, PublicUser } from 'sea-auth';
export type SamlProviderPreset = 'okta' | 'entra' | 'google-workspace' | 'custom';
export interface SamlAttributeMapping {
    readonly email?: string;
    readonly name?: string;
    readonly firstName?: string;
    readonly lastName?: string;
    readonly groups?: string;
}
export interface SamlProviderConfig {
    /** Unique provider slug (e.g. `"okta-acme"`, `"entra-corp"`, `"google-sso"`). */
    readonly id: string;
    readonly name: string;
    readonly preset?: SamlProviderPreset;
    /** SAML Service Provider Entity ID (defaults to `acsUrl` origin + `/saml/:id/metadata`). */
    readonly spEntityId?: string;
    /** Expected IdP Entity ID / Issuer (`urn:...` or `https://...`). */
    readonly idpEntityId: string;
    /** IdP Single Sign-On URL (HTTP-Redirect / HTTP-POST target). */
    readonly ssoUrl: string;
    /** Assertion Consumer Service URL where IdP posts SAMLResponse. */
    readonly acsUrl: string;
    /** Pinned PEM-encoded X.509 certificate(s) or SPKI public key(s) from the IdP. */
    readonly idpCertificates: readonly string[];
    /** Default true: requires `<Assertion>` itself to carry a valid XML signature. */
    readonly wantAssertionsSigned?: boolean;
    /** Allow unsolicited IdP-initiated assertions without matching `InResponseTo`. Default: `false`. */
    readonly allowIdpInitiated?: boolean;
    /** Clock skew tolerance in seconds for `NotBefore` / `NotOnOrAfter`. Default: `60`. */
    readonly clockSkewSeconds?: number;
    /** Allow auto-provisioning new users authenticated via this SAML IdP. Default: `true`. */
    readonly autoProvision?: boolean;
    /** Allow linking existing Sea Auth users by verified email. Default: `false`. */
    readonly allowVerifiedEmailAutoLink?: boolean;
    /** Optional tenant organizationId metadata tag attached to provisioned SSO users/events. */
    readonly organizationId?: string;
    /** Custom SAML Attribute URI/name mapping overrides. */
    readonly attributeMapping?: SamlAttributeMapping;
}
export interface SamlAuthnRequestRecord {
    readonly requestIdHash: string;
    readonly providerId: string;
    readonly relayState?: string;
    readonly expiresAt: Date;
}
export interface SamlRequestStore {
    set(record: SamlAuthnRequestRecord): MaybePromise<void>;
    consume(requestIdHash: string, now: Date): MaybePromise<SamlAuthnRequestRecord | null>;
}
export interface SamlAssertionReplayStore {
    /**
     * Atomically records a consumed Assertion ID until `expiresAt`.
     * Returns `false` if the Assertion ID was already recorded (replay detected!).
     */
    recordOnce(providerId: string, assertionId: string, expiresAt: Date): MaybePromise<boolean>;
}
export interface SamlStartInput {
    readonly providerId: string;
    readonly relayState?: string;
    readonly nameIdHint?: string;
}
export interface SamlStartResult {
    readonly providerId: string;
    readonly requestId: string;
    readonly redirectUrl: string;
    readonly authnRequestXml: string;
    readonly relayState?: string;
    readonly expiresAt: Date;
}
export interface SamlAcsInput {
    readonly providerId: string;
    readonly samlResponse: string;
    readonly relayState?: string;
    readonly expectedRequestId?: string;
    readonly ipAddress?: string;
    readonly userAgent?: string;
    readonly now?: Date;
}
export interface VerifiedSamlAssertion {
    readonly assertionId: string;
    readonly responseId: string;
    readonly issuer: string;
    readonly inResponseTo?: string;
    readonly audience: string;
    readonly recipient: string;
    readonly nameId: string;
    readonly nameIdFormat?: string;
    readonly email: string;
    readonly name: string | null;
    readonly groups: readonly string[];
    readonly attributes: Readonly<Record<string, readonly string[]>>;
    readonly sessionIndex?: string;
    readonly notBefore?: Date;
    readonly notOnOrAfter: Date;
}
export interface SamlAcsResult {
    readonly providerId: string;
    readonly user: PublicUser;
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
    readonly isNewUser: boolean;
    readonly assertion: VerifiedSamlAssertion;
    readonly relayState?: string;
}
export interface SamlPluginOptions {
    readonly providers?: readonly SamlProviderConfig[];
    readonly requestStore?: SamlRequestStore;
    readonly replayStore?: SamlAssertionReplayStore;
    readonly requestTtlSeconds?: number;
    readonly allowLocalhostEndpoints?: boolean;
    readonly allowSha1Signatures?: boolean;
    readonly enableRoutes?: boolean;
}
export type SamlExtension = {
    registerProvider(provider: SamlProviderConfig): void;
    getProvider(providerId: string): SamlProviderConfig | undefined;
    listProviders(): readonly string[];
    getSpMetadataXml(providerId: string): string;
    createAuthnRequest(input: SamlStartInput): Promise<SamlStartResult>;
    handleAcsCallback(input: SamlAcsInput): Promise<SamlAcsResult>;
};
//# sourceMappingURL=types.d.ts.map
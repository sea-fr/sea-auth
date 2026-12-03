import { type SeaAuthPlugin } from 'sea-auth';
import type { SamlAssertionReplayStore, SamlExtension, SamlPluginOptions, SamlProviderConfig, SamlRequestStore, VerifiedSamlAssertion } from './types';
declare module 'sea-auth' {
    interface SeaAuthCustomEvents {
        'saml:login_succeeded': {
            readonly providerId: string;
            readonly userId: string;
            readonly assertionId: string;
            readonly organizationId?: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'saml:login_failed': {
            readonly providerId: string;
            readonly reason: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'saml:xsw_blocked': {
            readonly providerId: string;
            readonly reason: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
    }
}
export { EXC_C14N_URI, SAML2_ASSERTION_NS, SAML2_PROTOCOL_NS, XMLDSIG_NS, canonicalizeExclusive, exportPublicKeyAsPem, parseStrictXml, signSamlAssertionInResponseXml, verifySamlXmlDocument, type VerifySamlSignatureOptions, type VerifiedSamlDomTarget, type XmlAttribute, type XmlElement, type XmlNode, } from './xml-c14n';
export type { SamlAcsInput, SamlAcsResult, SamlAssertionReplayStore, SamlAttributeMapping, SamlAuthnRequestRecord, SamlExtension, SamlPluginOptions, SamlProviderConfig, SamlProviderPreset, SamlRequestStore, SamlStartInput, SamlStartResult, VerifiedSamlAssertion, } from './types';
/**
 * Okta SAML 2.0 Service Provider preset helper.
 */
export declare function createOktaSamlProvider(config: Omit<SamlProviderConfig, 'preset'>): SamlProviderConfig;
/**
 * Microsoft Entra ID (Azure AD) SAML 2.0 Service Provider preset helper.
 */
export declare function createEntraSamlProvider(config: Omit<SamlProviderConfig, 'preset'>): SamlProviderConfig;
/**
 * Google Workspace SAML 2.0 Service Provider preset helper.
 */
export declare function createGoogleWorkspaceSamlProvider(config: Omit<SamlProviderConfig, 'preset'>): SamlProviderConfig;
export declare function createMemorySamlRequestStore(): SamlRequestStore;
export declare function createMemorySamlReplayStore(): SamlAssertionReplayStore;
/**
 * Standalone SAML 2.0 Response + Assertion verifier enforcing Exclusive C14N signatures,
 * anti-XSW/XXE structural checks, certificate pinning, audience/recipient binding, and time windows.
 */
export declare function parseAndVerifySamlResponse(params: {
    readonly samlResponse: string;
    readonly provider: SamlProviderConfig;
    readonly now?: Date;
    readonly allowSha1?: boolean;
}): Promise<VerifiedSamlAssertion>;
/**
 * Enterprise SAML 2.0 Service Provider plugin for Sea Auth (Okta, Microsoft Entra ID, Google Workspace).
 */
export declare function samlPlugin(options?: SamlPluginOptions): SeaAuthPlugin<'saml', SamlPluginOptions, SamlExtension>;
//# sourceMappingURL=index.d.ts.map
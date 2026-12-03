export declare const SAML2_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
export declare const SAML2_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
export declare const XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
export declare const EXC_C14N_URI = "http://www.w3.org/2001/10/xml-exc-c14n#";
export declare const EXC_C14N_COMMENTS_URI = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
export declare const ENVELOPED_SIGNATURE_URI = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
export interface XmlAttribute {
    readonly rawName: string;
    readonly localName: string;
    readonly prefix: string;
    readonly namespaceUri: string;
    readonly value: string;
}
export interface XmlElement {
    readonly kind: 'element';
    readonly rawName: string;
    readonly localName: string;
    readonly prefix: string;
    readonly namespaceUri: string;
    readonly attributes: readonly XmlAttribute[];
    readonly namespaceDecls: ReadonlyMap<string, string>;
    readonly inScopeNamespaces: ReadonlyMap<string, string>;
    readonly children: XmlNode[];
}
export interface XmlTextNode {
    readonly kind: 'text' | 'comment';
    readonly value: string;
}
export type XmlNode = XmlElement | XmlTextNode;
/**
 * Strict, non-validating pure TypeScript XML parser with hard XXE, DTD, entity expansion,
 * and depth/size defenses.
 */
export declare function parseStrictXml(xml: string): XmlElement;
/**
 * Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`).
 * Supports enveloped-signature removal (`excludedElement`) and `InclusiveNamespaces PrefixList`.
 */
export declare function canonicalizeExclusive(element: XmlElement, options?: {
    readonly excludedElement?: XmlElement;
    readonly inclusivePrefixes?: readonly string[];
    readonly withComments?: boolean;
}): string;
export declare function getAttribute(el: XmlElement, localName: string): string | undefined;
export declare function getTextContent(el: XmlElement): string;
export declare function getChildElements(el: XmlElement, localName?: string, namespaceUri?: string): XmlElement[];
export declare function collectDescendantsByLocalName(root: XmlElement, localName: string): XmlElement[];
export interface VerifySamlSignatureOptions {
    readonly root: XmlElement;
    readonly pinnedCertificates: readonly string[];
    readonly wantAssertionsSigned: boolean;
    readonly allowSha1: boolean;
}
export interface VerifiedSamlDomTarget {
    readonly response: XmlElement;
    readonly assertion: XmlElement;
    readonly signedScope: 'assertion' | 'response';
}
/**
 * Verifies SAML Response structural invariants (XSW1–XSW8 resistance) and cryptographic
 * XMLDSig signature before returning the single verified Response & Assertion elements.
 */
export declare function verifySamlXmlDocument(options: VerifySamlSignatureOptions): Promise<VerifiedSamlDomTarget>;
/**
 * Helper to create a properly canonicalized + RSA-SHA256 / ECDSA-SHA256 signed SAML 2.0
 * Response XML (Assertion-signed) using Web Standard Crypto API. Useful for IdP simulators,
 * tests, and local staging fixtures.
 */
export declare function signSamlAssertionInResponseXml(params: {
    readonly responseId: string;
    readonly assertionId: string;
    readonly issuer: string;
    readonly destination: string;
    readonly acsUrl: string;
    readonly spEntityId: string;
    readonly nameId: string;
    readonly email: string;
    readonly displayName?: string;
    readonly groups?: readonly string[];
    readonly inResponseTo?: string;
    readonly issueInstant: string;
    readonly notBefore: string;
    readonly notOnOrAfter: string;
    readonly privateKey: CryptoKey;
    readonly signatureAlgorithm?: 'RSA-SHA256' | 'ECDSA-SHA256';
}): Promise<string>;
export declare function exportPublicKeyAsPem(publicKey: CryptoKey): Promise<string>;
//# sourceMappingURL=xml-c14n.d.ts.map
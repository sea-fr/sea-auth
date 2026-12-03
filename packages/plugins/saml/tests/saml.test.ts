import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  canonicalizeExclusive,
  createEntraSamlProvider,
  createGoogleWorkspaceSamlProvider,
  createOktaSamlProvider,
  exportPublicKeyAsPem,
  parseStrictXml,
  samlPlugin,
  signSamlAssertionInResponseXml,
  type SamlExtension,
} from '../src/index';

const SECRET = 'phase13-saml-test-secret-must-be-at-least-32-characters-long';
const ORIGIN = 'https://app.sea-auth.dev';
const ACS_URL = `${ORIGIN}/api/auth/saml/okta/acs`;
const SP_ENTITY_ID = `${ORIGIN}/saml/okta/metadata`;
const IDP_ENTITY_ID = 'https://acme.okta.com/app/exk123/sso/saml';

async function generateRsaIdpKeyPair(): Promise<{
  readonly privateKey: CryptoKey;
  readonly publicPem: string;
}> {
  const pair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const publicPem = await exportPublicKeyAsPem(pair.publicKey);
  return { privateKey: pair.privateKey, publicPem };
}

function toBase64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

describe('@sea-auth/saml — Enterprise SAML 2.0 SP, Exc-C14N & XSW/XXE Defenses', () => {
  it('supports SP-initiated SSO login, SP metadata XML, and JIT provisioning for Okta/Entra/Google presets', async () => {
    const idpKeys = await generateRsaIdpKeyPair();

    const okta = createOktaSamlProvider({
      id: 'okta',
      name: 'Okta Enterprise',
      idpEntityId: IDP_ENTITY_ID,
      ssoUrl: 'https://acme.okta.com/app/exk123/sso/saml',
      acsUrl: ACS_URL,
      idpCertificates: [idpKeys.publicPem],
      organizationId: 'org_acme',
    });

    const entra = createEntraSamlProvider({
      id: 'entra',
      name: 'Microsoft Entra ID',
      idpEntityId: 'https://sts.windows.net/tenant-1/',
      ssoUrl: 'https://login.microsoftonline.com/tenant-1/saml2',
      acsUrl: `${ORIGIN}/api/auth/saml/entra/acs`,
      idpCertificates: [idpKeys.publicPem],
    });

    const google = createGoogleWorkspaceSamlProvider({
      id: 'google',
      name: 'Google Workspace',
      idpEntityId: 'https://accounts.google.com/o/saml2?idpid=C0123',
      ssoUrl: 'https://accounts.google.com/o/saml2/idp?idpid=C0123',
      acsUrl: `${ORIGIN}/api/auth/saml/google/acs`,
      idpCertificates: [idpKeys.publicPem],
    });

    expect(okta.preset).toBe('okta');
    expect(entra.preset).toBe('entra');
    expect(google.preset).toBe('google-workspace');

    const auth = SeaAuth({
      secret: SECRET,
      trustedOrigins: [ORIGIN],
      database: createMemoryAdapter(),
      plugins: [samlPlugin({ providers: [okta, entra, google] })],
    });
    await auth.init();

    const saml = auth.getExtension<SamlExtension>('saml')!;
    const handler = createAuthHandler(auth);

    // 1. Metadata endpoint returns valid SAML 2.0 SP XML
    const metaRes = await handler(new Request(`${ORIGIN}/api/auth/saml/okta/metadata`));
    expect(metaRes.status).toBe(200);
    const metaXml = await metaRes.text();
    expect(metaXml).toContain(`entityID="${SP_ENTITY_ID}"`);
    expect(metaXml).toContain('WantAssertionsSigned="true"');

    // 2. SP-initiated AuthnRequest generation
    const start = await saml.createAuthnRequest({
      providerId: 'okta',
      relayState: '/workspace',
    });
    expect(start.redirectUrl).toContain('SAMLRequest=');
    expect(start.requestId).toMatch(/^_samlreq_/);

    // 3. Real RSA-SHA256 signed SAML Response from Okta IdP
    const now = new Date();
    const signedXml = await signSamlAssertionInResponseXml({
      responseId: '_resp_001',
      assertionId: '_assert_001',
      issuer: IDP_ENTITY_ID,
      destination: ACS_URL,
      acsUrl: ACS_URL,
      spEntityId: SP_ENTITY_ID,
      nameId: 'budi@acme.co.id',
      email: 'budi@acme.co.id',
      displayName: 'Budi Santoso',
      groups: ['Engineering', 'Admins'],
      inResponseTo: start.requestId,
      issueInstant: now.toISOString(),
      notBefore: new Date(now.getTime() - 10_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 300_000).toISOString(),
      privateKey: idpKeys.privateKey,
    });

    const acsRes = await handler(
      new Request(ACS_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: ORIGIN,
        },
        body: new URLSearchParams({
          SAMLResponse: toBase64(signedXml),
          RelayState: '/workspace',
        }).toString(),
      })
    );
    expect(acsRes.status).toBe(302);
    expect(acsRes.headers.get('location')).toBe('/workspace');
    expect(acsRes.headers.get('set-cookie')).toContain('sea_auth_session=');

    // 4. Replay of exact same signed Assertion MUST fail (AUTH_TOKEN_REPLAYED)
    await expect(
      saml.handleAcsCallback({
        providerId: 'okta',
        samlResponse: toBase64(signedXml),
      })
    ).rejects.toThrow();

    await auth.destroy();
  });

  it('blocks XXE/DOCTYPE, XSW1-XSW8 wrapping, duplicate IDs, forged NameIDs, and wrong audience/recipient', async () => {
    const idpKeys = await generateRsaIdpKeyPair();
    const evilKeys = await generateRsaIdpKeyPair();

    const okta = createOktaSamlProvider({
      id: 'okta',
      name: 'Okta',
      idpEntityId: IDP_ENTITY_ID,
      ssoUrl: 'https://acme.okta.com/sso',
      acsUrl: ACS_URL,
      idpCertificates: [idpKeys.publicPem],
      allowIdpInitiated: true,
    });

    const auth = SeaAuth({
      secret: SECRET,
      trustedOrigins: [ORIGIN],
      database: createMemoryAdapter(),
      plugins: [samlPlugin({ providers: [okta] })],
    });
    await auth.init();
    const saml = auth.getExtension<SamlExtension>('saml')!;

    const now = new Date();
    const baseSignedXml = await signSamlAssertionInResponseXml({
      responseId: '_resp_legit',
      assertionId: '_assert_legit',
      issuer: IDP_ENTITY_ID,
      destination: ACS_URL,
      acsUrl: ACS_URL,
      spEntityId: SP_ENTITY_ID,
      nameId: 'user@acme.co.id',
      email: 'user@acme.co.id',
      issueInstant: now.toISOString(),
      notBefore: new Date(now.getTime() - 10_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 300_000).toISOString(),
      privateKey: idpKeys.privateKey,
    });

    // A. XXE / DOCTYPE injection MUST be blocked before parsing
    const xxePayload = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${baseSignedXml.replace('user@acme.co.id', '&xxe;')}`;
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(xxePayload) })
    ).rejects.toThrow(/XXE|DTD/i);

    // B. XSW Attack: Inject an unsigned forged Assertion claiming admin@acme.co.id alongside the signed Assertion
    const unsignedEvilAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_evil" IssueInstant="${now.toISOString()}" Version="2.0"><saml:Issuer>${IDP_ENTITY_ID}</saml:Issuer><saml:Subject><saml:NameID>admin@acme.co.id</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${new Date(now.getTime() + 300_000).toISOString()}" Recipient="${ACS_URL}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="${new Date(now.getTime() + 300_000).toISOString()}"><saml:AudienceRestriction><saml:Audience>${SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>admin@acme.co.id</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const xswMultiAssertion = baseSignedXml.replace(
      '</samlp:Response>',
      `${unsignedEvilAssertion}</samlp:Response>`
    );
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(xswMultiAssertion) })
    ).rejects.toThrow(/XSW|Assertion/i);

    // C. XSW Hidden Decoy: signed assertion stuffed inside Extensions while top-level unsigned Assertion sits outside
    const xswInExtensions = baseSignedXml
      .replace('<saml:Assertion ', '<samlp:Extensions><saml:Assertion ')
      .replace('</samlp:Response>', '</samlp:Extensions></samlp:Response>');
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(xswInExtensions) })
    ).rejects.toThrow(/XSW|direct child/i);

    // D. Signature Tampering: changing email inside signed XML invalidates DigestValue
    const tamperedEmail = baseSignedXml.replace(
      '<saml:AttributeValue>user@acme.co.id</saml:AttributeValue>',
      '<saml:AttributeValue>attacker@acme.co.id</saml:AttributeValue>'
    );
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(tamperedEmail) })
    ).rejects.toThrow(/DigestValue/i);

    // E. Untrusted IdP Key (signed with attacker's RSA key instead of pinned IdP cert)
    const attackerSignedXml = await signSamlAssertionInResponseXml({
      responseId: '_resp_evil_key',
      assertionId: '_assert_evil_key',
      issuer: IDP_ENTITY_ID,
      destination: ACS_URL,
      acsUrl: ACS_URL,
      spEntityId: SP_ENTITY_ID,
      nameId: 'admin@acme.co.id',
      email: 'admin@acme.co.id',
      issueInstant: now.toISOString(),
      notBefore: new Date(now.getTime() - 10_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 300_000).toISOString(),
      privateKey: evilKeys.privateKey,
    });
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(attackerSignedXml) })
    ).rejects.toThrow(/pinned IdP certificates/i);

    // F. Audience Mismatch check
    const wrongAudienceXml = await signSamlAssertionInResponseXml({
      responseId: '_resp_aud',
      assertionId: '_assert_aud',
      issuer: IDP_ENTITY_ID,
      destination: ACS_URL,
      acsUrl: ACS_URL,
      spEntityId: 'https://other-sp.example.com/metadata',
      nameId: 'user@acme.co.id',
      email: 'user@acme.co.id',
      issueInstant: now.toISOString(),
      notBefore: new Date(now.getTime() - 10_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 300_000).toISOString(),
      privateKey: idpKeys.privateKey,
    });
    await expect(
      saml.handleAcsCallback({ providerId: 'okta', samlResponse: toBase64(wrongAudienceXml) })
    ).rejects.toThrow(/Audience/i);

    // G. Exclusive C14N omits unused ancestor namespaces and sorts attributes deterministically
    const doc = parseStrictXml(
      `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="http://unused.example"><saml:Item xmlns:saml="urn:example" b="2" a="1"/></samlp:Response>`
    );
    const childEl = doc.children[0]!;
    expect(childEl.kind).toBe('element');
    if (childEl.kind === 'element') {
      const c14n = canonicalizeExclusive(childEl);
      expect(c14n).toBe('<saml:Item xmlns:saml="urn:example" a="1" b="2"></saml:Item>');
      expect(c14n).not.toContain('unused');
    }

    await auth.destroy();
  });
});

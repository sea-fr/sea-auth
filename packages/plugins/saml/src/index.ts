import {
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  base64ToBytes,
  bytesToBase64,
  definePlugin,
  generateId,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  normalizeAndValidateEmail,
  normalizeName,
  toPublicUser,
  validateRedirectUrl,
  type CoreDatabaseAdapter,
  type PluginContext,
  type PluginRouteDefinition,
  type SeaAuthPlugin,
  type UserRecord,
} from 'sea-auth';
import type {
  SamlAcsInput,
  SamlAcsResult,
  SamlAssertionReplayStore,
  SamlAuthnRequestRecord,
  SamlExtension,
  SamlPluginOptions,
  SamlProviderConfig,
  SamlRequestStore,
  SamlStartInput,
  SamlStartResult,
  VerifiedSamlAssertion,
} from './types';
import {
  SAML2_ASSERTION_NS,
  SAML2_PROTOCOL_NS,
  getAttribute,
  getChildElements,
  getTextContent,
  parseStrictXml,
  verifySamlXmlDocument,
  type XmlElement,
} from './xml-c14n';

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

export {
  EXC_C14N_URI,
  SAML2_ASSERTION_NS,
  SAML2_PROTOCOL_NS,
  XMLDSIG_NS,
  canonicalizeExclusive,
  exportPublicKeyAsPem,
  parseStrictXml,
  signSamlAssertionInResponseXml,
  verifySamlXmlDocument,
  type VerifySamlSignatureOptions,
  type VerifiedSamlDomTarget,
  type XmlAttribute,
  type XmlElement,
  type XmlNode,
} from './xml-c14n';
export type {
  SamlAcsInput,
  SamlAcsResult,
  SamlAssertionReplayStore,
  SamlAttributeMapping,
  SamlAuthnRequestRecord,
  SamlExtension,
  SamlPluginOptions,
  SamlProviderConfig,
  SamlProviderPreset,
  SamlRequestStore,
  SamlStartInput,
  SamlStartResult,
  VerifiedSamlAssertion,
} from './types';

const PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./,
];

function assertSafeSamlUrl(rawUrl: string, allowLocalhost: boolean, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SeaAuthConfigError('CONFIG_INVALID', `Invalid SAML ${label} URL "${rawUrl}".`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';

  if (parsed.protocol !== 'https:' && !(allowLocalhost && parsed.protocol === 'http:' && isLoopback)) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `SAML ${label} URL must use HTTPS.`
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `SAML ${label} URL must not contain credentials.`
    );
  }
  if (isLoopback && !allowLocalhost) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `SAML ${label} URL cannot target loopback addresses.`
    );
  }
  if (!isLoopback) {
    for (const pat of PRIVATE_IPV4_PATTERNS) {
      if (pat.test(host)) {
        throw new SeaAuthSecurityError(
          'SECURITY_ORIGIN_NOT_TRUSTED',
          `SAML ${label} URL cannot target private/metadata networks.`
        );
      }
    }
  }
  return parsed;
}

function escapeXml(val: string): string {
  return val
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function defaultSpEntityId(provider: SamlProviderConfig): string {
  if (provider.spEntityId) return provider.spEntityId;
  const acs = new URL(provider.acsUrl);
  return `${acs.origin}/saml/${provider.id}/metadata`;
}

/**
 * Okta SAML 2.0 Service Provider preset helper.
 */
export function createOktaSamlProvider(
  config: Omit<SamlProviderConfig, 'preset'>
): SamlProviderConfig {
  return {
    ...config,
    preset: 'okta',
    attributeMapping: {
      email: 'email',
      firstName: 'firstName',
      lastName: 'lastName',
      groups: 'groups',
      ...config.attributeMapping,
    },
  };
}

/**
 * Microsoft Entra ID (Azure AD) SAML 2.0 Service Provider preset helper.
 */
export function createEntraSamlProvider(
  config: Omit<SamlProviderConfig, 'preset'>
): SamlProviderConfig {
  return {
    ...config,
    preset: 'entra',
    attributeMapping: {
      email: 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
      name: 'http://schemas.microsoft.com/identity/claims/displayname',
      groups: 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
      ...config.attributeMapping,
    },
  };
}

/**
 * Google Workspace SAML 2.0 Service Provider preset helper.
 */
export function createGoogleWorkspaceSamlProvider(
  config: Omit<SamlProviderConfig, 'preset'>
): SamlProviderConfig {
  return {
    ...config,
    preset: 'google-workspace',
    attributeMapping: {
      email: 'email',
      firstName: 'first_name',
      lastName: 'last_name',
      ...config.attributeMapping,
    },
  };
}

export function createMemorySamlRequestStore(): SamlRequestStore {
  const map = new Map<string, SamlAuthnRequestRecord>();
  return {
    set(record) {
      map.set(record.requestIdHash, record);
    },
    consume(requestIdHash, now) {
      const existing = map.get(requestIdHash);
      if (!existing) return null;
      map.delete(requestIdHash);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    },
  };
}

export function createMemorySamlReplayStore(): SamlAssertionReplayStore {
  const seen = new Map<string, number>();
  return {
    recordOnce(providerId, assertionId, expiresAt) {
      const now = Date.now();
      for (const [key, exp] of seen.entries()) {
        if (exp <= now) seen.delete(key);
      }
      const cacheKey = `${providerId}::${assertionId}`;
      if (seen.has(cacheKey)) {
        return false;
      }
      seen.set(cacheKey, expiresAt.getTime());
      return true;
    },
  };
}

function decodeBase64XmlPayload(samlResponse: string): string {
  const trimmed = samlResponse.trim();
  if (trimmed.startsWith('<')) {
    return trimmed;
  }
  const cleanB64 = trimmed.replace(/\s+/g, '');
  const bytes = base64ToBytes(cleanB64);
  return new TextDecoder().decode(bytes);
}

function extractAttributesMap(assertion: XmlElement): Record<string, string[]> {
  const attrs: Record<string, string[]> = {};
  for (const attrStatement of getChildElements(assertion, 'AttributeStatement', SAML2_ASSERTION_NS)) {
    for (const attrEl of getChildElements(attrStatement, 'Attribute', SAML2_ASSERTION_NS)) {
      const attrName = getAttribute(attrEl, 'Name') ?? getAttribute(attrEl, 'FriendlyName');
      if (!attrName) continue;
      const values = getChildElements(attrEl, 'AttributeValue', SAML2_ASSERTION_NS)
        .map((v) => getTextContent(v))
        .filter((v) => v.length > 0);
      if (!attrs[attrName]) {
        attrs[attrName] = [];
      }
      attrs[attrName]!.push(...values);
    }
  }
  return attrs;
}

function firstAttrValue(
  attrs: Readonly<Record<string, readonly string[]>>,
  candidates: readonly (string | undefined)[]
): string | undefined {
  for (const key of candidates) {
    if (!key) continue;
    const vals = attrs[key];
    if (vals && vals.length > 0 && vals[0]) {
      return vals[0];
    }
  }
  return undefined;
}

/**
 * Standalone SAML 2.0 Response + Assertion verifier enforcing Exclusive C14N signatures,
 * anti-XSW/XXE structural checks, certificate pinning, audience/recipient binding, and time windows.
 */
export async function parseAndVerifySamlResponse(params: {
  readonly samlResponse: string;
  readonly provider: SamlProviderConfig;
  readonly now?: Date;
  readonly allowSha1?: boolean;
}): Promise<VerifiedSamlAssertion> {
  const rawXml = decodeBase64XmlPayload(params.samlResponse);
  const root = parseStrictXml(rawXml);

  // Verify protocol Status == Success before accepting assertion
  const statusEl = getChildElements(root, 'Status', SAML2_PROTOCOL_NS)[0];
  const statusCodeEl = statusEl ? getChildElements(statusEl, 'StatusCode', SAML2_PROTOCOL_NS)[0] : undefined;
  const statusCodeVal = statusCodeEl ? getAttribute(statusCodeEl, 'Value') : undefined;
  if (statusCodeVal !== 'urn:oasis:names:tc:SAML:2.0:status:Success') {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `SAML IdP returned non-success status "${String(statusCodeVal)}".`
    );
  }

  const verified = await verifySamlXmlDocument({
    root,
    pinnedCertificates: params.provider.idpCertificates,
    wantAssertionsSigned: params.provider.wantAssertionsSigned !== false,
    allowSha1: params.allowSha1 === true,
  });

  const { response, assertion } = verified;
  const responseId = getAttribute(response, 'ID') ?? '';
  const assertionId = getAttribute(assertion, 'ID') ?? '';
  if (!responseId || !assertionId) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SAML Response/Assertion missing ID.');
  }

  // Extract Issuer ONLY from the verified Assertion
  const issuerEl = getChildElements(assertion, 'Issuer', SAML2_ASSERTION_NS)[0];
  const issuer = issuerEl ? getTextContent(issuerEl) : '';
  if (!issuer || issuer !== params.provider.idpEntityId) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `SAML Issuer "${issuer}" does not match configured IdP entityId.`
    );
  }

  // Validate Subject / NameID / SubjectConfirmationData
  const subjectEl = getChildElements(assertion, 'Subject', SAML2_ASSERTION_NS)[0]!;
  const nameIdEl = getChildElements(subjectEl, 'NameID', SAML2_ASSERTION_NS)[0];
  const nameId = nameIdEl ? getTextContent(nameIdEl) : '';
  if (!nameId) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SAML Assertion missing Subject NameID.');
  }
  const nameIdFormat = nameIdEl ? getAttribute(nameIdEl, 'Format') : undefined;

  const subjectConfEl = getChildElements(subjectEl, 'SubjectConfirmation', SAML2_ASSERTION_NS)[0];
  const confDataEl = subjectConfEl
    ? getChildElements(subjectConfEl, 'SubjectConfirmationData', SAML2_ASSERTION_NS)[0]
    : undefined;

  if (!confDataEl) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML Assertion missing SubjectConfirmationData.'
    );
  }

  const recipient = getAttribute(confDataEl, 'Recipient') ?? '';
  if (recipient !== params.provider.acsUrl) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `SAML Recipient "${recipient}" does not match expected ACS URL "${params.provider.acsUrl}".`
    );
  }

  const inResponseTo =
    getAttribute(confDataEl, 'InResponseTo') ?? getAttribute(response, 'InResponseTo') ?? undefined;

  // Validate Time Windows (clock skew bounded)
  const nowMs = (params.now ?? new Date()).getTime();
  const skewMs = Math.min(Math.max(params.provider.clockSkewSeconds ?? 60, 0), 300) * 1000;

  const confNotOnOrAfterStr = getAttribute(confDataEl, 'NotOnOrAfter');
  if (!confNotOnOrAfterStr) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML SubjectConfirmationData missing NotOnOrAfter.'
    );
  }
  const confNotOnOrAfterMs = Date.parse(confNotOnOrAfterStr);
  if (!Number.isFinite(confNotOnOrAfterMs) || nowMs >= confNotOnOrAfterMs + skewMs) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED', 'SAML SubjectConfirmationData expired.');
  }

  const conditionsEl = getChildElements(assertion, 'Conditions', SAML2_ASSERTION_NS)[0];
  if (!conditionsEl) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SAML Assertion missing Conditions.');
  }

  const notBeforeStr = getAttribute(conditionsEl, 'NotBefore');
  const notBeforeDate = notBeforeStr ? new Date(notBeforeStr) : undefined;
  if (notBeforeStr) {
    const nbMs = Date.parse(notBeforeStr);
    if (!Number.isFinite(nbMs) || nowMs + skewMs < nbMs) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'SAML Assertion is not yet valid (NotBefore).');
    }
  }

  const condNotOnOrAfterStr = getAttribute(conditionsEl, 'NotOnOrAfter');
  const condNotOnOrAfterMs = condNotOnOrAfterStr ? Date.parse(condNotOnOrAfterStr) : confNotOnOrAfterMs;
  if (!Number.isFinite(condNotOnOrAfterMs) || nowMs >= condNotOnOrAfterMs + skewMs) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED', 'SAML Assertion Conditions expired.');
  }

  // Validate AudienceRestriction matches SP entityId
  const spEntityId = defaultSpEntityId(params.provider);
  const audienceRestrictions = getChildElements(conditionsEl, 'AudienceRestriction', SAML2_ASSERTION_NS);
  const audiences: string[] = [];
  for (const ar of audienceRestrictions) {
    for (const audEl of getChildElements(ar, 'Audience', SAML2_ASSERTION_NS)) {
      const val = getTextContent(audEl);
      if (val) audiences.push(val);
    }
  }
  if (!audiences.includes(spEntityId)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `SAML Assertion Audience does not include SP entityId "${spEntityId}".`
    );
  }

  // SessionIndex from AuthnStatement
  const authnEl = getChildElements(assertion, 'AuthnStatement', SAML2_ASSERTION_NS)[0];
  const sessionIndex = authnEl ? getAttribute(authnEl, 'SessionIndex') : undefined;

  // Attributes strictly from the verified Assertion
  const attributes = extractAttributesMap(assertion);
  const mapCfg = params.provider.attributeMapping;

  const rawEmail =
    firstAttrValue(attributes, [
      mapCfg?.email,
      'email',
      'mail',
      'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
    ]) ?? (nameId.includes('@') ? nameId : undefined);

  if (!rawEmail) {
    throw new SeaAuthAuthenticationError(
      'AUTH_EMAIL_NOT_VERIFIED',
      'SAML Assertion did not include a valid email address.'
    );
  }
  const email = normalizeAndValidateEmail(rawEmail);

  const explicitName = firstAttrValue(attributes, [
    mapCfg?.name,
    'displayName',
    'name',
    'http://schemas.microsoft.com/identity/claims/displayname',
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
  ]);
  const firstName = firstAttrValue(attributes, [
    mapCfg?.firstName,
    'firstName',
    'first_name',
    'givenName',
  ]);
  const lastName = firstAttrValue(attributes, [
    mapCfg?.lastName,
    'lastName',
    'last_name',
    'sn',
  ]);
  const combinedName =
    explicitName ?? ([firstName, lastName].filter(Boolean).join(' ').trim() || null);

  const groupKey =
    mapCfg?.groups ??
    (attributes['groups']
      ? 'groups'
      : 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups');
  const groups = attributes[groupKey] ?? [];

  return {
    assertionId,
    responseId,
    issuer,
    ...(inResponseTo !== undefined ? { inResponseTo } : {}),
    audience: spEntityId,
    recipient,
    nameId,
    ...(nameIdFormat !== undefined ? { nameIdFormat } : {}),
    email,
    name: normalizeName(combinedName),
    groups,
    attributes,
    ...(sessionIndex !== undefined ? { sessionIndex } : {}),
    ...(notBeforeDate !== undefined ? { notBefore: notBeforeDate } : {}),
    notOnOrAfter: new Date(Math.min(confNotOnOrAfterMs, condNotOnOrAfterMs)),
  };
}

function validateSamlProvider(provider: SamlProviderConfig, allowLocalhost: boolean): void {
  if (!provider.id || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(provider.id)) {
    throw new SeaAuthConfigError('CONFIG_INVALID', `Invalid SAML provider id "${provider.id}".`);
  }
  if (!provider.idpEntityId || provider.idpEntityId.trim().length === 0) {
    throw new SeaAuthConfigError('CONFIG_INVALID', `SAML provider "${provider.id}" requires idpEntityId.`);
  }
  if (!Array.isArray(provider.idpCertificates) || provider.idpCertificates.length === 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `SAML provider "${provider.id}" requires at least one pinned idpCertificate PEM.`
    );
  }
  assertSafeSamlUrl(provider.ssoUrl, allowLocalhost, 'ssoUrl');
  assertSafeSamlUrl(provider.acsUrl, allowLocalhost, 'acsUrl');
}

function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}

/**
 * Enterprise SAML 2.0 Service Provider plugin for Sea Auth (Okta, Microsoft Entra ID, Google Workspace).
 */
export function samlPlugin(
  options: SamlPluginOptions = {}
): SeaAuthPlugin<'saml', SamlPluginOptions, SamlExtension> {
  const providers = new Map<string, SamlProviderConfig>();
  const requestStore = options.requestStore ?? createMemorySamlRequestStore();
  const replayStore = options.replayStore ?? createMemorySamlReplayStore();
  const requestTtlSeconds = options.requestTtlSeconds ?? 600;
  const allowLocalhost = options.allowLocalhostEndpoints === true;
  const allowSha1 = options.allowSha1Signatures === true;
  const enableRoutes = options.enableRoutes !== false;

  for (const p of options.providers ?? []) {
    validateSamlProvider(p, allowLocalhost);
    providers.set(p.id, p);
  }

  let runtimeCtx: PluginContext | undefined;
  let sessionManager: SessionManager | undefined;
  let extensionRef: SamlExtension | undefined;

  function requireRuntime(): { ctx: PluginContext; db: CoreDatabaseAdapter; sessions: SessionManager } {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'SAML plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db) || !db.accounts) {
      throw new SeaAuthError(
        'DATABASE_NOT_CONFIGURED',
        'SAML plugin requires a CoreDatabaseAdapter with an accounts repository.'
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }

  function buildSpMetadata(provider: SamlProviderConfig): string {
    const spEntityId = defaultSpEntityId(provider);
    return `<?xml version="1.0" encoding="UTF-8"?>\n<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(spEntityId)}">\n  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="${provider.wantAssertionsSigned !== false ? 'true' : 'false'}" protocolSupportEnumeration="${SAML2_PROTOCOL_NS}">\n    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\n    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(provider.acsUrl)}" index="1" isDefault="true" />\n  </md:SPSSODescriptor>\n</md:EntityDescriptor>`;
  }

  function createExtension(ctx: PluginContext): SamlExtension {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'SAML plugin requires a CoreDatabaseAdapter.');
        }
        return db;
      },
      events: ctx.events,
    });

    const ext: SamlExtension = {
      registerProvider(provider: SamlProviderConfig): void {
        validateSamlProvider(provider, allowLocalhost);
        providers.set(provider.id, provider);
      },

      getProvider(providerId: string): SamlProviderConfig | undefined {
        return providers.get(providerId);
      },

      listProviders(): readonly string[] {
        return Array.from(providers.keys());
      },

      getSpMetadataXml(providerId: string): string {
        const provider = providers.get(providerId);
        if (!provider) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', `Unknown SAML provider "${providerId}".`);
        }
        return buildSpMetadata(provider);
      },

      async createAuthnRequest(input: SamlStartInput): Promise<SamlStartResult> {
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', `Unknown SAML provider "${input.providerId}".`);
        }

        const safeRelayState =
          input.relayState !== undefined
            ? validateRedirectUrl(input.relayState, ctx.config.trustedOrigins)
            : undefined;

        const requestId = `_${generateId('samlreq')}`;
        const spEntityId = defaultSpEntityId(provider);
        const issueInstant = new Date().toISOString();
        const expiresAt = new Date(Date.now() + requestTtlSeconds * 1000);

        const authnRequestXml = `<samlp:AuthnRequest xmlns:samlp="${SAML2_PROTOCOL_NS}" xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeXml(requestId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}" Destination="${escapeXml(provider.ssoUrl)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="${escapeXml(provider.acsUrl)}"><saml:Issuer>${escapeXml(spEntityId)}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>`;

        await requestStore.set({
          requestIdHash: hashTokenVerifier(requestId),
          providerId: provider.id,
          ...(safeRelayState !== undefined ? { relayState: safeRelayState } : {}),
          expiresAt,
        });

        const url = new URL(provider.ssoUrl);
        url.searchParams.set(
          'SAMLRequest',
          bytesToBase64(new TextEncoder().encode(authnRequestXml))
        );
        if (safeRelayState !== undefined) {
          url.searchParams.set('RelayState', safeRelayState);
        }

        return {
          providerId: provider.id,
          requestId,
          redirectUrl: url.toString(),
          authnRequestXml,
          ...(safeRelayState !== undefined ? { relayState: safeRelayState } : {}),
          expiresAt,
        };
      },

      async handleAcsCallback(input: SamlAcsInput): Promise<SamlAcsResult> {
        const { db, sessions } = requireRuntime();
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', `Unknown SAML provider "${input.providerId}".`);
        }

        let assertion: VerifiedSamlAssertion;
        try {
          assertion = await parseAndVerifySamlResponse({
            samlResponse: input.samlResponse,
            provider,
            ...(input.now !== undefined ? { now: input.now } : {}),
            allowSha1,
          });
        } catch (err) {
          const reason = err instanceof Error ? err.message : 'SAML verification failed';
          const isXswOrXxe = err instanceof SeaAuthSecurityError;
          await ctx.events.emit(isXswOrXxe ? 'saml:xsw_blocked' : 'saml:login_failed', {
            providerId: provider.id,
            reason,
            ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
            timestamp: Date.now(),
          });
          throw err;
        }

        // Verify InResponseTo binding (SP-initiated single-use request protection)
        let matchedRequest: SamlAuthnRequestRecord | null = null;
        const effectiveInResponseTo = assertion.inResponseTo ?? input.expectedRequestId;
        if (effectiveInResponseTo) {
          if (assertion.inResponseTo && input.expectedRequestId && assertion.inResponseTo !== input.expectedRequestId) {
            throw new SeaAuthSecurityError(
              'SECURITY_CSRF_FAILED',
              'SAML InResponseTo does not match expected request ID.'
            );
          }
          matchedRequest = await requestStore.consume(
            hashTokenVerifier(effectiveInResponseTo),
            input.now ?? new Date()
          );
          if (!matchedRequest || matchedRequest.providerId !== provider.id) {
            throw new SeaAuthSecurityError(
              'SECURITY_CSRF_FAILED',
              'SAML InResponseTo request ID is invalid, expired, mismatched, or already consumed.'
            );
          }
        } else if (provider.allowIdpInitiated !== true) {
          throw new SeaAuthSecurityError(
            'SECURITY_CSRF_FAILED',
            'Unsolicited IdP-initiated SAML assertions are disabled for this provider.'
          );
        }

        // Assertion replay cache check
        const freshAssertion = await replayStore.recordOnce(
          provider.id,
          assertion.assertionId,
          assertion.notOnOrAfter
        );
        if (!freshAssertion) {
          await ctx.events.emit('saml:login_failed', {
            providerId: provider.id,
            reason: `Replayed SAML assertion "${assertion.assertionId}"`,
            ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
            timestamp: Date.now(),
          });
          throw new SeaAuthAuthenticationError(
            'AUTH_TOKEN_REPLAYED',
            'This SAML assertion has already been consumed.'
          );
        }

        // Resolve or auto-provision Sea Auth User & Federated Account
        const accountsRepo = db.accounts!;
        const samlProviderKey = `saml:${provider.id}`;
        const existingAccount = await accountsRepo.findByProviderAccount(
          samlProviderKey,
          assertion.nameId
        );

        let userRecord: UserRecord | null = null;
        let isNewUser = false;

        if (existingAccount) {
          userRecord = await db.users.findById(existingAccount.userId);
          if (!userRecord) {
            throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
          }
        } else {
          const existingByEmail = await db.users.findByEmail(assertion.email);
          if (existingByEmail) {
            if (provider.allowVerifiedEmailAutoLink !== true) {
              throw new SeaAuthAuthenticationError(
                'AUTH_EMAIL_ALREADY_EXISTS',
                'An account with this email already exists and SAML auto-linking is disabled.'
              );
            }
            userRecord = existingByEmail;
          } else {
            if (provider.autoProvision === false) {
              throw new SeaAuthAuthenticationError(
                'AUTH_USER_NOT_FOUND',
                'SAML Just-In-Time (JIT) provisioning is disabled.'
              );
            }
            userRecord = await db.users.create({
              id: generateId('usr'),
              email: assertion.email,
              emailVerified: true,
              name: assertion.name,
              passwordHash: null,
              passwordUpdatedAt: null,
              metadata: {
                samlProviderId: provider.id,
                samlGroups: [...assertion.groups],
                ...(provider.organizationId ? { organizationId: provider.organizationId } : {}),
              },
            });
            isNewUser = true;
          }

          await accountsRepo.create({
            id: generateId('acc'),
            userId: userRecord.id,
            providerId: samlProviderKey,
            accountId: assertion.nameId,
            scope: assertion.groups.join(' ') || null,
          });
        }

        const safeRelay =
          input.relayState !== undefined
            ? validateRedirectUrl(input.relayState, ctx.config.trustedOrigins)
            : matchedRequest?.relayState;

        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
          metadata: {
            authMethod: samlProviderKey,
            samlAssertionId: assertion.assertionId,
            ...(provider.organizationId ? { organizationId: provider.organizationId } : {}),
          },
        });

        await ctx.events.emit('saml:login_succeeded', {
          providerId: provider.id,
          userId: userRecord.id,
          assertionId: assertion.assertionId,
          ...(provider.organizationId ? { organizationId: provider.organizationId } : {}),
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          timestamp: Date.now(),
        });

        return {
          providerId: provider.id,
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          assertion,
          ...(safeRelay !== undefined ? { relayState: safeRelay } : {}),
        };
      },
    };

    extensionRef = ext;
    return ext;
  }

  async function extractAcsBody(req: Request): Promise<{ samlResponse: string; relayState?: string }> {
    const contentType = (req.headers.get('content-type') ?? '').toLowerCase();
    const rawText = await req.text();
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const form = new URLSearchParams(rawText);
      const relay = form.get('RelayState') ?? form.get('relayState') ?? undefined;
      return {
        samlResponse: form.get('SAMLResponse') ?? form.get('samlResponse') ?? '',
        ...(relay !== undefined ? { relayState: relay } : {}),
      };
    }
    const parsed = rawText.trim() ? (JSON.parse(rawText) as Record<string, unknown>) : {};
    const relay =
      typeof parsed['RelayState'] === 'string'
        ? parsed['RelayState']
        : typeof parsed['relayState'] === 'string'
          ? parsed['relayState']
          : undefined;
    const samlResp =
      typeof parsed['SAMLResponse'] === 'string'
        ? parsed['SAMLResponse']
        : typeof parsed['samlResponse'] === 'string'
          ? parsed['samlResponse']
          : '';
    return {
      samlResponse: samlResp,
      ...(relay !== undefined ? { relayState: relay } : {}),
    };
  }

  function buildProviderRoutes(providerId: string): PluginRouteDefinition[] {
    return [
      {
        method: 'GET',
        path: `/saml/${providerId}/metadata`,
        description: `SAML 2.0 SP Metadata XML for provider ${providerId}`,
        handler: async () => {
          const xml = extensionRef!.getSpMetadataXml(providerId);
          return new Response(xml, {
            status: 200,
            headers: {
              'content-type': 'application/samlmetadata+xml; charset=utf-8',
              'cache-control': 'public, max-age=300',
            },
          });
        },
      },
      {
        method: 'GET',
        path: `/saml/${providerId}/login`,
        description: `Initiate SP-initiated SAML 2.0 AuthnRequest redirect for provider ${providerId}`,
        handler: async (reqCtx) => {
          const relayState = reqCtx.url.searchParams.get('RelayState') ?? reqCtx.url.searchParams.get('redirectTo') ?? undefined;
          const started = await extensionRef!.createAuthnRequest({
            providerId,
            ...(relayState !== undefined ? { relayState } : {}),
          });
          return new Response(null, {
            status: 302,
            headers: {
              location: started.redirectUrl,
              'cache-control': 'no-store',
            },
          });
        },
      },
      {
        method: 'POST',
        path: `/saml/${providerId}/acs`,
        description: `SAML 2.0 Assertion Consumer Service (HTTP-POST binding) for provider ${providerId}`,
        handler: async (reqCtx) => {
          const payload = await extractAcsBody(reqCtx.request);
          const result = await extensionRef!.handleAcsCallback({
            providerId,
            samlResponse: payload.samlResponse,
            ...(payload.relayState !== undefined ? { relayState: payload.relayState } : {}),
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
            ...(reqCtx.userAgent !== undefined ? { userAgent: reqCtx.userAgent } : {}),
          });

          if (result.relayState) {
            return new Response(null, {
              status: 302,
              headers: {
                location: result.relayState,
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            });
          }

          return jsonResponse(
            {
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              assertion: result.assertion,
            },
            200,
            { 'set-cookie': result.setCookie }
          );
        },
      },
    ];
  }

  const routes: PluginRouteDefinition[] = [];
  if (enableRoutes) {
    for (const p of providers.values()) {
      routes.push(...buildProviderRoutes(p.id));
    }
  }

  return definePlugin({
    id: 'saml',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    routes,
    extend: createExtension,
    ...(enableRoutes
      ? {
          hooks: {
            async onRequest(reqCtx, pluginCtx) {
              // Support dynamically registered providers via registerProvider()
              const base = pluginCtx.config.basePath === '/' ? '' : pluginCtx.config.basePath;
              const rel = reqCtx.url.pathname.slice(base.length);
              const match = /^\/saml\/([a-z0-9][a-z0-9_-]{0,31})\/(metadata|login|acs)\/?$/.exec(rel);
              if (!match) return undefined;
              const pid = match[1]!;
              const action = match[2]!;
              if (!providers.has(pid)) return undefined;
              // Exact registered static route will already match if present at boot;
              // handle only dynamic providers here (or unify cleanly).
              const registered = buildProviderRoutes(pid);
              const targetPath = `/saml/${pid}/${action}`;
              const route = registered.find((r) => r.method === reqCtx.method && r.path === targetPath);
              if (!route) return undefined;
              try {
                return await route.handler(reqCtx, pluginCtx);
              } catch (err) {
                if (err instanceof SeaAuthError) {
                  return jsonResponse(err.toPublicJSON(), err.status);
                }
                return jsonResponse(
                  { error: { code: 'AUTH_TOKEN_INVALID', message: 'SAML request failed.' } },
                  400
                );
              }
            },
          },
        }
      : {}),
  });
}

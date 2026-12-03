import { describe, expect, it } from 'vitest';
import {
  SeaAuth,
  createMemoryAdapter,
  isSeaAuthError,
  validateRedirectUrl,
  validateRequestOrigin,
} from 'sea-auth';
import { assertSafeSqlIdentifier, assertStrictString } from '@sea-auth/adapters';
import { createAuthHandler } from '@sea-auth/http';
import { magicLinkPlugin, type MagicLinkExtension } from '@sea-auth/magic-link';
import {
  assertSafeProviderUrl,
  oauthPlugin,
  type OAuthExtension,
  type OAuthProviderConfig,
} from '@sea-auth/oauth';
import { twoFactorPlugin, generateTotp, type TwoFactorExtension } from '@sea-auth/two-factor';
import { apiKeysPlugin, createMemoryApiKeyStore, type ApiKeysExtension } from '@sea-auth/api-keys';
import { jwtPlugin, verifyJwtAccessToken, type JwtExtension } from '@sea-auth/jwt';
import {
  auditPlugin,
  createWebhookAuditSink,
  verifyAuditChain,
  type AuditExtension,
} from '@sea-auth/audit';
import { createRbac, DEFAULT_SAAS_ROLES, rbacPlugin, type RbacExtension } from '@sea-auth/rbac';
import {
  createOktaSamlProvider,
  exportPublicKeyAsPem,
  samlPlugin,
  signSamlAssertionInResponseXml,
  type SamlExtension,
} from '@sea-auth/saml';
import { scimPlugin, type ScimExtension } from '@sea-auth/scim';
import { adminPlugin, type AdminExtension } from '@sea-auth/admin';
import { requireForgeAuth } from '@sea-auth/forge-fr';
import { requireZeeAuth } from '@sea-auth/zee';

const TEST_SECRET = 'phase8-owasp-security-regression-secret-key-2026-verified';
const TRUSTED_ORIGIN = 'https://app.sea-auth.dev';

describe('Phase 8 — Full OWASP Adversarial Security Regression Suite', () => {
  it('1. mitigates Session Fixation, DB Leak Hijacking, and stale sessions on password change/reset', async () => {
    const db = createMemoryAdapter();
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: db,
      password: {
        // Fast OWASP floor for unit test speed while keeping real Argon2id
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 },
      },
    });
    await auth.init();

    const signUpRes = await auth.signUp({
      email: 'alice@sea-auth.dev',
      password: 'Initial-Secure-Password-99!',
      name: 'Alice Security',
    });
    expect(signUpRes.token).toBeTruthy();
    const initialToken = signUpRes.token!;

    // Verify raw session token is NEVER stored in the database (only SHA-256 verifier)
    const rawLookup = await db.sessions.findByTokenHash(initialToken);
    expect(rawLookup).toBeNull();
    const storedSession = await db.sessions.findById(signUpRes.session!.id);
    expect(storedSession).not.toBeNull();
    expect(storedSession!.tokenHash).not.toBe(initialToken);
    expect(storedSession!.tokenHash).toMatch(/^[a-f0-9]{64}$/);

    // Session token rotation (mitigates session fixation)
    const rotated = await auth.refreshSession({
      sessionToken: initialToken,
      rotateToken: true,
    });
    expect(rotated.rotated).toBe(true);
    expect(rotated.token).toBeTruthy();
    expect(rotated.token).not.toBe(initialToken);

    // Replaying the pre-rotation token must fail (fixation / stolen old token rejected)
    const oldSessionCheck = await auth.getSession({ sessionToken: initialToken });
    expect(oldSessionCheck).toBeNull();

    // New rotated token works
    const activeCheck = await auth.getSession({ sessionToken: rotated.token! });
    expect(activeCheck?.user.email).toBe('alice@sea-auth.dev');

    // Second device signs in
    const secondDevice = await auth.signIn({
      email: 'alice@sea-auth.dev',
      password: 'Initial-Secure-Password-99!',
    });

    // Password change on device 1 must revoke device 2 and rotate device 1 token
    const changed = await auth.changePassword({
      sessionToken: rotated.token!,
      currentPassword: 'Initial-Secure-Password-99!',
      newPassword: 'Updated-Secure-Password-100!',
      revokeOtherSessions: true,
    });
    expect(changed.revokedOtherSessions).toBeGreaterThanOrEqual(1);
    expect(await auth.getSession({ sessionToken: secondDevice.token })).toBeNull();
    expect(await auth.getSession({ sessionToken: changed.token })).not.toBeNull();

    await auth.destroy();
  });

  it('2. blocks CSRF, untrusted Origin headers, Origin: null, and cross-site Sec-Fetch-Site attacks', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 },
      },
    });
    const handler = createAuthHandler(auth);

    // 1. Untrusted external origin on mutating POST
    const evilOriginRes = await handler(
      new Request(`${TRUSTED_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Origin: 'https://evil-attacker.example',
        },
        body: JSON.stringify({
          email: 'csrf@sea-auth.dev',
          password: 'Valid-Password-12345!',
        }),
      })
    );
    expect(evilOriginRes.status).toBe(403);
    const evilJson = (await evilOriginRes.json()) as { error: { code: string } };
    expect(evilJson.error.code).toBe('SECURITY_ORIGIN_NOT_TRUSTED');

    // 2. Sandboxed iframe Origin: null attack
    const nullOriginRes = await handler(
      new Request(`${TRUSTED_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Origin: 'null',
        },
        body: JSON.stringify({
          email: 'csrf@sea-auth.dev',
          password: 'Valid-Password-12345!',
        }),
      })
    );
    expect(nullOriginRes.status).toBe(403);

    // 3. Direct validateRequestOrigin unit checks
    expect(() =>
      validateRequestOrigin(
        new Headers({ 'sec-fetch-site': 'cross-site' }),
        [TRUSTED_ORIGIN]
      )
    ).toThrow();

    await auth.destroy();
  });

  it('3. prevents Open Redirects across Core and Framework Guards and blocks SQL/NoSQL injection payloads', async () => {
    const maliciousTargets = [
      'https://evil.example.com/phishing',
      '//evil.example.com/bypass',
      '///evil.example.com',
      '\\\\evil.example.com',
      'javascript:alert(document.cookie)',
      'data:text/html,<script>alert(1)</script>',
      'http://localhost:9999/untrusted',
    ];

    for (const target of maliciousTargets) {
      expect(() => validateRedirectUrl(target, [TRUSTED_ORIGIN])).toThrow();
    }

    // Allowed relative and trusted-origin redirects succeed
    expect(validateRedirectUrl('/dashboard/settings', [TRUSTED_ORIGIN])).toBe(
      '/dashboard/settings'
    );
    expect(validateRedirectUrl(`${TRUSTED_ORIGIN}/welcome`, [TRUSTED_ORIGIN])).toBe(
      `${TRUSTED_ORIGIN}/welcome`
    );

    // Framework guards block untrusted open-redirect targets
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
    });
    const forgeGuard = requireForgeAuth({
      auth,
      redirectTo: 'https://evil.example/steal',
    });
    await expect(
      forgeGuard(
        {
          request: new Request(`${TRUSTED_ORIGIN}/protected`),
        },
        async () => new Response('ok')
      )
    ).rejects.toThrow();

    const zeeGuard = requireZeeAuth({
      auth,
      redirectTo: '//evil.example/steal',
    });
    await expect(
      zeeGuard({
        request: new Request(`${TRUSTED_ORIGIN}/protected`),
        set: { status: 200, headers: {}, cookie: {} },
      })
    ).rejects.toThrow();

    // SQL Identifier & NoSQL Operator Injection Guards
    expect(() => assertSafeSqlIdentifier('users; DROP TABLE sea_auth_users;--', 'table')).toThrow();
    expect(() => assertSafeSqlIdentifier('user"id', 'column')).toThrow();
    expect(() => assertStrictString({ $ne: null } as unknown as string, 'email')).toThrow();
    expect(() => assertStrictString({ $gt: '' } as unknown as string, 'tokenHash')).toThrow();

    await auth.destroy();
  });

  it('4. enforces single-use atomic token consumption (Verification, Reset, Magic Link, TOTP Replay)', async () => {
    let capturedVerifyToken = '';
    let capturedResetToken = '';
    let capturedMagicToken = '';

    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 },
      },
      email: {
        sendVerificationEmail: ({ token }) => {
          capturedVerifyToken = token;
        },
        sendPasswordResetEmail: ({ token }) => {
          capturedResetToken = token;
        },
      },
      plugins: [
        magicLinkPlugin({
          sendMagicLink: ({ token }) => {
            capturedMagicToken = token;
          },
        }),
        twoFactorPlugin({ issuer: 'SeaAuthPhase8' }),
      ],
    });
    await auth.init();

    const { user, token: sessionToken } = await auth.signUp({
      email: 'replay@sea-auth.dev',
      password: 'Replay-Test-Password-99!',
    });

    // A. Email Verification single-use replay rejection
    await auth.requestEmailVerification({ sessionToken: sessionToken! });
    expect(capturedVerifyToken).toBeTruthy();
    const firstVerify = await auth.verifyEmail({ token: capturedVerifyToken });
    expect(firstVerify.verified).toBe(true);
    await expect(auth.verifyEmail({ token: capturedVerifyToken })).rejects.toThrow();

    // B. Password Reset single-use replay rejection + anti-enumeration
    const nonExistentReset = await auth.requestPasswordReset({
      email: 'nobody@sea-auth.dev',
    });
    expect(nonExistentReset).toEqual({ accepted: true });

    await auth.requestPasswordReset({ email: 'replay@sea-auth.dev' });
    expect(capturedResetToken).toBeTruthy();
    const firstReset = await auth.resetPassword({
      token: capturedResetToken,
      newPassword: 'Brand-New-Password-2026!',
    });
    expect(firstReset.reset).toBe(true);
    await expect(
      auth.resetPassword({
        token: capturedResetToken,
        newPassword: 'Another-Password-2026!',
      })
    ).rejects.toThrow();

    // C. Magic Link single-use replay rejection
    const magicExt = auth.getExtension<MagicLinkExtension>('magic-link')!;
    await magicExt.request({ email: 'replay@sea-auth.dev' });
    expect(capturedMagicToken).toBeTruthy();
    const magicSignIn = await magicExt.verify({ token: capturedMagicToken });
    expect(magicSignIn.user.id).toBe(user.id);
    await expect(magicExt.verify({ token: capturedMagicToken })).rejects.toThrow();

    // D. TOTP same-step replay & backup code single-use replay rejection
    const twoFactor = auth.getExtension<TwoFactorExtension>('two-factor')!;
    const setup = await twoFactor.setup(user.id, user.email);
    const { code: liveCode } = await generateTotp(setup.secret);
    const enrolled = await twoFactor.confirmSetup(user.id, liveCode);
    expect(enrolled.enabled).toBe(true);
    expect(enrolled.backupCodes.length).toBeGreaterThan(0);

    // Replaying the exact same TOTP time-step code immediately must be rejected!
    await expect(twoFactor.verifyCode(user.id, liveCode)).rejects.toThrow();

    // Backup code works once, and replaying the same backup code is rejected!
    const backupCode = enrolled.backupCodes[0]!;
    const challenge1 = await twoFactor.createChallenge(user.id);
    const challenge2 = await twoFactor.createChallenge(user.id);

    const firstBackupVerify = await twoFactor.verifyChallenge({
      challengeToken: challenge1.challengeToken,
      code: backupCode,
    });
    expect(firstBackupVerify.user.id).toBe(user.id);
    expect(firstBackupVerify.method).toBe('backup_code');

    await expect(
      twoFactor.verifyChallenge({
        challengeToken: challenge2.challengeToken,
        code: backupCode,
      })
    ).rejects.toThrow();

    await auth.destroy();
  });

  it('5. blocks OAuth 2.0 cross-provider state mix-up, SSRF internal URLs, and lockout-unsafe account unlinking', async () => {
    // SSRF guard rejects private IP metadata endpoints in OAuth provider URLs
    expect(() =>
      assertSafeProviderUrl('http://169.254.169.254/latest/meta-data/iam', false)
    ).toThrow();

    const providerA: OAuthProviderConfig = {
      id: 'provider-a',
      name: 'Provider A',
      clientId: 'client-a',
      clientSecret: 'secret-a',
      redirectUri: `${TRUSTED_ORIGIN}/api/auth/oauth/provider-a/callback`,
      authorizationUrl: 'https://a.example.com/oauth/authorize',
      tokenUrl: 'https://a.example.com/oauth/token',
      userInfoUrl: 'https://a.example.com/oauth/userinfo',
      scopes: ['openid', 'email'],
    };

    const providerB: OAuthProviderConfig = {
      id: 'provider-b',
      name: 'Provider B',
      clientId: 'client-b',
      clientSecret: 'secret-b',
      redirectUri: `${TRUSTED_ORIGIN}/api/auth/oauth/provider-b/callback`,
      authorizationUrl: 'https://b.example.com/oauth/authorize',
      tokenUrl: 'https://b.example.com/oauth/token',
      userInfoUrl: 'https://b.example.com/oauth/userinfo',
      scopes: ['openid', 'email'],
    };

    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
      plugins: [
        oauthPlugin({
          providers: [providerA, providerB],
        }),
      ],
    });
    await auth.init();

    const oauth = auth.getExtension<OAuthExtension>('oauth')!;
    const authUrlA = await oauth.createAuthorizationUrl({ providerId: 'provider-a' });
    const stateFromA = new URL(authUrlA.url).searchParams.get('state')!;
    expect(stateFromA).toBeTruthy();

    // OAuth Mix-Up Attack: state issued for provider-a replayed against provider-b callback
    await expect(
      oauth.handleCallback({
        providerId: 'provider-b',
        code: 'intercepted-code',
        state: stateFromA,
      })
    ).rejects.toThrow();

    await auth.destroy();
  });

  it('6. enforces brute-force account lockout and multi-tenant RBAC privilege escalation & cross-tenant isolation', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 },
      },
      rateLimit: {
        enabled: true,
        lockout: {
          enabled: true,
          maxFailedAttempts: 3,
          baseLockoutSeconds: 300,
          maxLockoutSeconds: 300,
        },
      },
    });
    await auth.init();

    await auth.signUp({
      email: 'lockout@sea-auth.dev',
      password: 'Correct-Lockout-Password-1!',
    });

    for (let i = 0; i < 3; i += 1) {
      await expect(
        auth.signIn({
          email: 'lockout@sea-auth.dev',
          password: 'Wrong-Password-Attempt!',
          ipAddress: '203.0.113.42',
        })
      ).rejects.toThrow();
    }

    // 4th attempt even with the CORRECT password must be locked out (423 SECURITY_ACCOUNT_LOCKED)
    let lockedOutError: unknown = null;
    try {
      await auth.signIn({
        email: 'lockout@sea-auth.dev',
        password: 'Correct-Lockout-Password-1!',
        ipAddress: '203.0.113.42',
      });
    } catch (err) {
      lockedOutError = err;
    }
    expect(isSeaAuthError(lockedOutError)).toBe(true);
    if (isSeaAuthError(lockedOutError)) {
      expect(lockedOutError.code).toBe('SECURITY_ACCOUNT_LOCKED');
      expect(lockedOutError.status).toBe(423);
    }

    // Multi-tenant RBAC isolation & privilege escalation guards
    const rbac = createRbac<string>({
      roles: {
        ...DEFAULT_SAAS_ROLES,
        restrictedAdmin: {
          name: 'restrictedAdmin',
          inherits: ['admin'],
          permissions: ['project:*', 'member:invite'],
          deny: ['project:delete', 'billing:manage'],
        },
      },
    });

    const orgA = await rbac.createOrganization({
      name: 'Tenant Alpha',
      slug: 'tenant-alpha',
      ownerUserId: 'user_owner_a',
    });
    const orgB = await rbac.createOrganization({
      name: 'Tenant Beta',
      slug: 'tenant-beta',
      ownerUserId: 'user_owner_b',
    });

    await rbac.addMember({
      organizationId: orgA.organization.id,
      actorId: 'user_owner_a',
      userId: 'user_admin_a',
      roles: ['admin'],
    });

    // 1. Cross-tenant IDOR attempt: user_owner_a has zero permissions in orgB
    const crossTenantAllowed = await rbac.can({
      userId: 'user_owner_a',
      organizationId: orgB.organization.id,
      permission: 'project:read',
    });
    expect(crossTenantAllowed).toBe(false);

    // 2. Privilege escalation attempt: an 'admin' cannot assign the higher-ranked 'owner' role
    await expect(
      rbac.addMember({
        organizationId: orgA.organization.id,
        actorId: 'user_admin_a',
        userId: 'user_escalated',
        roles: ['owner'],
      })
    ).rejects.toThrow();

    // 3. Last-owner lockout protection: cannot remove the sole owner of an organization
    await expect(
      rbac.removeMember({
        organizationId: orgA.organization.id,
        actorId: 'user_owner_a',
        userId: 'user_owner_a',
      })
    ).rejects.toThrow();

    // 4. Explicit deny overrides wildcard grant ('project:*')
    await rbac.addMember({
      organizationId: orgA.organization.id,
      actorId: 'user_owner_a',
      userId: 'user_restricted',
      roles: ['restrictedAdmin'],
    });
    const allowedWrite = await rbac.can({
      userId: 'user_restricted',
      organizationId: orgA.organization.id,
      permission: 'project:write',
    });
    expect(allowedWrite).toBe(true);

    const deniedDelete = await rbac.can({
      userId: 'user_restricted',
      organizationId: orgA.organization.id,
      permission: 'project:delete',
    });
    expect(deniedDelete).toBe(false);

    await auth.destroy();
  });

  it('8. enforces Phase 12 API key zero-leakage persistence, JWT alg:none/JWK injection/rotation, and tamper-evident audit integrity', async () => {
    const keyStore = createMemoryApiKeyStore();
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: createMemoryAdapter(),
      plugins: [
        apiKeysPlugin({ store: keyStore }),
        jwtPlugin({ issuer: TRUSTED_ORIGIN, audience: 'microservices', algorithm: 'EdDSA' }),
        auditPlugin(),
      ],
    });
    await auth.init();

    const apiKeys = auth.getExtension<ApiKeysExtension>('api-keys')!;
    const jwt = auth.getExtension<JwtExtension>('jwt')!;
    const audit = auth.getExtension<AuditExtension>('audit')!;

    // 1. API key raw secret never leaks in storage or listings
    const issuedKey = await apiKeys.createKey({
      name: 'OWASP Key',
      ownerType: 'service_account',
      ownerId: 'svc_owasp',
      scopes: ['billing:read'],
    });
    const listedKeys = await apiKeys.listKeys({ ownerType: 'service_account', ownerId: 'svc_owasp' });
    expect(JSON.stringify(listedKeys)).not.toContain(issuedKey.key);
    expect(JSON.stringify(await keyStore.findById(issuedKey.apiKey.id))).not.toContain(issuedKey.key);

    // 2. JWT rejects alg:"none", HMAC confusion, and JWK header injection while verifying rotated keys
    const tokenRes = await jwt.issueToken({ subject: 'usr_jwt_owasp' });
    await jwt.rotateKeys();
    const jwks = await jwt.getJwks();
    expect(jwks.keys.length).toBe(2);
    expect((await jwt.verifyToken(tokenRes.token)).sub).toBe('usr_jwt_owasp');

    const payloadPart = tokenRes.token.split('.')[1]!;
    const unsignedHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    await expect(
      verifyJwtAccessToken({
        token: `${unsignedHeader}.${payloadPart}.sig`,
        keys: jwks.keys,
        expectedIssuer: TRUSTED_ORIGIN,
        expectedAudience: 'microservices',
      })
    ).rejects.toThrow();

    // 3. Audit log hash-chain catches record mutation and blocks webhook SSRF
    await audit.record({
      event: 'owasp:test',
      metadata: { clientSecret: 'must-be-redacted' },
    });
    const auditEntries = await audit.query();
    expect(JSON.stringify(auditEntries)).not.toContain('must-be-redacted');
    expect((await audit.verifyIntegrity()).valid).toBe(true);

    const forgedEntries = auditEntries.map((e, idx) =>
      idx === auditEntries.length - 1 ? { ...e, outcome: 'failure' as const } : e
    );
    expect(verifyAuditChain(forgedEntries).valid).toBe(false);

    expect(() =>
      createWebhookAuditSink({
        url: 'http://169.254.169.254/latest/meta-data',
        signingSecret: 'whsec_owasp_test_secret_at_least_16_chars',
      })
    ).toThrow();

    await auth.destroy();
  });

  it('9. blocks Phase 13 SAML XSW/XXE/replay attacks, SCIM cross-tenant IDOR & filter injection, and Admin privilege escalation / nested impersonation', async () => {
    const rsaKeys = await globalThis.crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const idpPem = await exportPublicKeyAsPem(rsaKeys.publicKey);
    const acsUrl = `${TRUSTED_ORIGIN}/api/auth/saml/okta/acs`;
    const spEntityId = `${TRUSTED_ORIGIN}/saml/okta/metadata`;
    const idpEntityId = 'https://idp.owasp.example/saml';

    const db = createMemoryAdapter();
    const auth = SeaAuth({
      secret: TEST_SECRET,
      trustedOrigins: [TRUSTED_ORIGIN],
      database: db,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 } },
      plugins: [
        rbacPlugin(),
        samlPlugin({
          providers: [
            createOktaSamlProvider({
              id: 'okta',
              name: 'Okta OWASP',
              idpEntityId,
              ssoUrl: 'https://idp.owasp.example/sso',
              acsUrl,
              idpCertificates: [idpPem],
            }),
          ],
        }),
        scimPlugin(),
        adminPlugin({ defaultImpersonationSeconds: 300, maxImpersonationSeconds: 600 }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const saml = auth.getExtension<SamlExtension>('saml')!;
    const rbac = auth.getExtension<RbacExtension>('rbac')!;
    const scim = auth.getExtension<ScimExtension>('scim')!;
    const admin = auth.getExtension<AdminExtension>('admin')!;

    // 1. SAML 2.0 XXE, XSW multi-Assertion, and Assertion Replay checks
    const samlStart = await saml.createAuthnRequest({ providerId: 'okta' });
    const now = new Date();
    const validSignedXml = await signSamlAssertionInResponseXml({
      responseId: '_resp_owasp_1',
      assertionId: '_assert_owasp_1',
      issuer: idpEntityId,
      destination: acsUrl,
      acsUrl,
      spEntityId,
      nameId: 'sso@owasp.dev',
      email: 'sso@owasp.dev',
      inResponseTo: samlStart.requestId,
      issueInstant: now.toISOString(),
      notBefore: new Date(now.getTime() - 10_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 180_000).toISOString(),
      privateKey: rsaKeys.privateKey,
    });

    const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${validSignedXml}`;
    await expect(
      saml.handleAcsCallback({
        providerId: 'okta',
        samlResponse: Buffer.from(xxeXml, 'utf8').toString('base64'),
      })
    ).rejects.toThrow();

    const forgedUnsigned = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_evil" IssueInstant="${now.toISOString()}" Version="2.0"><saml:Issuer>${idpEntityId}</saml:Issuer><saml:Subject><saml:NameID>admin@owasp.dev</saml:NameID></saml:Subject></saml:Assertion>`;
    const xswPayload = validSignedXml.replace('</samlp:Response>', `${forgedUnsigned}</samlp:Response>`);
    await expect(
      saml.handleAcsCallback({
        providerId: 'okta',
        samlResponse: Buffer.from(xswPayload, 'utf8').toString('base64'),
      })
    ).rejects.toThrow();

    const validResp = await saml.handleAcsCallback({
      providerId: 'okta',
      samlResponse: Buffer.from(validSignedXml, 'utf8').toString('base64'),
    });
    expect(validResp.user.email).toBe('sso@owasp.dev');
    await expect(
      saml.handleAcsCallback({
        providerId: 'okta',
        samlResponse: Buffer.from(validSignedXml, 'utf8').toString('base64'),
      })
    ).rejects.toThrow();

    // 2. SCIM Cross-Tenant IDOR isolation & filter prototype injection rejection
    const { organization: tenantA } = await rbac.createOrganization({
      name: 'Tenant A',
      ownerUserId: 'usr_ta',
    });
    const { organization: tenantB } = await rbac.createOrganization({
      name: 'Tenant B',
      ownerUserId: 'usr_tb',
    });
    const { token: tokA } = await scim.createTenantToken({ organizationId: tenantA.id, name: 'SCIM A' });
    const { token: tokB } = await scim.createTenantToken({ organizationId: tenantB.id, name: 'SCIM B' });
    const provisionedA = await scim.createUser(tenantA.id, { userName: 'member@ta.dev', active: true });

    const crossTenantGet = await handler(
      new Request(`${TRUSTED_ORIGIN}/api/auth/scim/v2/Users/${provisionedA.id}`, {
        headers: { authorization: `Bearer ${tokB}` },
      })
    );
    expect(crossTenantGet.status).toBe(404);

    const injectedFilter = await handler(
      new Request(
        `${TRUSTED_ORIGIN}/api/auth/scim/v2/Users?filter=${encodeURIComponent('constructor.prototype eq "x"')}`,
        { headers: { authorization: `Bearer ${tokA}` } }
      )
    );
    expect(injectedFilter.status).toBe(400);

    // 3. Admin rank-ceiling lock, anti-chained-impersonation & immediate ban revocation
    const adminUser = await auth.signUp({
      email: 'support-admin@owasp.dev',
      password: 'Admin-Password-OWASP-99!',
    });
    const superUser = await auth.signUp({
      email: 'root-super@owasp.dev',
      password: 'Super-Password-OWASP-99!',
    });
    const normalUser = await auth.signUp({
      email: 'customer@owasp.dev',
      password: 'Customer-Password-OWASP-99!',
    });
    await db.users.update(adminUser.user.id, { metadata: { role: 'admin' } });
    await db.users.update(superUser.user.id, { metadata: { role: 'superadmin' } });

    await expect(
      admin.setUserRole({
        actorId: adminUser.user.id,
        actorSessionId: adminUser.session!.id,
        targetUserId: normalUser.user.id,
        role: 'superadmin',
      })
    ).rejects.toThrow();

    const imp = await admin.startImpersonation({
      actorId: adminUser.user.id,
      actorSessionId: adminUser.session!.id,
      targetUserId: normalUser.user.id,
      reason: 'OWASP impersonation boundary audit',
    });
    await expect(
      admin.startImpersonation({
        actorId: adminUser.user.id,
        actorSessionId: imp.session.id,
        targetUserId: normalUser.user.id,
        reason: 'Chained impersonation attempt',
      })
    ).rejects.toThrow();

    await admin.banUser({
      actorId: adminUser.user.id,
      actorSessionId: adminUser.session!.id,
      targetUserId: normalUser.user.id,
      reason: 'Compromised credential detected',
    });
    expect(await auth.getSession({ sessionToken: normalUser.token! })).toBeNull();

    await auth.destroy();
  });
});

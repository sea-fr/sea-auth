import { describe, expect, it } from 'vitest';
import {
  SeaAuthConfigError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  createArgon2idHasher,
  extractSessionToken,
  generateCsrfToken,
  generateRandomBytes,
  generateSecureToken,
  hashTokenVerifier,
  parseCookies,
  resolveConfig,
  serializeClearCookie,
  serializeSessionCookie,
  validatePasswordPolicy,
  validateRedirectUrl,
  validateRequestOrigin,
  verifyCsrfToken,
} from '../src/index';

describe('Crypto & Argon2id Password Security Primitives', () => {
  it('hashes and verifies passwords in standard PHC Argon2id format with unique random salts', async () => {
    const hasher = createArgon2idHasher({ memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 });
    const h1 = await hasher.hash('CorrectHorseBattery99!');
    const h2 = await hasher.hash('CorrectHorseBattery99!');

    expect(h1).toMatch(/^\$argon2id\$v=19\$m=12288,t=2,p=1\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/);
    expect(h1).not.toBe(h2); // Distinct 16-byte CSPRNG salt each time

    expect(await hasher.verify('CorrectHorseBattery99!', h1)).toBe(true);
    expect(await hasher.verify('WrongPassword99!', h1)).toBe(false);
    expect(await hasher.verify('CorrectHorseBattery99!', '$argon2id$v=19$corrupted')).toBe(false);
    expect(hasher.needsRehash(h1)).toBe(false);
  });

  it('detects when stored Argon2id hashes require rehash after parameter strengthening', async () => {
    const baseline = createArgon2idHasher({ memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 });
    const stronger = createArgon2idHasher({ memoryCost: 19456, timeCost: 2, parallelism: 1, hashLength: 32 });

    const oldHash = await baseline.hash('UpgradeMyHash123!');
    expect(stronger.needsRehash(oldHash)).toBe(true);
    // Stronger hasher can still verify old valid PHC hashes before rehashing
    expect(await stronger.verify('UpgradeMyHash123!', oldHash)).toBe(true);
  });

  it('rejects insecure Argon2id parameters below OWASP floor', () => {
    expect(() => createArgon2idHasher({ memoryCost: 1024 })).toThrowError(SeaAuthConfigError);
    expect(() => createArgon2idHasher({ timeCost: 1 })).toThrowError(SeaAuthConfigError);
  });

  it('enforces password policy rules including length bounds and character classes', async () => {
    const policy = {
      minLength: 10,
      maxLength: 64,
      requireUppercase: true,
      requireLowercase: true,
      requireNumber: true,
      requireSymbol: true,
    };

    await expect(validatePasswordPolicy('short1!A', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('lowercase123!', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('UPPERCASE123!', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('NoNumbersHere!', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('NoSymbolsHere123', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('A'.repeat(65) + 'a1!', policy)).rejects.toThrowError(SeaAuthValidationError);
    await expect(validatePasswordPolicy('ValidPass123!', policy)).resolves.toBeUndefined();
  });

  it('supports constant-time comparison, base64 roundtrip, and high-entropy token generation', () => {
    const raw = generateRandomBytes(32);
    expect(base64ToBytes(bytesToBase64(raw, false))).toEqual(raw);

    const t1 = generateSecureToken(32);
    const t2 = generateSecureToken(32);
    expect(t1.length).toBeGreaterThanOrEqual(43);
    expect(t1).not.toBe(t2);
    expect(hashTokenVerifier(t1)).toHaveLength(64);
    expect(hashTokenVerifier(t1)).not.toBe(t1);

    expect(constantTimeEqual('secret-token-1', 'secret-token-1')).toBe(true);
    expect(constantTimeEqual('secret-token-1', 'secret-token-2')).toBe(false);
    expect(constantTimeEqual('short', 'longer-string')).toBe(false);
  });
});

describe('Cookie, Origin, CSRF & Open Redirect Guards', () => {
  it('parses cookies safely without prototype pollution and serializes secure Set-Cookie headers', () => {
    const parsed = parseCookies('__proto__=polluted; sea_auth_session=tok123; sea_auth_session=duplicate');
    expect(parsed['sea_auth_session']).toBe('tok123');
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();

    const cfg = resolveConfig({
      environment: 'production',
      secret: 'example-secret-key-for-cookie-unit-test-at-least-32-chars',
      cookie: { sameSite: 'none', secure: true, partitioned: true, useHostPrefix: true },
    });

    const header = serializeSessionCookie('raw_tok', cfg.cookie, 3600);
    expect(header).toContain('__Host-sea_auth_session=raw_tok');
    expect(header).toContain('HttpOnly');
    expect(header).toContain('Secure');
    expect(header).toContain('SameSite=None');
    expect(header).toContain('Partitioned');
    expect(header).toContain('Max-Age=3600');

    const cleared = serializeClearCookie(cfg.cookie);
    expect(cleared).toContain('Max-Age=0');
    expect(cleared).toContain('Expires=Thu, 01 Jan 1970 00:00:00 GMT');

    const headers = new Headers({
      cookie: '__Host-sea_auth_session=cookie_tok',
      authorization: 'Bearer bearer_tok',
    });
    expect(extractSessionToken(headers, cfg.cookie.name, false)).toBe('cookie_tok');
    expect(extractSessionToken(new Headers({ authorization: 'Bearer bearer_tok' }), cfg.cookie.name, false)).toBeUndefined();
    expect(extractSessionToken(new Headers({ authorization: 'Bearer bearer_tok' }), cfg.cookie.name, true)).toBe('bearer_tok');
  });

  it('validates trusted origins and blocks cross-site/null Origin requests', () => {
    const trusted = ['https://app.example.com'];

    expect(() =>
      validateRequestOrigin(new Headers({ origin: 'https://app.example.com' }), trusted)
    ).not.toThrow();

    expect(() =>
      validateRequestOrigin(
        new Headers({ origin: 'https://same.example.com', host: 'same.example.com', 'x-forwarded-proto': 'https' }),
        trusted
      )
    ).not.toThrow();

    expect(() =>
      validateRequestOrigin(new Headers({ origin: 'https://evil.attacker.com' }), trusted)
    ).toThrowError(SeaAuthSecurityError);

    expect(() =>
      validateRequestOrigin(new Headers({ origin: 'null' }), trusted)
    ).toThrowError(SeaAuthSecurityError);

    expect(() =>
      validateRequestOrigin(new Headers({ 'sec-fetch-site': 'cross-site' }), trusted)
    ).toThrowError(SeaAuthSecurityError);
  });

  it('blocks open redirects while permitting safe relative paths and trusted origins', () => {
    const trusted = ['https://app.example.com'];

    expect(validateRedirectUrl('/dashboard?tab=security', trusted)).toBe('/dashboard?tab=security');
    expect(validateRedirectUrl('https://app.example.com/welcome', trusted)).toBe('https://app.example.com/welcome');

    const attacks = [
      '//evil.com/phish',
      '/\\evil.com',
      'https://evil.com/steal',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'https://user:pass@app.example.com/',
      'https://app.example.com.evil.com/',
    ];

    for (const url of attacks) {
      expect(() => validateRedirectUrl(url, trusted)).toThrowError(SeaAuthSecurityError);
    }
  });

  it('verifies CSRF tokens in constant time', () => {
    const token = generateCsrfToken();
    expect(() => verifyCsrfToken(token, token)).not.toThrow();
    expect(() => verifyCsrfToken(token, 'wrong-token')).toThrowError(SeaAuthSecurityError);
    expect(() => verifyCsrfToken('short', 'short')).toThrowError(SeaAuthSecurityError);
  });
});

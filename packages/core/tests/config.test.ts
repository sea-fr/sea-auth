import { describe, expect, it } from 'vitest';
import {
  OWASP_ARGON2ID_DEFAULTS,
  SeaAuthConfigError,
  defineConfig,
  parseDurationToSeconds,
  redactConfig,
  resolveConfig,
} from '../src/index';

const VALID_SECRET = '9f2c8b4e1a7d6f3c8e2a5b9d4f1c7e3a6b8d2f4e9c1a3b5d7f9e2c4a6b8d0f1e';

describe('Duration Parser', () => {
  it('parses valid string units and integer seconds', () => {
    expect(parseDurationToSeconds('30s', { fieldName: 'ttl' })).toBe(30);
    expect(parseDurationToSeconds('15m', { fieldName: 'ttl' })).toBe(900);
    expect(parseDurationToSeconds('24h', { fieldName: 'ttl' })).toBe(86400);
    expect(parseDurationToSeconds('7d', { fieldName: 'ttl' })).toBe(604800);
    expect(parseDurationToSeconds(3600, { fieldName: 'ttl' })).toBe(3600);
  });

  it('rejects negative, fractional, NaN, Infinity, malformed, and out-of-range durations', () => {
    const invalidInputs: unknown[] = [
      -10,
      0,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      '0s',
      '-5m',
      '10w',
      'abc',
      '99999d',
    ];

    for (const bad of invalidInputs) {
      expect(() =>
        parseDurationToSeconds(bad as never, { fieldName: 'session.expiresIn' })
      ).toThrowError(SeaAuthConfigError);
    }
  });
});

describe('Configuration System & Secret Redaction', () => {
  it('applies secure OWASP defaults and deeply freezes resolved config', () => {
    const raw = defineConfig({
      environment: 'production',
      secret: VALID_SECRET,
      trustedOrigins: ['https://app.example.com/'],
    });

    const resolved = resolveConfig(raw);

    expect(resolved.basePath).toBe('/api/auth');
    expect(resolved.cookie.httpOnly).toBe(true);
    expect(resolved.cookie.secure).toBe(true);
    expect(resolved.cookie.sameSite).toBe('lax');
    expect(resolved.session.hashVerifier).toBe(true);
    expect(resolved.session.expiresInSeconds).toBe(7 * 86400);
    expect(resolved.session.updateAgeSeconds).toBe(86400);
    expect(resolved.session.absoluteMaxAgeSeconds).toBe(30 * 86400);
    expect(resolved.password.algorithm).toBe('argon2id');
    expect(resolved.password.argon2id).toEqual(OWASP_ARGON2ID_DEFAULTS);
    expect(resolved.trustedOrigins).toEqual(['https://app.example.com']);
    expect(resolved.security.allowOpenRedirects).toBe(false);

    expect(Object.isFrozen(resolved)).toBe(true);
    expect(Object.isFrozen(resolved.cookie)).toBe(true);
    expect(Object.isFrozen(resolved.password.argon2id)).toBe(true);
  });

  it('enforces mandatory high-entropy secret in production', () => {
    expect(() => resolveConfig({ environment: 'production' })).toThrowError(
      /CONFIG_SECRET_REQUIRED|mandatory in production/i
    );

    expect(() =>
      resolveConfig({ environment: 'production', secret: 'too-short-secret' })
    ).toThrowError(SeaAuthConfigError);

    expect(() =>
      resolveConfig({ environment: 'production', secret: 'a'.repeat(64) })
    ).toThrowError(SeaAuthConfigError);
  });

  it('rejects path traversal and unsafe characters in basePath', () => {
    for (const badPath of ['', '/api/../admin', '/api/auth?x=1', '/api/auth#frag', '/api\\auth', '/api auth']) {
      expect(() => resolveConfig({ basePath: badPath })).toThrowError(SeaAuthConfigError);
    }

    expect(resolveConfig({ basePath: 'auth/v1///' }).basePath).toBe('/auth/v1');
  });

  it('rejects wildcard, non-http(s), credentialed, and path-bearing trustedOrigins', () => {
    const badOrigins = [
      '*',
      'https://*.example.com',
      'javascript:alert(1)',
      'data:text/html,hi',
      'https://user:pass@example.com',
      'https://example.com/callback',
      'not-a-url',
    ];

    for (const origin of badOrigins) {
      expect(() => resolveConfig({ trustedOrigins: [origin] })).toThrowError(SeaAuthConfigError);
    }
  });

  it('enforces RFC 6265bis __Host- cookie prefix and SameSite=None invariants', () => {
    expect(() =>
      resolveConfig({ cookie: { sameSite: 'none', secure: false } })
    ).toThrowError(SeaAuthConfigError);

    expect(() =>
      resolveConfig({ cookie: { useHostPrefix: true, secure: true, domain: 'example.com' } })
    ).toThrowError(SeaAuthConfigError);

    expect(() =>
      resolveConfig({ cookie: { useHostPrefix: true, secure: true, path: '/api' } })
    ).toThrowError(SeaAuthConfigError);

    const validHost = resolveConfig({
      cookie: { name: 'session', useHostPrefix: true, secure: true, path: '/' },
    });
    expect(validHost.cookie.name).toBe('__Host-session');
  });

  it('rejects Argon2id parameter downgrades below OWASP floor', () => {
    expect(() =>
      resolveConfig({
        password: { argon2id: { memoryCost: 4096 } },
      })
    ).toThrowError(SeaAuthConfigError);

    expect(() =>
      resolveConfig({
        password: { argon2id: { timeCost: 1 } },
      })
    ).toThrowError(SeaAuthConfigError);
  });

  it('never leaks raw secret values when redacting configuration', () => {
    const resolved = resolveConfig({
      environment: 'production',
      secret: VALID_SECRET,
    });
    const redacted = redactConfig(resolved);

    expect(redacted.secret.configured).toBe(true);
    expect(redacted.secret.value).toBe('[REDACTED]');
    expect(redacted.secret.meetsEntropyFloor).toBe(true);
    expect(JSON.stringify(redacted)).not.toContain(VALID_SECRET);
  });
});

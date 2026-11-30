import { describe, expect, it } from 'vitest';
import {
  ERROR_CATALOG,
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  SeaAuthError,
  SeaAuthPluginError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  isSeaAuthError,
  toSeaAuthError,
} from '../src/index';

describe('SeaAuth Error System', () => {
  it('maps error codes to canonical HTTP status, category, and OWASP-safe public message', () => {
    const err = new SeaAuthAuthenticationError(
      'AUTH_INVALID_CREDENTIALS',
      'User record #482 password hash mismatch in table users',
      {
        details: { userId: 'usr_482', dbHost: '10.0.0.5' },
        cause: new Error('argon2 verification false'),
      }
    );

    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(SeaAuthError);
    expect(err.code).toBe('AUTH_INVALID_CREDENTIALS');
    expect(err.status).toBe(401);
    expect(err.category).toBe('authentication');
    expect(err.publicMessage).toBe('Invalid email or password.');

    // Public JSON MUST strip internal message, details, cause, and stack
    const pub = err.toPublicJSON();
    expect(pub).toEqual({
      error: {
        code: 'AUTH_INVALID_CREDENTIALS',
        message: 'Invalid email or password.',
      },
    });
    expect(JSON.stringify(pub)).not.toContain('usr_482');
    expect(JSON.stringify(pub)).not.toContain('10.0.0.5');
    expect(JSON.stringify(pub)).not.toContain('argon2');
  });

  it('prevents account enumeration by returning identical public message for missing user vs wrong password', () => {
    const notFound = new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
    const invalidCreds = new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');

    expect(notFound.publicMessage).toBe(invalidCreds.publicMessage);
    expect(notFound.status).toBe(401);
    expect(invalidCreds.status).toBe(401);
  });

  it('freezes internal details object to prevent post-construction mutation', () => {
    const err = new SeaAuthConfigError('CONFIG_INVALID', 'Invalid field', {
      details: { field: 'session.expiresIn' },
    });

    expect(Object.isFrozen(err.details)).toBe(true);
  });

  it('supports specialized error subclasses with accurate names and metadata', () => {
    const pluginErr = new SeaAuthPluginError('PLUGIN_CIRCULAR_DEPENDENCY', 'Cycle detected', {
      pluginId: 'oauth',
    });
    const validationErr = new SeaAuthValidationError('VALIDATION_WEAK_PASSWORD', 'Too short');
    const authzErr = new SeaAuthAuthorizationError('AUTHZ_FORBIDDEN');
    const securityErr = new SeaAuthSecurityError('SECURITY_CSRF_FAILED');
    const dbErr = new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Connection lost');

    expect(pluginErr.name).toBe('SeaAuthPluginError');
    expect(pluginErr.pluginId).toBe('oauth');
    expect(validationErr.status).toBe(400);
    expect(authzErr.status).toBe(403);
    expect(securityErr.status).toBe(403);
    expect(dbErr.status).toBe(500);
  });

  it('identifies and safely normalizes unknown thrown values via isSeaAuthError and toSeaAuthError', () => {
    const known = new SeaAuthSecurityError('SECURITY_RATE_LIMITED');
    expect(isSeaAuthError(known)).toBe(true);
    expect(isSeaAuthError(new Error('raw'))).toBe(false);
    expect(toSeaAuthError(known)).toBe(known);

    const normalized = toSeaAuthError(new Error('pg://admin:supersecret@db.internal:5432'));
    expect(normalized).toBeInstanceOf(SeaAuthError);
    expect(normalized.code).toBe('INTERNAL_ERROR');
    expect(normalized.status).toBe(500);
    expect(JSON.stringify(normalized.toPublicJSON())).not.toContain('supersecret');
  });

  it('defines non-empty public messages and valid HTTP statuses for every catalog code', () => {
    for (const [code, descriptor] of Object.entries(ERROR_CATALOG)) {
      expect(descriptor.status, code).toBeGreaterThanOrEqual(400);
      expect(descriptor.status, code).toBeLessThan(600);
      expect(descriptor.publicMessage.trim().length, code).toBeGreaterThan(0);
    }
  });
});

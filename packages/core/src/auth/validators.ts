import { SeaAuthValidationError } from '../errors/sea-auth-error';
import type { DeviceInfo } from '../types/common';

const EMAIL_PATTERN = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Validates and normalizes an email address (trim + lowercase, RFC 5321 length limits).
 */
export function normalizeAndValidateEmail(rawEmail: string): string {
  if (typeof rawEmail !== 'string') {
    throw new SeaAuthValidationError('VALIDATION_INVALID_EMAIL', 'Email must be a string.');
  }

  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 254) {
    throw new SeaAuthValidationError('VALIDATION_INVALID_EMAIL', 'Email address length is invalid.');
  }

  const atIndex = normalized.indexOf('@');
  if (atIndex <= 0 || atIndex > 64) {
    throw new SeaAuthValidationError('VALIDATION_INVALID_EMAIL', 'Email local part is invalid.');
  }

  if (!EMAIL_PATTERN.test(normalized)) {
    throw new SeaAuthValidationError('VALIDATION_INVALID_EMAIL', 'Email address format is invalid.');
  }

  return normalized;
}

/**
 * Validates and normalizes an optional display name.
 */
export function normalizeName(rawName: string | null | undefined): string | null {
  if (rawName === undefined || rawName === null) {
    return null;
  }
  if (typeof rawName !== 'string') {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Name must be a string.');
  }
  const trimmed = rawName.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > 120) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Name must not exceed 120 characters.');
  }
  if (/[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Name contains disallowed control characters.');
  }
  return trimmed;
}

/**
 * Safely copies user/session metadata while stripping prototype-pollution keys.
 */
export function sanitizeMetadata(
  raw: Readonly<Record<string, unknown>> | undefined
): Readonly<Record<string, unknown>> | undefined {
  if (raw === undefined) return undefined;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Metadata must be a plain object.');
  }

  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (DANGEROUS_KEYS.has(key)) {
      throw new SeaAuthValidationError(
        'VALIDATION_FAILED',
        `Disallowed metadata key "${key}".`
      );
    }
    clean[key] = value;
  }
  return Object.freeze(clean);
}

/**
 * Lightweight, zero-dependency User-Agent device classifier for multi-device session metadata.
 */
export function parseDeviceInfo(userAgent: string | null | undefined): DeviceInfo | null {
  if (!userAgent || userAgent.trim().length === 0) {
    return null;
  }

  const ua = userAgent.trim();

  let browser = 'Unknown';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua) || /Opera/i.test(ua)) browser = 'Opera';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = 'Safari';
  else if (/curl\//i.test(ua)) browser = 'curl';

  let os = 'Unknown';
  if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Mac OS X/i.test(ua)) os = 'macOS';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Linux/i.test(ua)) os = 'Linux';

  let type: DeviceInfo['type'] = 'unknown';
  if (/Mobile|iPhone|Android.*Mobile/i.test(ua)) type = 'mobile';
  else if (/iPad|Tablet/i.test(ua)) type = 'tablet';
  else if (/bot|crawler|spider|curl|postman/i.test(ua)) type = 'cli';
  else if (os !== 'Unknown' || browser !== 'Unknown') type = 'desktop';

  return Object.freeze({ browser, os, type });
}

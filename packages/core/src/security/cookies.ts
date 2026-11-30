import type { ResolvedSeaAuthConfig } from '../config/config';
import type { DeepReadonly } from '../types/common';

const SAME_SITE_MAP = Object.freeze({
  strict: 'Strict',
  lax: 'Lax',
  none: 'None',
});

/**
 * Parses an HTTP `Cookie` header into a prototype-free map to prevent prototype pollution.
 */
export function parseCookies(cookieHeader: string | null | undefined): Readonly<Record<string, string>> {
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!cookieHeader) {
    return result;
  }

  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) continue;

    const rawKey = pair.slice(0, eqIndex).trim();
    const rawVal = pair.slice(eqIndex + 1).trim();
    if (!rawKey || rawKey === '__proto__' || rawKey === 'constructor' || rawKey === 'prototype') {
      continue;
    }

    // First occurrence wins per RFC 6265
    if (result[rawKey] !== undefined) continue;

    const unquoted =
      rawVal.length >= 2 && rawVal.startsWith('"') && rawVal.endsWith('"')
        ? rawVal.slice(1, -1)
        : rawVal;

    try {
      result[rawKey] = decodeURIComponent(unquoted);
    } catch {
      result[rawKey] = unquoted;
    }
  }

  return result;
}

/**
 * Serializes a secure `Set-Cookie` header value using resolved Sea Auth cookie settings.
 */
export function serializeSessionCookie(
  token: string,
  cookieConfig: DeepReadonly<ResolvedSeaAuthConfig['cookie']>,
  maxAgeSeconds: number
): string {
  const parts: string[] = [
    `${cookieConfig.name}=${encodeURIComponent(token)}`,
    `Path=${cookieConfig.path}`,
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    `SameSite=${SAME_SITE_MAP[cookieConfig.sameSite]}`,
  ];

  if (cookieConfig.domain) {
    parts.push(`Domain=${cookieConfig.domain}`);
  }
  if (cookieConfig.httpOnly) {
    parts.push('HttpOnly');
  }
  if (cookieConfig.secure) {
    parts.push('Secure');
  }
  if (cookieConfig.partitioned) {
    parts.push('Partitioned');
  }

  return parts.join('; ');
}

/**
 * Serializes a `Set-Cookie` header that immediately expires and clears the session cookie.
 */
export function serializeClearCookie(
  cookieConfig: DeepReadonly<ResolvedSeaAuthConfig['cookie']>
): string {
  const parts: string[] = [
    `${cookieConfig.name}=`,
    `Path=${cookieConfig.path}`,
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    `SameSite=${SAME_SITE_MAP[cookieConfig.sameSite]}`,
  ];

  if (cookieConfig.domain) {
    parts.push(`Domain=${cookieConfig.domain}`);
  }
  if (cookieConfig.httpOnly) {
    parts.push('HttpOnly');
  }
  if (cookieConfig.secure) {
    parts.push('Secure');
  }
  if (cookieConfig.partitioned) {
    parts.push('Partitioned');
  }

  return parts.join('; ');
}

export type HeadersInput = Headers | Readonly<Record<string, string | string[] | undefined>>;

export function readHeader(headers: HeadersInput | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      if (Array.isArray(value)) return value[0];
      return value;
    }
  }
  return undefined;
}

/**
 * Extracts a raw session token from request headers (cookie-first, optional Bearer fallback).
 */
export function extractSessionToken(
  headers: HeadersInput | undefined,
  cookieName: string,
  allowBearerToken = false
): string | undefined {
  if (!headers) return undefined;

  const cookieHeader = readHeader(headers, 'cookie');
  if (cookieHeader) {
    const parsed = parseCookies(cookieHeader);
    const cookieToken = parsed[cookieName];
    if (cookieToken && cookieToken.trim().length > 0) {
      return cookieToken.trim();
    }
  }

  if (allowBearerToken) {
    const authHeader = readHeader(headers, 'authorization');
    if (authHeader) {
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (match?.[1]) {
        return match[1];
      }
    }
  }

  return undefined;
}

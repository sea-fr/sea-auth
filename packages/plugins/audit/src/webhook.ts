import { SeaAuthSecurityError, constantTimeEqual, generateId } from 'sea-auth';
import type { AuditLogEntry, AuditSeverity, AuditSink, WebhookAuditSinkOptions } from './types';

const PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./,
];

const SEVERITY_RANK: Record<AuditSeverity, number> = {
  info: 0,
  warn: 1,
  critical: 2,
};

/**
 * Validates webhook target URLs against SSRF: enforces HTTPS and blocks loopback,
 * link-local metadata endpoints (`169.254.169.254`), and RFC1918/private IP ranges.
 */
export function assertSafeWebhookUrl(rawUrl: string, allowLocalhost = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `Invalid audit webhook URL: "${rawUrl}".`
    );
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';

  if (parsed.protocol !== 'https:') {
    if (!(allowLocalhost && parsed.protocol === 'http:' && isLoopback)) {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        `Audit webhook endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'Audit webhook URL must not contain embedded credentials.'
    );
  }

  if (isLoopback && !allowLocalhost) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'Audit webhook URL cannot target loopback addresses.'
    );
  }

  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new SeaAuthSecurityError(
          'SECURITY_ORIGIN_NOT_TRUSTED',
          'Audit webhook URL cannot target private or link-local metadata networks.'
        );
      }
    }
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:') || host === '[::]') {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        'Audit webhook URL cannot target private IPv6 ranges.'
      );
    }
  }

  return parsed;
}

async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(message)
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Verifies an `X-Sea-Auth-Signature` webhook header (`t=<unixSec>,v1=<hex>`) in constant time.
 */
export async function verifyAuditWebhookSignature(options: {
  readonly payload: string;
  readonly signatureHeader: string;
  readonly signingSecret: string;
  readonly toleranceSeconds?: number;
  readonly nowSeconds?: number;
}): Promise<boolean> {
  const parts = options.signatureHeader.split(',').map((p) => p.trim());
  let timestamp: number | undefined;
  let sigHex: string | undefined;

  for (const part of parts) {
    if (part.startsWith('t=')) {
      const parsed = Number(part.slice(2));
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (part.startsWith('v1=')) {
      sigHex = part.slice(3);
    }
  }

  if (timestamp === undefined || !sigHex) {
    return false;
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = options.toleranceSeconds ?? 300;
  if (Math.abs(nowSec - timestamp) > tolerance) {
    return false;
  }

  const expected = await computeHmacSha256Hex(
    options.signingSecret,
    `${timestamp}.${options.payload}`
  );
  return constantTimeEqual(sigHex, expected);
}

/**
 * Creates an SSRF-safe, HMAC-SHA256 signed webhook dispatcher sink for real-time security SIEM/webhooks.
 */
export function createWebhookAuditSink(options: WebhookAuditSinkOptions): AuditSink {
  const safeUrl = assertSafeWebhookUrl(options.url, options.allowLocalhost === true);
  if (!options.signingSecret || options.signingSecret.length < 16) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'Audit webhook signingSecret must be at least 16 characters.'
    );
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = Math.max(500, options.timeoutMs ?? 5000);
  const maxRetries = Math.min(Math.max(options.maxRetries ?? 1, 0), 5);
  const eventSet = options.events ? new Set(options.events) : null;
  const minRank = options.minSeverity ? SEVERITY_RANK[options.minSeverity] : 0;

  return {
    name: `webhook:${safeUrl.origin}`,
    async write(entry: AuditLogEntry): Promise<void> {
      if (eventSet && !eventSet.has(entry.event)) {
        return;
      }
      if (SEVERITY_RANK[entry.severity] < minRank) {
        return;
      }

      const bodyText = JSON.stringify({
        type: entry.event,
        data: entry,
      });
      const timestampSec = Math.floor(Date.now() / 1000);
      const sigHex = await computeHmacSha256Hex(
        options.signingSecret,
        `${timestampSec}.${bodyText}`
      );
      const deliveryId = generateId('whd');

      let lastErr: unknown;
      for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const res = await fetchFn(safeUrl.toString(), {
            method: 'POST',
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'x-sea-auth-event': entry.event,
              'x-sea-auth-delivery-id': deliveryId,
              'x-sea-auth-signature': `t=${timestampSec},v1=${sigHex}`,
            },
            body: bodyText,
            signal: controller.signal,
          });
          clearTimeout(timer);
          if (res.ok) {
            return;
          }
          lastErr = new Error(`Webhook responded with HTTP ${res.status}.`);
          if (res.status < 500 && res.status !== 429) {
            break;
          }
        } catch (err) {
          clearTimeout(timer);
          lastErr = err;
        }
      }

      if (lastErr) {
        options.onDeliveryError?.(lastErr, entry);
        throw lastErr;
      }
    },
  };
}

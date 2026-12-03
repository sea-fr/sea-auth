import type { AuditSink, WebhookAuditSinkOptions } from './types';
/**
 * Validates webhook target URLs against SSRF: enforces HTTPS and blocks loopback,
 * link-local metadata endpoints (`169.254.169.254`), and RFC1918/private IP ranges.
 */
export declare function assertSafeWebhookUrl(rawUrl: string, allowLocalhost?: boolean): URL;
/**
 * Verifies an `X-Sea-Auth-Signature` webhook header (`t=<unixSec>,v1=<hex>`) in constant time.
 */
export declare function verifyAuditWebhookSignature(options: {
    readonly payload: string;
    readonly signatureHeader: string;
    readonly signingSecret: string;
    readonly toleranceSeconds?: number;
    readonly nowSeconds?: number;
}): Promise<boolean>;
/**
 * Creates an SSRF-safe, HMAC-SHA256 signed webhook dispatcher sink for real-time security SIEM/webhooks.
 */
export declare function createWebhookAuditSink(options: WebhookAuditSinkOptions): AuditSink;
//# sourceMappingURL=webhook.d.ts.map
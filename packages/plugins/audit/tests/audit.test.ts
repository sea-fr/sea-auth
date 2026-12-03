import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  auditPlugin,
  createMemoryAuditStore,
  createSqlAuditStore,
  createWebhookAuditSink,
  generateAuditSqlDdl,
  verifyAuditChain,
  verifyAuditWebhookSignature,
  type AuditExtension,
  type AuditSpanLike,
  type AuditTracerLike,
} from '../src/index';

describe('Phase 12 — @sea-auth/audit (EventBus Audit Logs, Hash Chain, SQL/Webhook Sinks & OTel Spans)', () => {
  it('captures lifecycle & failed login events, redacts secrets, maintains tamper-evident SHA-256 chain, and emits OTel spans', async () => {
    const store = createMemoryAuditStore();
    const endedSpans: Array<{ readonly name: string; readonly attrs?: Record<string, unknown> }> =
      [];

    const tracer: AuditTracerLike = {
      startSpan(name, opts) {
        const span: AuditSpanLike = {
          setStatus() {
            return undefined;
          },
          end() {
            endedSpans.push({
              name,
              ...(opts?.attributes ? { attrs: opts.attributes } : {}),
            });
          },
        };
        return span;
      },
    };

    const webhookDeliveries: Array<{ url: string; body: string; signature: string; event: string }> =
      [];
    const webhookSecret = 'whsec_phase12_audit_signing_secret_32_bytes';
    const webhookSink = createWebhookAuditSink({
      url: 'https://siem.example.com/ingest',
      signingSecret: webhookSecret,
      fetchImpl: async (input, init) => {
        const headers = new Headers(init?.headers);
        webhookDeliveries.push({
          url: String(input),
          body: String(init?.body ?? ''),
          signature: headers.get('x-sea-auth-signature') ?? '',
          event: headers.get('x-sea-auth-event') ?? '',
        });
        return new Response(JSON.stringify({ ok: true }), { status: 202 });
      },
    });

    const auth = SeaAuth({
      appName: 'Audit Test',
      secret: 'phase12-audit-secret-must-be-at-least-32-chars',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [
        auditPlugin({
          store,
          sinks: [webhookSink],
          tracer,
        }),
      ],
    });

    await auth.init();
    const audit = auth.getExtension<AuditExtension>('audit')!;

    await auth.signUp({
      email: 'audit-user@example.com',
      password: 'Correct-Horse-Battery-99!',
      name: 'Audit User',
    });

    // Trigger failed login event
    await expect(
      auth.signIn({
        email: 'audit-user@example.com',
        password: 'Wrong-Password-Attempt!',
        ipAddress: '203.0.113.10',
      })
    ).rejects.toThrow();

    // Verify secret redaction in manual audit metadata
    await audit.record({
      event: 'custom:admin_action',
      severity: 'warn',
      actorId: 'usr_admin',
      metadata: {
        action: 'rotate',
        apiKey: 'sa_live_super_secret_leaked_input',
        nested: { password: 'raw-password-value', safeField: 'kept' },
      },
    });

    const logs = await audit.query();
    expect(logs.length).toBeGreaterThanOrEqual(4); // user:created, session:created, security:login_failed, custom:admin_action

    const failedLogin = logs.find((l) => l.event === 'security:login_failed');
    expect(failedLogin?.severity).toBe('warn');
    expect(failedLogin?.outcome).toBe('failure');

    const customEntry = logs.find((l) => l.event === 'custom:admin_action');
    expect(customEntry?.metadata['apiKey']).toBe('[REDACTED]');
    expect((customEntry?.metadata['nested'] as Record<string, unknown>)['password']).toBe(
      '[REDACTED]'
    );
    expect((customEntry?.metadata['nested'] as Record<string, unknown>)['safeField']).toBe('kept');

    // Hash chain integrity passes cleanly
    const verified = await audit.verifyIntegrity();
    expect(verified.valid).toBe(true);
    expect(verified.checkedCount).toBe(logs.length);

    // Tampering with even one entry breaks verification immediately
    const tampered = logs.map((entry, idx) =>
      idx === 1 ? { ...entry, event: 'tampered:event' } : entry
    );
    const broken = verifyAuditChain(tampered);
    expect(broken.valid).toBe(false);
    expect(broken.brokenAtSequence).toBe(2);

    // Webhooks dispatched with verifiable HMAC-SHA256 signatures
    expect(webhookDeliveries.length).toBe(logs.length);
    const firstDelivery = webhookDeliveries[0]!;
    const sigValid = await verifyAuditWebhookSignature({
      payload: firstDelivery.body,
      signatureHeader: firstDelivery.signature,
      signingSecret: webhookSecret,
    });
    expect(sigValid).toBe(true);

    // OpenTelemetry spans captured
    expect(endedSpans.some((s) => s.name === 'sea_auth.audit.security:login_failed')).toBe(true);

    await auth.destroy();
  });

  it('blocks SSRF webhook targets and enforces SQL audit store + authenticated GET /audit/logs isolation', async () => {
    // SSRF rejection
    expect(() =>
      createWebhookAuditSink({
        url: 'http://169.254.169.254/latest/meta-data',
        signingSecret: 'whsec_test_secret_1234567890',
      })
    ).toThrow(/HTTPS|metadata|private/i);

    expect(() =>
      createWebhookAuditSink({
        url: 'https://127.0.0.1/hook',
        signingSecret: 'whsec_test_secret_1234567890',
      })
    ).toThrow(/loopback/i);

    // SQL DDL generation & parameterized store verification
    const ddl = generateAuditSqlDdl('postgres');
    expect(ddl).toContain('CREATE TABLE IF NOT EXISTS "sea_auth_audit_logs"');

    const sqlRows: Array<Record<string, unknown>> = [];
    const sqlStore = createSqlAuditStore(
      {
        async query<T = Record<string, unknown>>(sql: string, params: readonly unknown[] = []) {
          if (sql.includes('ORDER BY "sequence" DESC LIMIT 1')) {
            const last = sqlRows[sqlRows.length - 1];
            return (last ? [last] : []) as T[];
          }
          if (params.length > 0 && sql.includes('"actor_id" =')) {
            return sqlRows.filter((r) => r['actor_id'] === params[0]) as T[];
          }
          return sqlRows as T[];
        },
        async execute(_sql: string, params: readonly unknown[] = []) {
          sqlRows.push({
            id: params[0],
            sequence: params[1],
            previous_hash: params[2],
            integrity_hash: params[3],
            event: params[4],
            category: params[5],
            severity: params[6],
            outcome: params[7],
            timestamp_ms: params[8],
            iso_timestamp: params[9],
            actor_id: params[10],
            target_id: params[11],
            organization_id: params[12],
            ip_address: params[13],
            metadata_json: params[14],
          });
        },
      },
      'postgres'
    );

    const auth = SeaAuth({
      secret: 'phase12-sql-audit-secret-at-least-32-chars-long',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [auditPlugin({ store: sqlStore })],
    });
    await auth.init();
    const handler = createAuthHandler(auth);

    const aliceRes = await handler(
      new Request('https://app.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.example.com' },
        body: JSON.stringify({
          email: 'alice-audit@example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    const aliceJson = (await aliceRes.json()) as { user: { id: string } };
    const aliceCookie = aliceRes.headers.get('set-cookie')!.split(';')[0]!;

    // Authenticated self-query succeeds
    const logsRes = await handler(
      new Request('https://app.example.com/api/auth/audit/logs', {
        headers: { cookie: aliceCookie },
      })
    );
    expect(logsRes.status).toBe(200);
    const logsBody = (await logsRes.json()) as { logs: Array<{ actorId?: string }> };
    expect(logsBody.logs.length).toBeGreaterThanOrEqual(1);
    expect(logsBody.logs.every((l) => l.actorId === aliceJson.user.id)).toBe(true);

    // Cross-actor query is forbidden without explicit RBAC/admin permission
    const crossQueryRes = await handler(
      new Request('https://app.example.com/api/auth/audit/logs?actorId=usr_other', {
        headers: { cookie: aliceCookie },
      })
    );
    expect(crossQueryRes.status).toBe(403);

    await auth.destroy();
  });
});

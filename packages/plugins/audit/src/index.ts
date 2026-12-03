import {
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  definePlugin,
  generateId,
  hashTokenVerifier,
  isCoreDatabaseAdapter,
  readHeader,
  type CoreDatabaseAdapter,
  type PluginActionContext,
  type PluginContext,
  type SeaAuthPlugin,
} from 'sea-auth';
import {
  AUDIT_GENESIS_HASH,
  computeAuditEntryHash,
  sanitizeAuditMetadata,
  verifyAuditChain,
} from './chain';
import { createMemoryAuditStore } from './store';
import type {
  AuditCategory,
  AuditChainVerificationResult,
  AuditExtension,
  AuditLogEntry,
  AuditOutcome,
  AuditPluginOptions,
  AuditQueryFilter,
  AuditSeverity,
  AuditSpanLike,
  RecordAuditInput,
} from './types';

export {
  AUDIT_GENESIS_HASH,
  computeAuditEntryHash,
  sanitizeAuditMetadata,
  verifyAuditChain,
} from './chain';
export {
  createMemoryAuditStore,
  createSqlAuditStore,
  generateAuditSqlDdl,
  type AuditSqlDialect,
} from './store';
export {
  assertSafeWebhookUrl,
  createWebhookAuditSink,
  verifyAuditWebhookSignature,
} from './webhook';
export type {
  AuditCategory,
  AuditChainVerificationResult,
  AuditExtension,
  AuditLogEntry,
  AuditOutcome,
  AuditPluginOptions,
  AuditQueryFilter,
  AuditSeverity,
  AuditSink,
  AuditSpanLike,
  AuditStore,
  AuditTracerLike,
  RecordAuditInput,
  SqlAuditExecutor,
  WebhookAuditSinkOptions,
} from './types';

const DEFAULT_SUBSCRIBED_EVENTS: readonly string[] = [
  'user:created',
  'user:updated',
  'user:deleted',
  'user:email_verified',
  'session:created',
  'session:refreshed',
  'session:rotated',
  'session:revoked',
  'security:login_failed',
  'security:password_changed',
  'security:password_reset',
  'security:rate_limited',
  'security:suspicious',
  'api_key:created',
  'api_key:revoked',
  'api_key:rejected',
  'api_key:rotated',
  'jwt:issued',
  'jwt:rejected',
  'jwt:key_rotated',
  'saml:login_succeeded',
  'saml:login_failed',
  'saml:xsw_blocked',
  'scim:user_provisioned',
  'scim:user_updated',
  'scim:user_deprovisioned',
  'scim:group_provisioned',
  'scim:group_deleted',
  'admin:user_banned',
  'admin:user_unbanned',
  'admin:user_role_updated',
  'admin:user_deleted',
  'admin:sessions_revoked',
  'admin:impersonation_started',
  'admin:impersonation_stopped',
];

function classifyEvent(
  eventName: string,
  payload: Record<string, unknown>
): {
  readonly category: AuditCategory;
  readonly severity: AuditSeverity;
  readonly outcome: AuditOutcome;
  readonly actorId?: string;
  readonly targetId?: string;
  readonly organizationId?: string;
  readonly ipAddress?: string;
  readonly timestamp: number;
} {
  const ts = typeof payload['timestamp'] === 'number' ? payload['timestamp'] : Date.now();
  const actorId =
    typeof payload['userId'] === 'string'
      ? payload['userId']
      : typeof payload['ownerId'] === 'string'
        ? payload['ownerId']
        : typeof payload['subject'] === 'string'
          ? payload['subject']
          : undefined;
  const targetId =
    typeof payload['keyId'] === 'string'
      ? payload['keyId']
      : typeof payload['sessionId'] === 'string'
        ? payload['sessionId']
        : typeof payload['jti'] === 'string'
          ? payload['jti']
          : undefined;
  const organizationId =
    typeof payload['organizationId'] === 'string' ? payload['organizationId'] : undefined;
  const ipAddress =
    typeof payload['ipAddress'] === 'string' ? payload['ipAddress'] : undefined;

  let category: AuditCategory = 'custom';
  if (eventName.startsWith('user:')) category = 'auth';
  else if (eventName.startsWith('session:')) category = 'session';
  else if (eventName.startsWith('security:')) category = 'security';
  else if (eventName.startsWith('api_key:')) category = 'api_key';
  else if (eventName.startsWith('jwt:')) category = 'jwt';
  else if (eventName.startsWith('rbac:')) category = 'rbac';
  else if (eventName.startsWith('saml:')) category = 'saml';
  else if (eventName.startsWith('scim:')) category = 'scim';
  else if (eventName.startsWith('admin:')) category = 'admin';

  let severity: AuditSeverity = 'info';
  let outcome: AuditOutcome = 'success';

  if (
    eventName === 'security:login_failed' ||
    eventName === 'api_key:rejected' ||
    eventName === 'jwt:rejected' ||
    eventName === 'saml:login_failed'
  ) {
    severity = 'warn';
    outcome = 'failure';
  } else if (
    eventName === 'security:rate_limited' ||
    eventName === 'security:suspicious' ||
    eventName === 'saml:xsw_blocked'
  ) {
    severity = 'critical';
    outcome = 'blocked';
  } else if (
    eventName === 'security:password_changed' ||
    eventName === 'security:password_reset' ||
    eventName === 'session:revoked' ||
    eventName === 'api_key:revoked' ||
    eventName === 'jwt:key_rotated' ||
    eventName === 'user:deleted' ||
    eventName === 'admin:user_banned' ||
    eventName === 'admin:user_deleted' ||
    eventName === 'admin:impersonation_started' ||
    eventName === 'scim:user_deprovisioned'
  ) {
    severity = 'warn';
    outcome = 'success';
  }

  return {
    category,
    severity,
    outcome,
    ...(actorId !== undefined ? { actorId } : {}),
    ...(targetId !== undefined ? { targetId } : {}),
    ...(organizationId !== undefined ? { organizationId } : {}),
    ...(ipAddress !== undefined ? { ipAddress } : {}),
    timestamp: ts,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function parseCookies(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}

async function resolveSessionUserId(headers: Headers, ctx: PluginContext): Promise<string | null> {
  const db: CoreDatabaseAdapter | undefined = isCoreDatabaseAdapter(ctx.config.database)
    ? ctx.config.database
    : undefined;
  if (!db) return null;

  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies(readHeader(headers, 'cookie') ?? null);
  let rawToken = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;

  if (!rawToken && ctx.config.session.allowBearerToken) {
    const authz = readHeader(headers, 'authorization');
    if (authz && authz.toLowerCase().startsWith('bearer ')) {
      rawToken = authz.slice(7).trim();
    }
  }
  if (!rawToken) return null;

  const verifier = ctx.config.session.hashVerifier ? hashTokenVerifier(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now()) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  return user ? user.id : null;
}

/**
 * Official Structured Security Audit Log & Observability plugin for Sea Auth.
 */
export function auditPlugin(
  options: AuditPluginOptions = {}
): SeaAuthPlugin<'audit', AuditPluginOptions, AuditExtension> {
  const store = options.store ?? createMemoryAuditStore();
  const sinks = options.sinks ?? [];
  const tracer = options.tracer;
  const excludeSet = new Set(options.excludeEvents ?? []);
  const subscribedEvents = Array.from(
    new Set([...DEFAULT_SUBSCRIBED_EVENTS, ...(options.extraEvents ?? [])])
  ).filter((ev) => !excludeSet.has(ev));
  const enableRoutes = options.enableRoutes !== false;

  let runtimeCtx: PluginContext | undefined;
  let extensionRef: AuditExtension | undefined;
  let unsubscribers: Array<() => void> = [];
  let appendQueue: Promise<unknown> = Promise.resolve();
  const activeActionSpans = new WeakMap<PluginActionContext, AuditSpanLike>();

  function requireContext(): PluginContext {
    if (!runtimeCtx) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'Audit plugin is not initialized.');
    }
    return runtimeCtx;
  }

  async function appendInternal(input: RecordAuditInput): Promise<AuditLogEntry> {
    const last = await store.getLastEntry();
    const sequence = (last?.sequence ?? 0) + 1;
    const previousHash = last?.integrityHash ?? AUDIT_GENESIS_HASH;
    const timestamp = input.timestamp ?? Date.now();
    const sanitizedMetadata = sanitizeAuditMetadata(input.metadata);

    const baseEntry: Omit<AuditLogEntry, 'integrityHash'> = {
      id: generateId('aud'),
      sequence,
      previousHash,
      event: input.event,
      category: input.category ?? 'custom',
      severity: input.severity ?? 'info',
      outcome: input.outcome ?? 'success',
      timestamp,
      isoTimestamp: new Date(timestamp).toISOString(),
      ...(input.actorId !== undefined ? { actorId: input.actorId } : {}),
      ...(input.targetId !== undefined ? { targetId: input.targetId } : {}),
      ...(input.organizationId !== undefined ? { organizationId: input.organizationId } : {}),
      ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
      metadata: sanitizedMetadata,
    };

    const entry: AuditLogEntry = {
      ...baseEntry,
      integrityHash: computeAuditEntryHash(baseEntry),
    };

    await store.append(entry);

    if (tracer) {
      try {
        const span = tracer.startSpan(`sea_auth.audit.${entry.event}`, {
          attributes: {
            'sea_auth.event': entry.event,
            'sea_auth.category': entry.category,
            'sea_auth.severity': entry.severity,
            'sea_auth.outcome': entry.outcome,
            'sea_auth.sequence': entry.sequence,
            ...(entry.actorId !== undefined ? { 'enduser.id': entry.actorId } : {}),
            ...(entry.ipAddress !== undefined ? { 'net.peer.ip': entry.ipAddress } : {}),
          },
        });
        span.setStatus?.({
          code: entry.outcome === 'success' ? 1 : 2,
          message: entry.event,
        });
        span.end();
      } catch (err) {
        options.onSinkError?.('opentelemetry', err, entry);
      }
    }

    if (options.onSpan) {
      try {
        await options.onSpan(entry);
      } catch (err) {
        options.onSinkError?.('onSpan', err, entry);
      }
    }

    for (const sink of sinks) {
      try {
        await sink.write(entry);
      } catch (err) {
        options.onSinkError?.(sink.name, err, entry);
      }
    }

    return entry;
  }

  function enqueueAppend(input: RecordAuditInput): Promise<AuditLogEntry> {
    const task = appendQueue.then(() => appendInternal(input));
    appendQueue = task.catch(() => undefined);
    return task;
  }

  function buildExtension(ctx: PluginContext): AuditExtension {
    runtimeCtx = ctx;

    const ext: AuditExtension = {
      record(input: RecordAuditInput): Promise<AuditLogEntry> {
        requireContext();
        return enqueueAppend(input);
      },

      async query(filter?: AuditQueryFilter): Promise<readonly AuditLogEntry[]> {
        requireContext();
        await appendQueue;
        return store.query(filter);
      },

      async count(filter?: AuditQueryFilter): Promise<number> {
        requireContext();
        await appendQueue;
        return store.count(filter);
      },

      async verifyIntegrity(): Promise<AuditChainVerificationResult> {
        requireContext();
        await appendQueue;
        const all = await store.query();
        return verifyAuditChain(all);
      },
    };

    extensionRef = ext;
    return ext;
  }

  const routes = enableRoutes
    ? [
        {
          method: 'GET' as const,
          path: '/audit/logs',
          requireAuth: true,
          description: 'Query structured, tamper-evident security audit logs',
          handler: async (
            reqCtx: { readonly headers: Headers; readonly url: URL },
            pluginCtx: PluginContext
          ) => {
            const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
            if (!userId) {
              throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
            }

            const event = reqCtx.url.searchParams.get('event') ?? undefined;
            const category = (reqCtx.url.searchParams.get('category') ?? undefined) as
              | AuditCategory
              | undefined;
            const severity = (reqCtx.url.searchParams.get('severity') ?? undefined) as
              | AuditSeverity
              | undefined;
            const requestedActorId = reqCtx.url.searchParams.get('actorId') ?? undefined;
            const organizationId = reqCtx.url.searchParams.get('organizationId') ?? undefined;
            const limitRaw = reqCtx.url.searchParams.get('limit');
            const limit = limitRaw ? Number(limitRaw) : 50;

            let authorized = false;
            if (options.authorizeQuery) {
              authorized = await options.authorizeQuery({
                userId,
                ...(organizationId !== undefined ? { organizationId } : {}),
                ...(requestedActorId !== undefined ? { requestedActorId } : {}),
              });
            } else {
              const rbac = pluginCtx.getExtension<{
                evaluate(req: {
                  userId: string;
                  permission: string;
                  organizationId?: string;
                }): Promise<{ allowed: boolean }>;
              }>('rbac');
              if (rbac && organizationId) {
                const decision = await rbac.evaluate({
                  userId,
                  organizationId,
                  permission: 'audit:read',
                });
                authorized = decision.allowed;
              } else {
                // Fail-closed: users without explicit admin authorization or RBAC audit:read
                // can only query their own actorId audit trail
                authorized = requestedActorId === undefined || requestedActorId === userId;
              }
            }

            if (!authorized) {
              throw new SeaAuthAuthorizationError(
                'AUTHZ_FORBIDDEN',
                'You are not authorized to read these audit logs.'
              );
            }

            const effectiveActorId =
              !options.authorizeQuery && !(organizationId && pluginCtx.getExtension('rbac'))
                ? userId
                : requestedActorId;

            const logs = await extensionRef!.query({
              ...(event !== undefined ? { event } : {}),
              ...(category !== undefined ? { category } : {}),
              ...(severity !== undefined ? { severity } : {}),
              ...(effectiveActorId !== undefined ? { actorId: effectiveActorId } : {}),
              ...(organizationId !== undefined ? { organizationId } : {}),
              limit: Number.isFinite(limit) ? Math.min(Math.max(1, limit), 500) : 50,
            });
            return jsonResponse({ logs }, 200);
          },
        },
      ]
    : [];

  return definePlugin({
    id: 'audit',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    extend: buildExtension,
    hooks: {
      onInit(ctx) {
        const dynamicSubscribe = ctx.events.on as (
          eventName: string,
          listener: (payload: unknown) => Promise<void>
        ) => () => void;

        for (const eventName of subscribedEvents) {
          const unsub = dynamicSubscribe.call(ctx.events, eventName, async (payload) => {
            const record =
              payload && typeof payload === 'object'
                ? (payload as Record<string, unknown>)
                : {};
            const meta = classifyEvent(eventName, record);
            await enqueueAppend({
              event: eventName,
              category: meta.category,
              severity: meta.severity,
              outcome: meta.outcome,
              timestamp: meta.timestamp,
              ...(meta.actorId !== undefined ? { actorId: meta.actorId } : {}),
              ...(meta.targetId !== undefined ? { targetId: meta.targetId } : {}),
              ...(meta.organizationId !== undefined
                ? { organizationId: meta.organizationId }
                : {}),
              ...(meta.ipAddress !== undefined ? { ipAddress: meta.ipAddress } : {}),
              metadata: record,
            });
          });
          unsubscribers.push(unsub);
        }
      },

      onBeforeAction(actionCtx) {
        if (!tracer) return;
        const span = tracer.startSpan(`sea_auth.action.${actionCtx.action}`, {
          attributes: {
            'sea_auth.action': actionCtx.action,
          },
        });
        activeActionSpans.set(actionCtx, span);
      },

      onAfterAction(actionCtx) {
        const span = activeActionSpans.get(actionCtx);
        if (span) {
          span.setStatus?.({ code: 1 });
          span.end();
          activeActionSpans.delete(actionCtx);
        }
      },

      async onDestroy() {
        for (const unsub of unsubscribers) {
          unsub();
        }
        unsubscribers = [];
        await appendQueue;
      },
    },
    routes,
  });
}

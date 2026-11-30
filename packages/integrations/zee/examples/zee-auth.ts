import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import {
  getZeeSession,
  getZeeUser,
  requireZeeAuth,
  requireZeeRoles,
  zeeSeaAuth,
  type ZeeAppLike,
  type ZeeContextLike,
  type ZeeDerivedAuth,
  type ZeeHookScope,
} from '../src/index';

/**
 * Self-contained runnable Zee + Sea Auth example demonstrating:
 * 1. SeaAuth configuration with in-memory or SQL adapter
 * 2. Registering zeeSeaAuth(auth) onto a Zee application
 * 3. Public, protected, and role-guarded routes
 */
export function createZeeExampleApp() {
  const auth = SeaAuth({
    appName: 'Zee Sea Auth Example',
    secret: 'zee-example-secret-key-at-least-32-characters!!',
    trustedOrigins: ['http://localhost:3000'],
    database: createMemoryAdapter(),
  });

  const derives: Array<(ctx: ZeeContextLike) => Promise<ZeeDerivedAuth>> = [];
  const routes: Array<{
    readonly method: string;
    readonly path: string;
    readonly beforeHandle: readonly ((ctx: ZeeContextLike) => Promise<Response | undefined>)[];
    readonly handler: (ctx: ZeeContextLike) => Promise<unknown> | unknown;
  }> = [];

  const app: ZeeAppLike & {
    use(plugin: { readonly setup: (a: ZeeAppLike) => unknown }): typeof app;
    get(
      path: string,
      handler: (ctx: ZeeContextLike) => Promise<unknown> | unknown,
      options?: {
        readonly onBeforeHandle?:
          | ((ctx: ZeeContextLike) => Promise<Response | undefined>)
          | readonly ((ctx: ZeeContextLike) => Promise<Response | undefined>)[];
      }
    ): typeof app;
    fetch(request: Request): Promise<Response>;
  } = {
    use(plugin) {
      plugin.setup(this);
      return this;
    },
    all(path, handler) {
      routes.push({ method: 'ALL', path, beforeHandle: [], handler });
      return this;
    },
    derive(fn, _options?: { readonly scope?: ZeeHookScope }) {
      derives.push(fn);
      return this;
    },
    get(path, handler, options) {
      const bh = options?.onBeforeHandle
        ? typeof options.onBeforeHandle === 'function'
          ? [options.onBeforeHandle]
          : options.onBeforeHandle
        : [];
      routes.push({ method: 'GET', path, beforeHandle: bh, handler });
      return this;
    },
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      let ctx: ZeeContextLike = {
        request,
        path: url.pathname,
        url: request.url,
        set: { status: 200, headers: {}, cookie: {} },
      };

      const matched = routes.find((r) => {
        if (r.method !== 'ALL' && r.method !== request.method) return false;
        if (r.path.endsWith('/*')) {
          const prefix = r.path.slice(0, -'/*'.length);
          return url.pathname.startsWith(`${prefix}/`);
        }
        return r.path === url.pathname;
      });

      if (!matched) {
        return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'Not Found' } }), {
          status: 404,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }

      for (const d of derives) {
        const derived = await d(ctx);
        ctx = { ...ctx, ...derived };
      }

      for (const guard of matched.beforeHandle) {
        const early = await guard(ctx);
        if (early instanceof Response) return early;
      }

      const out = await matched.handler(ctx);
      if (out instanceof Response) return out;
      return new Response(JSON.stringify(out), {
        status: ctx.set.status,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          ...ctx.set.headers,
        },
      });
    },
  };

  app
    .use(zeeSeaAuth(auth))
    .get(
      '/api/me',
      (ctx) => ({
        user: getZeeUser(ctx),
        session: getZeeSession(ctx),
      }),
      { onBeforeHandle: requireZeeAuth() }
    )
    .get(
      '/api/admin',
      (ctx) => ({
        adminId: getZeeUser(ctx)?.id,
      }),
      { onBeforeHandle: requireZeeRoles(['admin']) }
    );

  return { app, auth };
}

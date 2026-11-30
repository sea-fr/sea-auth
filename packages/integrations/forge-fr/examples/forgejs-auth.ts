import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import {
  getSeaSession,
  getSeaUser,
  mountForgeAuth,
  requireForgeAuth,
  requireForgeRoles,
  type ForgeContextKey,
  type ForgeContextLike,
  type ForgeHttpAppLike,
  type ForgeMiddleware,
  type ForgeRouteHandler,
} from '../src/index';

/**
 * Self-contained runnable ForgeJS + Sea Auth example demonstrating:
 * 1. SeaAuth initialization with in-memory or SQL adapter
 * 2. Mounting @sea-auth/forge-fr onto a ForgeHttpApp
 * 3. Public, protected, and role-guarded routes
 */
export function createForgeExampleApp() {
  const auth = SeaAuth({
    appName: 'ForgeJS Sea Auth Example',
    secret: 'forgejs-example-secret-key-at-least-32-chars!!',
    trustedOrigins: ['http://localhost:3000'],
    database: createMemoryAdapter(),
  });

  const globalMiddlewares: ForgeMiddleware[] = [];
  const routes: Array<{
    readonly method: string;
    readonly path: string;
    readonly middlewares: readonly ForgeMiddleware[];
    readonly handler: ForgeRouteHandler;
  }> = [];

  const app: ForgeHttpAppLike & {
    get(
      path: string,
      handler: ForgeRouteHandler,
      options?: { readonly middleware?: readonly ForgeMiddleware[] }
    ): void;
    fetch(request: Request): Promise<Response>;
  } = {
    use(mw) {
      globalMiddlewares.push(mw);
      return this;
    },
    all(path, handler) {
      routes.push({ method: 'ALL', path, middlewares: [], handler });
      return this;
    },
    get(path, handler, options) {
      routes.push({
        method: 'GET',
        path,
        middlewares: options?.middleware ?? [],
        handler,
      });
    },
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const typedStore = new Map<symbol, unknown>();
      const extraHeaders: Array<[string, string]> = [];

      const ctx: ForgeContextLike = {
        request,
        method: request.method,
        url,
        path: url.pathname,
        headers: request.headers,
        get<T>(key: ForgeContextKey<T>): T | undefined {
          return typedStore.get(key.id) as T | undefined;
        },
        set<T>(key: ForgeContextKey<T>, value: T) {
          typedStore.set(key.id, value);
          return this;
        },
        appendHeader(name: string, value: string) {
          extraHeaders.push([name, value]);
          return this;
        },
        json(data: unknown, init?: { readonly status?: number; readonly headers?: HeadersInit }) {
          const headers = new Headers(init?.headers);
          headers.set('content-type', 'application/json; charset=utf-8');
          for (const [k, v] of extraHeaders) headers.append(k, v);
          return new Response(JSON.stringify(data), {
            status: init?.status ?? 200,
            headers,
          });
        },
      };

      const matched = routes.find((r) => {
        if (r.method !== 'ALL' && r.method !== request.method) return false;
        if (r.path.endsWith('/*path')) {
          const prefix = r.path.slice(0, -'/*path'.length);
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

      const chain = [...globalMiddlewares, ...matched.middlewares];
      let idx = 0;

      const dispatch = async (): Promise<Response> => {
        if (idx < chain.length) {
          const mw = chain[idx++]!;
          const out = await mw(ctx, dispatch);
          if (out instanceof Response) return out;
        }
        const res = await matched.handler(ctx);
        if (res instanceof Response) return res;
        return ctx.json!(res);
      };

      return dispatch();
    },
  };

  mountForgeAuth(app, auth);

  app.get(
    '/api/profile',
    (ctx) => ({
      user: getSeaUser(ctx),
      session: getSeaSession(ctx),
    }),
    { middleware: [requireForgeAuth()] }
  );

  app.get(
    '/api/admin',
    (ctx) => ({
      adminId: getSeaUser(ctx)?.id,
    }),
    { middleware: [requireForgeRoles(['admin'])] }
  );

  return { app, auth };
}

import path from 'node:path';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import * as esbuild from 'esbuild';
import { describe, expect, it } from 'vitest';

const ROOT_DIR = process.cwd();

const EDGE_PACKAGES: readonly { readonly name: string; readonly entry: string }[] = [
  { name: 'sea-auth', entry: 'packages/core/src/index.ts' },
  { name: '@sea-auth/adapters', entry: 'packages/database/adapters/src/index.ts' },
  { name: '@sea-auth/d1', entry: 'packages/database/d1/src/index.ts' },
  { name: '@sea-auth/libsql', entry: 'packages/database/libsql/src/index.ts' },
  { name: '@sea-auth/upstash', entry: 'packages/database/upstash/src/index.ts' },
  { name: '@sea-auth/http', entry: 'packages/integrations/http/src/index.ts' },
  { name: '@sea-auth/hono', entry: 'packages/integrations/hono/src/index.ts' },
  { name: '@sea-auth/seakit', entry: 'packages/integrations/seakit/src/index.ts' },
  { name: '@sea-auth/oauth', entry: 'packages/plugins/oauth/src/index.ts' },
  { name: '@sea-auth/google', entry: 'packages/plugins/google/src/index.ts' },
  { name: '@sea-auth/github', entry: 'packages/plugins/github/src/index.ts' },
  { name: '@sea-auth/microsoft', entry: 'packages/plugins/microsoft/src/index.ts' },
  { name: '@sea-auth/facebook', entry: 'packages/plugins/facebook/src/index.ts' },
  { name: '@sea-auth/magic-link', entry: 'packages/plugins/magic-link/src/index.ts' },
  { name: '@sea-auth/otp', entry: 'packages/plugins/otp/src/index.ts' },
  { name: '@sea-auth/two-factor', entry: 'packages/plugins/two-factor/src/index.ts' },
  { name: '@sea-auth/passkey', entry: 'packages/plugins/passkey/src/index.ts' },
  { name: '@sea-auth/api-keys', entry: 'packages/plugins/api-keys/src/index.ts' },
  { name: '@sea-auth/jwt', entry: 'packages/plugins/jwt/src/index.ts' },
  { name: '@sea-auth/audit', entry: 'packages/plugins/audit/src/index.ts' },
  { name: '@sea-auth/saml', entry: 'packages/plugins/saml/src/index.ts' },
  { name: '@sea-auth/scim', entry: 'packages/plugins/scim/src/index.ts' },
  { name: '@sea-auth/admin', entry: 'packages/plugins/admin/src/index.ts' },
  { name: '@sea-auth/rbac', entry: 'packages/rbac/src/index.ts' },
  { name: '@sea-auth/client', entry: 'packages/client/src/index.ts' },
];

const WORKSPACE_ALIASES: Record<string, string> = {
  'sea-auth': path.resolve(ROOT_DIR, 'packages/core/src/index.ts'),
  '@sea-auth/adapters': path.resolve(ROOT_DIR, 'packages/database/adapters/src/index.ts'),
  '@sea-auth/d1': path.resolve(ROOT_DIR, 'packages/database/d1/src/index.ts'),
  '@sea-auth/libsql': path.resolve(ROOT_DIR, 'packages/database/libsql/src/index.ts'),
  '@sea-auth/upstash': path.resolve(ROOT_DIR, 'packages/database/upstash/src/index.ts'),
  '@sea-auth/http': path.resolve(ROOT_DIR, 'packages/integrations/http/src/index.ts'),
  '@sea-auth/hono': path.resolve(ROOT_DIR, 'packages/integrations/hono/src/index.ts'),
  '@sea-auth/seakit': path.resolve(ROOT_DIR, 'packages/integrations/seakit/src/index.ts'),
  '@sea-auth/oauth': path.resolve(ROOT_DIR, 'packages/plugins/oauth/src/index.ts'),
  '@sea-auth/google': path.resolve(ROOT_DIR, 'packages/plugins/google/src/index.ts'),
  '@sea-auth/github': path.resolve(ROOT_DIR, 'packages/plugins/github/src/index.ts'),
  '@sea-auth/microsoft': path.resolve(ROOT_DIR, 'packages/plugins/microsoft/src/index.ts'),
  '@sea-auth/facebook': path.resolve(ROOT_DIR, 'packages/plugins/facebook/src/index.ts'),
  '@sea-auth/magic-link': path.resolve(ROOT_DIR, 'packages/plugins/magic-link/src/index.ts'),
  '@sea-auth/otp': path.resolve(ROOT_DIR, 'packages/plugins/otp/src/index.ts'),
  '@sea-auth/two-factor': path.resolve(ROOT_DIR, 'packages/plugins/two-factor/src/index.ts'),
  '@sea-auth/passkey': path.resolve(ROOT_DIR, 'packages/plugins/passkey/src/index.ts'),
  '@sea-auth/api-keys': path.resolve(ROOT_DIR, 'packages/plugins/api-keys/src/index.ts'),
  '@sea-auth/jwt': path.resolve(ROOT_DIR, 'packages/plugins/jwt/src/index.ts'),
  '@sea-auth/audit': path.resolve(ROOT_DIR, 'packages/plugins/audit/src/index.ts'),
  '@sea-auth/saml': path.resolve(ROOT_DIR, 'packages/plugins/saml/src/index.ts'),
  '@sea-auth/scim': path.resolve(ROOT_DIR, 'packages/plugins/scim/src/index.ts'),
  '@sea-auth/admin': path.resolve(ROOT_DIR, 'packages/plugins/admin/src/index.ts'),
  '@sea-auth/rbac': path.resolve(ROOT_DIR, 'packages/rbac/src/index.ts'),
  '@sea-auth/client': path.resolve(ROOT_DIR, 'packages/client/src/index.ts'),
};

describe('Phase 10–13 — Web Standard Edge Runtime Compatibility (Cloudflare Workers / Vercel Edge / Deno / Bun)', () => {
  it('bundles all 25 Edge-compatible packages cleanly with esbuild neutral platform and zero Node runtime imports or Buffer/process globals', async () => {
    for (const pkg of EDGE_PACKAGES) {
      const result = await esbuild.build({
        entryPoints: [path.resolve(ROOT_DIR, pkg.entry)],
        bundle: true,
        write: false,
        format: 'esm',
        platform: 'neutral',
        mainFields: ['module', 'main'],
        conditions: ['worker', 'edge-light', 'browser', 'module', 'import'],
        target: 'es2022',
        alias: WORKSPACE_ALIASES,
      });

      expect(result.errors).toEqual([]);
      const bundledCode = result.outputFiles[0]?.text ?? '';
      expect(bundledCode.length).toBeGreaterThan(0);

      // Must contain zero imports from Node built-ins (node:crypto, node:http, node:fs, etc.)
      expect(bundledCode).not.toMatch(/from\s+['"]node:|require\(\s*['"]node:/);
      // Must not call Node Buffer global anywhere in Edge code paths
      expect(bundledCode).not.toMatch(/\bBuffer\.(from|concat|alloc|isBuffer)\b/);
      // Must not read Node process.env / process.versions in Edge packages
      expect(bundledCode).not.toMatch(/\bprocess\.(env|versions|cwd|exit|argv)\b/);
    }
  });

  it('audits non-CLI Edge source trees directly for zero Node built-in dependencies', () => {
    for (const pkg of EDGE_PACKAGES) {
      const sourceText = readFileSync(path.resolve(ROOT_DIR, pkg.entry), 'utf8');
      expect(sourceText).not.toMatch(/from\s+['"]node:/);
    }
  });

  it('executes bundled SeaAuth + Hono + D1 + Upstash + OAuth PKCE S256 in a restricted Edge VM with no Buffer, process, or require globals', async () => {
    const workerHarnessEntry = `
      import { SeaAuth, createMemoryAdapter } from 'sea-auth';
      import { createHonoAuthHandler } from '@sea-auth/hono';
      import { createD1Adapter } from '@sea-auth/d1';
      import { createUpstashRedisClient, createUpstashRateLimitStore, createHybridUpstashAdapter } from '@sea-auth/upstash';
      import { oauthPlugin } from '@sea-auth/oauth';

      export async function runEdgeWorkerSmoke(d1Db, upstashFetch) {
        const d1Adapter = createD1Adapter(d1Db);
        const upstash = createUpstashRedisClient({
          url: 'https://edge-smoke.upstash.io',
          token: 'upstash_edge_token',
          fetch: upstashFetch,
        });

        const hybridDb = createHybridUpstashAdapter(createMemoryAdapter(), upstash);
        const auth = SeaAuth({
          secret: 'edge_worker_secret_must_be_at_least_32_characters_long',
          basePath: '/api/auth',
          trustedOrigins: ['https://worker.example.com'],
          database: hybridDb,
          password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
          rateLimit: { store: createUpstashRateLimitStore(upstash) },
          plugins: [
            oauthPlugin({
              providers: [
                {
                  id: 'github',
                  name: 'GitHub',
                  clientId: 'edge_gh_id',
                  clientSecret: 'edge_gh_secret',
                  tokenAuthMethod: 'client_secret_basic',
                  authorizationUrl: 'https://github.com/login/oauth/authorize',
                  tokenUrl: 'https://github.com/login/oauth/access_token',
                  userInfoUrl: 'https://api.github.com/user',
                  redirectUri: 'https://worker.example.com/api/auth/oauth/github/callback',
                  scopes: ['read:user'],
                  oidc: false,
                },
              ],
            }),
          ],
        });

        await auth.init();

        const handler = createHonoAuthHandler(auth);
        const signUpRes = await handler({
          req: {
            raw: new Request('https://worker.example.com/api/auth/sign-up', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://worker.example.com',
              },
              body: JSON.stringify({
                email: 'worker@example.com',
                password: 'WorkerStrongPassword!2026',
                name: 'Cloudflare Worker',
              }),
            }),
          },
        });

        const signUpJson = await signUpRes.json();
        const setCookie = signUpRes.headers.get('set-cookie');
        const cookiePair = setCookie ? setCookie.split(';')[0] : '';

        const sessionRes = await handler({
          req: {
            raw: new Request('https://worker.example.com/api/auth/session', {
              headers: { cookie: cookiePair },
            }),
          },
        });
        const sessionJson = await sessionRes.json();

        const oauthStart = await auth.getExtension('oauth').createAuthorizationUrl({
          providerId: 'github',
          redirectTo: '/dashboard',
        });

        return {
          hasProcess: 'process' in globalThis,
          hasBuffer: 'Buffer' in globalThis,
          hasRequire: 'require' in globalThis,
          d1Name: d1Adapter.name,
          signUpStatus: signUpRes.status,
          signUpEmail: signUpJson.user.email,
          sessionEmail: sessionJson.user.email,
          oauthUrlHasPkce: oauthStart.url.includes('code_challenge_method=S256'),
        };
      }
    `;

    const bundled = await esbuild.build({
      stdin: {
        contents: workerHarnessEntry,
        resolveDir: ROOT_DIR,
        loader: 'ts',
      },
      bundle: true,
      write: false,
      format: 'iife',
      globalName: 'EdgeWorkerBundle',
      platform: 'neutral',
      mainFields: ['module', 'main'],
      conditions: ['worker', 'edge-light', 'browser', 'module', 'import'],
      target: 'es2022',
      alias: WORKSPACE_ALIASES,
    });

    expect(bundled.errors).toEqual([]);
    const code = bundled.outputFiles[0]!.text;

    // Minimal Web Standard sandbox (zero Node globals: no process, no Buffer, no require)
    const sandbox = vm.createContext({
      crypto: globalThis.crypto,
      Request: globalThis.Request,
      Response: globalThis.Response,
      Headers: globalThis.Headers,
      URL: globalThis.URL,
      URLSearchParams: globalThis.URLSearchParams,
      TextEncoder: globalThis.TextEncoder,
      TextDecoder: globalThis.TextDecoder,
      AbortController: globalThis.AbortController,
      fetch: globalThis.fetch,
      console: globalThis.console,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
      Date,
      Math,
      JSON,
      Map,
      Set,
      Promise,
      Uint8Array,
      Int32Array,
      Uint32Array,
      ArrayBuffer,
      DataView,
    });
    sandbox['globalThis'] = sandbox;

    vm.runInContext(code, sandbox);

    const mockKv = new Map<string, string>();
    const mockSets = new Map<string, Set<string>>();
    const mockUpstashFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const exec = (parts: unknown[]): unknown => {
        const cmd = String(parts[0]).toUpperCase();
        if (cmd === 'GET') return mockKv.get(String(parts[1])) ?? null;
        if (cmd === 'SET') {
          mockKv.set(String(parts[1]), String(parts[2]));
          return 'OK';
        }
        if (cmd === 'INCR') {
          const next = Number(mockKv.get(String(parts[1])) ?? '0') + 1;
          mockKv.set(String(parts[1]), String(next));
          return next;
        }
        if (cmd === 'EXPIRE') return 1;
        if (cmd === 'TTL') return 60;
        if (cmd === 'SADD') {
          const s = mockSets.get(String(parts[1])) ?? new Set<string>();
          s.add(String(parts[2]));
          mockSets.set(String(parts[1]), s);
          return 1;
        }
        if (cmd === 'DEL') {
          mockKv.delete(String(parts[1]));
          return 1;
        }
        return 'OK';
      };

      const body = JSON.parse(String(init?.body ?? '[]')) as unknown[];
      if (url.endsWith('/pipeline')) {
        return new Response(
          JSON.stringify((body as unknown[][]).map((p) => ({ result: exec(p) }))),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ result: exec(body) }), { status: 200 });
    };

    const dummyD1 = {
      prepare: () => ({
        bind: () => ({
          first: async () => null,
          all: async () => ({ results: [], success: true }),
          run: async () => ({ success: true, meta: { changes: 0 } }),
        }),
        first: async () => null,
        all: async () => ({ results: [], success: true }),
        run: async () => ({ success: true, meta: { changes: 0 } }),
      }),
      batch: async () => [],
    };

    const outcome = await (
      sandbox['EdgeWorkerBundle'] as {
        runEdgeWorkerSmoke: (
          d1: typeof dummyD1,
          upstashFetch: typeof fetch
        ) => Promise<{
          hasProcess: boolean;
          hasBuffer: boolean;
          hasRequire: boolean;
          d1Name: string;
          signUpStatus: number;
          signUpEmail: string;
          sessionEmail: string;
          oauthUrlHasPkce: boolean;
        }>;
      }
    ).runEdgeWorkerSmoke(dummyD1, mockUpstashFetch);

    expect(outcome.hasProcess).toBe(false);
    expect(outcome.hasBuffer).toBe(false);
    expect(outcome.hasRequire).toBe(false);
    expect(outcome.d1Name).toBe('@sea-auth/d1');
    expect(outcome.signUpStatus).toBe(201);
    expect(outcome.signUpEmail).toBe('worker@example.com');
    expect(outcome.sessionEmail).toBe('worker@example.com');
    expect(outcome.oauthUrlHasPkce).toBe(true);
  });
});

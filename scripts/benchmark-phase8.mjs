#!/usr/bin/env node
/**
 * Phase 8 — Separated Sea Auth Performance Benchmarks
 *
 * Isolates and measures:
 *   1. Engine Initialization & Plugin DAG Resolution
 *   2. Session Validation (getSession) & Rotation (refreshSession)
 *   3. Framework Adapter Request Overhead (HTTP, Seakit, Hono, Elysia, Next.js, SvelteKit, ForgeJS, Zee)
 *   4. Isolated Argon2id Password Hashing (OWASP Default 19 MiB vs OWASP Floor 12 MiB)
 *   5. RBAC & Multi-Tenant Permission Evaluation (rbac.can)
 *
 * Usage: npm run bench
 */
import { performance } from 'node:perf_hooks';
import {
  SeaAuth,
  createMemoryAdapter,
  createArgon2idHasher,
  OWASP_ARGON2ID_DEFAULTS,
  OWASP_ARGON2ID_MINIMUMS,
} from '../packages/core/dist/index.mjs';
import { createAuthHandler } from '../packages/integrations/http/dist/index.mjs';
import { createSeaAuthHandle } from '../packages/integrations/seakit/dist/index.mjs';
import { createHonoAuthHandler } from '../packages/integrations/hono/dist/index.mjs';
import { createElysiaAuthHandler } from '../packages/integrations/elysia/dist/index.mjs';
import { createNextRouteHandler } from '../packages/integrations/nextjs/dist/index.mjs';
import { createSvelteKitHandle } from '../packages/integrations/sveltekit/dist/index.mjs';
import { createForgeAuthHandler } from '../packages/integrations/forge-fr/dist/index.mjs';
import { createZeeAuthHandler } from '../packages/integrations/zee/dist/index.mjs';
import { createRbac, DEFAULT_SAAS_ROLES, defineAccessControl, rbacPlugin } from '../packages/rbac/dist/index.mjs';
import { magicLinkPlugin } from '../packages/plugins/magic-link/dist/index.mjs';
import { twoFactorPlugin } from '../packages/plugins/two-factor/dist/index.mjs';

const SECRET = 'phase8-benchmark-secret-key-minimum-32-characters-2026';

async function measureOps(label, iterations, fn) {
  // Warmup
  for (let i = 0; i < Math.min(5, iterations); i += 1) {
    await fn(i);
  }
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    await fn(i);
  }
  const totalMs = performance.now() - start;
  const avgUs = (totalMs * 1000) / iterations;
  const opsSec = Math.round((iterations / totalMs) * 1000);
  return {
    benchmark: label,
    iterations,
    totalMs: Number(totalMs.toFixed(2)),
    avgUs: Number(avgUs.toFixed(1)),
    opsSec,
  };
}

async function main() {
  console.log(`\nSea Auth Phase 8 — Separated Benchmark Suite (Node ${process.version})\n`);

  // 1. Engine Init & Plugin DAG Resolution
  const engineBench = await measureOps('1. Engine Init + 3-Plugin DAG', 500, async () => {
    const engine = SeaAuth({
      secret: SECRET,
      database: createMemoryAdapter(),
      plugins: [
        magicLinkPlugin({ sendMagicLink: () => undefined }),
        twoFactorPlugin({ issuer: 'Bench' }),
        rbacPlugin(),
      ],
    });
    await engine.init();
    await engine.destroy();
  });

  // Shared active engine for session & framework benchmarks
  const auth = SeaAuth({
    secret: SECRET,
    trustedOrigins: ['https://app.sea-auth.dev'],
    database: createMemoryAdapter(),
    password: {
      argon2id: OWASP_ARGON2ID_MINIMUMS,
    },
  });
  await auth.init();

  const signedUp = await auth.signUp({
    email: 'bench@sea-auth.dev',
    password: 'Benchmark-Password-2026!',
    name: 'Bench User',
  });
  let activeToken = signedUp.token;
  const cookieHeader = signedUp.setCookie.split(';')[0];

  // 2. Session Lookup & Token Rotation
  const sessionLookupBench = await measureOps('2a. Core Session Lookup (getSession)', 2000, async () => {
    await auth.getSession({ sessionToken: activeToken });
  });

  const sessionRotateBench = await measureOps('2b. Session Token Rotation (refreshSession)', 500, async () => {
    const res = await auth.refreshSession({ sessionToken: activeToken, rotateToken: true });
    activeToken = res.token;
  });

  // Re-sync cookie header with latest rotated token
  const latestSignIn = await auth.signIn({
    email: 'bench@sea-auth.dev',
    password: 'Benchmark-Password-2026!',
  });
  const latestCookie = latestSignIn.setCookie.split(';')[0];

  // 3. Framework Adapter Overhead (Separated from password hashing)
  const makeSessionReq = () =>
    new Request('https://app.sea-auth.dev/api/auth/session', {
      method: 'GET',
      headers: { cookie: latestCookie },
    });

  const httpHandler = createAuthHandler(auth);
  const seakitHandle = createSeaAuthHandle(auth);
  const honoHandler = createHonoAuthHandler(auth);
  const elysiaHandler = createElysiaAuthHandler(auth);
  const nextHandlers = createNextRouteHandler(auth);
  const sveltekitHandle = createSvelteKitHandle(auth);
  const forgeHandler = createForgeAuthHandler(auth);
  const zeeHandler = createZeeAuthHandler(auth);

  const frameworkResults = [
    await measureOps('3a. @sea-auth/http (Web Fetch)', 1000, () => httpHandler(makeSessionReq())),
    await measureOps('3b. @sea-auth/seakit (Handle)', 1000, () =>
      seakitHandle({
        event: {
          request: makeSessionReq(),
          url: new URL('https://app.sea-auth.dev/dashboard'),
          locals: {},
        },
        resolve: async () => new Response('ok'),
      })
    ),
    await measureOps('3c. @sea-auth/hono (Handler)', 1000, () =>
      honoHandler({ req: { raw: makeSessionReq() } })
    ),
    await measureOps('3d. @sea-auth/elysia (Handler)', 1000, () =>
      elysiaHandler({ request: makeSessionReq() })
    ),
    await measureOps('3e. @sea-auth/nextjs (App Router GET)', 1000, () =>
      nextHandlers.GET(makeSessionReq())
    ),
    await measureOps('3f. @sea-auth/sveltekit (Handle)', 1000, () =>
      sveltekitHandle({
        event: {
          request: makeSessionReq(),
          url: new URL('https://app.sea-auth.dev/dashboard'),
          locals: {},
        },
        resolve: async () => new Response('ok'),
      })
    ),
    await measureOps('3g. @sea-auth/forge-fr (Handler)', 1000, () =>
      forgeHandler({ request: makeSessionReq(), state: new Map() })
    ),
    await measureOps('3h. @sea-auth/zee (Handler)', 1000, () =>
      zeeHandler({ request: makeSessionReq(), set: { headers: {} } })
    ),
  ];

  // 4. Isolated Argon2id Password Hashing
  const defaultHasher = createArgon2idHasher(OWASP_ARGON2ID_DEFAULTS);
  const minimumHasher = createArgon2idHasher(OWASP_ARGON2ID_MINIMUMS);

  const argonDefaultBench = await measureOps('4a. Argon2id (OWASP Default 19 MiB, t=2)', 5, async () => {
    await defaultHasher.hash('Correct-Horse-Battery-Staple-2026!');
  });
  const argonMinBench = await measureOps('4b. Argon2id (OWASP Floor 12 MiB, t=2)', 5, async () => {
    await minimumHasher.hash('Correct-Horse-Battery-Staple-2026!');
  });

  // 5. RBAC Permission Evaluation
  const ac = defineAccessControl({
    project: ['read', 'write', 'delete'],
    billing: ['read', 'manage'],
  });
  const rbac = createRbac({ accessControl: ac, roles: DEFAULT_SAAS_ROLES });
  const org = await rbac.createOrganization({
    name: 'Bench Org',
    slug: 'bench-org',
    ownerUserId: 'u_owner',
  });
  const rbacBench = await measureOps('5. RBAC Permission Check (rbac.can)', 5000, async () => {
    await rbac.can({
      userId: 'u_owner',
      organizationId: org.organization.id,
      permission: 'project:write',
    });
  });

  await auth.destroy();

  console.table([
    engineBench,
    sessionLookupBench,
    sessionRotateBench,
    ...frameworkResults,
    argonDefaultBench,
    argonMinBench,
    rbacBench,
  ]);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

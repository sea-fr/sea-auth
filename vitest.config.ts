import path from 'node:path';
import { defineConfig } from 'vitest/config';

const rootDir = import.meta.dirname;

export default defineConfig({
  resolve: {
    alias: {
      'sea-auth': path.resolve(rootDir, 'packages/core/src/index.ts'),
      '@sea-auth/adapters': path.resolve(rootDir, 'packages/database/adapters/src/index.ts'),
      '@sea-auth/sqlite': path.resolve(rootDir, 'packages/database/sqlite/src/index.ts'),
      '@sea-auth/postgres': path.resolve(rootDir, 'packages/database/postgres/src/index.ts'),
      '@sea-auth/mysql': path.resolve(rootDir, 'packages/database/mysql/src/index.ts'),
      '@sea-auth/mongodb': path.resolve(rootDir, 'packages/database/mongodb/src/index.ts'),
      '@sea-auth/redis': path.resolve(rootDir, 'packages/database/redis/src/index.ts'),
      '@sea-auth/drizzle': path.resolve(rootDir, 'packages/database/orm/drizzle/src/index.ts'),
      '@sea-auth/prisma': path.resolve(rootDir, 'packages/database/orm/prisma/src/index.ts'),
      '@sea-auth/cli': path.resolve(rootDir, 'packages/cli/src/index.ts'),
      '@sea-auth/http': path.resolve(rootDir, 'packages/integrations/http/src/index.ts'),
      '@sea-auth/seakit': path.resolve(rootDir, 'packages/integrations/seakit/src/index.ts'),
      '@sea-auth/express': path.resolve(rootDir, 'packages/integrations/express/src/index.ts'),
      '@sea-auth/hono': path.resolve(rootDir, 'packages/integrations/hono/src/index.ts'),
      '@sea-auth/fastify': path.resolve(rootDir, 'packages/integrations/fastify/src/index.ts'),
      '@sea-auth/elysia': path.resolve(rootDir, 'packages/integrations/elysia/src/index.ts'),
      '@sea-auth/nextjs': path.resolve(rootDir, 'packages/integrations/nextjs/src/index.ts'),
      '@sea-auth/nuxt': path.resolve(rootDir, 'packages/integrations/nuxt/src/index.ts'),
      '@sea-auth/sveltekit': path.resolve(rootDir, 'packages/integrations/sveltekit/src/index.ts'),
      '@sea-auth/forge-fr': path.resolve(rootDir, 'packages/integrations/forge-fr/src/index.ts'),
      '@sea-auth/zee': path.resolve(rootDir, 'packages/integrations/zee/src/index.ts'),
      '@sea-auth/oauth': path.resolve(rootDir, 'packages/plugins/oauth/src/index.ts'),
      '@sea-auth/google': path.resolve(rootDir, 'packages/plugins/google/src/index.ts'),
      '@sea-auth/github': path.resolve(rootDir, 'packages/plugins/github/src/index.ts'),
      '@sea-auth/microsoft': path.resolve(rootDir, 'packages/plugins/microsoft/src/index.ts'),
      '@sea-auth/facebook': path.resolve(rootDir, 'packages/plugins/facebook/src/index.ts'),
      '@sea-auth/magic-link': path.resolve(rootDir, 'packages/plugins/magic-link/src/index.ts'),
      '@sea-auth/otp': path.resolve(rootDir, 'packages/plugins/otp/src/index.ts'),
      '@sea-auth/two-factor': path.resolve(rootDir, 'packages/plugins/two-factor/src/index.ts'),
      '@sea-auth/passkey': path.resolve(rootDir, 'packages/plugins/passkey/src/index.ts'),
      '@sea-auth/rbac': path.resolve(rootDir, 'packages/rbac/src/index.ts'),
      '@sea-auth/client': path.resolve(rootDir, 'packages/client/src/index.ts'),
    },
  },
  test: {
    include: ['packages/**/tests/**/*.test.ts', 'tests/**/*.test.ts'],
  },
});

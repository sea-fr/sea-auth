import { describe, expect, it, vi } from 'vitest';
import {
  SEA_AUTH_VERSION,
  SeaAuth,
  SeaAuthConfigError,
  definePlugin,
} from '../src/index';

const SECRET = '4c9e7a2b5d8f1e3a6c0b9d2e5f8a1c4d7e0f3a6b9c2d5e8f1a4b7c0d3e6f9a2b';

describe('SeaAuth Core Engine Lifecycle', () => {
  it('initializes, connects database adapter, exposes plugin routes/extensions, and destroys cleanly', async () => {
    const connect = vi.fn();
    const disconnect = vi.fn();
    const lifecycleEvents: string[] = [];

    const healthPlugin = definePlugin({
      id: 'health-check',
      version: '0.1.0',
      coreVersion: '^0.1.0',
      routes: [
        {
          method: 'GET',
          path: '/health',
          description: 'Core health route',
          handler: () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        },
      ],
      extend: () => ({
        ping: () => 'pong',
      }),
    });

    const auth = SeaAuth({
      appName: 'Sea Auth Test',
      environment: 'production',
      secret: SECRET,
      basePath: '/api/auth',
      trustedOrigins: ['https://app.sea-auth.dev'],
      database: {
        name: 'in-memory-contract',
        dialect: 'memory',
        supportsTransactions: false,
        connect,
        disconnect,
      },
      plugins: [healthPlugin],
    });

    auth.events.on('auth:init', () => {
      lifecycleEvents.push('auth:init');
    });
    auth.events.on('auth:ready', () => {
      lifecycleEvents.push('auth:ready');
    });
    auth.events.on('auth:shutdown', () => {
      lifecycleEvents.push('auth:shutdown');
    });

    expect(auth.state).toBe('created');
    expect(auth.version).toBe(SEA_AUTH_VERSION);

    // Concurrent init() calls are deduplicated cleanly
    await Promise.all([auth.init(), auth.init()]);

    expect(auth.state).toBe('ready');
    expect(connect).toHaveBeenCalledTimes(1);
    expect(auth.getExtension<{ ping: () => string }>('health-check')?.ping()).toBe('pong');

    const matched = auth.matchRoute('GET', '/api/auth/health');
    expect(matched?.pluginId).toBe('health-check');

    // Diagnostics MUST never expose raw secret
    const diagnostics = auth.getDiagnostics();
    expect(diagnostics.state).toBe('ready');
    expect(diagnostics.config.secret.configured).toBe(true);
    expect(diagnostics.config.secret.value).toBe('[REDACTED]');
    expect(JSON.stringify(diagnostics)).not.toContain(SECRET);
    expect(diagnostics.routes).toHaveLength(1);

    await auth.destroy();
    expect(auth.state).toBe('closed');
    expect(disconnect).toHaveBeenCalledTimes(1);
    expect(lifecycleEvents).toEqual(['auth:init', 'auth:ready', 'auth:shutdown']);

    // Re-initializing a closed engine must fail explicitly
    await expect(auth.init()).rejects.toThrowError(SeaAuthConfigError);
  });

  it('maintains complete instance isolation with zero shared global state', async () => {
    const authA = SeaAuth({
      appName: 'Tenant A',
      basePath: '/auth-a',
      plugins: [definePlugin({ id: 'only-a', version: '0.1.0' })],
    });
    const authB = SeaAuth({
      appName: 'Tenant B',
      basePath: '/auth-b',
      plugins: [definePlugin({ id: 'only-b', version: '0.1.0' })],
    });

    await Promise.all([authA.init(), authB.init()]);

    expect(authA.plugins.hasPlugin('only-a')).toBe(true);
    expect(authA.plugins.hasPlugin('only-b')).toBe(false);
    expect(authB.plugins.hasPlugin('only-b')).toBe(true);
    expect(authB.plugins.hasPlugin('only-a')).toBe(false);

    await Promise.all([authA.destroy(), authB.destroy()]);
  });
});

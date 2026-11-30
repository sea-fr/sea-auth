import { describe, expect, it, vi } from 'vitest';
import {
  PluginManager,
  SeaAuthPluginError,
  createEventBus,
  definePlugin,
  resolveConfig,
  satisfiesSemverRange,
} from '../src/index';

function createManager(coreVersion = '0.1.0') {
  const config = resolveConfig({ basePath: '/api/auth' });
  const events = createEventBus();
  const logger = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };
  return {
    manager: new PluginManager({ coreVersion, config, events, logger }),
    events,
    logger,
  };
}

describe('Semver Compatibility Checker', () => {
  it('evaluates caret, tilde, comparator, and OR ranges accurately', () => {
    expect(satisfiesSemverRange('0.1.0', '^0.1.0')).toBe(true);
    expect(satisfiesSemverRange('0.1.5', '^0.1.0')).toBe(true);
    expect(satisfiesSemverRange('0.2.0', '^0.1.0')).toBe(false);
    expect(satisfiesSemverRange('1.4.2', '^1.2.0')).toBe(true);
    expect(satisfiesSemverRange('2.0.0', '^1.2.0')).toBe(false);
    expect(satisfiesSemverRange('0.1.0', '>=0.1.0 <1.0.0')).toBe(true);
    expect(satisfiesSemverRange('0.1.0', '^0.2.0 || ^0.1.0')).toBe(true);
  });
});

describe('SeaAuth Plugin Manager', () => {
  it('resolves plugin dependency DAG in deterministic topological order and tears down in LIFO order', async () => {
    const { manager } = createManager();
    const order: string[] = [];

    const googlePlugin = definePlugin({
      id: 'google-oauth',
      version: '0.1.0',
      coreVersion: '^0.1.0',
      dependencies: ['oauth-core'],
      hooks: {
        onInit: () => {
          order.push('init:google');
        },
        onDestroy: () => {
          order.push('destroy:google');
        },
      },
    });

    const oauthCorePlugin = definePlugin({
      id: 'oauth-core',
      version: '0.1.0',
      coreVersion: '^0.1.0',
      extend: () => ({ protocol: 'oauth2-pkce' as const }),
      hooks: {
        onInit: () => {
          order.push('init:oauth');
        },
        onDestroy: () => {
          order.push('destroy:oauth');
        },
      },
    });

    // Register dependent BEFORE dependency to verify topological sorting
    manager.register(googlePlugin);
    manager.register(oauthCorePlugin);

    await manager.initAll();
    expect(manager.getInitOrder()).toEqual(['oauth-core', 'google-oauth']);
    expect(manager.getExtension<{ protocol: string }>('oauth-core')?.protocol).toBe('oauth2-pkce');

    await manager.destroyAll();
    expect(order).toEqual(['init:oauth', 'init:google', 'destroy:google', 'destroy:oauth']);
  });

  it('rejects circular plugin dependencies with explicit cycle trace', async () => {
    const { manager } = createManager();

    manager.register(definePlugin({ id: 'alpha', version: '0.1.0', dependencies: ['beta'] }));
    manager.register(definePlugin({ id: 'beta', version: '0.1.0', dependencies: ['gamma'] }));
    manager.register(definePlugin({ id: 'gamma', version: '0.1.0', dependencies: ['alpha'] }));

    await expect(manager.initAll()).rejects.toThrowError(SeaAuthPluginError);
    await expect(manager.initAll()).rejects.toThrowError(/alpha -> beta -> gamma -> alpha/);
  });

  it('rejects missing dependencies, conflicting plugins, duplicates, and incompatible core versions', async () => {
    const { manager: m1 } = createManager();
    m1.register(definePlugin({ id: 'needs-missing', version: '0.1.0', dependencies: ['ghost'] }));
    await expect(m1.initAll()).rejects.toThrowError(/missing dependency "ghost"/i);

    const { manager: m2 } = createManager();
    m2.register(definePlugin({ id: 'legacy-session', version: '0.1.0', conflicts: ['stateless-jwt'] }));
    m2.register(definePlugin({ id: 'stateless-jwt', version: '0.1.0' }));
    await expect(m2.initAll()).rejects.toThrowError(/conflicts with/i);

    const { manager: m3 } = createManager('0.1.0');
    expect(() =>
      m3.register(definePlugin({ id: 'future-plugin', version: '1.0.0', coreVersion: '^2.0.0' }))
    ).toThrowError(/requires sea-auth "\^2.0.0"/i);

    m3.register(definePlugin({ id: 'dup', version: '0.1.0' }));
    expect(() => m3.register(definePlugin({ id: 'dup', version: '0.1.0' }))).toThrowError(
      /already registered/i
    );
  });

  it('prevents route collisions across plugins and normalizes full paths', () => {
    const { manager } = createManager();
    const handler = () => new Response('ok');

    manager.register(
      definePlugin({
        id: 'plugin-a',
        version: '0.1.0',
        routes: [{ method: 'GET', path: '/oauth/callback/', handler }],
      })
    );

    expect(manager.matchRoute('GET', '/api/auth/oauth/callback')?.pluginId).toBe('plugin-a');

    expect(() =>
      manager.register(
        definePlugin({
          id: 'plugin-b',
          version: '0.1.0',
          routes: [{ method: 'GET', path: '/oauth/callback', handler }],
        })
      )
    ).toThrowError(/already registered by plugin "plugin-a"/i);
  });

  it('isolates runtime hook failures and continues executing healthy plugins', async () => {
    const { manager, events, logger } = createManager();
    const pluginErrors: string[] = [];
    const healthyCalled = vi.fn();

    events.on('plugin:error', (payload) => {
      pluginErrors.push(`${payload.pluginId}:${payload.hook}`);
    });

    manager.register(
      definePlugin({
        id: 'faulty-audit',
        version: '0.1.0',
        hooks: {
          onBeforeAction: () => {
            throw new Error('sink unreachable');
          },
          onDestroy: () => {
            throw new Error('close socket failed');
          },
        },
      })
    );

    manager.register(
      definePlugin({
        id: 'healthy-guard',
        version: '0.1.0',
        hooks: {
          onBeforeAction: () => {
            healthyCalled();
          },
        },
      })
    );

    await manager.initAll();
    await manager.runOnBeforeAction({ action: 'signIn', input: {} });

    expect(healthyCalled).toHaveBeenCalledTimes(1);
    expect(pluginErrors).toContain('faulty-audit:onBeforeAction');
    expect(logger.error).toHaveBeenCalled();

    const teardownErrors = await manager.destroyAll();
    expect(teardownErrors).toHaveLength(1);
    expect(teardownErrors[0]?.pluginId).toBe('faulty-audit');
  });

  it('rolls back already-initialized plugins when a later plugin fails during initAll()', async () => {
    const { manager } = createManager();
    const rolledBack = vi.fn();

    manager.register(
      definePlugin({
        id: 'first-ok',
        version: '0.1.0',
        hooks: {
          onDestroy: rolledBack,
        },
      })
    );

    manager.register(
      definePlugin({
        id: 'second-boom',
        version: '0.1.0',
        dependencies: ['first-ok'],
        hooks: {
          onInit: () => {
            throw new Error('boot failure');
          },
        },
      })
    );

    await expect(manager.initAll()).rejects.toThrowError(/Initialization failed for plugin "second-boom"/);
    expect(rolledBack).toHaveBeenCalledTimes(1);
  });
});

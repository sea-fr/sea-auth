import { describe, expect, it, vi } from 'vitest';
import { createEventBus } from '../src/index';

describe('SeaAuth Event Bus', () => {
  it('delivers strongly typed events to subscribers and supports unsubscribe', async () => {
    const bus = createEventBus();
    const received: number[] = [];

    const off = bus.on('auth:ready', (payload) => {
      received.push(payload.pluginCount);
    });

    await bus.emit('auth:ready', { timestamp: 1, pluginCount: 2, routeCount: 4 });
    off();
    await bus.emit('auth:ready', { timestamp: 2, pluginCount: 5, routeCount: 6 });

    expect(received).toEqual([2]);
    expect(bus.listenerCount('auth:ready')).toBe(0);
  });

  it('invokes once() listeners strictly a single time', async () => {
    const bus = createEventBus();
    const spy = vi.fn();

    bus.once('auth:init', spy);
    await bus.emit('auth:init', { timestamp: 1, version: '0.1.0' });
    await bus.emit('auth:init', { timestamp: 2, version: '0.1.0' });

    expect(spy).toHaveBeenCalledTimes(1);
    expect(bus.listenerCount()).toBe(0);
  });

  it('isolates throwing listeners so subsequent listeners still execute', async () => {
    const onListenerError = vi.fn();
    const bus = createEventBus({ onListenerError });
    const afterSpy = vi.fn();
    const pluginErrorSpy = vi.fn();

    bus.on('plugin:error', pluginErrorSpy);
    bus.on('user:created', () => {
      throw new Error('webhook timeout');
    });
    bus.on('user:created', afterSpy);

    const result = await bus.emit('user:created', {
      userId: 'usr_1',
      email: 'alice@example.com',
      timestamp: Date.now(),
    });

    expect(result.delivered).toBe(1);
    expect(result.errors).toHaveLength(1);
    expect(afterSpy).toHaveBeenCalledTimes(1);
    expect(onListenerError).toHaveBeenCalledTimes(1);
    expect(pluginErrorSpy).toHaveBeenCalledTimes(1);
  });

  it('prevents infinite recursion if a plugin:error listener throws', async () => {
    const bus = createEventBus();
    let calls = 0;

    bus.on('plugin:error', () => {
      calls += 1;
      throw new Error('error listener crashed');
    });

    bus.on('auth:init', () => {
      throw new Error('init listener crashed');
    });

    await bus.emit('auth:init', { timestamp: Date.now(), version: '0.1.0' });
    // Yield microtask queue for isolated error emission
    await Promise.resolve();

    expect(calls).toBe(1);
  });
});

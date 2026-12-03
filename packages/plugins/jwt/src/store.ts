import type { JwtKeyStore, ManagedSigningKey } from './types';

/**
 * In-memory signing key repository supporting active, verify_only (grace), and retired key states.
 */
export function createMemoryJwtKeyStore(): JwtKeyStore {
  const keys = new Map<string, ManagedSigningKey>();

  return {
    listKeys() {
      return Array.from(keys.values()).sort(
        (a, b) => b.createdAt.getTime() - a.createdAt.getTime()
      );
    },
    saveKey(key) {
      keys.set(key.kid, key);
    },
    deleteKey(kid) {
      keys.delete(kid);
    },
  };
}

import type { ApiKeyRecord, ApiKeyStore, PublicApiKeyRecord } from './types';
export declare function toPublicApiKey(record: ApiKeyRecord): PublicApiKeyRecord;
/**
 * In-memory API key repository storing only SHA-256 key hashes (never raw secrets).
 */
export declare function createMemoryApiKeyStore(): ApiKeyStore;
//# sourceMappingURL=store.d.ts.map
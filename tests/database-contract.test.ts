import { DatabaseSync } from 'node:sqlite';
import { createMemoryAdapter } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import { runSharedDalContractSuite } from './shared-dal-contract';

runSharedDalContractSuite({
  suiteName: 'Core Memory Adapter',
  createAdapter: () => createMemoryAdapter(),
  expectAccounts: true,
  expectTransactions: true,
});

let nativeDb: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: 'Native @sea-auth/sqlite (real node:sqlite)',
  async createAdapter() {
    nativeDb = new DatabaseSync(':memory:');
    const adapter = createSqliteAdapter(nativeDb);
    await adapter.migrations.up();
    return adapter;
  },
  cleanup() {
    nativeDb = undefined;
  },
  expectAccounts: false,
  expectTransactions: true,
});

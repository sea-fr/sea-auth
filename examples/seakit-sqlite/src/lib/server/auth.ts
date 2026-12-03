import { DatabaseSync } from 'node:sqlite';
import { SeaAuth } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import { passkeyPlugin } from '@sea-auth/passkey';
import { rbacPlugin } from '@sea-auth/rbac';

const dbPath = process.env['SEA_AUTH_DB_PATH'] ?? './sea-auth.db';
const sqliteDb = new DatabaseSync(dbPath);
const adapter = createSqliteAdapter(sqliteDb, { autoMigrate: true });

export const auth = SeaAuth({
  appName: 'Sea Auth Seakit Starter',
  basePath: '/api/auth',
  secret: process.env['SEA_AUTH_SECRET']!,
  trustedOrigins: [process.env['PUBLIC_ORIGIN'] ?? 'http://localhost:5173'],
  database: adapter,
  session: {
    expiresIn: '7d',
    updateAge: '1d',
  },
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env['NODE_ENV'] === 'production',
  },
  plugins: [
    passkeyPlugin({
      rpId: process.env['PASSKEY_RP_ID'] ?? 'localhost',
      rpName: 'Sea Auth Seakit Starter',
    }),
    rbacPlugin(),
  ],
});

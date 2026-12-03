import { drizzleAdapter } from '@sea-auth/drizzle';
import { rbacPlugin } from '@sea-auth/rbac';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { SeaAuth } from 'sea-auth';
import * as schema from '../db/schema';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

export const db = drizzle(pool, { schema });

export const auth = SeaAuth({
  appName: 'Sea Auth Next.js Starter',
  basePath: '/api/auth',
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: [process.env.NEXT_PUBLIC_APP_URL ?? 'http://localhost:3000'],
  database: drizzleAdapter(db, {
    provider: 'postgres',
    schema,
  }),
  session: {
    expiresIn: '7d',
    updateAge: '1d',
    absoluteMaxAge: '30d',
  },
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
  },
  plugins: [rbacPlugin()],
});

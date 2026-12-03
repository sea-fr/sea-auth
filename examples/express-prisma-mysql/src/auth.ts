import { PrismaClient } from '@prisma/client';
import { prismaAdapter } from '@sea-auth/prisma';
import { twoFactorPlugin } from '@sea-auth/two-factor';
import { SeaAuth } from 'sea-auth';

export const prisma = new PrismaClient();

export const auth = SeaAuth({
  appName: 'Sea Auth Express Starter',
  basePath: '/api/auth',
  secret: process.env['SEA_AUTH_SECRET']!,
  trustedOrigins: [process.env['APP_ORIGIN'] ?? 'http://localhost:4000'],
  database: prismaAdapter(prisma, { provider: 'mysql' }),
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
    twoFactorPlugin({
      issuer: 'Sea Auth Express Starter',
    }),
  ],
});

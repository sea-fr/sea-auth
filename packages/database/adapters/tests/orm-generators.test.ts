import { describe, expect, it } from 'vitest';
import { SeaAuthConfigError } from 'sea-auth';
import {
  generateDrizzleSchema,
  generatePrismaSchema,
  mergeDrizzleSchema,
  mergePrismaSchema,
  resolveAllFieldMaps,
  validatePrismaSchemaSyntax,
} from '../src/index';

describe('Field Mapping Validation', () => {
  it('resolves valid custom mappings and rejects invalid, prototype-polluting, or duplicate targets', () => {
    const maps = resolveAllFieldMaps({
      user: { email: 'emailAddress', emailVerified: 'isVerified' },
    });
    expect(maps.user.email).toBe('emailAddress');
    expect(maps.user.emailVerified).toBe('isVerified');
    expect(maps.user.id).toBe('id');

    expect(() => resolveAllFieldMaps({ user: { email: '__proto__' } })).toThrow(SeaAuthConfigError);
    expect(() => resolveAllFieldMaps({ user: { email: 'bad-col name' } })).toThrow(SeaAuthConfigError);
    expect(() =>
      resolveAllFieldMaps({ user: { email: 'sharedCol', name: 'sharedCol' } })
    ).toThrow(SeaAuthConfigError);
  });
});

describe('Drizzle Schema Generation & Merge Safety', () => {
  it('generates deterministic schemas for postgres, mysql, and sqlite including plugin tables', () => {
    const pg1 = generateDrizzleSchema({ provider: 'postgres' });
    const pg2 = generateDrizzleSchema({ provider: 'postgres' });
    expect(pg1.code).toBe(pg2.code);
    expect(pg1.code).toContain("from 'drizzle-orm/pg-core'");
    expect(pg1.code).toContain("export const users = pgTable('sea_auth_users'");
    expect(pg1.code).toContain("export const accounts = pgTable('sea_auth_accounts'");
    expect(pg1.models).toEqual(['users', 'sessions', 'accounts', 'verifications']);

    const my = generateDrizzleSchema({
      provider: 'mysql',
      tablePrefix: 'app_',
      exportNames: { user: 'appUsers' },
      fields: { user: { email: 'emailAddress' } },
      pluginTables: [
        {
          key: 'twoFactorSecrets',
          defaultName: 'two_factor_secrets',
          columns: [
            { name: 'id', type: 'id', primaryKey: true },
            { name: 'user_id', type: 'id' },
            { name: 'secret', type: 'string' },
          ],
          indexes: [{ name: 'idx_2fa_user', columns: ['user_id'], unique: true }],
        },
      ],
    });
    expect(my.code).toContain("from 'drizzle-orm/mysql-core'");
    expect(my.code).toContain("export const appUsers = mysqlTable('app_users'");
    expect(my.code).toContain('emailAddress: varchar(');
    expect(my.code).toContain("export const twoFactorSecrets = mysqlTable('two_factor_secrets'");

    const sq = generateDrizzleSchema({ provider: 'sqlite' });
    expect(sq.code).toContain("from 'drizzle-orm/sqlite-core'");
    expect(sq.code).toContain("mode: 'timestamp_ms'");
  });

  it('merges safely without clobbering existing user definitions and requires confirmation to overwrite', () => {
    const existingUserSchema = `import { pgTable, varchar, text } from 'drizzle-orm/pg-core';

export const users = pgTable('sea_auth_users', {
  id: varchar('id', { length: 128 }).primaryKey(),
  email: varchar('email', { length: 255 }).notNull(),
  customBio: text('custom_bio'),
});
`;

    // Default safe-append preserves custom users and appends missing models
    const merged = mergeDrizzleSchema(existingUserSchema, { provider: 'postgres' });
    expect(merged.code).toContain("customBio: text('custom_bio')");
    expect(merged.skippedModels).toContain('users');
    expect(merged.code).toContain("export const sessions = pgTable('sea_auth_sessions'");
    expect(merged.code).toContain("export const accounts = pgTable('sea_auth_accounts'");

    // Strict mode throws on conflict
    expect(() =>
      mergeDrizzleSchema(existingUserSchema, { provider: 'postgres', mode: 'strict' })
    ).toThrow(SeaAuthConfigError);

    // Overwrite mode refuses without confirmOverwrite: true
    expect(() =>
      mergeDrizzleSchema(existingUserSchema, { provider: 'postgres', mode: 'overwrite' })
    ).toThrow(SeaAuthConfigError);

    // Overwrite mode succeeds with explicit confirmOverwrite: true
    const overwritten = mergeDrizzleSchema(existingUserSchema, {
      provider: 'postgres',
      mode: 'overwrite',
      confirmOverwrite: true,
    });
    expect(overwritten.code).not.toContain('customBio');
    expect(overwritten.code).toContain("export const users = pgTable('sea_auth_users'");
  });
});

describe('Prisma Schema Generation, Validation & Merge Safety', () => {
  it('generates syntactically valid deterministic Prisma schemas for PG, MySQL, SQLite, and MongoDB', () => {
    const providers = ['postgres', 'mysql', 'sqlite', 'mongodb'] as const;

    for (const provider of providers) {
      const res = generatePrismaSchema({ provider, includeHeader: true });
      const res2 = generatePrismaSchema({ provider, includeHeader: true });
      expect(res.code).toBe(res2.code);

      const validation = validatePrismaSchemaSyntax(res.code);
      expect(validation.valid, `Errors for ${provider}: ${validation.errors.join('; ')}`).toBe(true);

      if (provider === 'mongodb') {
        expect(res.code).toContain('provider = "mongodb"');
        expect(res.code).toContain('@id @map("_id")');
      } else if (provider === 'sqlite') {
        expect(res.code).toContain('provider = "sqlite"');
        expect(res.code).toContain('metadata String?');
      } else if (provider === 'postgres') {
        expect(res.code).toContain('provider = "postgresql"');
        expect(res.code).toContain('metadata Json?');
      } else {
        expect(res.code).toContain('provider = "mysql"');
      }
    }
  });

  it('supports custom model names, custom fields, plugin models, and merge-safe preservation', () => {
    const existingSchema = `datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User {
  id           String  @id
  email        String  @unique
  organization String?
}
`;

    const merged = mergePrismaSchema(existingSchema, { provider: 'postgres' });
    expect(merged.code).toContain('organization String?');
    expect(merged.skippedModels).toContain('User');
    expect(merged.code).toContain('model Session {');
    expect(merged.code).toContain('model Account {');
    expect(merged.code).toContain('model Verification {');
    expect(validatePrismaSchemaSyntax(merged.code).valid).toBe(true);

    // Strict mode throws on User conflict
    expect(() =>
      mergePrismaSchema(existingSchema, { provider: 'postgres', mode: 'strict' })
    ).toThrow(SeaAuthConfigError);

    // Overwrite mode refuses without confirmOverwrite
    expect(() =>
      mergePrismaSchema(existingSchema, { provider: 'postgres', mode: 'overwrite' })
    ).toThrow(SeaAuthConfigError);

    // Custom model & field mapping
    const custom = generatePrismaSchema({
      provider: 'postgres',
      modelNames: { user: 'AppUser', session: 'AuthSession' },
      fields: { user: { email: 'emailAddress' } },
      pluginTables: [
        {
          key: 'passkeyCredentials',
          defaultName: 'passkey_credentials',
          columns: [
            { name: 'id', type: 'id', primaryKey: true },
            { name: 'user_id', type: 'id' },
            { name: 'credential_id', type: 'string', unique: true },
          ],
        },
      ],
    });
    expect(custom.code).toContain('model AppUser {');
    expect(custom.code).toContain('emailAddress');
    expect(custom.code).toContain('model PasskeyCredentials {');
    expect(validatePrismaSchemaSyntax(custom.code).valid).toBe(true);
  });
});

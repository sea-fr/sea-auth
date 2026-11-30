import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SeaAuthConfigError } from 'sea-auth';
import {
  formatCliHelp,
  parseGenerateArgs,
  resolveSafeOutputPath,
  runGenerateCommand,
} from '../src/index';

describe('@sea-auth/cli — ORM Schema Generator CLI', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sea-auth-cli-'));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('parses CLI flags cleanly and rejects invalid combinations', () => {
    const parsed = parseGenerateArgs([
      'generate',
      '--orm',
      'drizzle',
      '--provider',
      'postgresql',
      '--out',
      'src/db/auth.ts',
      '--prefix',
      'auth_',
    ]);
    expect(parsed.orm).toBe('drizzle');
    expect(parsed.provider).toBe('postgres');
    expect(parsed.out).toBe('src/db/auth.ts');
    expect(parsed.tablePrefix).toBe('auth_');

    expect(() =>
      parseGenerateArgs(['generate', '--orm', 'drizzle', '--provider', 'mongodb'])
    ).toThrow(SeaAuthConfigError);
    expect(() => parseGenerateArgs(['generate', '--orm', 'unknown', '--provider', 'sqlite'])).toThrow(
      SeaAuthConfigError
    );
    expect(formatCliHelp()).toContain('sea-auth generate');
  });

  it('blocks path traversal outside the working directory', () => {
    expect(() => resolveSafeOutputPath(tmpDir, '../../etc/passwd')).toThrow(SeaAuthConfigError);
    const safe = resolveSafeOutputPath(tmpDir, 'prisma/schema.prisma');
    expect(safe).toBe(path.join(tmpDir, 'prisma', 'schema.prisma'));
  });

  it('writes fresh Drizzle and Prisma schemas and safely merges into existing files without losing user models', async () => {
    // 1. Fresh Drizzle file
    const drizzleRes = await runGenerateCommand({
      orm: 'drizzle',
      provider: 'postgres',
      out: 'src/db/auth-schema.ts',
      cwd: tmpDir,
    });
    expect(drizzleRes.wroteFile).toBe(true);
    expect(drizzleRes.mergedExisting).toBe(false);
    const drizzleContent = await fs.readFile(path.join(tmpDir, 'src/db/auth-schema.ts'), 'utf8');
    expect(drizzleContent).toContain("export const users = pgTable('sea_auth_users'");

    // 2. Existing Prisma schema with user customization
    const prismaPath = path.join(tmpDir, 'prisma/schema.prisma');
    await fs.mkdir(path.dirname(prismaPath), { recursive: true });
    await fs.writeFile(
      prismaPath,
      `datasource db {\n  provider = "mongodb"\n  url      = env("DATABASE_URL")\n}\n\nmodel User {\n  id String @id @map("_id")\n  customRole String\n}\n`,
      'utf8'
    );

    const prismaMerge = await runGenerateCommand({
      orm: 'prisma',
      provider: 'mongodb',
      out: 'prisma/schema.prisma',
      cwd: tmpDir,
    });
    expect(prismaMerge.mergedExisting).toBe(true);
    expect(prismaMerge.skippedModels).toContain('User');

    const mergedContent = await fs.readFile(prismaPath, 'utf8');
    expect(mergedContent).toContain('customRole String');
    expect(mergedContent).toContain('model Session {');
    expect(mergedContent).toContain('@id @map("_id")');

    // 3. Overwrite mode refuses without force: true
    await expect(
      runGenerateCommand({
        orm: 'prisma',
        provider: 'mongodb',
        out: 'prisma/schema.prisma',
        mode: 'overwrite',
        cwd: tmpDir,
      })
    ).rejects.toThrow(SeaAuthConfigError);

    // 4. Overwrite succeeds with explicit force: true
    const overwritten = await runGenerateCommand({
      orm: 'prisma',
      provider: 'mongodb',
      out: 'prisma/schema.prisma',
      mode: 'overwrite',
      force: true,
      includeHeader: true,
      cwd: tmpDir,
    });
    expect(overwritten.code).not.toContain('customRole');
    expect(overwritten.code).toContain('model User {');
  });
});

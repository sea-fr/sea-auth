import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SeaAuthConfigError } from 'sea-auth';
import {
  formatDoctorReport,
  formatInfoReport,
  redactConnectionString,
  redactEnvSummary,
  runCli,
  runDoctorCommand,
  runInfoCommand,
  runInitCommand,
  runMigrateCommand,
} from '../src/index';

describe('Phase 7 — @sea-auth/cli (init, migrate, doctor, info & secret redaction)', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sea-auth-cli-p7-'));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('scaffolds src/auth.ts, src/auth-client.ts, and secret-free .env.example via init without overwriting existing files', async () => {
    const first = await runInitCommand({
      cwd: tmpDir,
      framework: 'seakit',
      database: 'postgres',
      plugins: ['oauth', 'rbac'],
    });

    expect(first.createdFiles).toEqual(['src/auth.ts', 'src/auth-client.ts', '.env.example']);
    expect(first.skippedFiles).toEqual([]);

    const authContent = await fs.readFile(path.join(tmpDir, 'src/auth.ts'), 'utf8');
    expect(authContent).toContain('@sea-auth/seakit');
    expect(authContent).toContain('@sea-auth/postgres');
    expect(authContent).toContain('process.env.SEA_AUTH_SECRET');

    const envExample = await fs.readFile(path.join(tmpDir, '.env.example'), 'utf8');
    expect(envExample).toContain('SEA_AUTH_SECRET=');
    expect(envExample).toContain('DATABASE_URL=');
    expect(envExample).toContain('GOOGLE_CLIENT_SECRET=');

    // Re-running init without --force preserves existing files
    const second = await runInitCommand({
      cwd: tmpDir,
      framework: 'express',
      database: 'sqlite',
    });
    expect(second.createdFiles).toEqual([]);
    expect(second.skippedFiles).toContain('src/auth.ts');

    // Path traversal blocked
    await expect(
      runInitCommand({
        cwd: tmpDir,
        out: '../../outside.ts',
      })
    ).rejects.toThrow(SeaAuthConfigError);
  });

  it('generates deterministic SQL migration bundles and executes live SQLite up/status/down migrations via node:sqlite', async () => {
    // 1. Export Postgres SQL migration bundle safely inside cwd
    const pgSql = await runMigrateCommand({
      cwd: tmpDir,
      dialect: 'postgres',
      action: 'sql',
      out: 'migrations/0001_sea_auth.sql',
    });
    expect(pgSql.wroteFile).toBe(true);
    expect(pgSql.sql).toContain('CREATE TABLE');
    expect(pgSql.migrations.length).toBeGreaterThanOrEqual(1);

    // Refuses overwrite without --force
    await expect(
      runMigrateCommand({
        cwd: tmpDir,
        dialect: 'postgres',
        action: 'sql',
        out: 'migrations/0001_sea_auth.sql',
      })
    ).rejects.toThrow(SeaAuthConfigError);

    // 2. Live SQLite migration execution (up -> status -> down -> status)
    const up = await runMigrateCommand({
      cwd: tmpDir,
      dialect: 'sqlite',
      action: 'up',
      sqlitePath: 'data/auth.sqlite',
    });
    expect(up.applied.length).toBeGreaterThanOrEqual(1);
    expect(up.pending.length).toBe(0);

    const statusAfterUp = await runMigrateCommand({
      cwd: tmpDir,
      dialect: 'sqlite',
      action: 'status',
      sqlitePath: 'data/auth.sqlite',
    });
    expect(statusAfterUp.applied).toEqual(up.applied);
    expect(statusAfterUp.pending).toEqual([]);

    const down = await runMigrateCommand({
      cwd: tmpDir,
      dialect: 'sqlite',
      action: 'down',
      sqlitePath: 'data/auth.sqlite',
    });
    expect(down.reverted).toBeTruthy();
    expect(down.pending.length).toBe(1);
  });

  it('runs doctor & info diagnostics with strict secret redaction (zero leaked secrets or DB passwords)', async () => {
    const RAW_SECRET = 'ultra-sensitive-prod-secret-9876543210-abcdef-xyz';
    const RAW_DB_PASS = 'SuperSecretDbPassword!2026';
    const RAW_GOOGLE_SECRET = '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e';

    await fs.writeFile(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({
        name: 'demo-app',
        dependencies: {
          'sea-auth': '0.1.0',
          '@sea-auth/seakit': '0.1.0',
          '@sea-auth/client': '0.1.0',
          '@sea-auth/postgres': '0.1.0',
        },
      }),
      'utf8'
    );
    await fs.writeFile(path.join(tmpDir, '.gitignore'), 'node_modules\n.env\n.env.local\n', 'utf8');
    await fs.mkdir(path.join(tmpDir, 'src'), { recursive: true });
    await fs.writeFile(path.join(tmpDir, 'src/auth.ts'), 'export const auth = {};\n', 'utf8');

    const env = {
      NODE_ENV: 'production',
      APP_URL: 'https://auth.example.com',
      SEA_AUTH_SECRET: RAW_SECRET,
      DATABASE_URL: `postgresql://sea_admin:${RAW_DB_PASS}@db.example.com:5432/sea_prod?sslmode=require`,
      SEA_AUTH_GOOGLE_CLIENT_SECRET: RAW_GOOGLE_SECRET,
    };

    const doctorOk = await runDoctorCommand({ cwd: tmpDir, env });
    expect(doctorOk.ok).toBe(true);
    expect(doctorOk.failures).toBe(0);

    const doctorText = formatDoctorReport(doctorOk);
    const doctorJson = JSON.stringify(doctorOk);
    expect(doctorText).not.toContain(RAW_SECRET);
    expect(doctorText).not.toContain(RAW_DB_PASS);
    expect(doctorText).not.toContain(RAW_GOOGLE_SECRET);
    expect(doctorJson).not.toContain(RAW_SECRET);
    expect(doctorJson).not.toContain(RAW_DB_PASS);
    expect(doctorJson).not.toContain(RAW_GOOGLE_SECRET);

    // Doctor flags weak secrets, browser-exposed secret leaks, and non-HTTPS production URLs
    const doctorBad = await runDoctorCommand({
      cwd: tmpDir,
      env: {
        NODE_ENV: 'production',
        APP_URL: 'http://insecure.example.com',
        SEA_AUTH_SECRET: 'changeme',
        VITE_SEA_AUTH_SECRET: 'leaked-browser-secret-value-12345',
      },
    });
    expect(doctorBad.ok).toBe(false);
    expect(doctorBad.failures).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(doctorBad)).not.toContain('leaked-browser-secret-value-12345');

    // Info command detects ecosystem & redacts all credentials
    const info = await runInfoCommand({ cwd: tmpDir, env });
    expect(info.detectedFrameworks).toContain('Seakit');
    expect(info.detectedDatabases).toContain('PostgreSQL');
    expect(info.installedPackages['sea-auth']).toBe('0.1.0');
    expect(info.redactedEnvironment['DATABASE_URL']).toContain('[REDACTED]@db.example.com:5432/sea_prod');
    expect(info.redactedEnvironment['SEA_AUTH_SECRET']).toMatch(/^\[REDACTED len=\d+\]$/);

    const infoText = formatInfoReport(info);
    expect(infoText).not.toContain(RAW_SECRET);
    expect(infoText).not.toContain(RAW_DB_PASS);
    expect(infoText).not.toContain(RAW_GOOGLE_SECRET);

    // Direct redaction helper checks
    expect(redactConnectionString(`redis://default:${RAW_DB_PASS}@cache.internal:6379/0`)).toBe(
      'redis://[REDACTED]@cache.internal:6379/0'
    );
    const redacted = redactEnvSummary(env);
    expect(JSON.stringify(redacted)).not.toContain(RAW_SECRET);
    expect(JSON.stringify(redacted)).not.toContain(RAW_DB_PASS);
    expect(JSON.stringify(redacted)).not.toContain(RAW_GOOGLE_SECRET);
  });

  it('dispatches all subcommands cleanly via runCli with accurate exit codes', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      cwd: tmpDir,
      env: {
        NODE_ENV: 'development',
        SEA_AUTH_SECRET: 'valid-cli-dispatch-secret-with-strong-entropy-0123456789!',
      },
      stdout: (chunk: string) => out.push(chunk),
      stderr: (chunk: string) => err.push(chunk),
    };

    const helpRes = await runCli(['--help'], io);
    expect(helpRes.exitCode).toBe(0);
    expect(out.join('')).toContain('sea-auth <command>');

    const initRes = await runCli(['init', '--framework', 'hono', '--db', 'sqlite'], io);
    expect(initRes.exitCode).toBe(0);

    const infoRes = await runCli(['info', '--json'], io);
    expect(infoRes.exitCode).toBe(0);

    const unknownRes = await runCli(['nonexistent'], io);
    expect(unknownRes.exitCode).toBe(1);
    expect(err.join('')).toContain('Unknown command');
  });
});

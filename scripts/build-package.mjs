import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import * as esbuild from 'esbuild';

function findTscBinary(startDir) {
  let current = path.resolve(startDir);
  while (true) {
    const candidate = path.join(current, 'node_modules', '.bin', 'tsc');
    if (fs.existsSync(candidate)) {
      return candidate;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

const pkgDir = process.cwd();
const pkgJsonPath = path.join(pkgDir, 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
const distDir = path.join(pkgDir, 'dist');
const entry = path.join(pkgDir, 'src/index.ts');

if (!fs.existsSync(entry)) {
  throw new Error(`Missing entry file: ${entry}`);
}

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const external = [
  'node:*',
  ...Object.keys(pkg.dependencies ?? {}),
  ...Object.keys(pkg.peerDependencies ?? {}),
  ...Object.keys(pkg.optionalDependencies ?? {}),
];

await Promise.all([
  esbuild.build({
    entryPoints: [entry],
    outfile: path.join(distDir, 'index.mjs'),
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    target: 'es2022',
    sourcemap: true,
    treeShaking: true,
    external,
  }),
  esbuild.build({
    entryPoints: [entry],
    outfile: path.join(distDir, 'index.cjs'),
    bundle: true,
    format: 'cjs',
    platform: 'node',
    target: 'es2022',
    sourcemap: true,
    treeShaking: true,
    external,
  }),
]);

const tscBin = findTscBinary(pkgDir);
const buildTsConfig = path.join(pkgDir, 'tsconfig.build.json');

if (tscBin && fs.existsSync(buildTsConfig)) {
  execFileSync(tscBin, ['-p', buildTsConfig], { stdio: 'inherit' });
}

console.log(`Built ${pkg.name}@${pkg.version} -> ${path.relative(process.cwd(), distDir)}`);

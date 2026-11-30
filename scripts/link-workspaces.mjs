import fs from 'node:fs';
import path from 'node:path';

const rootDir = process.cwd();
const nodeModulesDir = path.join(rootDir, 'node_modules');

function findWorkspacePackages(baseDir) {
  const results = [];
  if (!fs.existsSync(baseDir)) return results;

  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(baseDir, entry.name);
    const pkgPath = path.join(full, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      if (pkg.name) {
        results.push({ name: pkg.name, dir: full });
      }
    } else {
      results.push(...findWorkspacePackages(full));
    }
  }
  return results;
}

const packages = findWorkspacePackages(path.join(rootDir, 'packages'));

for (const pkg of packages) {
  const linkPath = path.join(nodeModulesDir, ...pkg.name.split('/'));
  fs.mkdirSync(path.dirname(linkPath), { recursive: true });

  try {
    const stat = fs.lstatSync(linkPath);
    if (stat.isSymbolicLink() || stat.isDirectory() || stat.isFile()) {
      fs.rmSync(linkPath, { recursive: true, force: true });
    }
  } catch {
    // Link does not exist yet
  }

  const relativeTarget = path.relative(path.dirname(linkPath), pkg.dir);
  fs.symlinkSync(relativeTarget, linkPath, 'dir');
  console.log(`Linked ${pkg.name} -> ${path.relative(rootDir, pkg.dir)}`);
}

interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
}

const SEMVER_REGEX = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMPARATOR_REGEX = /^(>=|<=|>|<|\^|~|=)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;

export function parseSemver(version: string): ParsedSemver | null {
  const match = SEMVER_REGEX.exec(version.trim());
  if (!match || !match[1] || !match[2] || !match[3]) {
    return null;
  }
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

function satisfiesComparator(current: ParsedSemver, token: string): boolean {
  if (token === '*') return true;
  const match = COMPARATOR_REGEX.exec(token);
  if (!match || !match[2]) return false;

  const op = match[1] ?? '=';
  const target = parseSemver(match[2]);
  if (!target) return false;

  const cmp = compareSemver(current, target);

  switch (op) {
    case '=':
      return cmp === 0;
    case '>':
      return cmp > 0;
    case '>=':
      return cmp >= 0;
    case '<':
      return cmp < 0;
    case '<=':
      return cmp <= 0;
    case '~': {
      // Allows patch-level changes: >=major.minor.patch <major.(minor+1).0
      const upper: ParsedSemver = { major: target.major, minor: target.minor + 1, patch: 0 };
      return cmp >= 0 && compareSemver(current, upper) < 0;
    }
    case '^': {
      // Standard npm caret semantics
      let upper: ParsedSemver;
      if (target.major > 0) {
        upper = { major: target.major + 1, minor: 0, patch: 0 };
      } else if (target.minor > 0) {
        upper = { major: 0, minor: target.minor + 1, patch: 0 };
      } else {
        upper = { major: 0, minor: 0, patch: target.patch + 1 };
      }
      return cmp >= 0 && compareSemver(current, upper) < 0;
    }
    default:
      return false;
  }
}

/**
 * Lightweight, zero-dependency semver range evaluator supporting `*`, exact versions,
 * `^`, `~`, `>=`, `<=`, `>`, `<`, space-separated AND comparators, and `||` OR branches.
 */
export function satisfiesSemverRange(version: string, range: string): boolean {
  const parsedVersion = parseSemver(version);
  if (!parsedVersion) return false;

  const trimmedRange = range.trim();
  if (trimmedRange.length === 0) return false;

  const orBranches = trimmedRange.split('||').map((part) => part.trim()).filter(Boolean);
  if (orBranches.length === 0) return false;

  return orBranches.some((branch) => {
    const tokens = branch.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return false;
    return tokens.every((token) => satisfiesComparator(parsedVersion, token));
  });
}

import { SeaAuthValidationError } from 'sea-auth';

const ALLOWED_USER_ATTRIBUTES = new Set([
  'id',
  'externalid',
  'username',
  'active',
  'displayname',
  'name.formatted',
  'name.givenname',
  'name.familyname',
  'emails',
  'emails.value',
]);

const ALLOWED_GROUP_ATTRIBUTES = new Set([
  'id',
  'externalid',
  'displayname',
  'members.value',
]);

export type ScimFilterResourceKind = 'user' | 'group';

type Token =
  | { readonly kind: 'ident'; readonly value: string }
  | { readonly kind: 'string'; readonly value: string }
  | { readonly kind: 'bool'; readonly value: boolean }
  | { readonly kind: 'number'; readonly value: number }
  | { readonly kind: 'lparen' }
  | { readonly kind: 'rparen' };

function tokenizeFilter(filter: string): Token[] {
  if (filter.length > 512) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'SCIM filter expression exceeds maximum length.');
  }
  const tokens: Token[] = [];
  let i = 0;

  while (i < filter.length) {
    const ch = filter[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ kind: 'lparen' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen' });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let str = '';
      let closed = false;
      while (i < filter.length) {
        const cur = filter[i]!;
        if (cur === '\\' && i + 1 < filter.length) {
          str += filter[i + 1]!;
          i += 2;
          continue;
        }
        if (cur === quote) {
          closed = true;
          i += 1;
          break;
        }
        str += cur;
        i += 1;
      }
      if (!closed) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unterminated string literal in SCIM filter.');
      }
      tokens.push({ kind: 'string', value: str });
      continue;
    }
    const start = i;
    while (i < filter.length && !/[\s()"']/.test(filter[i]!)) {
      i += 1;
    }
    const word = filter.slice(start, i);
    const lower = word.toLowerCase();
    if (lower === 'true') {
      tokens.push({ kind: 'bool', value: true });
    } else if (lower === 'false') {
      tokens.push({ kind: 'bool', value: false });
    } else if (/^-?\d+(\.\d+)?$/.test(word)) {
      tokens.push({ kind: 'number', value: Number(word) });
    } else if (/^[A-Za-z_][A-Za-z0-9_.:-]*$/.test(word)) {
      tokens.push({ kind: 'ident', value: word });
    } else {
      throw new SeaAuthValidationError('VALIDATION_FAILED', `Invalid token "${word}" in SCIM filter.`);
    }
  }
  return tokens;
}

function readAllowlistedField(
  resource: Record<string, unknown>,
  attrPath: string,
  kind: ScimFilterResourceKind
): readonly (string | boolean | number)[] {
  const normalized = attrPath.toLowerCase();
  if (
    normalized.includes('__proto__') ||
    normalized.includes('constructor') ||
    normalized.includes('prototype')
  ) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Forbidden attribute path in SCIM filter.');
  }

  const allowlist = kind === 'user' ? ALLOWED_USER_ATTRIBUTES : ALLOWED_GROUP_ATTRIBUTES;
  if (!allowlist.has(normalized)) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', `Unsupported SCIM filter attribute "${attrPath}".`);
  }

  switch (normalized) {
    case 'id':
      return typeof resource['id'] === 'string' ? [resource['id']] : [];
    case 'externalid':
      return typeof resource['externalId'] === 'string' ? [resource['externalId']] : [];
    case 'username':
      return typeof resource['userName'] === 'string' ? [resource['userName']] : [];
    case 'active':
      return typeof resource['active'] === 'boolean' ? [resource['active']] : [];
    case 'displayname':
      return typeof resource['displayName'] === 'string' ? [resource['displayName']] : [];
    case 'name.formatted': {
      const n = resource['name'] as Record<string, unknown> | undefined;
      return typeof n?.['formatted'] === 'string' ? [n['formatted']] : [];
    }
    case 'name.givenname': {
      const n = resource['name'] as Record<string, unknown> | undefined;
      return typeof n?.['givenName'] === 'string' ? [n['givenName']] : [];
    }
    case 'name.familyname': {
      const n = resource['name'] as Record<string, unknown> | undefined;
      return typeof n?.['familyName'] === 'string' ? [n['familyName']] : [];
    }
    case 'emails':
    case 'emails.value': {
      const emails = resource['emails'];
      if (!Array.isArray(emails)) return [];
      return emails
        .map((e) => (e && typeof e === 'object' ? (e as Record<string, unknown>)['value'] : undefined))
        .filter((v): v is string => typeof v === 'string');
    }
    case 'members.value': {
      const members = resource['members'];
      if (!Array.isArray(members)) return [];
      return members
        .map((m) => (m && typeof m === 'object' ? (m as Record<string, unknown>)['value'] : undefined))
        .filter((v): v is string => typeof v === 'string');
    }
    default:
      return [];
  }
}

export type ScimPredicate = (resource: Record<string, unknown>) => boolean;

/**
 * Compiles an RFC 7644 Section 3.4.2.2 filter string into a safe allowlisted predicate.
 */
export function compileScimFilter(
  filter: string | undefined,
  kind: ScimFilterResourceKind
): ScimPredicate {
  if (!filter || filter.trim().length === 0) {
    return () => true;
  }

  const tokens = tokenizeFilter(filter);
  let pos = 0;

  function peek(): Token | undefined {
    return tokens[pos];
  }

  function consume(): Token {
    const t = tokens[pos];
    if (!t) {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unexpected end of SCIM filter.');
    }
    pos += 1;
    return t;
  }

  function parseOr(): ScimPredicate {
    let left = parseAnd();
    while (true) {
      const next = peek();
      if (next?.kind === 'ident' && next.value.toLowerCase() === 'or') {
        consume();
        const right = parseAnd();
        const prev = left;
        left = (res) => prev(res) || right(res);
      } else {
        break;
      }
    }
    return left;
  }

  function parseAnd(): ScimPredicate {
    let left = parsePrimary();
    while (true) {
      const next = peek();
      if (next?.kind === 'ident' && next.value.toLowerCase() === 'and') {
        consume();
        const right = parsePrimary();
        const prev = left;
        left = (res) => prev(res) && right(res);
      } else {
        break;
      }
    }
    return left;
  }

  function parsePrimary(): ScimPredicate {
    const next = peek();
    if (!next) {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Incomplete SCIM filter clause.');
    }
    if (next.kind === 'lparen') {
      consume();
      const inner = parseOr();
      const rparen = consume();
      if (rparen.kind !== 'rparen') {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Expected closing ")" in SCIM filter.');
      }
      return inner;
    }

    const attrTok = consume();
    if (attrTok.kind !== 'ident') {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Expected attribute name in SCIM filter.');
    }

    // Validate attribute upfront even before matching records
    readAllowlistedField({}, attrTok.value, kind);

    const opTok = consume();
    if (opTok.kind !== 'ident') {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Expected operator in SCIM filter.');
    }
    const op = opTok.value.toLowerCase();

    if (op === 'pr') {
      return (res) => readAllowlistedField(res, attrTok.value, kind).length > 0;
    }

    const valTok = consume();
    if (valTok.kind !== 'string' && valTok.kind !== 'bool' && valTok.kind !== 'number') {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Expected comparison value in SCIM filter.');
    }
    const target = valTok.value;

    return (res) => {
      const vals = readAllowlistedField(res, attrTok.value, kind);
      return vals.some((actual) => {
        if (typeof actual === 'boolean' || typeof target === 'boolean') {
          if (op === 'eq') return actual === target;
          if (op === 'ne') return actual !== target;
          return false;
        }
        const a = String(actual).toLowerCase();
        const b = String(target).toLowerCase();
        switch (op) {
          case 'eq':
            return a === b;
          case 'ne':
            return a !== b;
          case 'co':
            return a.includes(b);
          case 'sw':
            return a.startsWith(b);
          case 'ew':
            return a.endsWith(b);
          default:
            throw new SeaAuthValidationError('VALIDATION_FAILED', `Unsupported SCIM operator "${opTok.value}".`);
        }
      });
    };
  }

  const predicate = parseOr();
  if (pos !== tokens.length) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unexpected trailing tokens in SCIM filter.');
  }
  return predicate;
}

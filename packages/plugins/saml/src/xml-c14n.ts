import {
  SeaAuthAuthenticationError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
} from 'sea-auth';

export const SAML2_PROTOCOL_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
export const SAML2_ASSERTION_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
export const XMLDSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';
export const EXC_C14N_URI = 'http://www.w3.org/2001/10/xml-exc-c14n#';
export const EXC_C14N_COMMENTS_URI = 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';
export const ENVELOPED_SIGNATURE_URI = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

const ALLOWED_C14N_METHODS = new Set([EXC_C14N_URI, EXC_C14N_COMMENTS_URI]);
const ALLOWED_TRANSFORMS = new Set([
  ENVELOPED_SIGNATURE_URI,
  EXC_C14N_URI,
  EXC_C14N_COMMENTS_URI,
]);

const DIGEST_ALG_MAP: Readonly<Record<string, 'SHA-256' | 'SHA-512' | 'SHA-1'>> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'SHA-256',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'SHA-512',
  'http://www.w3.org/2000/09/xmldsig#sha1': 'SHA-1',
};

const SIG_ALG_MAP: Readonly<
  Record<
    string,
    {
      readonly family: 'RSA' | 'ECDSA';
      readonly hash: 'SHA-256' | 'SHA-512' | 'SHA-1';
    }
  >
> = {
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256': { family: 'RSA', hash: 'SHA-256' },
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': { family: 'RSA', hash: 'SHA-512' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': { family: 'ECDSA', hash: 'SHA-256' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': { family: 'ECDSA', hash: 'SHA-512' },
  'http://www.w3.org/2000/09/xmldsig#rsa-sha1': { family: 'RSA', hash: 'SHA-1' },
};

const MAX_XML_BYTES = 256 * 1024;
const MAX_XML_DEPTH = 64;

export interface XmlAttribute {
  readonly rawName: string;
  readonly localName: string;
  readonly prefix: string;
  readonly namespaceUri: string;
  readonly value: string;
}

export interface XmlElement {
  readonly kind: 'element';
  readonly rawName: string;
  readonly localName: string;
  readonly prefix: string;
  readonly namespaceUri: string;
  readonly attributes: readonly XmlAttribute[];
  readonly namespaceDecls: ReadonlyMap<string, string>;
  readonly inScopeNamespaces: ReadonlyMap<string, string>;
  readonly children: XmlNode[];
}

export interface XmlTextNode {
  readonly kind: 'text' | 'comment';
  readonly value: string;
}

export type XmlNode = XmlElement | XmlTextNode;

const PROHIBITED_XML_CONSTRUCTS = /<!(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b|<\?xml-stylesheet\b/i;

function splitQName(rawName: string): { readonly prefix: string; readonly localName: string } {
  const colonIdx = rawName.indexOf(':');
  if (colonIdx === -1) {
    return { prefix: '', localName: rawName };
  }
  return {
    prefix: rawName.slice(0, colonIdx),
    localName: rawName.slice(colonIdx + 1),
  };
}

function decodeXmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (_m, entity: string) => {
    switch (entity) {
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'amp':
        return '&';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
      default: {
        const codePoint = entity.startsWith('#x')
          ? Number.parseInt(entity.slice(2), 16)
          : Number.parseInt(entity.slice(1), 10);
        if (!Number.isFinite(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) {
          throw new SeaAuthSecurityError(
            'SECURITY_SUSPICIOUS_ACTIVITY',
            'Invalid XML numeric character reference.'
          );
        }
        return String.fromCodePoint(codePoint);
      }
    }
  });
}

function assertNoUnresolvedEntities(text: string): void {
  const withoutValid = text.replace(
    /&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g,
    ''
  );
  if (withoutValid.includes('&')) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Custom or external XML entity references are forbidden.'
    );
  }
}

/**
 * Strict, non-validating pure TypeScript XML parser with hard XXE, DTD, entity expansion,
 * and depth/size defenses.
 */
export function parseStrictXml(xml: string): XmlElement {
  if (typeof xml !== 'string' || xml.trim().length === 0) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'SAML XML payload is empty.');
  }
  if (new TextEncoder().encode(xml).byteLength > MAX_XML_BYTES) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'SAML XML payload exceeds maximum allowed size.'
    );
  }
  if (PROHIBITED_XML_CONSTRUCTS.test(xml)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'DTD and external XML entities (XXE) are strictly forbidden.'
    );
  }

  let pos = 0;
  const len = xml.length;

  // Skip optional BOM + whitespace + XML declaration
  if (xml.charCodeAt(0) === 0xfeff) pos += 1;
  while (pos < len && /\s/.test(xml[pos] ?? '')) pos += 1;
  if (xml.startsWith('<?xml', pos)) {
    const declEnd = xml.indexOf('?>', pos);
    if (declEnd === -1) {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Malformed XML declaration.');
    }
    pos = declEnd + 2;
  }

  const stack: XmlElement[] = [];
  let root: XmlElement | null = null;

  const currentScopeNamespaces = (): ReadonlyMap<string, string> => {
    const parent = stack[stack.length - 1];
    return parent ? parent.inScopeNamespaces : new Map<string, string>([['xml', 'http://www.w3.org/XML/1998/namespace']]);
  };

  while (pos < len) {
    const ltIdx = xml.indexOf('<', pos);
    if (ltIdx === -1) {
      const trailing = xml.slice(pos).trim();
      if (trailing.length > 0) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unexpected trailing character data outside root XML element.');
      }
      break;
    }

    if (ltIdx > pos) {
      const rawText = xml.slice(pos, ltIdx);
      const top = stack[stack.length - 1];
      if (!top) {
        if (rawText.trim().length > 0) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unexpected text outside root XML element.');
        }
      } else {
        assertNoUnresolvedEntities(rawText);
        top.children.push({ kind: 'text', value: decodeXmlEntities(rawText) });
      }
      pos = ltIdx;
    }

    if (xml.startsWith('<!--', pos)) {
      const commentEnd = xml.indexOf('-->', pos + 4);
      if (commentEnd === -1) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unterminated XML comment.');
      }
      const commentVal = xml.slice(pos + 4, commentEnd);
      const top = stack[stack.length - 1];
      if (top) {
        top.children.push({ kind: 'comment', value: commentVal });
      }
      pos = commentEnd + 3;
      continue;
    }

    if (xml.startsWith('<![CDATA[', pos)) {
      const cdataEnd = xml.indexOf(']]>', pos + 9);
      if (cdataEnd === -1) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unterminated CDATA section.');
      }
      const top = stack[stack.length - 1];
      if (!top) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'CDATA outside root element.');
      }
      top.children.push({ kind: 'text', value: xml.slice(pos + 9, cdataEnd) });
      pos = cdataEnd + 3;
      continue;
    }

    if (xml.startsWith('<?', pos)) {
      throw new SeaAuthSecurityError(
        'SECURITY_SUSPICIOUS_ACTIVITY',
        'Unexpected XML processing instruction.'
      );
    }

    if (xml.startsWith('</', pos)) {
      const closeEnd = xml.indexOf('>', pos + 2);
      if (closeEnd === -1) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Malformed closing XML tag.');
      }
      const closeName = xml.slice(pos + 2, closeEnd).trim();
      const popped = stack.pop();
      if (!popped || popped.rawName !== closeName) {
        throw new SeaAuthValidationError(
          'VALIDATION_FAILED',
          `Mismatched XML closing tag "</${closeName}>".`
        );
      }
      pos = closeEnd + 1;
      continue;
    }

    // Opening tag
    if (stack.length >= MAX_XML_DEPTH) {
      throw new SeaAuthSecurityError(
        'SECURITY_SUSPICIOUS_ACTIVITY',
        'XML element depth exceeds maximum limit.'
      );
    }

    let cursor = pos + 1;
    while (cursor < len && !/[\s/>]/.test(xml[cursor] ?? '')) {
      cursor += 1;
    }
    const rawName = xml.slice(pos + 1, cursor);
    if (!rawName || !/^[A-Za-z_][\w.:-]*$/.test(rawName)) {
      throw new SeaAuthValidationError('VALIDATION_FAILED', `Invalid XML element name "${rawName}".`);
    }

    const nsDecls = new Map<string, string>();
    const rawAttrs: Array<{ rawName: string; value: string }> = [];
    const seenAttrNames = new Set<string>();
    let selfClosing = false;

    while (cursor < len) {
      while (cursor < len && /\s/.test(xml[cursor] ?? '')) cursor += 1;
      if (xml[cursor] === '>') {
        cursor += 1;
        break;
      }
      if (xml.startsWith('/>', cursor)) {
        selfClosing = true;
        cursor += 2;
        break;
      }

      const attrStart = cursor;
      while (cursor < len && !/[\s=/>]/.test(xml[cursor] ?? '')) cursor += 1;
      const attrName = xml.slice(attrStart, cursor);
      if (!attrName || !/^[A-Za-z_][\w.:-]*$/.test(attrName)) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Invalid XML attribute name "${attrName}".`);
      }
      if (seenAttrNames.has(attrName)) {
        throw new SeaAuthSecurityError(
          'SECURITY_SUSPICIOUS_ACTIVITY',
          `Duplicate XML attribute "${attrName}" detected.`
        );
      }
      seenAttrNames.add(attrName);

      while (cursor < len && /\s/.test(xml[cursor] ?? '')) cursor += 1;
      if (xml[cursor] !== '=') {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Expected "=" after attribute "${attrName}".`);
      }
      cursor += 1;
      while (cursor < len && /\s/.test(xml[cursor] ?? '')) cursor += 1;
      const quote = xml[cursor];
      if (quote !== '"' && quote !== "'") {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Expected quoted value for attribute "${attrName}".`);
      }
      cursor += 1;
      const valEnd = xml.indexOf(quote, cursor);
      if (valEnd === -1) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Unterminated attribute "${attrName}".`);
      }
      const rawAttrVal = xml.slice(cursor, valEnd);
      if (rawAttrVal.includes('<')) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Illegal "<" character inside XML attribute value.');
      }
      assertNoUnresolvedEntities(rawAttrVal);
      const attrValue = decodeXmlEntities(rawAttrVal);
      cursor = valEnd + 1;

      if (attrName === 'xmlns') {
        nsDecls.set('', attrValue);
      } else if (attrName.startsWith('xmlns:')) {
        const prefix = attrName.slice('xmlns:'.length);
        nsDecls.set(prefix, attrValue);
      } else {
        rawAttrs.push({ rawName: attrName, value: attrValue });
      }
    }

    const parentScope = currentScopeNamespaces();
    const inScopeNamespaces = new Map<string, string>(parentScope);
    for (const [pfx, uri] of nsDecls.entries()) {
      if (pfx === '' && uri === '') {
        inScopeNamespaces.delete('');
      } else {
        inScopeNamespaces.set(pfx, uri);
      }
    }

    const { prefix, localName } = splitQName(rawName);
    const namespaceUri = inScopeNamespaces.get(prefix) ?? '';

    const attributes: XmlAttribute[] = rawAttrs.map((a) => {
      const split = splitQName(a.rawName);
      const attrNs = split.prefix ? (inScopeNamespaces.get(split.prefix) ?? '') : '';
      return {
        rawName: a.rawName,
        localName: split.localName,
        prefix: split.prefix,
        namespaceUri: attrNs,
        value: a.value,
      };
    });

    const elem: XmlElement = {
      kind: 'element',
      rawName,
      localName,
      prefix,
      namespaceUri,
      attributes,
      namespaceDecls: nsDecls,
      inScopeNamespaces,
      children: [],
    };

    const parent = stack[stack.length - 1];
    if (parent) {
      parent.children.push(elem);
    } else {
      if (root !== null) {
        throw new SeaAuthSecurityError(
          'SECURITY_SUSPICIOUS_ACTIVITY',
          'Multiple top-level root XML elements are forbidden.'
        );
      }
      root = elem;
    }

    if (!selfClosing) {
      stack.push(elem);
    }

    pos = cursor;
  }

  if (stack.length > 0 || !root) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unclosed or missing XML root element.');
  }

  return root;
}

function escapeC14nText(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r/g, '&#xD;');
}

function escapeC14nAttr(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/"/g, '&quot;')
    .replace(/\t/g, '&#x9;')
    .replace(/\n/g, '&#xA;')
    .replace(/\r/g, '&#xD;');
}

/**
 * Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`).
 * Supports enveloped-signature removal (`excludedElement`) and `InclusiveNamespaces PrefixList`.
 */
export function canonicalizeExclusive(
  element: XmlElement,
  options: {
    readonly excludedElement?: XmlElement;
    readonly inclusivePrefixes?: readonly string[];
    readonly withComments?: boolean;
  } = {}
): string {
  const inclusiveSet = new Set(
    (options.inclusivePrefixes ?? []).map((p) => (p === '#default' ? '' : p))
  );
  const withComments = options.withComments === true;

  function renderElement(el: XmlElement, renderedNs: Map<string, string>): string {
    if (options.excludedElement && el === options.excludedElement) {
      return '';
    }

    const nextRendered = new Map(renderedNs);

    // Determine visibly utilized namespace prefixes on `el`
    const utilizedPrefixes = new Set<string>();
    utilizedPrefixes.add(el.prefix);
    for (const attr of el.attributes) {
      if (attr.prefix) {
        utilizedPrefixes.add(attr.prefix);
      }
    }
    for (const inc of inclusiveSet) {
      if (el.inScopeNamespaces.has(inc)) {
        utilizedPrefixes.add(inc);
      }
    }

    // Also include explicit namespace decls needed to maintain active rendered prefix scope
    const nsToEmit: Array<{ prefix: string; uri: string }> = [];
    for (const pfx of utilizedPrefixes) {
      if (pfx === 'xml') continue;
      const inScopeUri = el.inScopeNamespaces.get(pfx);
      const prevRenderedUri = renderedNs.get(pfx);
      if (inScopeUri !== undefined) {
        if (prevRenderedUri !== inScopeUri) {
          nsToEmit.push({ prefix: pfx, uri: inScopeUri });
          nextRendered.set(pfx, inScopeUri);
        }
      } else if (pfx === '' && prevRenderedUri !== undefined && prevRenderedUri !== '') {
        nsToEmit.push({ prefix: '', uri: '' });
        nextRendered.set('', '');
      }
    }

    // Sort namespace declarations: default xmlns ("") first, then lexicographical prefix
    nsToEmit.sort((a, b) => {
      if (a.prefix === b.prefix) return 0;
      if (a.prefix === '') return -1;
      if (b.prefix === '') return 1;
      return a.prefix < b.prefix ? -1 : 1;
    });

    // Sort attributes by namespaceURI, then localName
    const sortedAttrs = [...el.attributes].sort((a, b) => {
      if (a.namespaceUri !== b.namespaceUri) {
        return a.namespaceUri < b.namespaceUri ? -1 : 1;
      }
      if (a.localName === b.localName) return 0;
      return a.localName < b.localName ? -1 : 1;
    });

    let out = `<${el.rawName}`;
    for (const ns of nsToEmit) {
      const declName = ns.prefix === '' ? 'xmlns' : `xmlns:${ns.prefix}`;
      out += ` ${declName}="${escapeC14nAttr(ns.uri)}"`;
    }
    for (const attr of sortedAttrs) {
      out += ` ${attr.rawName}="${escapeC14nAttr(attr.value)}"`;
    }
    out += '>';

    for (const child of el.children) {
      if (child.kind === 'text') {
        out += escapeC14nText(child.value);
      } else if (child.kind === 'comment') {
        if (withComments) {
          out += `<!--${child.value}-->`;
        }
      } else if (child.kind === 'element') {
        out += renderElement(child, nextRendered);
      }
    }

    out += `</${el.rawName}>`;
    return out;
  }

  return renderElement(element, new Map<string, string>());
}

export function getAttribute(el: XmlElement, localName: string): string | undefined {
  return el.attributes.find((a) => a.localName === localName)?.value;
}

export function getTextContent(el: XmlElement): string {
  let text = '';
  for (const child of el.children) {
    if (child.kind === 'text') {
      text += child.value;
    } else if (child.kind === 'element') {
      text += getTextContent(child);
    }
  }
  return text.trim();
}

export function getChildElements(el: XmlElement, localName?: string, namespaceUri?: string): XmlElement[] {
  const out: XmlElement[] = [];
  for (const child of el.children) {
    if (child.kind !== 'element') continue;
    if (localName !== undefined && child.localName !== localName) continue;
    if (namespaceUri !== undefined && child.namespaceUri !== namespaceUri) continue;
    out.push(child);
  }
  return out;
}

export function collectDescendantsByLocalName(root: XmlElement, localName: string): XmlElement[] {
  const found: XmlElement[] = [];
  function walk(node: XmlElement): void {
    if (node.localName === localName) {
      found.push(node);
    }
    for (const child of node.children) {
      if (child.kind === 'element') {
        walk(child);
      }
    }
  }
  walk(root);
  return found;
}

// ---------------------------------------------------------------------------
// Pure TypeScript ASN.1 DER X.509 -> Web Crypto Public Key Importer (Zero Node)
// ---------------------------------------------------------------------------

interface DerTlv {
  readonly tag: number;
  readonly start: number;
  readonly headerLen: number;
  readonly end: number;
  readonly valueStart: number;
}

function readDerTlv(bytes: Uint8Array, offset: number): DerTlv {
  if (offset >= bytes.length) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Truncated ASN.1 DER certificate.');
  }
  const tag = bytes[offset]!;
  const lenByte = bytes[offset + 1];
  if (lenByte === undefined) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Invalid ASN.1 DER length.');
  }

  let length = 0;
  let valueStart = offset + 2;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > bytes.length) {
      throw new SeaAuthValidationError('VALIDATION_FAILED', 'Unsupported ASN.1 DER length encoding.');
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = (length << 8) | bytes[offset + 2 + i]!;
    }
    valueStart = offset + 2 + numOctets;
  }

  const end = valueStart + length;
  if (end > bytes.length) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'ASN.1 DER element overflows buffer.');
  }

  return {
    tag,
    start: offset,
    headerLen: valueStart - offset,
    end,
    valueStart,
  };
}

function listDerChildren(bytes: Uint8Array, seq: DerTlv): DerTlv[] {
  const children: DerTlv[] = [];
  let cursor = seq.valueStart;
  while (cursor < seq.end) {
    const child = readDerTlv(bytes, cursor);
    children.push(child);
    cursor = child.end;
  }
  return children;
}

function pemBodyToBytes(pem: string): { readonly kind: 'cert' | 'spki'; readonly der: Uint8Array } {
  const trimmed = pem.trim();
  const isCert = /BEGIN CERTIFICATE/i.test(trimmed);
  const isSpki = /BEGIN PUBLIC KEY/i.test(trimmed);
  const base64 = trimmed
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');

  if (!base64 || !/^[A-Za-z0-9+/=]+$/.test(base64)) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Invalid PEM certificate encoding.');
  }
  return {
    kind: isSpki && !isCert ? 'spki' : 'cert',
    der: base64ToBytes(base64),
  };
}

function extractSpkiFromX509Der(certDer: Uint8Array): Uint8Array {
  const outer = readDerTlv(certDer, 0);
  if (outer.tag !== 0x30) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'X.509 certificate must be an ASN.1 SEQUENCE.');
  }
  const certChildren = listDerChildren(certDer, outer);
  const tbs = certChildren[0];
  if (!tbs || tbs.tag !== 0x30) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'X.509 certificate missing TBSCertificate.');
  }
  const tbsChildren = listDerChildren(certDer, tbs);
  let idx = 0;
  if (tbsChildren[0]?.tag === 0xa0) {
    idx += 1; // Skip [0] EXPLICIT version
  }
  // serialNumber (0), signature (1), issuer (2), validity (3), subject (4), subjectPublicKeyInfo (5)
  const spki = tbsChildren[idx + 5];
  if (!spki || spki.tag !== 0x30) {
    throw new SeaAuthValidationError(
      'VALIDATION_FAILED',
      'X.509 certificate missing SubjectPublicKeyInfo.'
    );
  }
  return certDer.subarray(spki.start, spki.end);
}

function detectSpkiKeyType(spkiDer: Uint8Array): {
  readonly family: 'RSA' | 'ECDSA';
  readonly namedCurve?: 'P-256' | 'P-384' | 'P-521';
} {
  const spki = readDerTlv(spkiDer, 0);
  const spkiChildren = listDerChildren(spkiDer, spki);
  const algSeq = spkiChildren[0];
  if (!algSeq || algSeq.tag !== 0x30) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'SPKI missing AlgorithmIdentifier.');
  }
  const algChildren = listDerChildren(spkiDer, algSeq);
  const oidTlv = algChildren[0];
  if (!oidTlv || oidTlv.tag !== 0x06) {
    throw new SeaAuthValidationError('VALIDATION_FAILED', 'SPKI missing algorithm OID.');
  }
  const oidHex = Array.from(spkiDer.subarray(oidTlv.valueStart, oidTlv.end))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  // rsaEncryption 1.2.840.113549.1.1.1
  if (oidHex === '2a864886f70d010101') {
    return { family: 'RSA' };
  }
  // id-ecPublicKey 1.2.840.10045.2.1
  if (oidHex === '2a8648ce3d0201') {
    const curveTlv = algChildren[1];
    if (curveTlv && curveTlv.tag === 0x06) {
      const curveHex = Array.from(spkiDer.subarray(curveTlv.valueStart, curveTlv.end))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      if (curveHex === '2b81040022') return { family: 'ECDSA', namedCurve: 'P-384' };
      if (curveHex === '2b81040023') return { family: 'ECDSA', namedCurve: 'P-521' };
    }
    return { family: 'ECDSA', namedCurve: 'P-256' };
  }

  throw new SeaAuthValidationError('VALIDATION_FAILED', `Unsupported SAML certificate key algorithm (${oidHex}).`);
}

async function verifySignatureWithPinnedPem(params: {
  readonly pem: string;
  readonly family: 'RSA' | 'ECDSA';
  readonly hash: 'SHA-256' | 'SHA-512' | 'SHA-1';
  readonly data: Uint8Array;
  readonly signature: Uint8Array;
}): Promise<boolean> {
  const parsed = pemBodyToBytes(params.pem);
  const spki = parsed.kind === 'spki' ? parsed.der : extractSpkiFromX509Der(parsed.der);
  const detected = detectSpkiKeyType(spki);

  if (detected.family !== params.family) {
    return false;
  }

  const importAlg: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams =
    params.family === 'RSA'
      ? { name: 'RSASSA-PKCS1-v1_5', hash: params.hash }
      : { name: 'ECDSA', namedCurve: detected.namedCurve ?? 'P-256' };

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'spki',
    spki as BufferSource,
    importAlg,
    false,
    ['verify']
  );

  const verifyAlg: AlgorithmIdentifier | EcdsaParams =
    params.family === 'RSA'
      ? { name: 'RSASSA-PKCS1-v1_5' }
      : { name: 'ECDSA', hash: params.hash };

  return globalThis.crypto.subtle.verify(
    verifyAlg,
    cryptoKey,
    params.signature as BufferSource,
    params.data as BufferSource
  );
}

// ---------------------------------------------------------------------------
// Structural XSW Audit & XMLDSig Enveloped Signature Verification
// ---------------------------------------------------------------------------

export interface VerifySamlSignatureOptions {
  readonly root: XmlElement;
  readonly pinnedCertificates: readonly string[];
  readonly wantAssertionsSigned: boolean;
  readonly allowSha1: boolean;
}

export interface VerifiedSamlDomTarget {
  readonly response: XmlElement;
  readonly assertion: XmlElement;
  readonly signedScope: 'assertion' | 'response';
}

function assertUniqueXmlIds(root: XmlElement): Map<string, XmlElement> {
  const idMap = new Map<string, XmlElement>();

  function walk(el: XmlElement): void {
    for (const attr of el.attributes) {
      if (attr.localName === 'ID' || attr.localName === 'Id' || attr.localName === 'id') {
        const val = attr.value.trim();
        if (!val) {
          throw new SeaAuthSecurityError(
            'SECURITY_SUSPICIOUS_ACTIVITY',
            'Empty XML ID attribute detected.'
          );
        }
        if (idMap.has(val)) {
          throw new SeaAuthSecurityError(
            'SECURITY_SUSPICIOUS_ACTIVITY',
            `Duplicate XML ID "${val}" detected (potential XML Signature Wrapping attack).`
          );
        }
        idMap.set(val, el);
      }
    }
    for (const child of el.children) {
      if (child.kind === 'element') walk(child);
    }
  }

  walk(root);
  return idMap;
}

async function verifyEnvelopedSignature(params: {
  readonly targetElement: XmlElement;
  readonly idMap: ReadonlyMap<string, XmlElement>;
  readonly pinnedCertificates: readonly string[];
  readonly allowSha1: boolean;
}): Promise<boolean> {
  const directSigs = getChildElements(params.targetElement, 'Signature', XMLDSIG_NS);
  if (directSigs.length === 0) {
    return false;
  }
  if (directSigs.length > 1) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Multiple Signature elements attached to a single SAML element.'
    );
  }

  const signatureEl = directSigs[0]!;
  const targetId = getAttribute(params.targetElement, 'ID');
  if (!targetId) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Signed SAML element is missing required ID attribute.'
    );
  }

  const signedInfos = getChildElements(signatureEl, 'SignedInfo', XMLDSIG_NS);
  const signatureValues = getChildElements(signatureEl, 'SignatureValue', XMLDSIG_NS);
  if (signedInfos.length !== 1 || signatureValues.length !== 1) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Malformed XMLDSig Signature structure.'
    );
  }

  const signedInfoEl = signedInfos[0]!;
  const c14nEl = getChildElements(signedInfoEl, 'CanonicalizationMethod', XMLDSIG_NS)[0];
  const c14nAlgo = c14nEl ? getAttribute(c14nEl, 'Algorithm') : undefined;
  if (!c14nAlgo || !ALLOWED_C14N_METHODS.has(c14nAlgo)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `Disallowed SAML CanonicalizationMethod "${String(c14nAlgo)}".`
    );
  }

  const sigMethodEl = getChildElements(signedInfoEl, 'SignatureMethod', XMLDSIG_NS)[0];
  const sigAlgoUri = sigMethodEl ? getAttribute(sigMethodEl, 'Algorithm') : undefined;
  const sigAlgo = sigAlgoUri ? SIG_ALG_MAP[sigAlgoUri] : undefined;
  if (!sigAlgo || (sigAlgo.hash === 'SHA-1' && !params.allowSha1)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `Disallowed or weak SAML SignatureMethod "${String(sigAlgoUri)}".`
    );
  }

  const references = getChildElements(signedInfoEl, 'Reference', XMLDSIG_NS);
  if (references.length !== 1) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'SignedInfo must contain exactly one Reference element.'
    );
  }

  const refEl = references[0]!;
  const refUri = getAttribute(refEl, 'URI');
  if (!refUri || !refUri.startsWith('#') || refUri.slice(1) !== targetId) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `SAML Signature Reference URI "${String(refUri)}" does not match signed element ID "#${targetId}" (XSW attack blocked).`
    );
  }

  const resolvedRefElement = params.idMap.get(refUri.slice(1));
  if (resolvedRefElement !== params.targetElement) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'SAML Reference target mismatch (XSW attack blocked).'
    );
  }

  // Validate transforms & InclusiveNamespaces
  const transformsContainer = getChildElements(refEl, 'Transforms', XMLDSIG_NS)[0];
  let hasEnvelopedTransform = false;
  let refWithComments = false;
  let refInclusivePrefixes: string[] = [];

  if (transformsContainer) {
    for (const transformEl of getChildElements(transformsContainer, 'Transform', XMLDSIG_NS)) {
      const tAlgo = getAttribute(transformEl, 'Algorithm');
      if (!tAlgo || !ALLOWED_TRANSFORMS.has(tAlgo)) {
        throw new SeaAuthSecurityError(
          'SECURITY_SUSPICIOUS_ACTIVITY',
          `Disallowed XMLDSig Transform "${String(tAlgo)}".`
        );
      }
      if (tAlgo === ENVELOPED_SIGNATURE_URI) {
        hasEnvelopedTransform = true;
      }
      if (tAlgo === EXC_C14N_COMMENTS_URI) {
        refWithComments = true;
      }
      const incEl = getChildElements(transformEl, 'InclusiveNamespaces')[0];
      const prefixList = incEl ? getAttribute(incEl, 'PrefixList') : undefined;
      if (prefixList) {
        refInclusivePrefixes = prefixList.trim().split(/\s+/).filter(Boolean);
      }
    }
  }

  if (!hasEnvelopedTransform) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'SAML enveloped-signature transform is required.'
    );
  }

  const digestMethodEl = getChildElements(refEl, 'DigestMethod', XMLDSIG_NS)[0];
  const digestUri = digestMethodEl ? getAttribute(digestMethodEl, 'Algorithm') : undefined;
  const digestAlg = digestUri ? DIGEST_ALG_MAP[digestUri] : undefined;
  if (!digestAlg || (digestAlg === 'SHA-1' && !params.allowSha1)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `Disallowed SAML DigestMethod "${String(digestUri)}".`
    );
  }

  const digestValueEl = getChildElements(refEl, 'DigestValue', XMLDSIG_NS)[0];
  const digestValueB64 = digestValueEl ? getTextContent(digestValueEl).replace(/\s+/g, '') : '';
  if (!digestValueB64) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Missing SAML DigestValue.');
  }

  // 1. Canonicalize target element WITHOUT the enveloped <ds:Signature> and verify DigestValue
  const canonicalTarget = canonicalizeExclusive(params.targetElement, {
    excludedElement: signatureEl,
    inclusivePrefixes: refInclusivePrefixes,
    withComments: refWithComments,
  });
  const computedDigestBuf = await globalThis.crypto.subtle.digest(
    digestAlg,
    new TextEncoder().encode(canonicalTarget) as BufferSource
  );
  const computedDigestB64 = bytesToBase64(new Uint8Array(computedDigestBuf));
  if (!constantTimeEqual(computedDigestB64, digestValueB64)) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML XML DigestValue verification failed (assertion payload may have been modified).'
    );
  }

  // 2. Canonicalize SignedInfo and verify SignatureValue against pinned IdP certificate(s)
  const c14nIncEl = getChildElements(c14nEl!, 'InclusiveNamespaces')[0];
  const c14nPrefixes = (c14nIncEl ? getAttribute(c14nIncEl, 'PrefixList') : undefined)
    ?.trim()
    .split(/\s+/)
    .filter(Boolean) ?? [];

  const canonicalSignedInfo = canonicalizeExclusive(signedInfoEl, {
    inclusivePrefixes: c14nPrefixes,
    withComments: c14nAlgo === EXC_C14N_COMMENTS_URI,
  });

  const sigValB64 = getTextContent(signatureValues[0]!).replace(/\s+/g, '');
  if (!sigValB64) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Missing SAML SignatureValue.');
  }
  const sigBytes = base64ToBytes(sigValB64);
  const signedInfoBytes = new TextEncoder().encode(canonicalSignedInfo);

  let verified = false;
  for (const pem of params.pinnedCertificates) {
    try {
      if (
        await verifySignatureWithPinnedPem({
          pem,
          family: sigAlgo.family,
          hash: sigAlgo.hash,
          data: signedInfoBytes,
          signature: sigBytes,
        })
      ) {
        verified = true;
        break;
      }
    } catch {
      // Try next pinned IdP certificate (supports smooth IdP cert rotation)
    }
  }

  if (!verified) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML XML cryptographic signature verification failed against pinned IdP certificates.'
    );
  }

  return true;
}

/**
 * Verifies SAML Response structural invariants (XSW1–XSW8 resistance) and cryptographic
 * XMLDSig signature before returning the single verified Response & Assertion elements.
 */
export async function verifySamlXmlDocument(
  options: VerifySamlSignatureOptions
): Promise<VerifiedSamlDomTarget> {
  const { root } = options;

  if (root.localName !== 'Response' || root.namespaceUri !== SAML2_PROTOCOL_NS) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Root XML element must be urn:oasis:names:tc:SAML:2.0:protocol Response.'
    );
  }

  // Reject hidden decoy Response or multiple Assertion elements anywhere in document (XSW defense)
  const allResponses = collectDescendantsByLocalName(root, 'Response');
  if (allResponses.length !== 1) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Multiple SAML Response elements are forbidden (XSW blocked).'
    );
  }

  const allAssertions = collectDescendantsByLocalName(root, 'Assertion');
  if (allAssertions.length !== 1) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `SAML Response must contain exactly 1 Assertion element (found ${allAssertions.length}; XSW blocked).`
    );
  }

  const assertion = allAssertions[0]!;
  // Ensure the single Assertion is a direct child of the root Response (not nested inside Extensions/Object)
  const directAssertions = getChildElements(root, 'Assertion', SAML2_ASSERTION_NS);
  if (directAssertions.length !== 1 || directAssertions[0] !== assertion) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'SAML Assertion must be a direct child of the root SAML Response (XSW blocked).'
    );
  }

  // Reject structural duplication inside the Assertion (e.g. dual Subject/Issuer/Conditions)
  if (
    getChildElements(assertion, 'Subject', SAML2_ASSERTION_NS).length !== 1 ||
    getChildElements(assertion, 'Issuer', SAML2_ASSERTION_NS).length !== 1 ||
    getChildElements(assertion, 'Conditions', SAML2_ASSERTION_NS).length > 1
  ) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Invalid or duplicate Subject/Issuer/Conditions inside SAML Assertion.'
    );
  }

  const idMap = assertUniqueXmlIds(root);

  const assertionSigned = await verifyEnvelopedSignature({
    targetElement: assertion,
    idMap,
    pinnedCertificates: options.pinnedCertificates,
    allowSha1: options.allowSha1,
  });

  if (options.wantAssertionsSigned && !assertionSigned) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML Assertion must carry a valid enveloped XML signature.'
    );
  }

  if (assertionSigned) {
    return { response: root, assertion, signedScope: 'assertion' };
  }

  const responseSigned = await verifyEnvelopedSignature({
    targetElement: root,
    idMap,
    pinnedCertificates: options.pinnedCertificates,
    allowSha1: options.allowSha1,
  });

  if (!responseSigned) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'SAML Response carries no valid XML signature.'
    );
  }

  return { response: root, assertion, signedScope: 'response' };
}

/**
 * Helper to create a properly canonicalized + RSA-SHA256 / ECDSA-SHA256 signed SAML 2.0
 * Response XML (Assertion-signed) using Web Standard Crypto API. Useful for IdP simulators,
 * tests, and local staging fixtures.
 */
export async function signSamlAssertionInResponseXml(params: {
  readonly responseId: string;
  readonly assertionId: string;
  readonly issuer: string;
  readonly destination: string;
  readonly acsUrl: string;
  readonly spEntityId: string;
  readonly nameId: string;
  readonly email: string;
  readonly displayName?: string;
  readonly groups?: readonly string[];
  readonly inResponseTo?: string;
  readonly issueInstant: string;
  readonly notBefore: string;
  readonly notOnOrAfter: string;
  readonly privateKey: CryptoKey;
  readonly signatureAlgorithm?: 'RSA-SHA256' | 'ECDSA-SHA256';
}): Promise<string> {
  const sigAlg = params.signatureAlgorithm ?? 'RSA-SHA256';
  const sigMethodUri =
    sigAlg === 'ECDSA-SHA256'
      ? 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256'
      : 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

  const groupAttrValues = (params.groups ?? [])
    .map((g) => `<saml:AttributeValue>${escapeC14nText(g)}</saml:AttributeValue>`)
    .join('');

  const assertionUnsignedXml = `<saml:Assertion xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeC14nAttr(params.assertionId)}" IssueInstant="${escapeC14nAttr(params.issueInstant)}" Version="2.0"><saml:Issuer>${escapeC14nText(params.issuer)}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeC14nText(params.nameId)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${params.inResponseTo ? ` InResponseTo="${escapeC14nAttr(params.inResponseTo)}"` : ''} NotOnOrAfter="${escapeC14nAttr(params.notOnOrAfter)}" Recipient="${escapeC14nAttr(params.acsUrl)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${escapeC14nAttr(params.notBefore)}" NotOnOrAfter="${escapeC14nAttr(params.notOnOrAfter)}"><saml:AudienceRestriction><saml:Audience>${escapeC14nText(params.spEntityId)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${escapeC14nAttr(params.issueInstant)}" SessionIndex="${escapeC14nAttr(`idx_${params.assertionId}`)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${escapeC14nText(params.email)}</saml:AttributeValue></saml:Attribute>${params.displayName ? `<saml:Attribute Name="displayName"><saml:AttributeValue>${escapeC14nText(params.displayName)}</saml:AttributeValue></saml:Attribute>` : ''}${params.groups && params.groups.length > 0 ? `<saml:Attribute Name="groups">${groupAttrValues}</saml:Attribute>` : ''}</saml:AttributeStatement></saml:Assertion>`;

  const parsedAssertion = parseStrictXml(assertionUnsignedXml);
  const canonicalAssertion = canonicalizeExclusive(parsedAssertion);
  const digestBuf = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalAssertion) as BufferSource
  );
  const digestB64 = bytesToBase64(new Uint8Array(digestBuf));

  const signedInfoXml = `<ds:SignedInfo xmlns:ds="${XMLDSIG_NS}"><ds:CanonicalizationMethod Algorithm="${EXC_C14N_URI}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${sigMethodUri}"></ds:SignatureMethod><ds:Reference URI="#${escapeC14nAttr(params.assertionId)}"><ds:Transforms><ds:Transform Algorithm="${ENVELOPED_SIGNATURE_URI}"></ds:Transform><ds:Transform Algorithm="${EXC_C14N_URI}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>${digestB64}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;

  const parsedSignedInfo = parseStrictXml(signedInfoXml);
  const canonicalSignedInfo = canonicalizeExclusive(parsedSignedInfo);

  const webSignAlg: AlgorithmIdentifier | EcdsaParams =
    sigAlg === 'ECDSA-SHA256'
      ? { name: 'ECDSA', hash: 'SHA-256' }
      : { name: 'RSASSA-PKCS1-v1_5' };

  const signatureBuf = await globalThis.crypto.subtle.sign(
    webSignAlg,
    params.privateKey,
    new TextEncoder().encode(canonicalSignedInfo) as BufferSource
  );
  const sigB64 = bytesToBase64(new Uint8Array(signatureBuf));

  const signatureBlock = `<ds:Signature xmlns:ds="${XMLDSIG_NS}">${signedInfoXml.replace(` xmlns:ds="${XMLDSIG_NS}"`, '')}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>`;
  const signedAssertion = assertionUnsignedXml.replace(
    `</saml:Issuer>`,
    `</saml:Issuer>${signatureBlock}`
  );

  return `<samlp:Response xmlns:samlp="${SAML2_PROTOCOL_NS}" xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeC14nAttr(params.responseId)}" Version="2.0" IssueInstant="${escapeC14nAttr(params.issueInstant)}" Destination="${escapeC14nAttr(params.destination)}"${params.inResponseTo ? ` InResponseTo="${escapeC14nAttr(params.inResponseTo)}"` : ''}><saml:Issuer>${escapeC14nText(params.issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${signedAssertion}</samlp:Response>`;
}

export async function exportPublicKeyAsPem(publicKey: CryptoKey): Promise<string> {
  const spki = await globalThis.crypto.subtle.exportKey('spki', publicKey);
  const b64 = bytesToBase64(new Uint8Array(spki));
  const lines = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
  return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`;
}

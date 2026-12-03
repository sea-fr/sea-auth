"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  EXC_C14N_URI: () => EXC_C14N_URI,
  SAML2_ASSERTION_NS: () => SAML2_ASSERTION_NS,
  SAML2_PROTOCOL_NS: () => SAML2_PROTOCOL_NS,
  XMLDSIG_NS: () => XMLDSIG_NS,
  canonicalizeExclusive: () => canonicalizeExclusive,
  createEntraSamlProvider: () => createEntraSamlProvider,
  createGoogleWorkspaceSamlProvider: () => createGoogleWorkspaceSamlProvider,
  createMemorySamlReplayStore: () => createMemorySamlReplayStore,
  createMemorySamlRequestStore: () => createMemorySamlRequestStore,
  createOktaSamlProvider: () => createOktaSamlProvider,
  exportPublicKeyAsPem: () => exportPublicKeyAsPem,
  parseAndVerifySamlResponse: () => parseAndVerifySamlResponse,
  parseStrictXml: () => parseStrictXml,
  samlPlugin: () => samlPlugin,
  signSamlAssertionInResponseXml: () => signSamlAssertionInResponseXml,
  verifySamlXmlDocument: () => verifySamlXmlDocument
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth2 = require("sea-auth");

// src/xml-c14n.ts
var import_sea_auth = require("sea-auth");
var SAML2_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
var SAML2_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
var XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
var EXC_C14N_URI = "http://www.w3.org/2001/10/xml-exc-c14n#";
var EXC_C14N_COMMENTS_URI = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
var ENVELOPED_SIGNATURE_URI = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
var ALLOWED_C14N_METHODS = /* @__PURE__ */ new Set([EXC_C14N_URI, EXC_C14N_COMMENTS_URI]);
var ALLOWED_TRANSFORMS = /* @__PURE__ */ new Set([
  ENVELOPED_SIGNATURE_URI,
  EXC_C14N_URI,
  EXC_C14N_COMMENTS_URI
]);
var DIGEST_ALG_MAP = {
  "http://www.w3.org/2001/04/xmlenc#sha256": "SHA-256",
  "http://www.w3.org/2001/04/xmlenc#sha512": "SHA-512",
  "http://www.w3.org/2000/09/xmldsig#sha1": "SHA-1"
};
var SIG_ALG_MAP = {
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": { family: "RSA", hash: "SHA-256" },
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": { family: "RSA", hash: "SHA-512" },
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": { family: "ECDSA", hash: "SHA-256" },
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": { family: "ECDSA", hash: "SHA-512" },
  "http://www.w3.org/2000/09/xmldsig#rsa-sha1": { family: "RSA", hash: "SHA-1" }
};
var MAX_XML_BYTES = 256 * 1024;
var MAX_XML_DEPTH = 64;
var PROHIBITED_XML_CONSTRUCTS = /<!(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b|<\?xml-stylesheet\b/i;
function splitQName(rawName) {
  const colonIdx = rawName.indexOf(":");
  if (colonIdx === -1) {
    return { prefix: "", localName: rawName };
  }
  return {
    prefix: rawName.slice(0, colonIdx),
    localName: rawName.slice(colonIdx + 1)
  };
}
function decodeXmlEntities(input) {
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (_m, entity) => {
    switch (entity) {
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "amp":
        return "&";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default: {
        const codePoint = entity.startsWith("#x") ? Number.parseInt(entity.slice(2), 16) : Number.parseInt(entity.slice(1), 10);
        if (!Number.isFinite(codePoint) || codePoint <= 0 || codePoint > 1114111) {
          throw new import_sea_auth.SeaAuthSecurityError(
            "SECURITY_SUSPICIOUS_ACTIVITY",
            "Invalid XML numeric character reference."
          );
        }
        return String.fromCodePoint(codePoint);
      }
    }
  });
}
function assertNoUnresolvedEntities(text) {
  const withoutValid = text.replace(
    /&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g,
    ""
  );
  if (withoutValid.includes("&")) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Custom or external XML entity references are forbidden."
    );
  }
}
function parseStrictXml(xml) {
  if (typeof xml !== "string" || xml.trim().length === 0) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "SAML XML payload is empty.");
  }
  if (new TextEncoder().encode(xml).byteLength > MAX_XML_BYTES) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "SAML XML payload exceeds maximum allowed size."
    );
  }
  if (PROHIBITED_XML_CONSTRUCTS.test(xml)) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "DTD and external XML entities (XXE) are strictly forbidden."
    );
  }
  let pos = 0;
  const len = xml.length;
  if (xml.charCodeAt(0) === 65279) pos += 1;
  while (pos < len && /\s/.test(xml[pos] ?? "")) pos += 1;
  if (xml.startsWith("<?xml", pos)) {
    const declEnd = xml.indexOf("?>", pos);
    if (declEnd === -1) {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Malformed XML declaration.");
    }
    pos = declEnd + 2;
  }
  const stack = [];
  let root = null;
  const currentScopeNamespaces = () => {
    const parent = stack[stack.length - 1];
    return parent ? parent.inScopeNamespaces : /* @__PURE__ */ new Map([["xml", "http://www.w3.org/XML/1998/namespace"]]);
  };
  while (pos < len) {
    const ltIdx = xml.indexOf("<", pos);
    if (ltIdx === -1) {
      const trailing = xml.slice(pos).trim();
      if (trailing.length > 0) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unexpected trailing character data outside root XML element.");
      }
      break;
    }
    if (ltIdx > pos) {
      const rawText = xml.slice(pos, ltIdx);
      const top = stack[stack.length - 1];
      if (!top) {
        if (rawText.trim().length > 0) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unexpected text outside root XML element.");
        }
      } else {
        assertNoUnresolvedEntities(rawText);
        top.children.push({ kind: "text", value: decodeXmlEntities(rawText) });
      }
      pos = ltIdx;
    }
    if (xml.startsWith("<!--", pos)) {
      const commentEnd = xml.indexOf("-->", pos + 4);
      if (commentEnd === -1) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unterminated XML comment.");
      }
      const commentVal = xml.slice(pos + 4, commentEnd);
      const top = stack[stack.length - 1];
      if (top) {
        top.children.push({ kind: "comment", value: commentVal });
      }
      pos = commentEnd + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", pos)) {
      const cdataEnd = xml.indexOf("]]>", pos + 9);
      if (cdataEnd === -1) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unterminated CDATA section.");
      }
      const top = stack[stack.length - 1];
      if (!top) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "CDATA outside root element.");
      }
      top.children.push({ kind: "text", value: xml.slice(pos + 9, cdataEnd) });
      pos = cdataEnd + 3;
      continue;
    }
    if (xml.startsWith("<?", pos)) {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_SUSPICIOUS_ACTIVITY",
        "Unexpected XML processing instruction."
      );
    }
    if (xml.startsWith("</", pos)) {
      const closeEnd = xml.indexOf(">", pos + 2);
      if (closeEnd === -1) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Malformed closing XML tag.");
      }
      const closeName = xml.slice(pos + 2, closeEnd).trim();
      const popped = stack.pop();
      if (!popped || popped.rawName !== closeName) {
        throw new import_sea_auth.SeaAuthValidationError(
          "VALIDATION_FAILED",
          `Mismatched XML closing tag "</${closeName}>".`
        );
      }
      pos = closeEnd + 1;
      continue;
    }
    if (stack.length >= MAX_XML_DEPTH) {
      throw new import_sea_auth.SeaAuthSecurityError(
        "SECURITY_SUSPICIOUS_ACTIVITY",
        "XML element depth exceeds maximum limit."
      );
    }
    let cursor = pos + 1;
    while (cursor < len && !/[\s/>]/.test(xml[cursor] ?? "")) {
      cursor += 1;
    }
    const rawName = xml.slice(pos + 1, cursor);
    if (!rawName || !/^[A-Za-z_][\w.:-]*$/.test(rawName)) {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Invalid XML element name "${rawName}".`);
    }
    const nsDecls = /* @__PURE__ */ new Map();
    const rawAttrs = [];
    const seenAttrNames = /* @__PURE__ */ new Set();
    let selfClosing = false;
    while (cursor < len) {
      while (cursor < len && /\s/.test(xml[cursor] ?? "")) cursor += 1;
      if (xml[cursor] === ">") {
        cursor += 1;
        break;
      }
      if (xml.startsWith("/>", cursor)) {
        selfClosing = true;
        cursor += 2;
        break;
      }
      const attrStart = cursor;
      while (cursor < len && !/[\s=/>]/.test(xml[cursor] ?? "")) cursor += 1;
      const attrName = xml.slice(attrStart, cursor);
      if (!attrName || !/^[A-Za-z_][\w.:-]*$/.test(attrName)) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Invalid XML attribute name "${attrName}".`);
      }
      if (seenAttrNames.has(attrName)) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_SUSPICIOUS_ACTIVITY",
          `Duplicate XML attribute "${attrName}" detected.`
        );
      }
      seenAttrNames.add(attrName);
      while (cursor < len && /\s/.test(xml[cursor] ?? "")) cursor += 1;
      if (xml[cursor] !== "=") {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Expected "=" after attribute "${attrName}".`);
      }
      cursor += 1;
      while (cursor < len && /\s/.test(xml[cursor] ?? "")) cursor += 1;
      const quote = xml[cursor];
      if (quote !== '"' && quote !== "'") {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Expected quoted value for attribute "${attrName}".`);
      }
      cursor += 1;
      const valEnd = xml.indexOf(quote, cursor);
      if (valEnd === -1) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Unterminated attribute "${attrName}".`);
      }
      const rawAttrVal = xml.slice(cursor, valEnd);
      if (rawAttrVal.includes("<")) {
        throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'Illegal "<" character inside XML attribute value.');
      }
      assertNoUnresolvedEntities(rawAttrVal);
      const attrValue = decodeXmlEntities(rawAttrVal);
      cursor = valEnd + 1;
      if (attrName === "xmlns") {
        nsDecls.set("", attrValue);
      } else if (attrName.startsWith("xmlns:")) {
        const prefix2 = attrName.slice("xmlns:".length);
        nsDecls.set(prefix2, attrValue);
      } else {
        rawAttrs.push({ rawName: attrName, value: attrValue });
      }
    }
    const parentScope = currentScopeNamespaces();
    const inScopeNamespaces = new Map(parentScope);
    for (const [pfx, uri] of nsDecls.entries()) {
      if (pfx === "" && uri === "") {
        inScopeNamespaces.delete("");
      } else {
        inScopeNamespaces.set(pfx, uri);
      }
    }
    const { prefix, localName } = splitQName(rawName);
    const namespaceUri = inScopeNamespaces.get(prefix) ?? "";
    const attributes = rawAttrs.map((a) => {
      const split = splitQName(a.rawName);
      const attrNs = split.prefix ? inScopeNamespaces.get(split.prefix) ?? "" : "";
      return {
        rawName: a.rawName,
        localName: split.localName,
        prefix: split.prefix,
        namespaceUri: attrNs,
        value: a.value
      };
    });
    const elem = {
      kind: "element",
      rawName,
      localName,
      prefix,
      namespaceUri,
      attributes,
      namespaceDecls: nsDecls,
      inScopeNamespaces,
      children: []
    };
    const parent = stack[stack.length - 1];
    if (parent) {
      parent.children.push(elem);
    } else {
      if (root !== null) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_SUSPICIOUS_ACTIVITY",
          "Multiple top-level root XML elements are forbidden."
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
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unclosed or missing XML root element.");
  }
  return root;
}
function escapeC14nText(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#xD;");
}
function escapeC14nAttr(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;").replace(/\t/g, "&#x9;").replace(/\n/g, "&#xA;").replace(/\r/g, "&#xD;");
}
function canonicalizeExclusive(element, options = {}) {
  const inclusiveSet = new Set(
    (options.inclusivePrefixes ?? []).map((p) => p === "#default" ? "" : p)
  );
  const withComments = options.withComments === true;
  function renderElement(el, renderedNs) {
    if (options.excludedElement && el === options.excludedElement) {
      return "";
    }
    const nextRendered = new Map(renderedNs);
    const utilizedPrefixes = /* @__PURE__ */ new Set();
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
    const nsToEmit = [];
    for (const pfx of utilizedPrefixes) {
      if (pfx === "xml") continue;
      const inScopeUri = el.inScopeNamespaces.get(pfx);
      const prevRenderedUri = renderedNs.get(pfx);
      if (inScopeUri !== void 0) {
        if (prevRenderedUri !== inScopeUri) {
          nsToEmit.push({ prefix: pfx, uri: inScopeUri });
          nextRendered.set(pfx, inScopeUri);
        }
      } else if (pfx === "" && prevRenderedUri !== void 0 && prevRenderedUri !== "") {
        nsToEmit.push({ prefix: "", uri: "" });
        nextRendered.set("", "");
      }
    }
    nsToEmit.sort((a, b) => {
      if (a.prefix === b.prefix) return 0;
      if (a.prefix === "") return -1;
      if (b.prefix === "") return 1;
      return a.prefix < b.prefix ? -1 : 1;
    });
    const sortedAttrs = [...el.attributes].sort((a, b) => {
      if (a.namespaceUri !== b.namespaceUri) {
        return a.namespaceUri < b.namespaceUri ? -1 : 1;
      }
      if (a.localName === b.localName) return 0;
      return a.localName < b.localName ? -1 : 1;
    });
    let out = `<${el.rawName}`;
    for (const ns of nsToEmit) {
      const declName = ns.prefix === "" ? "xmlns" : `xmlns:${ns.prefix}`;
      out += ` ${declName}="${escapeC14nAttr(ns.uri)}"`;
    }
    for (const attr of sortedAttrs) {
      out += ` ${attr.rawName}="${escapeC14nAttr(attr.value)}"`;
    }
    out += ">";
    for (const child of el.children) {
      if (child.kind === "text") {
        out += escapeC14nText(child.value);
      } else if (child.kind === "comment") {
        if (withComments) {
          out += `<!--${child.value}-->`;
        }
      } else if (child.kind === "element") {
        out += renderElement(child, nextRendered);
      }
    }
    out += `</${el.rawName}>`;
    return out;
  }
  return renderElement(element, /* @__PURE__ */ new Map());
}
function getAttribute(el, localName) {
  return el.attributes.find((a) => a.localName === localName)?.value;
}
function getTextContent(el) {
  let text = "";
  for (const child of el.children) {
    if (child.kind === "text") {
      text += child.value;
    } else if (child.kind === "element") {
      text += getTextContent(child);
    }
  }
  return text.trim();
}
function getChildElements(el, localName, namespaceUri) {
  const out = [];
  for (const child of el.children) {
    if (child.kind !== "element") continue;
    if (localName !== void 0 && child.localName !== localName) continue;
    if (namespaceUri !== void 0 && child.namespaceUri !== namespaceUri) continue;
    out.push(child);
  }
  return out;
}
function collectDescendantsByLocalName(root, localName) {
  const found = [];
  function walk(node) {
    if (node.localName === localName) {
      found.push(node);
    }
    for (const child of node.children) {
      if (child.kind === "element") {
        walk(child);
      }
    }
  }
  walk(root);
  return found;
}
function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Truncated ASN.1 DER certificate.");
  }
  const tag = bytes[offset];
  const lenByte = bytes[offset + 1];
  if (lenByte === void 0) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Invalid ASN.1 DER length.");
  }
  let length = 0;
  let valueStart = offset + 2;
  if ((lenByte & 128) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 127;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > bytes.length) {
      throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Unsupported ASN.1 DER length encoding.");
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = length << 8 | bytes[offset + 2 + i];
    }
    valueStart = offset + 2 + numOctets;
  }
  const end = valueStart + length;
  if (end > bytes.length) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "ASN.1 DER element overflows buffer.");
  }
  return {
    tag,
    start: offset,
    headerLen: valueStart - offset,
    end,
    valueStart
  };
}
function listDerChildren(bytes, seq) {
  const children = [];
  let cursor = seq.valueStart;
  while (cursor < seq.end) {
    const child = readDerTlv(bytes, cursor);
    children.push(child);
    cursor = child.end;
  }
  return children;
}
function pemBodyToBytes(pem) {
  const trimmed = pem.trim();
  const isCert = /BEGIN CERTIFICATE/i.test(trimmed);
  const isSpki = /BEGIN PUBLIC KEY/i.test(trimmed);
  const base64 = trimmed.replace(/-----BEGIN [^-]+-----/g, "").replace(/-----END [^-]+-----/g, "").replace(/\s+/g, "");
  if (!base64 || !/^[A-Za-z0-9+/=]+$/.test(base64)) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Invalid PEM certificate encoding.");
  }
  return {
    kind: isSpki && !isCert ? "spki" : "cert",
    der: (0, import_sea_auth.base64ToBytes)(base64)
  };
}
function extractSpkiFromX509Der(certDer) {
  const outer = readDerTlv(certDer, 0);
  if (outer.tag !== 48) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "X.509 certificate must be an ASN.1 SEQUENCE.");
  }
  const certChildren = listDerChildren(certDer, outer);
  const tbs = certChildren[0];
  if (!tbs || tbs.tag !== 48) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "X.509 certificate missing TBSCertificate.");
  }
  const tbsChildren = listDerChildren(certDer, tbs);
  let idx = 0;
  if (tbsChildren[0]?.tag === 160) {
    idx += 1;
  }
  const spki = tbsChildren[idx + 5];
  if (!spki || spki.tag !== 48) {
    throw new import_sea_auth.SeaAuthValidationError(
      "VALIDATION_FAILED",
      "X.509 certificate missing SubjectPublicKeyInfo."
    );
  }
  return certDer.subarray(spki.start, spki.end);
}
function detectSpkiKeyType(spkiDer) {
  const spki = readDerTlv(spkiDer, 0);
  const spkiChildren = listDerChildren(spkiDer, spki);
  const algSeq = spkiChildren[0];
  if (!algSeq || algSeq.tag !== 48) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "SPKI missing AlgorithmIdentifier.");
  }
  const algChildren = listDerChildren(spkiDer, algSeq);
  const oidTlv = algChildren[0];
  if (!oidTlv || oidTlv.tag !== 6) {
    throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "SPKI missing algorithm OID.");
  }
  const oidHex = Array.from(spkiDer.subarray(oidTlv.valueStart, oidTlv.end)).map((b) => b.toString(16).padStart(2, "0")).join("");
  if (oidHex === "2a864886f70d010101") {
    return { family: "RSA" };
  }
  if (oidHex === "2a8648ce3d0201") {
    const curveTlv = algChildren[1];
    if (curveTlv && curveTlv.tag === 6) {
      const curveHex = Array.from(spkiDer.subarray(curveTlv.valueStart, curveTlv.end)).map((b) => b.toString(16).padStart(2, "0")).join("");
      if (curveHex === "2b81040022") return { family: "ECDSA", namedCurve: "P-384" };
      if (curveHex === "2b81040023") return { family: "ECDSA", namedCurve: "P-521" };
    }
    return { family: "ECDSA", namedCurve: "P-256" };
  }
  throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", `Unsupported SAML certificate key algorithm (${oidHex}).`);
}
async function verifySignatureWithPinnedPem(params) {
  const parsed = pemBodyToBytes(params.pem);
  const spki = parsed.kind === "spki" ? parsed.der : extractSpkiFromX509Der(parsed.der);
  const detected = detectSpkiKeyType(spki);
  if (detected.family !== params.family) {
    return false;
  }
  const importAlg = params.family === "RSA" ? { name: "RSASSA-PKCS1-v1_5", hash: params.hash } : { name: "ECDSA", namedCurve: detected.namedCurve ?? "P-256" };
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "spki",
    spki,
    importAlg,
    false,
    ["verify"]
  );
  const verifyAlg = params.family === "RSA" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: params.hash };
  return globalThis.crypto.subtle.verify(
    verifyAlg,
    cryptoKey,
    params.signature,
    params.data
  );
}
function assertUniqueXmlIds(root) {
  const idMap = /* @__PURE__ */ new Map();
  function walk(el) {
    for (const attr of el.attributes) {
      if (attr.localName === "ID" || attr.localName === "Id" || attr.localName === "id") {
        const val = attr.value.trim();
        if (!val) {
          throw new import_sea_auth.SeaAuthSecurityError(
            "SECURITY_SUSPICIOUS_ACTIVITY",
            "Empty XML ID attribute detected."
          );
        }
        if (idMap.has(val)) {
          throw new import_sea_auth.SeaAuthSecurityError(
            "SECURITY_SUSPICIOUS_ACTIVITY",
            `Duplicate XML ID "${val}" detected (potential XML Signature Wrapping attack).`
          );
        }
        idMap.set(val, el);
      }
    }
    for (const child of el.children) {
      if (child.kind === "element") walk(child);
    }
  }
  walk(root);
  return idMap;
}
async function verifyEnvelopedSignature(params) {
  const directSigs = getChildElements(params.targetElement, "Signature", XMLDSIG_NS);
  if (directSigs.length === 0) {
    return false;
  }
  if (directSigs.length > 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Multiple Signature elements attached to a single SAML element."
    );
  }
  const signatureEl = directSigs[0];
  const targetId = getAttribute(params.targetElement, "ID");
  if (!targetId) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Signed SAML element is missing required ID attribute."
    );
  }
  const signedInfos = getChildElements(signatureEl, "SignedInfo", XMLDSIG_NS);
  const signatureValues = getChildElements(signatureEl, "SignatureValue", XMLDSIG_NS);
  if (signedInfos.length !== 1 || signatureValues.length !== 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Malformed XMLDSig Signature structure."
    );
  }
  const signedInfoEl = signedInfos[0];
  const c14nEl = getChildElements(signedInfoEl, "CanonicalizationMethod", XMLDSIG_NS)[0];
  const c14nAlgo = c14nEl ? getAttribute(c14nEl, "Algorithm") : void 0;
  if (!c14nAlgo || !ALLOWED_C14N_METHODS.has(c14nAlgo)) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `Disallowed SAML CanonicalizationMethod "${String(c14nAlgo)}".`
    );
  }
  const sigMethodEl = getChildElements(signedInfoEl, "SignatureMethod", XMLDSIG_NS)[0];
  const sigAlgoUri = sigMethodEl ? getAttribute(sigMethodEl, "Algorithm") : void 0;
  const sigAlgo = sigAlgoUri ? SIG_ALG_MAP[sigAlgoUri] : void 0;
  if (!sigAlgo || sigAlgo.hash === "SHA-1" && !params.allowSha1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `Disallowed or weak SAML SignatureMethod "${String(sigAlgoUri)}".`
    );
  }
  const references = getChildElements(signedInfoEl, "Reference", XMLDSIG_NS);
  if (references.length !== 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "SignedInfo must contain exactly one Reference element."
    );
  }
  const refEl = references[0];
  const refUri = getAttribute(refEl, "URI");
  if (!refUri || !refUri.startsWith("#") || refUri.slice(1) !== targetId) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `SAML Signature Reference URI "${String(refUri)}" does not match signed element ID "#${targetId}" (XSW attack blocked).`
    );
  }
  const resolvedRefElement = params.idMap.get(refUri.slice(1));
  if (resolvedRefElement !== params.targetElement) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "SAML Reference target mismatch (XSW attack blocked)."
    );
  }
  const transformsContainer = getChildElements(refEl, "Transforms", XMLDSIG_NS)[0];
  let hasEnvelopedTransform = false;
  let refWithComments = false;
  let refInclusivePrefixes = [];
  if (transformsContainer) {
    for (const transformEl of getChildElements(transformsContainer, "Transform", XMLDSIG_NS)) {
      const tAlgo = getAttribute(transformEl, "Algorithm");
      if (!tAlgo || !ALLOWED_TRANSFORMS.has(tAlgo)) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_SUSPICIOUS_ACTIVITY",
          `Disallowed XMLDSig Transform "${String(tAlgo)}".`
        );
      }
      if (tAlgo === ENVELOPED_SIGNATURE_URI) {
        hasEnvelopedTransform = true;
      }
      if (tAlgo === EXC_C14N_COMMENTS_URI) {
        refWithComments = true;
      }
      const incEl = getChildElements(transformEl, "InclusiveNamespaces")[0];
      const prefixList = incEl ? getAttribute(incEl, "PrefixList") : void 0;
      if (prefixList) {
        refInclusivePrefixes = prefixList.trim().split(/\s+/).filter(Boolean);
      }
    }
  }
  if (!hasEnvelopedTransform) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "SAML enveloped-signature transform is required."
    );
  }
  const digestMethodEl = getChildElements(refEl, "DigestMethod", XMLDSIG_NS)[0];
  const digestUri = digestMethodEl ? getAttribute(digestMethodEl, "Algorithm") : void 0;
  const digestAlg = digestUri ? DIGEST_ALG_MAP[digestUri] : void 0;
  if (!digestAlg || digestAlg === "SHA-1" && !params.allowSha1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `Disallowed SAML DigestMethod "${String(digestUri)}".`
    );
  }
  const digestValueEl = getChildElements(refEl, "DigestValue", XMLDSIG_NS)[0];
  const digestValueB64 = digestValueEl ? getTextContent(digestValueEl).replace(/\s+/g, "") : "";
  if (!digestValueB64) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Missing SAML DigestValue.");
  }
  const canonicalTarget = canonicalizeExclusive(params.targetElement, {
    excludedElement: signatureEl,
    inclusivePrefixes: refInclusivePrefixes,
    withComments: refWithComments
  });
  const computedDigestBuf = await globalThis.crypto.subtle.digest(
    digestAlg,
    new TextEncoder().encode(canonicalTarget)
  );
  const computedDigestB64 = (0, import_sea_auth.bytesToBase64)(new Uint8Array(computedDigestBuf));
  if (!(0, import_sea_auth.constantTimeEqual)(computedDigestB64, digestValueB64)) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML XML DigestValue verification failed (assertion payload may have been modified)."
    );
  }
  const c14nIncEl = getChildElements(c14nEl, "InclusiveNamespaces")[0];
  const c14nPrefixes = (c14nIncEl ? getAttribute(c14nIncEl, "PrefixList") : void 0)?.trim().split(/\s+/).filter(Boolean) ?? [];
  const canonicalSignedInfo = canonicalizeExclusive(signedInfoEl, {
    inclusivePrefixes: c14nPrefixes,
    withComments: c14nAlgo === EXC_C14N_COMMENTS_URI
  });
  const sigValB64 = getTextContent(signatureValues[0]).replace(/\s+/g, "");
  if (!sigValB64) {
    throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "Missing SAML SignatureValue.");
  }
  const sigBytes = (0, import_sea_auth.base64ToBytes)(sigValB64);
  const signedInfoBytes = new TextEncoder().encode(canonicalSignedInfo);
  let verified = false;
  for (const pem of params.pinnedCertificates) {
    try {
      if (await verifySignatureWithPinnedPem({
        pem,
        family: sigAlgo.family,
        hash: sigAlgo.hash,
        data: signedInfoBytes,
        signature: sigBytes
      })) {
        verified = true;
        break;
      }
    } catch {
    }
  }
  if (!verified) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML XML cryptographic signature verification failed against pinned IdP certificates."
    );
  }
  return true;
}
async function verifySamlXmlDocument(options) {
  const { root } = options;
  if (root.localName !== "Response" || root.namespaceUri !== SAML2_PROTOCOL_NS) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Root XML element must be urn:oasis:names:tc:SAML:2.0:protocol Response."
    );
  }
  const allResponses = collectDescendantsByLocalName(root, "Response");
  if (allResponses.length !== 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Multiple SAML Response elements are forbidden (XSW blocked)."
    );
  }
  const allAssertions = collectDescendantsByLocalName(root, "Assertion");
  if (allAssertions.length !== 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `SAML Response must contain exactly 1 Assertion element (found ${allAssertions.length}; XSW blocked).`
    );
  }
  const assertion = allAssertions[0];
  const directAssertions = getChildElements(root, "Assertion", SAML2_ASSERTION_NS);
  if (directAssertions.length !== 1 || directAssertions[0] !== assertion) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "SAML Assertion must be a direct child of the root SAML Response (XSW blocked)."
    );
  }
  if (getChildElements(assertion, "Subject", SAML2_ASSERTION_NS).length !== 1 || getChildElements(assertion, "Issuer", SAML2_ASSERTION_NS).length !== 1 || getChildElements(assertion, "Conditions", SAML2_ASSERTION_NS).length > 1) {
    throw new import_sea_auth.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      "Invalid or duplicate Subject/Issuer/Conditions inside SAML Assertion."
    );
  }
  const idMap = assertUniqueXmlIds(root);
  const assertionSigned = await verifyEnvelopedSignature({
    targetElement: assertion,
    idMap,
    pinnedCertificates: options.pinnedCertificates,
    allowSha1: options.allowSha1
  });
  if (options.wantAssertionsSigned && !assertionSigned) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML Assertion must carry a valid enveloped XML signature."
    );
  }
  if (assertionSigned) {
    return { response: root, assertion, signedScope: "assertion" };
  }
  const responseSigned = await verifyEnvelopedSignature({
    targetElement: root,
    idMap,
    pinnedCertificates: options.pinnedCertificates,
    allowSha1: options.allowSha1
  });
  if (!responseSigned) {
    throw new import_sea_auth.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML Response carries no valid XML signature."
    );
  }
  return { response: root, assertion, signedScope: "response" };
}
async function signSamlAssertionInResponseXml(params) {
  const sigAlg = params.signatureAlgorithm ?? "RSA-SHA256";
  const sigMethodUri = sigAlg === "ECDSA-SHA256" ? "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" : "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
  const groupAttrValues = (params.groups ?? []).map((g) => `<saml:AttributeValue>${escapeC14nText(g)}</saml:AttributeValue>`).join("");
  const assertionUnsignedXml = `<saml:Assertion xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeC14nAttr(params.assertionId)}" IssueInstant="${escapeC14nAttr(params.issueInstant)}" Version="2.0"><saml:Issuer>${escapeC14nText(params.issuer)}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeC14nText(params.nameId)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${params.inResponseTo ? ` InResponseTo="${escapeC14nAttr(params.inResponseTo)}"` : ""} NotOnOrAfter="${escapeC14nAttr(params.notOnOrAfter)}" Recipient="${escapeC14nAttr(params.acsUrl)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${escapeC14nAttr(params.notBefore)}" NotOnOrAfter="${escapeC14nAttr(params.notOnOrAfter)}"><saml:AudienceRestriction><saml:Audience>${escapeC14nText(params.spEntityId)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${escapeC14nAttr(params.issueInstant)}" SessionIndex="${escapeC14nAttr(`idx_${params.assertionId}`)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${escapeC14nText(params.email)}</saml:AttributeValue></saml:Attribute>${params.displayName ? `<saml:Attribute Name="displayName"><saml:AttributeValue>${escapeC14nText(params.displayName)}</saml:AttributeValue></saml:Attribute>` : ""}${params.groups && params.groups.length > 0 ? `<saml:Attribute Name="groups">${groupAttrValues}</saml:Attribute>` : ""}</saml:AttributeStatement></saml:Assertion>`;
  const parsedAssertion = parseStrictXml(assertionUnsignedXml);
  const canonicalAssertion = canonicalizeExclusive(parsedAssertion);
  const digestBuf = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalAssertion)
  );
  const digestB64 = (0, import_sea_auth.bytesToBase64)(new Uint8Array(digestBuf));
  const signedInfoXml = `<ds:SignedInfo xmlns:ds="${XMLDSIG_NS}"><ds:CanonicalizationMethod Algorithm="${EXC_C14N_URI}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${sigMethodUri}"></ds:SignatureMethod><ds:Reference URI="#${escapeC14nAttr(params.assertionId)}"><ds:Transforms><ds:Transform Algorithm="${ENVELOPED_SIGNATURE_URI}"></ds:Transform><ds:Transform Algorithm="${EXC_C14N_URI}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>${digestB64}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const parsedSignedInfo = parseStrictXml(signedInfoXml);
  const canonicalSignedInfo = canonicalizeExclusive(parsedSignedInfo);
  const webSignAlg = sigAlg === "ECDSA-SHA256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" };
  const signatureBuf = await globalThis.crypto.subtle.sign(
    webSignAlg,
    params.privateKey,
    new TextEncoder().encode(canonicalSignedInfo)
  );
  const sigB64 = (0, import_sea_auth.bytesToBase64)(new Uint8Array(signatureBuf));
  const signatureBlock = `<ds:Signature xmlns:ds="${XMLDSIG_NS}">${signedInfoXml.replace(` xmlns:ds="${XMLDSIG_NS}"`, "")}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>`;
  const signedAssertion = assertionUnsignedXml.replace(
    `</saml:Issuer>`,
    `</saml:Issuer>${signatureBlock}`
  );
  return `<samlp:Response xmlns:samlp="${SAML2_PROTOCOL_NS}" xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeC14nAttr(params.responseId)}" Version="2.0" IssueInstant="${escapeC14nAttr(params.issueInstant)}" Destination="${escapeC14nAttr(params.destination)}"${params.inResponseTo ? ` InResponseTo="${escapeC14nAttr(params.inResponseTo)}"` : ""}><saml:Issuer>${escapeC14nText(params.issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${signedAssertion}</samlp:Response>`;
}
async function exportPublicKeyAsPem(publicKey) {
  const spki = await globalThis.crypto.subtle.exportKey("spki", publicKey);
  const b64 = (0, import_sea_auth.bytesToBase64)(new Uint8Array(spki));
  const lines = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN PUBLIC KEY-----
${lines}
-----END PUBLIC KEY-----`;
}

// src/index.ts
var PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./
];
function assertSafeSamlUrl(rawUrl, allowLocalhost, label) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `Invalid SAML ${label} URL "${rawUrl}".`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(allowLocalhost && parsed.protocol === "http:" && isLoopback)) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `SAML ${label} URL must use HTTPS.`
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `SAML ${label} URL must not contain credentials.`
    );
  }
  if (isLoopback && !allowLocalhost) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_ORIGIN_NOT_TRUSTED",
      `SAML ${label} URL cannot target loopback addresses.`
    );
  }
  if (!isLoopback) {
    for (const pat of PRIVATE_IPV4_PATTERNS) {
      if (pat.test(host)) {
        throw new import_sea_auth2.SeaAuthSecurityError(
          "SECURITY_ORIGIN_NOT_TRUSTED",
          `SAML ${label} URL cannot target private/metadata networks.`
        );
      }
    }
  }
  return parsed;
}
function escapeXml(val) {
  return val.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}
function defaultSpEntityId(provider) {
  if (provider.spEntityId) return provider.spEntityId;
  const acs = new URL(provider.acsUrl);
  return `${acs.origin}/saml/${provider.id}/metadata`;
}
function createOktaSamlProvider(config) {
  return {
    ...config,
    preset: "okta",
    attributeMapping: {
      email: "email",
      firstName: "firstName",
      lastName: "lastName",
      groups: "groups",
      ...config.attributeMapping
    }
  };
}
function createEntraSamlProvider(config) {
  return {
    ...config,
    preset: "entra",
    attributeMapping: {
      email: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
      name: "http://schemas.microsoft.com/identity/claims/displayname",
      groups: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
      ...config.attributeMapping
    }
  };
}
function createGoogleWorkspaceSamlProvider(config) {
  return {
    ...config,
    preset: "google-workspace",
    attributeMapping: {
      email: "email",
      firstName: "first_name",
      lastName: "last_name",
      ...config.attributeMapping
    }
  };
}
function createMemorySamlRequestStore() {
  const map = /* @__PURE__ */ new Map();
  return {
    set(record) {
      map.set(record.requestIdHash, record);
    },
    consume(requestIdHash, now) {
      const existing = map.get(requestIdHash);
      if (!existing) return null;
      map.delete(requestIdHash);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    }
  };
}
function createMemorySamlReplayStore() {
  const seen = /* @__PURE__ */ new Map();
  return {
    recordOnce(providerId, assertionId, expiresAt) {
      const now = Date.now();
      for (const [key, exp] of seen.entries()) {
        if (exp <= now) seen.delete(key);
      }
      const cacheKey = `${providerId}::${assertionId}`;
      if (seen.has(cacheKey)) {
        return false;
      }
      seen.set(cacheKey, expiresAt.getTime());
      return true;
    }
  };
}
function decodeBase64XmlPayload(samlResponse) {
  const trimmed = samlResponse.trim();
  if (trimmed.startsWith("<")) {
    return trimmed;
  }
  const cleanB64 = trimmed.replace(/\s+/g, "");
  const bytes = (0, import_sea_auth2.base64ToBytes)(cleanB64);
  return new TextDecoder().decode(bytes);
}
function extractAttributesMap(assertion) {
  const attrs = {};
  for (const attrStatement of getChildElements(assertion, "AttributeStatement", SAML2_ASSERTION_NS)) {
    for (const attrEl of getChildElements(attrStatement, "Attribute", SAML2_ASSERTION_NS)) {
      const attrName = getAttribute(attrEl, "Name") ?? getAttribute(attrEl, "FriendlyName");
      if (!attrName) continue;
      const values = getChildElements(attrEl, "AttributeValue", SAML2_ASSERTION_NS).map((v) => getTextContent(v)).filter((v) => v.length > 0);
      if (!attrs[attrName]) {
        attrs[attrName] = [];
      }
      attrs[attrName].push(...values);
    }
  }
  return attrs;
}
function firstAttrValue(attrs, candidates) {
  for (const key of candidates) {
    if (!key) continue;
    const vals = attrs[key];
    if (vals && vals.length > 0 && vals[0]) {
      return vals[0];
    }
  }
  return void 0;
}
async function parseAndVerifySamlResponse(params) {
  const rawXml = decodeBase64XmlPayload(params.samlResponse);
  const root = parseStrictXml(rawXml);
  const statusEl = getChildElements(root, "Status", SAML2_PROTOCOL_NS)[0];
  const statusCodeEl = statusEl ? getChildElements(statusEl, "StatusCode", SAML2_PROTOCOL_NS)[0] : void 0;
  const statusCodeVal = statusCodeEl ? getAttribute(statusCodeEl, "Value") : void 0;
  if (statusCodeVal !== "urn:oasis:names:tc:SAML:2.0:status:Success") {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `SAML IdP returned non-success status "${String(statusCodeVal)}".`
    );
  }
  const verified = await verifySamlXmlDocument({
    root,
    pinnedCertificates: params.provider.idpCertificates,
    wantAssertionsSigned: params.provider.wantAssertionsSigned !== false,
    allowSha1: params.allowSha1 === true
  });
  const { response, assertion } = verified;
  const responseId = getAttribute(response, "ID") ?? "";
  const assertionId = getAttribute(assertion, "ID") ?? "";
  if (!responseId || !assertionId) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SAML Response/Assertion missing ID.");
  }
  const issuerEl = getChildElements(assertion, "Issuer", SAML2_ASSERTION_NS)[0];
  const issuer = issuerEl ? getTextContent(issuerEl) : "";
  if (!issuer || issuer !== params.provider.idpEntityId) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      `SAML Issuer "${issuer}" does not match configured IdP entityId.`
    );
  }
  const subjectEl = getChildElements(assertion, "Subject", SAML2_ASSERTION_NS)[0];
  const nameIdEl = getChildElements(subjectEl, "NameID", SAML2_ASSERTION_NS)[0];
  const nameId = nameIdEl ? getTextContent(nameIdEl) : "";
  if (!nameId) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SAML Assertion missing Subject NameID.");
  }
  const nameIdFormat = nameIdEl ? getAttribute(nameIdEl, "Format") : void 0;
  const subjectConfEl = getChildElements(subjectEl, "SubjectConfirmation", SAML2_ASSERTION_NS)[0];
  const confDataEl = subjectConfEl ? getChildElements(subjectConfEl, "SubjectConfirmationData", SAML2_ASSERTION_NS)[0] : void 0;
  if (!confDataEl) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML Assertion missing SubjectConfirmationData."
    );
  }
  const recipient = getAttribute(confDataEl, "Recipient") ?? "";
  if (recipient !== params.provider.acsUrl) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `SAML Recipient "${recipient}" does not match expected ACS URL "${params.provider.acsUrl}".`
    );
  }
  const inResponseTo = getAttribute(confDataEl, "InResponseTo") ?? getAttribute(response, "InResponseTo") ?? void 0;
  const nowMs = (params.now ?? /* @__PURE__ */ new Date()).getTime();
  const skewMs = Math.min(Math.max(params.provider.clockSkewSeconds ?? 60, 0), 300) * 1e3;
  const confNotOnOrAfterStr = getAttribute(confDataEl, "NotOnOrAfter");
  if (!confNotOnOrAfterStr) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_TOKEN_INVALID",
      "SAML SubjectConfirmationData missing NotOnOrAfter."
    );
  }
  const confNotOnOrAfterMs = Date.parse(confNotOnOrAfterStr);
  if (!Number.isFinite(confNotOnOrAfterMs) || nowMs >= confNotOnOrAfterMs + skewMs) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED", "SAML SubjectConfirmationData expired.");
  }
  const conditionsEl = getChildElements(assertion, "Conditions", SAML2_ASSERTION_NS)[0];
  if (!conditionsEl) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SAML Assertion missing Conditions.");
  }
  const notBeforeStr = getAttribute(conditionsEl, "NotBefore");
  const notBeforeDate = notBeforeStr ? new Date(notBeforeStr) : void 0;
  if (notBeforeStr) {
    const nbMs = Date.parse(notBeforeStr);
    if (!Number.isFinite(nbMs) || nowMs + skewMs < nbMs) {
      throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "SAML Assertion is not yet valid (NotBefore).");
    }
  }
  const condNotOnOrAfterStr = getAttribute(conditionsEl, "NotOnOrAfter");
  const condNotOnOrAfterMs = condNotOnOrAfterStr ? Date.parse(condNotOnOrAfterStr) : confNotOnOrAfterMs;
  if (!Number.isFinite(condNotOnOrAfterMs) || nowMs >= condNotOnOrAfterMs + skewMs) {
    throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED", "SAML Assertion Conditions expired.");
  }
  const spEntityId = defaultSpEntityId(params.provider);
  const audienceRestrictions = getChildElements(conditionsEl, "AudienceRestriction", SAML2_ASSERTION_NS);
  const audiences = [];
  for (const ar of audienceRestrictions) {
    for (const audEl of getChildElements(ar, "Audience", SAML2_ASSERTION_NS)) {
      const val = getTextContent(audEl);
      if (val) audiences.push(val);
    }
  }
  if (!audiences.includes(spEntityId)) {
    throw new import_sea_auth2.SeaAuthSecurityError(
      "SECURITY_SUSPICIOUS_ACTIVITY",
      `SAML Assertion Audience does not include SP entityId "${spEntityId}".`
    );
  }
  const authnEl = getChildElements(assertion, "AuthnStatement", SAML2_ASSERTION_NS)[0];
  const sessionIndex = authnEl ? getAttribute(authnEl, "SessionIndex") : void 0;
  const attributes = extractAttributesMap(assertion);
  const mapCfg = params.provider.attributeMapping;
  const rawEmail = firstAttrValue(attributes, [
    mapCfg?.email,
    "email",
    "mail",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
  ]) ?? (nameId.includes("@") ? nameId : void 0);
  if (!rawEmail) {
    throw new import_sea_auth2.SeaAuthAuthenticationError(
      "AUTH_EMAIL_NOT_VERIFIED",
      "SAML Assertion did not include a valid email address."
    );
  }
  const email = (0, import_sea_auth2.normalizeAndValidateEmail)(rawEmail);
  const explicitName = firstAttrValue(attributes, [
    mapCfg?.name,
    "displayName",
    "name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
  ]);
  const firstName = firstAttrValue(attributes, [
    mapCfg?.firstName,
    "firstName",
    "first_name",
    "givenName"
  ]);
  const lastName = firstAttrValue(attributes, [
    mapCfg?.lastName,
    "lastName",
    "last_name",
    "sn"
  ]);
  const combinedName = explicitName ?? ([firstName, lastName].filter(Boolean).join(" ").trim() || null);
  const groupKey = mapCfg?.groups ?? (attributes["groups"] ? "groups" : "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups");
  const groups = attributes[groupKey] ?? [];
  return {
    assertionId,
    responseId,
    issuer,
    ...inResponseTo !== void 0 ? { inResponseTo } : {},
    audience: spEntityId,
    recipient,
    nameId,
    ...nameIdFormat !== void 0 ? { nameIdFormat } : {},
    email,
    name: (0, import_sea_auth2.normalizeName)(combinedName),
    groups,
    attributes,
    ...sessionIndex !== void 0 ? { sessionIndex } : {},
    ...notBeforeDate !== void 0 ? { notBefore: notBeforeDate } : {},
    notOnOrAfter: new Date(Math.min(confNotOnOrAfterMs, condNotOnOrAfterMs))
  };
}
function validateSamlProvider(provider, allowLocalhost) {
  if (!provider.id || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(provider.id)) {
    throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `Invalid SAML provider id "${provider.id}".`);
  }
  if (!provider.idpEntityId || provider.idpEntityId.trim().length === 0) {
    throw new import_sea_auth2.SeaAuthConfigError("CONFIG_INVALID", `SAML provider "${provider.id}" requires idpEntityId.`);
  }
  if (!Array.isArray(provider.idpCertificates) || provider.idpCertificates.length === 0) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `SAML provider "${provider.id}" requires at least one pinned idpCertificate PEM.`
    );
  }
  assertSafeSamlUrl(provider.ssoUrl, allowLocalhost, "ssoUrl");
  assertSafeSamlUrl(provider.acsUrl, allowLocalhost, "acsUrl");
}
function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });
}
function samlPlugin(options = {}) {
  const providers = /* @__PURE__ */ new Map();
  const requestStore = options.requestStore ?? createMemorySamlRequestStore();
  const replayStore = options.replayStore ?? createMemorySamlReplayStore();
  const requestTtlSeconds = options.requestTtlSeconds ?? 600;
  const allowLocalhost = options.allowLocalhostEndpoints === true;
  const allowSha1 = options.allowSha1Signatures === true;
  const enableRoutes = options.enableRoutes !== false;
  for (const p of options.providers ?? []) {
    validateSamlProvider(p, allowLocalhost);
    providers.set(p.id, p);
  }
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new import_sea_auth2.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "SAML plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db) || !db.accounts) {
      throw new import_sea_auth2.SeaAuthError(
        "DATABASE_NOT_CONFIGURED",
        "SAML plugin requires a CoreDatabaseAdapter with an accounts repository."
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }
  function buildSpMetadata(provider) {
    const spEntityId = defaultSpEntityId(provider);
    return `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(spEntityId)}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="${provider.wantAssertionsSigned !== false ? "true" : "false"}" protocolSupportEnumeration="${SAML2_PROTOCOL_NS}">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(provider.acsUrl)}" index="1" isDefault="true" />
  </md:SPSSODescriptor>
</md:EntityDescriptor>`;
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new import_sea_auth2.SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!(0, import_sea_auth2.isCoreDatabaseAdapter)(db)) {
          throw new import_sea_auth2.SeaAuthError("DATABASE_NOT_CONFIGURED", "SAML plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const ext = {
      registerProvider(provider) {
        validateSamlProvider(provider, allowLocalhost);
        providers.set(provider.id, provider);
      },
      getProvider(providerId) {
        return providers.get(providerId);
      },
      listProviders() {
        return Array.from(providers.keys());
      },
      getSpMetadataXml(providerId) {
        const provider = providers.get(providerId);
        if (!provider) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Unknown SAML provider "${providerId}".`);
        }
        return buildSpMetadata(provider);
      },
      async createAuthnRequest(input) {
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Unknown SAML provider "${input.providerId}".`);
        }
        const safeRelayState = input.relayState !== void 0 ? (0, import_sea_auth2.validateRedirectUrl)(input.relayState, ctx.config.trustedOrigins) : void 0;
        const requestId = `_${(0, import_sea_auth2.generateId)("samlreq")}`;
        const spEntityId = defaultSpEntityId(provider);
        const issueInstant = (/* @__PURE__ */ new Date()).toISOString();
        const expiresAt = new Date(Date.now() + requestTtlSeconds * 1e3);
        const authnRequestXml = `<samlp:AuthnRequest xmlns:samlp="${SAML2_PROTOCOL_NS}" xmlns:saml="${SAML2_ASSERTION_NS}" ID="${escapeXml(requestId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}" Destination="${escapeXml(provider.ssoUrl)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="${escapeXml(provider.acsUrl)}"><saml:Issuer>${escapeXml(spEntityId)}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>`;
        await requestStore.set({
          requestIdHash: (0, import_sea_auth2.hashTokenVerifier)(requestId),
          providerId: provider.id,
          ...safeRelayState !== void 0 ? { relayState: safeRelayState } : {},
          expiresAt
        });
        const url = new URL(provider.ssoUrl);
        url.searchParams.set(
          "SAMLRequest",
          (0, import_sea_auth2.bytesToBase64)(new TextEncoder().encode(authnRequestXml))
        );
        if (safeRelayState !== void 0) {
          url.searchParams.set("RelayState", safeRelayState);
        }
        return {
          providerId: provider.id,
          requestId,
          redirectUrl: url.toString(),
          authnRequestXml,
          ...safeRelayState !== void 0 ? { relayState: safeRelayState } : {},
          expiresAt
        };
      },
      async handleAcsCallback(input) {
        const { db, sessions } = requireRuntime();
        const provider = providers.get(input.providerId);
        if (!provider) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Unknown SAML provider "${input.providerId}".`);
        }
        let assertion;
        try {
          assertion = await parseAndVerifySamlResponse({
            samlResponse: input.samlResponse,
            provider,
            ...input.now !== void 0 ? { now: input.now } : {},
            allowSha1
          });
        } catch (err) {
          const reason = err instanceof Error ? err.message : "SAML verification failed";
          const isXswOrXxe = err instanceof import_sea_auth2.SeaAuthSecurityError;
          await ctx.events.emit(isXswOrXxe ? "saml:xsw_blocked" : "saml:login_failed", {
            providerId: provider.id,
            reason,
            ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
            timestamp: Date.now()
          });
          throw err;
        }
        let matchedRequest = null;
        const effectiveInResponseTo = assertion.inResponseTo ?? input.expectedRequestId;
        if (effectiveInResponseTo) {
          if (assertion.inResponseTo && input.expectedRequestId && assertion.inResponseTo !== input.expectedRequestId) {
            throw new import_sea_auth2.SeaAuthSecurityError(
              "SECURITY_CSRF_FAILED",
              "SAML InResponseTo does not match expected request ID."
            );
          }
          matchedRequest = await requestStore.consume(
            (0, import_sea_auth2.hashTokenVerifier)(effectiveInResponseTo),
            input.now ?? /* @__PURE__ */ new Date()
          );
          if (!matchedRequest || matchedRequest.providerId !== provider.id) {
            throw new import_sea_auth2.SeaAuthSecurityError(
              "SECURITY_CSRF_FAILED",
              "SAML InResponseTo request ID is invalid, expired, mismatched, or already consumed."
            );
          }
        } else if (provider.allowIdpInitiated !== true) {
          throw new import_sea_auth2.SeaAuthSecurityError(
            "SECURITY_CSRF_FAILED",
            "Unsolicited IdP-initiated SAML assertions are disabled for this provider."
          );
        }
        const freshAssertion = await replayStore.recordOnce(
          provider.id,
          assertion.assertionId,
          assertion.notOnOrAfter
        );
        if (!freshAssertion) {
          await ctx.events.emit("saml:login_failed", {
            providerId: provider.id,
            reason: `Replayed SAML assertion "${assertion.assertionId}"`,
            ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
            timestamp: Date.now()
          });
          throw new import_sea_auth2.SeaAuthAuthenticationError(
            "AUTH_TOKEN_REPLAYED",
            "This SAML assertion has already been consumed."
          );
        }
        const accountsRepo = db.accounts;
        const samlProviderKey = `saml:${provider.id}`;
        const existingAccount = await accountsRepo.findByProviderAccount(
          samlProviderKey,
          assertion.nameId
        );
        let userRecord = null;
        let isNewUser = false;
        if (existingAccount) {
          userRecord = await db.users.findById(existingAccount.userId);
          if (!userRecord) {
            throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
          }
        } else {
          const existingByEmail = await db.users.findByEmail(assertion.email);
          if (existingByEmail) {
            if (provider.allowVerifiedEmailAutoLink !== true) {
              throw new import_sea_auth2.SeaAuthAuthenticationError(
                "AUTH_EMAIL_ALREADY_EXISTS",
                "An account with this email already exists and SAML auto-linking is disabled."
              );
            }
            userRecord = existingByEmail;
          } else {
            if (provider.autoProvision === false) {
              throw new import_sea_auth2.SeaAuthAuthenticationError(
                "AUTH_USER_NOT_FOUND",
                "SAML Just-In-Time (JIT) provisioning is disabled."
              );
            }
            userRecord = await db.users.create({
              id: (0, import_sea_auth2.generateId)("usr"),
              email: assertion.email,
              emailVerified: true,
              name: assertion.name,
              passwordHash: null,
              passwordUpdatedAt: null,
              metadata: {
                samlProviderId: provider.id,
                samlGroups: [...assertion.groups],
                ...provider.organizationId ? { organizationId: provider.organizationId } : {}
              }
            });
            isNewUser = true;
          }
          await accountsRepo.create({
            id: (0, import_sea_auth2.generateId)("acc"),
            userId: userRecord.id,
            providerId: samlProviderKey,
            accountId: assertion.nameId,
            scope: assertion.groups.join(" ") || null
          });
        }
        const safeRelay = input.relayState !== void 0 ? (0, import_sea_auth2.validateRedirectUrl)(input.relayState, ctx.config.trustedOrigins) : matchedRequest?.relayState;
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: {
            authMethod: samlProviderKey,
            samlAssertionId: assertion.assertionId,
            ...provider.organizationId ? { organizationId: provider.organizationId } : {}
          }
        });
        await ctx.events.emit("saml:login_succeeded", {
          providerId: provider.id,
          userId: userRecord.id,
          assertionId: assertion.assertionId,
          ...provider.organizationId ? { organizationId: provider.organizationId } : {},
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return {
          providerId: provider.id,
          user: (0, import_sea_auth2.toPublicUser)(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          assertion,
          ...safeRelay !== void 0 ? { relayState: safeRelay } : {}
        };
      }
    };
    extensionRef = ext;
    return ext;
  }
  async function extractAcsBody(req) {
    const contentType = (req.headers.get("content-type") ?? "").toLowerCase();
    const rawText = await req.text();
    if (contentType.includes("application/x-www-form-urlencoded")) {
      const form = new URLSearchParams(rawText);
      const relay2 = form.get("RelayState") ?? form.get("relayState") ?? void 0;
      return {
        samlResponse: form.get("SAMLResponse") ?? form.get("samlResponse") ?? "",
        ...relay2 !== void 0 ? { relayState: relay2 } : {}
      };
    }
    const parsed = rawText.trim() ? JSON.parse(rawText) : {};
    const relay = typeof parsed["RelayState"] === "string" ? parsed["RelayState"] : typeof parsed["relayState"] === "string" ? parsed["relayState"] : void 0;
    const samlResp = typeof parsed["SAMLResponse"] === "string" ? parsed["SAMLResponse"] : typeof parsed["samlResponse"] === "string" ? parsed["samlResponse"] : "";
    return {
      samlResponse: samlResp,
      ...relay !== void 0 ? { relayState: relay } : {}
    };
  }
  function buildProviderRoutes(providerId) {
    return [
      {
        method: "GET",
        path: `/saml/${providerId}/metadata`,
        description: `SAML 2.0 SP Metadata XML for provider ${providerId}`,
        handler: async () => {
          const xml = extensionRef.getSpMetadataXml(providerId);
          return new Response(xml, {
            status: 200,
            headers: {
              "content-type": "application/samlmetadata+xml; charset=utf-8",
              "cache-control": "public, max-age=300"
            }
          });
        }
      },
      {
        method: "GET",
        path: `/saml/${providerId}/login`,
        description: `Initiate SP-initiated SAML 2.0 AuthnRequest redirect for provider ${providerId}`,
        handler: async (reqCtx) => {
          const relayState = reqCtx.url.searchParams.get("RelayState") ?? reqCtx.url.searchParams.get("redirectTo") ?? void 0;
          const started = await extensionRef.createAuthnRequest({
            providerId,
            ...relayState !== void 0 ? { relayState } : {}
          });
          return new Response(null, {
            status: 302,
            headers: {
              location: started.redirectUrl,
              "cache-control": "no-store"
            }
          });
        }
      },
      {
        method: "POST",
        path: `/saml/${providerId}/acs`,
        description: `SAML 2.0 Assertion Consumer Service (HTTP-POST binding) for provider ${providerId}`,
        handler: async (reqCtx) => {
          const payload = await extractAcsBody(reqCtx.request);
          const result = await extensionRef.handleAcsCallback({
            providerId,
            samlResponse: payload.samlResponse,
            ...payload.relayState !== void 0 ? { relayState: payload.relayState } : {},
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          if (result.relayState) {
            return new Response(null, {
              status: 302,
              headers: {
                location: result.relayState,
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            });
          }
          return jsonResponse(
            {
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              assertion: result.assertion
            },
            200,
            { "set-cookie": result.setCookie }
          );
        }
      }
    ];
  }
  const routes = [];
  if (enableRoutes) {
    for (const p of providers.values()) {
      routes.push(...buildProviderRoutes(p.id));
    }
  }
  return (0, import_sea_auth2.definePlugin)({
    id: "saml",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    routes,
    extend: createExtension,
    ...enableRoutes ? {
      hooks: {
        async onRequest(reqCtx, pluginCtx) {
          const base = pluginCtx.config.basePath === "/" ? "" : pluginCtx.config.basePath;
          const rel = reqCtx.url.pathname.slice(base.length);
          const match = /^\/saml\/([a-z0-9][a-z0-9_-]{0,31})\/(metadata|login|acs)\/?$/.exec(rel);
          if (!match) return void 0;
          const pid = match[1];
          const action = match[2];
          if (!providers.has(pid)) return void 0;
          const registered = buildProviderRoutes(pid);
          const targetPath = `/saml/${pid}/${action}`;
          const route = registered.find((r) => r.method === reqCtx.method && r.path === targetPath);
          if (!route) return void 0;
          try {
            return await route.handler(reqCtx, pluginCtx);
          } catch (err) {
            if (err instanceof import_sea_auth2.SeaAuthError) {
              return jsonResponse(err.toPublicJSON(), err.status);
            }
            return jsonResponse(
              { error: { code: "AUTH_TOKEN_INVALID", message: "SAML request failed." } },
              400
            );
          }
        }
      }
    } : {}
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  EXC_C14N_URI,
  SAML2_ASSERTION_NS,
  SAML2_PROTOCOL_NS,
  XMLDSIG_NS,
  canonicalizeExclusive,
  createEntraSamlProvider,
  createGoogleWorkspaceSamlProvider,
  createMemorySamlReplayStore,
  createMemorySamlRequestStore,
  createOktaSamlProvider,
  exportPublicKeyAsPem,
  parseAndVerifySamlResponse,
  parseStrictXml,
  samlPlugin,
  signSamlAssertionInResponseXml,
  verifySamlXmlDocument
});
//# sourceMappingURL=index.cjs.map

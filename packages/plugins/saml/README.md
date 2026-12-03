# @sea-auth/saml

Enterprise SAML 2.0 Service Provider plugin for Sea Auth with Okta, Microsoft Entra ID, and Google Workspace presets.

- 100% Web Standard Edge compatible (zero `node:*` runtime dependencies, Web Crypto RSA-SHA256 / ECDSA-SHA256 + pure TypeScript Exclusive C14N)
- Anti-XXE strict XML parser blocking `<!DOCTYPE>`, `<!ENTITY>`, and malformed trees
- Comprehensive XML Signature Wrapping (XSW1–XSW8) defenses: unique ID uniqueness enforcement, single Response & single Assertion validation, `#URI` Reference pinning, safe transform allowlist, and strictly scoped claim extraction
- Replay-immune Assertion ID cache and single-use SP-initiated `InResponseTo` request binding
- Built-in presets for **Okta**, **Microsoft Entra ID**, and **Google Workspace**, plus SP Metadata XML generation (`/saml/:providerId/metadata`)

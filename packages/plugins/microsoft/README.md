# @sea-auth/microsoft

Official Microsoft Entra ID (Azure AD) OAuth 2.0 & OIDC provider plugin for [Sea Auth](../../core).

## Features

- Mandatory PKCE (`S256`) and OIDC `nonce` verification via `@sea-auth/oauth`
- Configurable `tenant` (`common`, `organizations`, `consumers`, or specific tenant UUID)
- Cryptographic ID token verification via tenant JWKS + Microsoft Graph profile resolution

## Quick Start

```ts
import { SeaAuth } from 'sea-auth';
import { oauthPlugin } from '@sea-auth/oauth';
import { microsoftPlugin } from '@sea-auth/microsoft';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
  plugins: [
    oauthPlugin(),
    microsoftPlugin({
      clientId: process.env.MICROSOFT_CLIENT_ID!,
      clientSecret: process.env.MICROSOFT_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/microsoft/callback',
      tenant: 'common',
    }),
  ],
});
```

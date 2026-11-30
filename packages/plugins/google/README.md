# @sea-auth/google

Official Google OAuth 2.0 & OpenID Connect (OIDC) provider plugin for [Sea Auth](../../core).

## Features

- Mandatory PKCE (`S256`) and single-use `state` / `nonce` protection via `@sea-auth/oauth`
- OIDC ID token cryptographic verification against Google JWKS
- Configurable scopes, `access_type`, `prompt`, and Google Workspace `hd` restriction

## Quick Start

```ts
import { SeaAuth } from 'sea-auth';
import { oauthPlugin } from '@sea-auth/oauth';
import { googlePlugin } from '@sea-auth/google';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
  plugins: [
    oauthPlugin(),
    googlePlugin({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/google/callback',
    }),
  ],
});
```

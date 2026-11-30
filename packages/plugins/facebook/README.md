# @sea-auth/facebook

Official Facebook / Meta OAuth 2.0 provider plugin for [Sea Auth](../../core).

## Features

- Mandatory PKCE (`S256`) and single-use `state` verification via `@sea-auth/oauth`
- Automatic HMAC-SHA256 `appsecret_proof` signing on Graph API calls when `clientSecret` is provided
- Configurable Graph API version and profile fields

## Quick Start

```ts
import { SeaAuth } from 'sea-auth';
import { oauthPlugin } from '@sea-auth/oauth';
import { facebookPlugin } from '@sea-auth/facebook';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
  plugins: [
    oauthPlugin(),
    facebookPlugin({
      clientId: process.env.FACEBOOK_APP_ID!,
      clientSecret: process.env.FACEBOOK_APP_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/facebook/callback',
    }),
  ],
});
```

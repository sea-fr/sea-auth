# @sea-auth/github

Official GitHub OAuth 2.0 provider plugin for [Sea Auth](../../core).

## Features

- Mandatory PKCE (`S256`) and single-use `state` verification via `@sea-auth/oauth`
- Automatic primary verified email resolution via GitHub `/user/emails` endpoint when profile email is private
- Supports GitHub Enterprise Server via custom `baseUrl` / `apiBaseUrl`

## Quick Start

```ts
import { SeaAuth } from 'sea-auth';
import { oauthPlugin } from '@sea-auth/oauth';
import { githubPlugin } from '@sea-auth/github';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
  plugins: [
    oauthPlugin(),
    githubPlugin({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/github/callback',
    }),
  ],
});
```

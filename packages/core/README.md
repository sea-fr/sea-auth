# sea-auth

Core engine for the Sea Auth TypeScript authentication framework.

## Highlights

- Zero runtime dependencies
- Strict TypeScript mode (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)
- Secure-by-default configuration with secret redaction
- OWASP-safe error hierarchy and serialization
- Strictly typed, error-isolated event bus with declaration merging
- Deterministic DAG plugin manager with cycle detection, semver checks, route collision guards, and LIFO teardown

## Usage

```ts
import { SeaAuth, definePlugin } from 'sea-auth';

const auth = SeaAuth({
  appName: 'Sea App',
  secret: process.env.SEA_AUTH_SECRET,
  trustedOrigins: ['https://app.example.com'],
});

await auth.init();
```

## License

MIT

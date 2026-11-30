/**
 * Sea Auth — Standalone Zee (@zee-js/zee + @sea-auth/zee) Example
 *
 * Demonstrates:
 * 1. Sea Auth initialization with database adapter & RBAC plugin
 * 2. Registering `zeeSeaAuth(auth)` plugin on a Zee app
 * 3. Sign-up (`POST /api/auth/sign-up`)
 * 4. Sign-in (`POST /api/auth/sign-in`)
 * 5. Derived `ctx.user`, `ctx.session`, and `ctx.auth` (`GET /api/me`)
 * 6. Protected routes via `beforeHandle: [requireZeeAuth(auth)]` and route macros `{ auth: true, roles: ['admin'] }`
 * 7. Sign-out (`POST /api/auth/sign-out`)
 */

import { createZeeExampleApp } from '../../packages/integrations/zee/examples/zee-auth.js';

export { createZeeExampleApp };

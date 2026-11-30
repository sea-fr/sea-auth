/**
 * Sea Auth — Standalone ForgeJS (@forge-fr/http + @sea-auth/forge-fr) Example
 *
 * Demonstrates:
 * 1. Sea Auth initialization with database adapter & RBAC plugin
 * 2. Mounting Sea Auth on a ForgeHttpApp (`mountForgeAuth`)
 * 3. Sign-up (`POST /api/auth/sign-up`)
 * 4. Sign-in (`POST /api/auth/sign-in`)
 * 5. Current user & session inspection (`GET /api/me`)
 * 6. Protected route (`requireForgeAuth`)
 * 7. Role & permission guard (`requireForgeRole`, `requireForgePermission`)
 * 8. Sign-out (`POST /api/auth/sign-out`)
 */

import { createForgeExampleApp } from '../../packages/integrations/forge-fr/examples/forgejs-auth.js';

export { createForgeExampleApp };

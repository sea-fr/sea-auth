// Core Version
export { SEA_AUTH_VERSION } from './version';

// Core Engine
export {
  SeaAuth,
  SeaAuthEngine,
  type EngineState,
  type SeaAuthDiagnostics,
} from './engine/sea-auth';

// Core Authentication Services & Types (Phase 2)
export {
  CoreAuthService,
  type AuthServiceDeps,
  type ChangePasswordInput,
  type ChangePasswordResult,
  type DeleteAccountInput,
  type DeleteAccountResult,
  type RequestEmailVerificationInput,
  type RequestPasswordResetInput,
  type RequestPasswordResetResult,
  type ResetPasswordInput,
  type ResetPasswordResult,
  type RevokeAllSessionsInput,
  type RevokeSessionInput,
  type SignInInput,
  type SignInResult,
  type SignOutResult,
  type SignUpInput,
  type SignUpResult,
  type UpdateAccountInput,
  type VerifyEmailInput,
  type VerifyEmailResult,
} from './auth/auth-service';
export {
  SessionManager,
  type CreateSessionOptions,
  type CreatedSessionResult,
  type RefreshSessionInput,
  type RefreshedSessionResult,
  type SessionLookupInput,
  type SessionManagerDeps,
  type ValidatedSessionResult,
} from './auth/session-manager';
export {
  normalizeAndValidateEmail,
  normalizeName,
  parseDeviceInfo,
  sanitizeMetadata,
} from './auth/validators';

// Database Contracts & Built-in Memory Adapter
export {
  isCoreDatabaseAdapter,
  toPublicSession,
  toPublicUser,
  type AccountRepository,
  type CoreDatabaseAdapter,
  type CreateAccountInput,
  type CreateSessionInput,
  type CreateUserInput,
  type CreateVerificationTokenInput,
  type SessionRepository,
  type UpdateAccountRecordInput,
  type UpdateSessionInput,
  type UpdateUserInput,
  type UserRepository,
  type VerificationTokenRepository,
} from './database/adapter';
export { createMemoryAdapter } from './database/memory-adapter';

// Security & Cryptography Primitives
export {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  constantTimeEqual,
  generateId,
  generateRandomBytes,
  generateSecureToken,
  hashTokenVerifier,
  sha256Hex,
} from './security/crypto';
export {
  Argon2idPasswordHasher,
  createArgon2idHasher,
  validatePasswordPolicy,
  type Argon2idParams,
  type PasswordHasher,
  type PasswordPolicyRules,
} from './security/password';
export {
  extractSessionToken,
  parseCookies,
  readHeader,
  serializeClearCookie,
  serializeSessionCookie,
  type HeadersInput,
} from './security/cookies';
export {
  generateCsrfToken,
  validateRedirectUrl,
  validateRequestOrigin,
  verifyCsrfToken,
} from './security/request-guard';
export {
  BruteForceGuard,
  MemoryRateLimitStore,
  type LockoutCheckResult,
  type LockoutPolicy,
  type RateLimitHitResult,
  type RateLimitStore,
} from './security/rate-limiter';

// Configuration System
export {
  MIN_SECRET_LENGTH,
  OWASP_ARGON2ID_DEFAULTS,
  OWASP_ARGON2ID_MINIMUMS,
  defineConfig,
  redactConfig,
  resolveConfig,
  type Argon2idConfig,
  type CookieConfig,
  type EmailAndPasswordConfig,
  type EmailDeliveryContext,
  type EmailHooksConfig,
  type PasswordConfig,
  type RateLimitConfig,
  type RedactedSeaAuthConfig,
  type ResolvedSeaAuthConfig,
  type SeaAuthConfig,
  type SecurityConfig,
  type SessionConfig,
  type TokensConfig,
} from './config/config';
export {
  MAX_DURATION_SECONDS,
  parseDurationToSeconds,
  type ParseDurationBounds,
} from './config/duration';

// Error System
export {
  ERROR_CATALOG,
  type ErrorDescriptor,
  type SeaAuthErrorCategory,
  type SeaAuthErrorCode,
} from './errors/error-codes';
export {
  SeaAuthAuthenticationError,
  SeaAuthAuthorizationError,
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  SeaAuthError,
  SeaAuthPluginError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  isSeaAuthError,
  toSeaAuthError,
  type PublicErrorPayload,
  type SeaAuthErrorOptions,
} from './errors/sea-auth-error';

// Event System
export {
  SeaAuthEventBus,
  createEventBus,
  type EmitResult,
  type EventBusOptions,
  type SeaAuthBuiltInEvents,
  type SeaAuthCustomEvents,
  type SeaAuthEventListener,
  type SeaAuthEventMap,
  type SeaAuthEventName,
} from './events/event-bus';

// Plugin Architecture
export {
  PluginManager,
  type PluginManagerOptions,
  type PluginSummary,
} from './plugins/plugin-manager';
export {
  definePlugin,
  type AnySeaAuthPlugin,
  type PluginActionContext,
  type PluginContext,
  type PluginLifecycleHooks,
  type PluginRouteDefinition,
  type RegisteredPluginRoute,
  type SeaAuthPlugin,
} from './plugins/types';
export { parseSemver, satisfiesSemverRange } from './plugins/semver';

// Shared Types
export type {
  AccountRecord,
  AuthRequestContext,
  CookieSameSite,
  DatabaseAdapterContract,
  DeepReadonly,
  DeviceInfo,
  DurationInput,
  DurationString,
  HttpMethod,
  MaybePromise,
  PublicSession,
  PublicUser,
  RuntimeEnvironment,
  SeaAuthLogger,
  SessionRecord,
  UserRecord,
  VerificationTokenPurpose,
  VerificationTokenRecord,
} from './types/common';

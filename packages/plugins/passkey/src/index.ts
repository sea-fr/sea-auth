import {
  SeaAuthAuthenticationError,
  SeaAuthConfigError,
  SeaAuthError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  SessionManager,
  definePlugin,
  generateId,
  generateSecureToken,
  isCoreDatabaseAdapter,
  toPublicUser,
  type CoreDatabaseAdapter,
  type MaybePromise,
  type PluginContext,
  type PublicSession,
  type PublicUser,
  type SeaAuthPlugin,
} from 'sea-auth';
import {
  verifyAuthenticatorData,
  verifyClientDataJSON,
  verifyWebAuthnAssertionSignature,
  type PasskeyAlgorithm,
} from './webauthn';

export {
  base64UrlToBytes,
  normalizeEcdsaP256Signature,
  verifyAuthenticatorData,
  verifyClientDataJSON,
  verifyWebAuthnAssertionSignature,
  type ParsedAuthenticatorData,
  type ParsedClientData,
  type PasskeyAlgorithm,
} from './webauthn';

export interface PasskeyCredentialRecord {
  readonly id: string;
  readonly credentialId: string;
  readonly userId: string;
  readonly publicKeySpki: string;
  readonly algorithm: PasskeyAlgorithm;
  readonly signCount: number;
  readonly deviceName: string;
  readonly transports: readonly string[];
  readonly backupEligible: boolean;
  readonly backupState: boolean;
  readonly createdAt: Date;
  readonly lastUsedAt: Date | null;
}

export interface PasskeyChallengeRecord {
  readonly id: string;
  readonly challenge: string;
  readonly ceremony: 'registration' | 'authentication';
  readonly userId?: string;
  readonly expiresAt: Date;
}

export interface PasskeyStore {
  saveChallenge(record: PasskeyChallengeRecord): MaybePromise<void>;
  consumeChallenge(id: string, now: Date): MaybePromise<PasskeyChallengeRecord | null>;
  saveCredential(record: PasskeyCredentialRecord): MaybePromise<void>;
  findCredentialById(credentialId: string): MaybePromise<PasskeyCredentialRecord | null>;
  listCredentialsByUser(userId: string): MaybePromise<readonly PasskeyCredentialRecord[]>;
  updateCredential(
    credentialId: string,
    patch: Partial<Pick<PasskeyCredentialRecord, 'signCount' | 'deviceName' | 'lastUsedAt' | 'backupState'>>
  ): MaybePromise<PasskeyCredentialRecord | null>;
  deleteCredential(credentialId: string, userId: string): MaybePromise<boolean>;
}

export interface PasskeyPluginOptions {
  /** Relying Party ID (domain without scheme/port, e.g. `"example.com"` or `"localhost"`). */
  readonly rpId: string;
  /** Human-readable Relying Party display name. */
  readonly rpName: string;
  /** Allowed exact WebAuthn origins (e.g. `["https://app.example.com"]`). Defaults to `auth.config.trustedOrigins`. */
  readonly expectedOrigins?: readonly string[];
  readonly userVerification?: 'required' | 'preferred' | 'discouraged';
  /** Challenge TTL in seconds. Default: `300` (5 minutes). */
  readonly challengeTtlSeconds?: number;
  readonly store?: PasskeyStore;
}

export interface PublicPasskeySummary {
  readonly id: string;
  readonly credentialId: string;
  readonly deviceName: string;
  readonly algorithm: PasskeyAlgorithm;
  readonly transports: readonly string[];
  readonly backupEligible: boolean;
  readonly backupState: boolean;
  readonly createdAt: Date;
  readonly lastUsedAt: Date | null;
}

export interface RegistrationVerificationInput {
  readonly userId: string;
  readonly challengeId: string;
  readonly credentialId: string;
  readonly publicKeySpki: string;
  readonly algorithm: PasskeyAlgorithm;
  readonly clientDataJSON: string;
  readonly authenticatorData: string;
  readonly deviceName?: string;
  readonly transports?: readonly string[];
}

export interface AuthenticationVerificationInput {
  readonly challengeId: string;
  readonly credentialId: string;
  readonly clientDataJSON: string;
  readonly authenticatorData: string;
  readonly signature: string;
  readonly ipAddress?: string;
  readonly userAgent?: string;
}

export interface PasskeyAuthenticationResult {
  readonly user: PublicUser;
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
  readonly passkey: PublicPasskeySummary;
}

export type PasskeyExtension = {
  generateRegistrationOptions(input: {
    readonly userId: string;
    readonly userName?: string;
    readonly userDisplayName?: string;
  }): Promise<{
    readonly challengeId: string;
    readonly options: {
      readonly challenge: string;
      readonly rp: { readonly id: string; readonly name: string };
      readonly user: { readonly id: string; readonly name: string; readonly displayName: string };
      readonly pubKeyCredParams: ReadonlyArray<{ readonly type: 'public-key'; readonly alg: PasskeyAlgorithm }>;
      readonly timeout: number;
      readonly attestation: 'none';
      readonly authenticatorSelection: {
        readonly residentKey: 'preferred';
        readonly userVerification: 'required' | 'preferred' | 'discouraged';
      };
      readonly excludeCredentials: ReadonlyArray<{ readonly type: 'public-key'; readonly id: string }>;
    };
  }>;
  verifyRegistration(input: RegistrationVerificationInput): Promise<PublicPasskeySummary>;
  generateAuthenticationOptions(input?: { readonly userId?: string }): Promise<{
    readonly challengeId: string;
    readonly options: {
      readonly challenge: string;
      readonly rpId: string;
      readonly timeout: number;
      readonly userVerification: 'required' | 'preferred' | 'discouraged';
      readonly allowCredentials: ReadonlyArray<{ readonly type: 'public-key'; readonly id: string }>;
    };
  }>;
  verifyAuthentication(input: AuthenticationVerificationInput): Promise<PasskeyAuthenticationResult>;
  listPasskeys(userId: string): Promise<readonly PublicPasskeySummary[]>;
  renamePasskey(userId: string, credentialId: string, deviceName: string): Promise<PublicPasskeySummary | null>;
  deletePasskey(userId: string, credentialId: string): Promise<boolean>;
}

function toSummary(rec: PasskeyCredentialRecord): PublicPasskeySummary {
  return {
    id: rec.id,
    credentialId: rec.credentialId,
    deviceName: rec.deviceName,
    algorithm: rec.algorithm,
    transports: [...rec.transports],
    backupEligible: rec.backupEligible,
    backupState: rec.backupState,
    createdAt: rec.createdAt,
    lastUsedAt: rec.lastUsedAt,
  };
}

export function createMemoryPasskeyStore(): PasskeyStore {
  const challenges = new Map<string, PasskeyChallengeRecord>();
  const credentials = new Map<string, PasskeyCredentialRecord>();

  return {
    saveChallenge: (rec) => {
      challenges.set(rec.id, rec);
    },
    consumeChallenge: (id, now) => {
      const existing = challenges.get(id);
      if (!existing) return null;
      challenges.delete(id);
      if (existing.expiresAt.getTime() <= now.getTime()) return null;
      return existing;
    },
    saveCredential: (rec) => {
      credentials.set(rec.credentialId, rec);
    },
    findCredentialById: (credId) => credentials.get(credId) ?? null,
    listCredentialsByUser: (userId) =>
      Array.from(credentials.values()).filter((c) => c.userId === userId),
    updateCredential: (credId, patch) => {
      const existing = credentials.get(credId);
      if (!existing) return null;
      const updated: PasskeyCredentialRecord = { ...existing, ...patch };
      credentials.set(credId, updated);
      return updated;
    },
    deleteCredential: (credId, userId) => {
      const existing = credentials.get(credId);
      if (!existing || existing.userId !== userId) return false;
      credentials.delete(credId);
      return true;
    },
  };
}

/**
 * Official WebAuthn / FIDO2 Passkey & Device Management plugin for Sea Auth.
 */
export function passkeyPlugin(
  options: PasskeyPluginOptions
): SeaAuthPlugin<'passkey', PasskeyPluginOptions, PasskeyExtension> {
  const store = options.store ?? createMemoryPasskeyStore();
  const userVerification = options.userVerification ?? 'preferred';
  const challengeTtlSeconds = options.challengeTtlSeconds ?? 300;

  let runtimeCtx: PluginContext | undefined;
  let sessionManager: SessionManager | undefined;
  let extensionRef: PasskeyExtension | undefined;

  function requireRuntime(): {
    ctx: PluginContext;
    db: CoreDatabaseAdapter;
    sessions: SessionManager;
    expectedOrigins: readonly string[];
  } {
    if (!runtimeCtx || !sessionManager) {
      throw new SeaAuthConfigError('ENGINE_NOT_INITIALIZED', 'Passkey plugin is not initialized.');
    }
    const db = runtimeCtx.config.database;
    if (!isCoreDatabaseAdapter(db)) {
      throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'Passkey plugin requires a CoreDatabaseAdapter.');
    }
    const expectedOrigins =
      options.expectedOrigins && options.expectedOrigins.length > 0
        ? options.expectedOrigins
        : runtimeCtx.config.trustedOrigins;
    return { ctx: runtimeCtx, db, sessions: sessionManager, expectedOrigins };
  }

  async function requireAuthenticatedUser(headers: Headers): Promise<{ userId: string; email: string; name: string | null }> {
    const { sessions } = requireRuntime();
    const current = await sessions.validateSession({ headers });
    if (!current) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }
    return { userId: current.user.id, email: current.user.email, name: current.user.name };
  }

  function createExtension(ctx: PluginContext): PasskeyExtension {
    runtimeCtx = ctx;
    sessionManager = new SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!isCoreDatabaseAdapter(db)) {
          throw new SeaAuthError('DATABASE_NOT_CONFIGURED', 'Passkey plugin requires a CoreDatabaseAdapter.');
        }
        return db;
      },
      events: ctx.events,
    });

    const ext: PasskeyExtension = {
      async generateRegistrationOptions(input) {
        const { db } = requireRuntime();
        const user = await db.users.findById(input.userId);
        if (!user) {
          throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
        }

        const existing = await store.listCredentialsByUser(user.id);
        const challengeId = generateId('pkc');
        const challenge = generateSecureToken(32);

        await store.saveChallenge({
          id: challengeId,
          challenge,
          ceremony: 'registration',
          userId: user.id,
          expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
        });

        return {
          challengeId,
          options: {
            challenge,
            rp: { id: options.rpId, name: options.rpName },
            user: {
              id: user.id,
              name: input.userName ?? user.email,
              displayName: input.userDisplayName ?? user.name ?? user.email,
            },
            pubKeyCredParams: [
              { type: 'public-key', alg: -7 },
              { type: 'public-key', alg: -257 },
            ],
            timeout: challengeTtlSeconds * 1000,
            attestation: 'none',
            authenticatorSelection: {
              residentKey: 'preferred',
              userVerification,
            },
            excludeCredentials: existing.map((c) => ({ type: 'public-key', id: c.credentialId })),
          },
        };
      },

      async verifyRegistration(input) {
        const { expectedOrigins } = requireRuntime();
        const challengeRec = await store.consumeChallenge(input.challengeId, new Date());
        if (
          !challengeRec ||
          challengeRec.ceremony !== 'registration' ||
          challengeRec.userId !== input.userId
        ) {
          throw new SeaAuthSecurityError('SECURITY_CSRF_FAILED', 'Passkey registration challenge is invalid or expired.');
        }

        verifyClientDataJSON({
          clientDataJSONBase64Url: input.clientDataJSON,
          expectedType: 'webauthn.create',
          expectedChallenge: challengeRec.challenge,
          expectedOrigins,
        });

        const { parsed: authData } = await verifyAuthenticatorData({
          authenticatorDataBase64Url: input.authenticatorData,
          expectedRpId: options.rpId,
          requireUserVerification: userVerification === 'required',
        });

        const existing = await store.findCredentialById(input.credentialId);
        if (existing) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'This passkey credential is already registered.');
        }

        const record: PasskeyCredentialRecord = {
          id: generateId('psk'),
          credentialId: input.credentialId,
          userId: input.userId,
          publicKeySpki: input.publicKeySpki,
          algorithm: input.algorithm,
          signCount: authData.signCount,
          deviceName: (input.deviceName ?? 'Passkey Device').trim().slice(0, 80),
          transports: input.transports ? [...input.transports] : ['internal'],
          backupEligible: authData.backupEligible,
          backupState: authData.backupState,
          createdAt: new Date(),
          lastUsedAt: null,
        };

        await store.saveCredential(record);
        return toSummary(record);
      },

      async generateAuthenticationOptions(input) {
        const allowList = input?.userId ? await store.listCredentialsByUser(input.userId) : [];
        const challengeId = generateId('pka');
        const challenge = generateSecureToken(32);

        await store.saveChallenge({
          id: challengeId,
          challenge,
          ceremony: 'authentication',
          ...(input?.userId !== undefined ? { userId: input.userId } : {}),
          expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
        });

        return {
          challengeId,
          options: {
            challenge,
            rpId: options.rpId,
            timeout: challengeTtlSeconds * 1000,
            userVerification,
            allowCredentials: allowList.map((c) => ({ type: 'public-key', id: c.credentialId })),
          },
        };
      },

      async verifyAuthentication(input) {
        const { db, sessions, expectedOrigins } = requireRuntime();
        const challengeRec = await store.consumeChallenge(input.challengeId, new Date());
        if (!challengeRec || challengeRec.ceremony !== 'authentication') {
          throw new SeaAuthSecurityError('SECURITY_CSRF_FAILED', 'Passkey authentication challenge is invalid or expired.');
        }

        const credential = await store.findCredentialById(input.credentialId);
        if (!credential) {
          throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
        }

        if (challengeRec.userId && credential.userId !== challengeRec.userId) {
          throw new SeaAuthAuthenticationError('AUTH_INVALID_CREDENTIALS');
        }

        const { rawBytes: clientDataBytes } = verifyClientDataJSON({
          clientDataJSONBase64Url: input.clientDataJSON,
          expectedType: 'webauthn.get',
          expectedChallenge: challengeRec.challenge,
          expectedOrigins,
        });

        const { rawBytes: authenticatorDataBytes, parsed: authData } = await verifyAuthenticatorData({
          authenticatorDataBase64Url: input.authenticatorData,
          expectedRpId: options.rpId,
          requireUserVerification: userVerification === 'required',
        });

        // Cryptographic signature verification (ES256 / RS256)
        const sigValid = await verifyWebAuthnAssertionSignature({
          publicKeySpkiBase64Url: credential.publicKeySpki,
          algorithm: credential.algorithm,
          authenticatorDataBytes,
          clientDataBytes,
          signatureBase64Url: input.signature,
        });

        if (!sigValid) {
          throw new SeaAuthAuthenticationError(
            'AUTH_INVALID_CREDENTIALS',
            'Passkey cryptographic signature verification failed.'
          );
        }

        // W3C WebAuthn clone detection: if either stored or new signCount > 0, counter MUST strictly increase
        if ((credential.signCount > 0 || authData.signCount > 0) && authData.signCount <= credential.signCount) {
          throw new SeaAuthSecurityError(
            'SECURITY_SUSPICIOUS_ACTIVITY',
            'Passkey authenticator signature counter did not advance (possible cloned authenticator).'
          );
        }

        const updatedCred =
          (await store.updateCredential(credential.credentialId, {
            signCount: authData.signCount,
            backupState: authData.backupState,
            lastUsedAt: new Date(),
          })) ?? credential;

        const userRecord = await db.users.findById(credential.userId);
        if (!userRecord) {
          throw new SeaAuthAuthenticationError('AUTH_USER_NOT_FOUND');
        }

        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...(input.ipAddress !== undefined ? { ipAddress: input.ipAddress } : {}),
          ...(input.userAgent !== undefined ? { userAgent: input.userAgent } : {}),
          metadata: {
            authMethod: 'passkey',
            passkeyId: updatedCred.id,
            deviceName: updatedCred.deviceName,
          },
        });

        return {
          user: toPublicUser(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          passkey: toSummary(updatedCred),
        };
      },

      async listPasskeys(userId: string) {
        const rows = await store.listCredentialsByUser(userId);
        return rows.map(toSummary);
      },

      async renamePasskey(userId: string, credentialId: string, deviceName: string) {
        const existing = await store.findCredentialById(credentialId);
        if (!existing || existing.userId !== userId) return null;
        const cleanName = deviceName.trim().slice(0, 80);
        if (!cleanName) {
          throw new SeaAuthValidationError('VALIDATION_FAILED', 'Device name cannot be empty.');
        }
        const updated = await store.updateCredential(credentialId, { deviceName: cleanName });
        return updated ? toSummary(updated) : null;
      },

      async deletePasskey(userId: string, credentialId: string) {
        return store.deleteCredential(credentialId, userId);
      },
    };

    extensionRef = ext;
    return ext;
  }

  return definePlugin({
    id: 'passkey',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    options,
    validateConfig(opts) {
      if (!opts?.rpId || opts.rpId.trim().length === 0) {
        throw new SeaAuthConfigError('CONFIG_INVALID', 'Passkey plugin requires a non-empty "rpId".');
      }
      if (!opts?.rpName || opts.rpName.trim().length === 0) {
        throw new SeaAuthConfigError('CONFIG_INVALID', 'Passkey plugin requires a non-empty "rpName".');
      }
    },
    extend: createExtension,
    routes: [
      {
        method: 'POST',
        path: '/passkey/register/options',
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const result = await extensionRef!.generateRegistrationOptions({
            userId: user.userId,
            userName: user.email,
            ...(user.name ? { userDisplayName: user.name } : {}),
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/passkey/register/verify',
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (
            typeof body['challengeId'] !== 'string' ||
            typeof body['credentialId'] !== 'string' ||
            typeof body['publicKeySpki'] !== 'string' ||
            (body['algorithm'] !== -7 && body['algorithm'] !== -257) ||
            typeof body['clientDataJSON'] !== 'string' ||
            typeof body['authenticatorData'] !== 'string'
          ) {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Missing required passkey registration fields.');
          }
          const summary = await extensionRef!.verifyRegistration({
            userId: user.userId,
            challengeId: body['challengeId'],
            credentialId: body['credentialId'],
            publicKeySpki: body['publicKeySpki'],
            algorithm: body['algorithm'],
            clientDataJSON: body['clientDataJSON'],
            authenticatorData: body['authenticatorData'],
            ...(typeof body['deviceName'] === 'string' ? { deviceName: body['deviceName'] } : {}),
            ...(Array.isArray(body['transports'])
              ? { transports: body['transports'].filter((t): t is string => typeof t === 'string') }
              : {}),
          });
          return new Response(JSON.stringify({ passkey: summary }), {
            status: 201,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/passkey/authenticate/options',
        handler: async (reqCtx) => {
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          const result = await extensionRef!.generateAuthenticationOptions(
            typeof body['userId'] === 'string' ? { userId: body['userId'] } : undefined
          );
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
      {
        method: 'POST',
        path: '/passkey/authenticate/verify',
        handler: async (reqCtx) => {
          const body = (await reqCtx.request.json().catch(() => ({}))) as Record<string, unknown>;
          if (
            typeof body['challengeId'] !== 'string' ||
            typeof body['credentialId'] !== 'string' ||
            typeof body['clientDataJSON'] !== 'string' ||
            typeof body['authenticatorData'] !== 'string' ||
            typeof body['signature'] !== 'string'
          ) {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Missing required passkey assertion fields.');
          }
          const result = await extensionRef!.verifyAuthentication({
            challengeId: body['challengeId'],
            credentialId: body['credentialId'],
            clientDataJSON: body['clientDataJSON'],
            authenticatorData: body['authenticatorData'],
            signature: body['signature'],
            ...(reqCtx.ipAddress !== undefined ? { ipAddress: reqCtx.ipAddress } : {}),
            ...(reqCtx.userAgent !== undefined ? { userAgent: reqCtx.userAgent } : {}),
          });
          return new Response(
            JSON.stringify({ user: result.user, session: result.session, passkey: result.passkey }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json; charset=utf-8',
                'set-cookie': result.setCookie,
                'cache-control': 'no-store',
              },
            }
          );
        },
      },
      {
        method: 'GET',
        path: '/passkey/list',
        requireAuth: true,
        handler: async (reqCtx) => {
          const user = await requireAuthenticatedUser(reqCtx.headers);
          const passkeys = await extensionRef!.listPasskeys(user.userId);
          return new Response(JSON.stringify({ passkeys }), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          });
        },
      },
    ],
  });
}

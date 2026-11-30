import {
  CoreAuthService,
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
} from '../auth/auth-service';
import type {
  RefreshSessionInput,
  RefreshedSessionResult,
  SessionLookupInput,
  ValidatedSessionResult,
} from '../auth/session-manager';
import {
  redactConfig,
  resolveConfig,
  type RedactedSeaAuthConfig,
  type ResolvedSeaAuthConfig,
  type SeaAuthConfig,
} from '../config/config';
import { SeaAuthConfigError } from '../errors/sea-auth-error';
import { createEventBus, type SeaAuthEventBus } from '../events/event-bus';
import { PluginManager, type PluginSummary } from '../plugins/plugin-manager';
import type { AnySeaAuthPlugin, RegisteredPluginRoute } from '../plugins/types';
import type { PasswordHasher } from '../security/password';
import type {
  DeepReadonly,
  HttpMethod,
  PublicSession,
  PublicUser,
  SeaAuthLogger,
} from '../types/common';
import { SEA_AUTH_VERSION } from '../version';

export type EngineState = 'created' | 'initializing' | 'ready' | 'shutting_down' | 'closed';

export interface SeaAuthDiagnostics {
  readonly version: string;
  readonly state: EngineState;
  readonly config: RedactedSeaAuthConfig;
  readonly plugins: readonly PluginSummary[];
  readonly routes: readonly {
    readonly method: HttpMethod;
    readonly fullPath: string;
    readonly pluginId: string;
    readonly requireAuth: boolean;
  }[];
  readonly eventListenerCount: number;
}

const NOOP_LOGGER: SeaAuthLogger = Object.freeze({
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
});

/**
 * Core Sea Auth Engine instance.
 * Isolated per instance with zero global mutable state.
 */
export class SeaAuthEngine<
  const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[],
> {
  public readonly version: string = SEA_AUTH_VERSION;
  public readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  public readonly events: SeaAuthEventBus;
  public readonly plugins: PluginManager;

  private readonly authService: CoreAuthService;
  private _state: EngineState = 'created';
  private initPromise: Promise<void> | undefined;
  private readonly logger: SeaAuthLogger;

  public constructor(inputConfig: SeaAuthConfig<TPlugins> = {}) {
    this.logger = inputConfig.logger ?? NOOP_LOGGER;
    this.config = resolveConfig(inputConfig);
    this.events = createEventBus({
      onListenerError: (eventName, err) => {
        this.logger.error(`Event listener error on "${eventName}"`, {
          eventName,
          message: err instanceof Error ? err.message : String(err),
        });
      },
    });

    this.plugins = new PluginManager({
      coreVersion: this.version,
      config: this.config,
      events: this.events,
      logger: this.logger,
    });

    if (inputConfig.plugins) {
      for (const plugin of inputConfig.plugins) {
        this.plugins.register(plugin);
      }
    }

    this.authService = new CoreAuthService({
      config: this.config,
      events: this.events,
      plugins: this.plugins,
      customHasher: inputConfig.password?.hasher,
      customPasswordValidator: inputConfig.emailAndPassword?.customPasswordValidator,
      rateLimitStore: inputConfig.rateLimit?.store,
      emailHooks: inputConfig.email,
    });
  }

  public get state(): EngineState {
    return this._state;
  }

  public get passwordHasher(): PasswordHasher {
    return this.authService.getPasswordHasher();
  }

  /**
   * Initializes the Sea Auth engine, optional database adapter, and plugin dependency graph.
   * Idempotent once `ready` and deduplicates concurrent initialization calls.
   */
  public async init(): Promise<void> {
    if (this._state === 'ready') {
      return;
    }
    if (this._state === 'closed' || this._state === 'shutting_down') {
      throw new SeaAuthConfigError(
        'ENGINE_ALREADY_CLOSED',
        'Cannot initialize a Sea Auth engine instance that has already been closed.'
      );
    }
    if (this.initPromise) {
      return this.initPromise;
    }

    this._state = 'initializing';
    this.initPromise = this.performInit();
    try {
      await this.initPromise;
    } finally {
      this.initPromise = undefined;
    }
  }

  private async performInit(): Promise<void> {
    try {
      await this.events.emit('auth:init', {
        timestamp: Date.now(),
        version: this.version,
      });

      if (this.config.database?.connect) {
        await this.config.database.connect();
      }

      await this.plugins.initAll();

      this._state = 'ready';
      await this.events.emit('auth:ready', {
        timestamp: Date.now(),
        pluginCount: this.plugins.getInitOrder().length,
        routeCount: this.plugins.getRoutes().length,
      });
    } catch (err) {
      this._state = 'created';
      throw err;
    }
  }

  /**
   * Gracefully shuts down all plugins (LIFO), disconnects database adapter, and clears listeners.
   */
  public async destroy(): Promise<void> {
    if (this._state === 'closed' || this._state === 'shutting_down') {
      return;
    }

    this._state = 'shutting_down';
    await this.events.emit('auth:shutdown', { timestamp: Date.now() });

    await this.plugins.destroyAll();

    if (this.config.database?.disconnect) {
      try {
        await this.config.database.disconnect();
      } catch (err) {
        this.logger.error('Database adapter disconnect error during shutdown', {
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }

    this.events.clear();
    this._state = 'closed';
  }

  // ---------------------------------------------------------------------------
  // Core Authentication API (Phase 2)
  // ---------------------------------------------------------------------------

  public signUp(input: SignUpInput): Promise<SignUpResult> {
    this.assertNotClosed();
    return this.authService.signUp(input);
  }

  public signIn(input: SignInInput): Promise<SignInResult> {
    this.assertNotClosed();
    return this.authService.signIn(input);
  }

  public signOut(input: SessionLookupInput): Promise<SignOutResult> {
    this.assertNotClosed();
    return this.authService.signOut(input);
  }

  public getSession(input: SessionLookupInput): Promise<ValidatedSessionResult | null> {
    this.assertNotClosed();
    return this.authService.getSession(input);
  }

  public getUser(input: SessionLookupInput): Promise<PublicUser | null> {
    this.assertNotClosed();
    return this.authService.getUser(input);
  }

  public refreshSession(input: RefreshSessionInput): Promise<RefreshedSessionResult> {
    this.assertNotClosed();
    return this.authService.refreshSession(input);
  }

  public listSessions(input: SessionLookupInput): Promise<readonly PublicSession[]> {
    this.assertNotClosed();
    return this.authService.listSessions(input);
  }

  public revokeSession(input: RevokeSessionInput): Promise<boolean> {
    this.assertNotClosed();
    return this.authService.revokeSession(input);
  }

  public revokeAllSessions(input: RevokeAllSessionsInput): Promise<number> {
    this.assertNotClosed();
    return this.authService.revokeAllSessions(input);
  }

  public changePassword(input: ChangePasswordInput): Promise<ChangePasswordResult> {
    this.assertNotClosed();
    return this.authService.changePassword(input);
  }

  public requestPasswordReset(
    input: RequestPasswordResetInput
  ): Promise<RequestPasswordResetResult> {
    this.assertNotClosed();
    return this.authService.requestPasswordReset(input);
  }

  public resetPassword(input: ResetPasswordInput): Promise<ResetPasswordResult> {
    this.assertNotClosed();
    return this.authService.resetPassword(input);
  }

  public requestEmailVerification(
    input: RequestEmailVerificationInput
  ): Promise<{ readonly accepted: true }> {
    this.assertNotClosed();
    return this.authService.requestEmailVerification(input);
  }

  public verifyEmail(input: VerifyEmailInput): Promise<VerifyEmailResult> {
    this.assertNotClosed();
    return this.authService.verifyEmail(input);
  }

  public updateAccount(input: UpdateAccountInput): Promise<PublicUser> {
    this.assertNotClosed();
    return this.authService.updateAccount(input);
  }

  public deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult> {
    this.assertNotClosed();
    return this.authService.deleteAccount(input);
  }

  // ---------------------------------------------------------------------------
  // Routing, Extensions & Diagnostics
  // ---------------------------------------------------------------------------

  public getRoutes(): readonly RegisteredPluginRoute[] {
    return this.plugins.getRoutes();
  }

  public matchRoute(method: HttpMethod, pathname: string): RegisteredPluginRoute | undefined {
    return this.plugins.matchRoute(method, pathname);
  }

  public getExtension<T = unknown>(pluginId: string): T | undefined {
    return this.plugins.getExtension<T>(pluginId);
  }

  public getDiagnostics(): SeaAuthDiagnostics {
    return {
      version: this.version,
      state: this._state,
      config: redactConfig(this.config),
      plugins: this.plugins.getSummaries(),
      routes: this.plugins.getRoutes().map((r) => ({
        method: r.method,
        fullPath: r.fullPath,
        pluginId: r.pluginId,
        requireAuth: Boolean(r.requireAuth),
      })),
      eventListenerCount: this.events.listenerCount(),
    };
  }

  private assertNotClosed(): void {
    if (this._state === 'closed' || this._state === 'shutting_down') {
      throw new SeaAuthConfigError(
        'ENGINE_ALREADY_CLOSED',
        'Cannot execute authentication operations on a closed Sea Auth engine instance.'
      );
    }
  }
}

/**
 * Primary ergonomic factory for instantiating a Sea Auth Core Engine.
 */
export function SeaAuth<
  const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[],
>(config?: SeaAuthConfig<TPlugins>): SeaAuthEngine<TPlugins> {
  return new SeaAuthEngine(config);
}

import type { ResolvedSeaAuthConfig } from '../config/config';
import {
  toPublicSession,
  toPublicUser,
  type CoreDatabaseAdapter,
} from '../database/adapter';
import { SeaAuthAuthenticationError } from '../errors/sea-auth-error';
import type { SeaAuthEventBus } from '../events/event-bus';
import {
  extractSessionToken,
  readHeader,
  serializeClearCookie,
  serializeSessionCookie,
  type HeadersInput,
} from '../security/cookies';
import {
  generateId,
  generateSecureToken,
  hashTokenVerifier,
} from '../security/crypto';
import type {
  DeepReadonly,
  PublicSession,
  PublicUser,
  SessionRecord,
} from '../types/common';
import { parseDeviceInfo, sanitizeMetadata } from './validators';

export interface CreateSessionOptions {
  readonly userId: string;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
  readonly headers?: HeadersInput | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface CreatedSessionResult {
  readonly session: PublicSession;
  readonly token: string;
  readonly setCookie: string;
}

export interface ValidatedSessionResult {
  readonly session: PublicSession;
  readonly user: PublicUser;
  readonly refreshed: boolean;
  readonly setCookie?: string;
}

export interface SessionLookupInput {
  readonly headers?: HeadersInput | undefined;
  readonly sessionToken?: string | undefined;
  readonly ipAddress?: string | undefined;
  readonly userAgent?: string | undefined;
}

export interface RefreshSessionInput extends SessionLookupInput {
  /** Rotate the opaque session token (mitigates fixation & long-lived token theft). Default: false. */
  readonly rotateToken?: boolean | undefined;
}

export interface RefreshedSessionResult {
  readonly session: PublicSession;
  readonly user: PublicUser;
  readonly rotated: boolean;
  readonly token?: string;
  readonly setCookie: string;
}

export interface SessionManagerDeps {
  readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  readonly getAdapter: () => CoreDatabaseAdapter;
  readonly events: SeaAuthEventBus;
}

/**
 * Server-side session manager enforcing CSPRNG 256-bit tokens, SHA-256 verifier hashing,
 * sliding + absolute expiration, concurrent session caps, rotation, and ownership-checked revocation.
 */
export class SessionManager {
  private readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  private readonly getAdapter: () => CoreDatabaseAdapter;
  private readonly events: SeaAuthEventBus;

  public constructor(deps: SessionManagerDeps) {
    this.config = deps.config;
    this.getAdapter = deps.getAdapter;
    this.events = deps.events;
  }

  public resolveToken(input: SessionLookupInput): string | undefined {
    if (input.sessionToken && input.sessionToken.trim().length > 0) {
      return input.sessionToken.trim();
    }
    return extractSessionToken(
      input.headers,
      this.config.cookie.name,
      this.config.session.allowBearerToken
    );
  }

  public computeStoredVerifier(rawToken: string): string {
    return this.config.session.hashVerifier ? hashTokenVerifier(rawToken) : rawToken;
  }

  public extractClientMeta(input: {
    readonly headers?: HeadersInput | undefined;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
  }): { readonly ipAddress: string | null; readonly userAgent: string | null } {
    const ipAddress =
      input.ipAddress ??
      readHeader(input.headers, 'x-forwarded-for')?.split(',')[0]?.trim() ??
      readHeader(input.headers, 'x-real-ip')?.trim() ??
      null;
    const userAgent =
      input.userAgent ?? readHeader(input.headers, 'user-agent')?.trim() ?? null;
    return { ipAddress, userAgent };
  }

  /**
   * Creates a new server-side session with a fresh 256-bit CSPRNG token and enforces concurrent caps.
   */
  public async createSession(options: CreateSessionOptions): Promise<CreatedSessionResult> {
    const db = this.getAdapter();
    const now = Date.now();
    const expiresAt = new Date(now + this.config.session.expiresInSeconds * 1000);
    const absoluteExpiresAt = new Date(now + this.config.session.absoluteMaxAgeSeconds * 1000);

    const rawToken = generateSecureToken(32);
    const tokenHash = this.computeStoredVerifier(rawToken);
    const { ipAddress, userAgent } = this.extractClientMeta(options);
    const device = parseDeviceInfo(userAgent);
    const metadata = sanitizeMetadata(options.metadata);

    // Enforce maxConcurrentSessions (evict oldest sessions if limit exceeded)
    const maxConcurrent = this.config.session.maxConcurrentSessions;
    if (maxConcurrent > 0) {
      const existing = await db.sessions.findByUserId(options.userId);
      const active = existing.filter(
        (s) => !s.revokedAt && s.expiresAt.getTime() > now && s.absoluteExpiresAt.getTime() > now
      );
      if (active.length >= maxConcurrent) {
        const overflowCount = active.length - maxConcurrent + 1;
        for (let i = 0; i < overflowCount; i += 1) {
          const oldest = active[i];
          if (oldest) {
            await db.sessions.delete(oldest.id);
            await this.events.emit('session:revoked', {
              sessionId: oldest.id,
              userId: oldest.userId,
              reason: 'max_concurrent_sessions_exceeded',
              timestamp: Date.now(),
            });
          }
        }
      }
    }

    const created = await db.sessions.create({
      id: generateId('ses'),
      userId: options.userId,
      tokenHash,
      expiresAt,
      absoluteExpiresAt,
      ipAddress,
      userAgent,
      device,
      ...(metadata !== undefined ? { metadata } : {}),
    });

    const setCookie = serializeSessionCookie(
      rawToken,
      this.config.cookie,
      this.config.session.expiresInSeconds
    );

    await this.events.emit('session:created', {
      sessionId: created.id,
      userId: created.userId,
      ...(ipAddress ? { ipAddress } : {}),
      timestamp: Date.now(),
    });

    return {
      session: toPublicSession(created, true),
      token: rawToken,
      setCookie,
    };
  }

  /**
   * Validates a session token, checks revocation/sliding/absolute expiration,
   * emits suspicious context drift events if detected, and performs sliding refresh when due.
   */
  public async validateSession(
    input: SessionLookupInput
  ): Promise<ValidatedSessionResult | null> {
    const rawToken = this.resolveToken(input);
    if (!rawToken) return null;

    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) return null;

    const now = Date.now();
    if (record.revokedAt) {
      return null;
    }

    if (
      record.expiresAt.getTime() <= now ||
      record.absoluteExpiresAt.getTime() <= now
    ) {
      await db.sessions.delete(record.id);
      return null;
    }

    const user = await db.users.findById(record.userId);
    if (!user) {
      await db.sessions.delete(record.id);
      return null;
    }

    // Suspicious session drift signal (IP + User-Agent both changed abruptly)
    const { ipAddress, userAgent } = this.extractClientMeta(input);
    if (
      ipAddress &&
      userAgent &&
      record.ipAddress &&
      record.userAgent &&
      record.ipAddress !== ipAddress &&
      record.userAgent !== userAgent
    ) {
      await this.events.emit('security:suspicious', {
        reason: 'session_context_drift',
        userId: user.id,
        ipAddress,
        timestamp: now,
      });
    }

    // Sliding refresh if elapsed since lastActiveAt >= updateAgeSeconds
    let currentRecord: SessionRecord = record;
    let refreshed = false;
    let setCookie: string | undefined;

    const elapsedSeconds = (now - record.lastActiveAt.getTime()) / 1000;
    if (elapsedSeconds >= this.config.session.updateAgeSeconds) {
      const nextExpiryMs = Math.min(
        record.absoluteExpiresAt.getTime(),
        now + this.config.session.expiresInSeconds * 1000
      );
      const updated = await db.sessions.update(record.id, {
        expiresAt: new Date(nextExpiryMs),
        lastActiveAt: new Date(now),
      });
      if (updated) {
        currentRecord = updated;
        refreshed = true;
        const remainingSeconds = Math.max(0, Math.floor((nextExpiryMs - now) / 1000));
        setCookie = serializeSessionCookie(rawToken, this.config.cookie, remainingSeconds);
        await this.events.emit('session:refreshed', {
          sessionId: updated.id,
          userId: updated.userId,
          timestamp: now,
        });
      }
    }

    return {
      session: toPublicSession(currentRecord, true),
      user: toPublicUser(user),
      refreshed,
      ...(setCookie !== undefined ? { setCookie } : {}),
    };
  }

  /**
   * Explicitly refreshes a session and optionally rotates its cryptographic verifier token.
   */
  public async refreshSession(
    input: RefreshSessionInput
  ): Promise<RefreshedSessionResult> {
    const rawToken = this.resolveToken(input);
    if (!rawToken) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }

    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }

    const now = Date.now();
    if (record.revokedAt) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_REVOKED');
    }
    if (record.expiresAt.getTime() <= now || record.absoluteExpiresAt.getTime() <= now) {
      await db.sessions.delete(record.id);
      throw new SeaAuthAuthenticationError('AUTH_SESSION_EXPIRED');
    }

    const user = await db.users.findById(record.userId);
    if (!user) {
      await db.sessions.delete(record.id);
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }

    const nextExpiryMs = Math.min(
      record.absoluteExpiresAt.getTime(),
      now + this.config.session.expiresInSeconds * 1000
    );
    const remainingSeconds = Math.max(0, Math.floor((nextExpiryMs - now) / 1000));

    const rotate = Boolean(input.rotateToken);
    const nextToken = rotate ? generateSecureToken(32) : rawToken;
    const nextVerifier = rotate ? this.computeStoredVerifier(nextToken) : record.tokenHash;

    const updated = await db.sessions.update(record.id, {
      tokenHash: nextVerifier,
      expiresAt: new Date(nextExpiryMs),
      lastActiveAt: new Date(now),
    });

    if (!updated) {
      throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
    }

    const setCookie = serializeSessionCookie(nextToken, this.config.cookie, remainingSeconds);

    await this.events.emit(rotate ? 'session:rotated' : 'session:refreshed', {
      sessionId: updated.id,
      userId: updated.userId,
      timestamp: now,
    });

    return {
      session: toPublicSession(updated, true),
      user: toPublicUser(user),
      rotated: rotate,
      ...(rotate ? { token: nextToken } : {}),
      setCookie,
    };
  }

  /**
   * Revokes the current session identified by cookie/token and returns a clear-cookie header.
   */
  public async revokeByToken(
    input: SessionLookupInput,
    reason = 'sign_out'
  ): Promise<{ readonly revoked: boolean; readonly clearCookie: string }> {
    const clearCookie = serializeClearCookie(this.config.cookie);
    const rawToken = this.resolveToken(input);
    if (!rawToken) {
      return { revoked: false, clearCookie };
    }

    const db = this.getAdapter();
    const verifier = this.computeStoredVerifier(rawToken);
    const record = await db.sessions.findByTokenHash(verifier);
    if (!record) {
      return { revoked: false, clearCookie };
    }

    const deleted = await db.sessions.delete(record.id);
    if (deleted) {
      await this.events.emit('session:revoked', {
        sessionId: record.id,
        userId: record.userId,
        reason,
        timestamp: Date.now(),
      });
    }

    return { revoked: deleted, clearCookie };
  }

  /**
   * Revokes a specific session by ID, enforcing ownership so users can only revoke their own devices.
   */
  public async revokeSessionById(
    sessionId: string,
    ownerUserId: string,
    reason = 'user_revoked'
  ): Promise<boolean> {
    const db = this.getAdapter();
    const record = await db.sessions.findById(sessionId);
    if (!record || record.userId !== ownerUserId) {
      return false;
    }

    const deleted = await db.sessions.delete(record.id);
    if (deleted) {
      await this.events.emit('session:revoked', {
        sessionId: record.id,
        userId: record.userId,
        reason,
        timestamp: Date.now(),
      });
    }
    return deleted;
  }

  /**
   * Revokes all active sessions for a user (optionally preserving the current session).
   */
  public async revokeAllUserSessions(
    userId: string,
    reason = 'revoke_all',
    exceptSessionId?: string
  ): Promise<number> {
    const db = this.getAdapter();
    const existing = await db.sessions.findByUserId(userId);
    const count = await db.sessions.deleteByUserId(userId, exceptSessionId);

    const now = Date.now();
    for (const s of existing) {
      if (s.id !== exceptSessionId) {
        await this.events.emit('session:revoked', {
          sessionId: s.id,
          userId,
          reason,
          timestamp: now,
        });
      }
    }

    return count;
  }

  /**
   * Lists active non-expired sessions for a user with device metadata (stripped of tokenHash).
   */
  public async listUserSessions(
    userId: string,
    currentSessionId?: string
  ): Promise<readonly PublicSession[]> {
    const db = this.getAdapter();
    const now = Date.now();
    const records = await db.sessions.findByUserId(userId);
    return records
      .filter((s) => !s.revokedAt && s.expiresAt.getTime() > now && s.absoluteExpiresAt.getTime() > now)
      .map((s) => toPublicSession(s, currentSessionId !== undefined ? s.id === currentSessionId : undefined));
  }
}

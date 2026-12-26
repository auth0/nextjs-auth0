import type { NextRequest } from "next/server.js";

import type { SessionData, SessionDataStore } from "../../types/index.js";
import {
  CookieOptions,
  decrypt,
  getChunkedCookie,
  ReadonlyRequestCookies,
  RequestCookies,
  ResponseCookies
} from "../cookies.js";

/**
 * A predicate function that decides whether the session expiry should be extended
 * on a pass-through request (one that does not match an auth route). Return `false`
 * to skip the expiry bump for that request. May be synchronous or asynchronous.
 *
 * Only consulted when `rolling` is enabled. Only applies to the middleware's passive
 * session-touch path — writes triggered by token refresh, `updateSession`, or
 * authentication flows always proceed regardless of this hook, because the session
 * data itself changed.
 *
 * If the hook throws or rejects, the SDK fails open and rolls the session as usual
 * (a warning is logged).
 *
 * Default: `undefined` (the session is always rolled).
 *
 * @category Configuration
 */
export type BeforeSessionRolledHook = (
  req: NextRequest
) => boolean | Promise<boolean>;

/**
 * Options of the session cookie.
 *
 * @category Configuration
 */
export interface SessionCookieOptions {
  /**
   * The name of the session cookie.
   *
   * Default: `__session`.
   */
  name?: string;
  /**
   * The sameSite attribute of the session cookie.
   *
   * Default: `lax`.
   */
  sameSite?: "strict" | "lax" | "none";
  /**
   * The secure attribute of the session cookie.
   *
   * Default: depends on the protocol of the application's base URL. If the protocol is `https`, then `true`, otherwise `false`.
   */
  secure?: boolean;
  /**
   * The path attribute of the session cookie. Will be set to '/' by default.
   */
  path?: string;
  /**
   * Specifies the value for the {@link https://tools.ietf.org/html/rfc6265#section-5.2.3 | Domain Set-Cookie attribute}. By default, no
   * domain is set, and most clients will consider the cookie to apply to only
   * the current domain.
   */
  domain?: string;
  /**
   * The transient attribute of the session cookie. When true, the cookie will not persist beyond the current session.
   */
  transient?: boolean;
}

/**
 * Settings that control how long a session lasts and whether it is extended while it is in use.
 *
 * @category Configuration
 */
export interface SessionConfiguration {
  /**
   * A boolean indicating whether rolling sessions should be used or not.
   *
   * When enabled, the session will continue to be extended as long as it is used within the inactivity duration.
   * Once the upper bound, set via the `absoluteDuration`, has been reached, the session will no longer be extended.
   *
   * Default: `true`.
   */
  rolling?: boolean;
  /**
   * A predicate function that decides whether the session should be rolled for an
   * incoming request. Return `false` to skip rolling the session for that request.
   * May be synchronous or asynchronous.
   *
   * Allows you to filter and optimize requests to the session store. Only consulted
   * when `rolling` is enabled. If the hook throws or rejects, the SDK fails open and
   * rolls the session as usual.
   *
   * Default: `undefined` (the session is always rolled).
   */
  beforeSessionRolled?: BeforeSessionRolledHook;
  /**
   * Minimum number of seconds that must elapse between two rolling-session
   * cookie writes. Only consulted when `rolling` is enabled, and applies to
   * the middleware's passive session-touch path — the same path `beforeSessionRolled`
   * guards.
   *
   * A request that arrives before the threshold has elapsed since the session
   * cookie was last (re)issued skips the write entirely: no `Set-Cookie` header
   * is sent and the backing store (for stateful sessions) is not touched. This
   * is a route-agnostic complement to `beforeSessionRolled` for cutting down
   * on redundant `Set-Cookie` headers — e.g. when a page fires several Server
   * Actions in quick succession, each of which would otherwise re-roll the
   * session and invalidate the Next.js Router Cache.
   *
   * The check only reads the `exp` claim off the existing session cookie (no
   * backing-store read for stateful sessions), so it is cheap even when the
   * threshold is not met.
   *
   * When a threshold is set, a roll that would not move the expiry at all (the
   * session is at its `absoluteDuration`) is skipped as well. For a stateful
   * session, the first check cannot see `absoluteDuration` (the cookie holds only
   * the session ID), so after `absoluteDuration` is lowered an existing session can
   * outlive the new limit by up to `rollingThreshold` seconds. The trade-off is
   * that a session can expire up to `rollingThreshold` seconds sooner than it
   * otherwise would, because the cookie is extended less often.
   *
   * Default: `0` (no threshold; every eligible request rolls the session,
   * matching prior behavior).
   *
   * Trade-off: a request that skips the write does not extend the cookie, so
   * the cookie still expires `inactivityDuration` after the last write. When
   * the threshold is set, the effective inactivity window measured from the
   * last request can therefore be shortened by up to `rollingThreshold`
   * seconds. Keep the threshold small relative to `inactivityDuration`.
   * The `absoluteDuration` ceiling is unaffected and still applies.
   *
   * Must be smaller than `inactivityDuration`. Values greater than or equal to
   * `inactivityDuration` are clamped down so the threshold can never make an
   * active session appear "recently rolled" for its entire remaining lifetime.
   */
  rollingThreshold?: number;
  /**
   * The absolute duration after which the session will expire. The value must be specified in seconds.
   *
   * Once the absolute duration has been reached, the session will no longer be extended.
   *
   * Default: 3 days.
   */
  absoluteDuration?: number;
  /**
   * The duration of inactivity after which the session will expire. The value must be specified in seconds.
   *
   * The session will be extended as long as it was active before the inactivity duration has been reached.
   *
   * Default: 1 day.
   */
  inactivityDuration?: number;

  /**
   * The options for the session cookie.
   */
  cookie?: SessionCookieOptions;
}

/**
 * Options for creating a session store: the secret, an optional server-side store and the options of the session cookie.
 *
 * @category Session
 */
export interface SessionStoreOptions extends SessionConfiguration {
  secret: string;
  store?: SessionDataStore;

  cookieOptions?: SessionCookieOptions;
}

const SESSION_COOKIE_NAME = "__session";

/**
 * Base class of the session stores. It holds the session settings, such as the secret, the cookie name, the rolling option and the durations.
 *
 * @category Session
 */
export abstract class AbstractSessionStore {
  public secret: string;
  public sessionCookieName: string;

  protected rolling: boolean;
  private beforeSessionRolled?: BeforeSessionRolledHook;
  private rollingThreshold: number;
  private absoluteDuration: number;
  private inactivityDuration: number;

  public store?: SessionDataStore;

  public cookieConfig: CookieOptions;

  constructor({
    secret,

    rolling = true,
    beforeSessionRolled,
    // TODO: make a small default (60 seconds) so Server Action requests stop refreshing the
    // page out of the box. It changes default behaviour, so it needs a maintainer decision (#2124).
    rollingThreshold = 0,
    absoluteDuration = 60 * 60 * 24 * 3, // 3 days in seconds
    inactivityDuration = 60 * 60 * 24 * 1, // 1 day in seconds
    store,

    cookieOptions
  }: SessionStoreOptions) {
    this.secret = secret;

    this.rolling = rolling;
    this.beforeSessionRolled = beforeSessionRolled;
    this.absoluteDuration = absoluteDuration;
    this.inactivityDuration = inactivityDuration;
    // Clamp to (0, inactivityDuration): a threshold of `inactivityDuration` or more could
    // never be reached by a roll, so the session would stop being extended.
    this.rollingThreshold =
      rollingThreshold > 0
        ? Math.min(rollingThreshold, inactivityDuration - 1)
        : 0;
    if (rollingThreshold > 0 && this.rollingThreshold !== rollingThreshold) {
      console.warn(
        `[nextjs-auth0] session.rollingThreshold (${rollingThreshold}s) must be smaller than ` +
          `session.inactivityDuration (${inactivityDuration}s). Using ${this.rollingThreshold}s instead.`
      );
    }
    this.store = store;

    this.sessionCookieName = cookieOptions?.name ?? SESSION_COOKIE_NAME;
    this.cookieConfig = {
      httpOnly: true,
      sameSite: cookieOptions?.sameSite ?? "lax",
      secure: cookieOptions?.secure ?? false,
      path: cookieOptions?.path ?? "/",
      domain: cookieOptions?.domain,
      transient: cookieOptions?.transient
    };
  }

  abstract get(
    reqCookies: RequestCookies | ReadonlyRequestCookies
  ): Promise<SessionData | null>;

  /**
   * save adds the encrypted session cookie as a `Set-Cookie` header. If the `iat` property
   * is present on the session, then it will be used to compute the `maxAge` cookie value.
   */
  abstract set(
    reqCookies: RequestCookies | ReadonlyRequestCookies,
    resCookies: ResponseCookies,
    session: SessionData,
    isNew?: boolean
  ): Promise<void>;

  abstract delete(
    reqCookies: RequestCookies | ReadonlyRequestCookies,
    resCookies: ResponseCookies
  ): Promise<void>;

  /**
   * Deletes the backing-store record for the session identified by the request cookies,
   * without needing a response object. Used by IPSIE ceiling enforcement where only
   * reqCookies are available (e.g. getSessionWithDomainCheck).
   *
   * For stateless cookie sessions this is a no-op — the cookie is the session, and
   * clearing it requires response cookies. Ceiling enforcement returns null on every
   * read anyway, so the orphaned cookie is harmless until its natural max-age expires.
   *
   * Subclasses that own a backing store (stateful) SHOULD override this to delete
   * the store record by session ID for hygiene.
   */

  async deleteByReqCookies(
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    _reqCookies: RequestCookies | ReadonlyRequestCookies
  ): Promise<void> {
    // Default no-op. Stateless stores override to clear the cookie;
    // stateful stores override to delete the backing record.
    // Non-abstract so existing external subclasses are not broken.
  }

  /**
   * isRolling returns true if rolling sessions are enabled.
   */
  get isRolling(): boolean {
    return this.rolling;
  }

  async shouldRollSession(req: NextRequest): Promise<boolean> {
    if (!this.rolling) {
      return false;
    }

    if (
      this.rollingThreshold > 0 &&
      (await this.isWithinRollingThreshold(
        req.cookies as RequestCookies,
        (createdAt) =>
          this.epoch() +
          (createdAt === undefined
            ? this.inactivityDuration
            : this.calculateMaxAge(createdAt))
      ))
    ) {
      return false;
    }

    if (!this.beforeSessionRolled) {
      return true;
    }

    try {
      return await this.beforeSessionRolled(req);
    } catch (e) {
      console.warn(
        "The beforeSessionRolled hook threw an error. Defaulting to rolling the session.",
        e
      );
      return true;
    }
  }

  /**
   * Second check for the middleware's passive session-touch path, run once the
   * session has been read and `createdAt` is known. Returns true when rolling
   * now would move the session expiry by less than `rollingThreshold` seconds,
   * so the cookie does not need to be written.
   *
   * `shouldRollSession` cannot decide this near the end of the
   * `absoluteDuration`, where the new expiry is capped by `createdAt` and so
   * does not depend on the time of the request alone.
   */
  async isRollRedundant(
    reqCookies: RequestCookies | ReadonlyRequestCookies,
    createdAt: number
  ): Promise<boolean> {
    if (!this.rolling || this.rollingThreshold <= 0) {
      return false;
    }

    return this.isWithinRollingThreshold(
      reqCookies as RequestCookies,
      () => this.epoch() + this.calculateMaxAge(createdAt)
    );
  }

  /**
   * Returns true when the session cookie in the request already expires at, or
   * shortly before, the expiry a roll now would give it (`newExpiryFor`, which
   * receives the `createdAt` stored in the cookie when there is one): less than
   * `rollingThreshold` seconds apart. A roll that would move the expiry by
   * exactly the threshold goes ahead.
   *
   * Returns false when there is no readable session cookie, or when the cookie
   * expires later than the new expiry (a duration was shortened since the cookie
   * was issued), so the roll proceeds as it did before the threshold existed.
   *
   * Only the outer session cookie's `exp` claim is decrypted here - for
   * stateful sessions this deliberately avoids a backing-store round trip
   * just to decide whether a roll is due.
   */
  private async isWithinRollingThreshold(
    reqCookies: RequestCookies,
    newExpiryFor: (cookieCreatedAt: number | undefined) => number
  ): Promise<boolean> {
    try {
      const cookieValue = getChunkedCookie(this.sessionCookieName, reqCookies);
      if (!cookieValue) {
        return false;
      }

      const decrypted = await decrypt<Record<string, unknown>>(
        cookieValue,
        this.secret
      );
      const exp = decrypted?.payload.exp;
      if (typeof exp !== "number") {
        return false;
      }

      // A stateless cookie holds the session, so its `createdAt` is known here and the
      // absoluteDuration cap can be applied. A stateful cookie holds only the session ID.
      const internal = decrypted?.payload.internal as
        { createdAt?: unknown } | undefined;
      const createdAt =
        typeof internal?.createdAt === "number"
          ? internal.createdAt
          : undefined;

      const extension = newExpiryFor(createdAt) - exp;
      return extension >= 0 && extension < this.rollingThreshold;
    } catch {
      // Fail open: a cookie that cannot be read is rolled as before.
      return false;
    }
  }

  /**
   * epoch returns the time since unix epoch in seconds.
   */
  epoch() {
    return (Date.now() / 1000) | 0;
  }

  /**
   * calculateMaxAge calculates the max age of the session based on createdAt and the rolling and absolute durations.
   */
  calculateMaxAge(createdAt: number) {
    if (!this.rolling) {
      return this.absoluteDuration;
    }

    const updatedAt = this.epoch();
    const expiresAt = Math.min(
      updatedAt + this.inactivityDuration,
      createdAt + this.absoluteDuration
    );
    // Fix race condition: use the same updatedAt timestamp for consistency
    const maxAge = expiresAt - updatedAt;

    return maxAge > 0 ? maxAge : 0;
  }
}

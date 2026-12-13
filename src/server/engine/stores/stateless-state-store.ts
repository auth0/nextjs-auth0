import {
  StatelessStateStore,
  type CookieSerializeOptions,
  type SessionConfiguration,
  type StateData
} from "@auth0/auth0-server-js";
import type { JWTPayload } from "jose";

import type { SessionData } from "../../../types/index.js";
import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
import {
  deleteLegacyCookies,
  readLegacySession
} from "../legacy/legacy-cookies.js";
import type { SecretCheck } from "../secret-check.js";
import { withChunkClearing, withChunkCookieNames } from "./chunk-cookies.js";
import { decryptCurrent } from "./store-decrypt.js";

// Encrypted session size above which we warn. A large session is the main remaining cause of
// `431 Request Header Fields Too Large`: combined with transaction and application cookies the
// total `Cookie` header can exceed typical 8 KB proxy limits.
const SESSION_COOKIE_SIZE_WARN_BYTES = 4096;

// Under rolling sessions set() runs on almost every request, so warn once per process.
let sessionSizeWarningEmitted = false;

export interface NextStatelessStateStoreOptions extends SessionConfiguration {
  secret: string;
  cookieHandler: NextCookieHandler;
  /**
   * The session cookie name (`session.cookie.name`, default `__session`).
   */
  sessionName: string;
  /**
   * Attributes used to delete old-format cookies (`domain`, `path`, `secure`, `sameSite`, `httpOnly`).
   */
  deleteOptions: CookieSerializeOptions;
  /**
   * Converts a session read from old-format cookies to the engine shape.
   */
  fromLegacySession: (session: SessionData) => StateData;
  /**
   * Throws for a missing or empty secret, run before a cookie is encrypted or decrypted.
   */
  requireSecret: SecretCheck;
}

/**
 * The engine's stateless store, plus:
 * - writes the chunks as `name__0`, `name__1`, ... like the legacy cookie format (see
 *   `withChunkCookieNames`)
 * - on save and delete, clears the unused chunks and the unchunked `name`
 * - on read, falls back to legacy cookies (and `__FC_*` connection tokens) when the engine
 *   finds no session
 * - on save and delete, deletes every other old-format cookie present in the request
 * - warns once per process when the session is large
 */
export class NextStatelessStateStore extends StatelessStateStore<CookieContext> {
  readonly #secret: string;
  readonly #cookieHandler: NextCookieHandler;
  readonly #sessionName: string;
  readonly #deleteOptions: CookieSerializeOptions;
  readonly #fromLegacySession: (session: SessionData) => StateData;
  readonly #requireSecret: SecretCheck;

  constructor({
    cookieHandler,
    sessionName,
    deleteOptions,
    fromLegacySession,
    requireSecret,
    ...options
  }: NextStatelessStateStoreOptions) {
    super(options, withChunkCookieNames(cookieHandler, sessionName));

    this.#secret = options.secret;
    this.#cookieHandler = cookieHandler;
    this.#sessionName = sessionName;
    this.#deleteOptions = deleteOptions;
    this.#fromLegacySession = fromLegacySession;
    this.#requireSecret = requireSecret;
  }

  override async get(
    identifier: string,
    ctx?: CookieContext
  ): Promise<StateData | undefined> {
    try {
      const stateData = await super.get(identifier, ctx);
      if (stateData || !ctx) {
        return stateData;
      }

      const legacySession = await readLegacySession(
        ctx.reqCookies,
        this.#sessionName,
        this.#secret,
        this.#requireSecret
      );
      return legacySession ? this.#fromLegacySession(legacySession) : undefined;
    } catch (e) {
      if (ctx?.ignoreReadErrors) {
        return undefined;
      }
      throw e;
    }
  }

  override async set(
    identifier: string,
    stateData: StateData,
    removeIfExists?: boolean,
    ctx?: CookieContext
  ): Promise<void> {
    await this.#withChunkClearing("set", ctx, () =>
      super.set(identifier, stateData, removeIfExists, ctx)
    );
    this.#deleteLegacyCookies(ctx);
  }

  override async delete(
    identifier: string,
    ctx?: CookieContext
  ): Promise<void> {
    await this.#withChunkClearing("delete", ctx, () =>
      super.delete(identifier, ctx)
    );
    this.#deleteLegacyCookies(ctx);
  }

  protected override async encrypt<TData extends JWTPayload>(
    identifier: string,
    stateData: TData,
    expiration: number
  ) {
    this.#requireSecret();
    const value = await super.encrypt(identifier, stateData, expiration);

    const sessionCookieBytes = new TextEncoder().encode(value).length;
    if (
      sessionCookieBytes >= SESSION_COOKIE_SIZE_WARN_BYTES &&
      !sessionSizeWarningEmitted
    ) {
      sessionSizeWarningEmitted = true;
      console.warn(
        `The ${this.#sessionName} cookie size is ${sessionCookieBytes} bytes, which may ` +
          "exceed request header size limits and cause 431 Request Header Fields Too Large errors " +
          "on some servers, proxies, or CDNs. Consider removing unnecessary custom claims from the " +
          "access token or the user profile, or use a stateful session implementation to store the " +
          "session data in a data store."
      );
    }

    return value;
  }

  /**
   * An expired cookie or a legacy session JWE (no `kid`) is treated as no session, where the
   * engine throws (see `decryptCurrent`). For a legacy JWE, `get` then falls back to the
   * legacy-cookie reader.
   */
  protected override decrypt<TData>(
    identifier: string,
    encryptedStateData: string
  ): Promise<TData | undefined> {
    this.#requireSecret();
    return decryptCurrent(encryptedStateData, (value) =>
      super.decrypt<TData>(identifier, value)
    );
  }

  #withChunkClearing(
    operation: "set" | "delete",
    ctx: CookieContext | undefined,
    run: () => Promise<void>
  ): Promise<void> {
    return withChunkClearing(
      this.#cookieHandler,
      ctx,
      {
        name: this.#sessionName,
        deleteOptions: this.#deleteOptions,
        operation
      },
      run
    );
  }

  #deleteLegacyCookies(ctx?: CookieContext): void {
    if (!ctx) {
      return;
    }
    deleteLegacyCookies(this.#cookieHandler, ctx, {
      sessionName: this.#sessionName,
      stateful: false,
      deleteOptions: this.#deleteOptions
    });
  }
}

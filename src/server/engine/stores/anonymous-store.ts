import {
  StatelessAnonymousStore,
  type AnonymousStateData,
  type CookieSerializeOptions,
  type StatelessAnonymousStoreOptions
} from "@auth0/auth0-server-js";
import type { JWTPayload } from "jose";

import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
import type { SecretCheck } from "../secret-check.js";
import { withChunkClearing, withChunkCookieNames } from "./chunk-cookies.js";
import { decryptCurrent } from "./store-decrypt.js";

export interface NextAnonymousStoreOptions extends StatelessAnonymousStoreOptions {
  cookieHandler: NextCookieHandler;
  /**
   * The anonymous cookie name (`anonymousSession.cookie.name`, default `auth0_anon`).
   */
  name: string;
  /**
   * Attributes used to delete anonymous cookies (`httpOnly`, `secure`, `sameSite`, `path`).
   */
  deleteOptions: CookieSerializeOptions;
  /**
   * Throws for a missing or empty secret, run before an anonymous cookie is encrypted or
   * decrypted.
   */
  requireSecret: SecretCheck;
}

/**
 * The engine's anonymous store, plus:
 * - writes the chunks as `name__0`, `name__1`, ... like the legacy cookie format (see
 *   `withChunkCookieNames`)
 * - on save and delete, clears the unused chunks and the unchunked `name`. Create, renew, logout,
 *   clear on login and a session Auth0 says is gone all end in `set` or `delete`, so legacy
 *   `name` / `name__N` cookies also go at the first of them. A plain read leaves them alone.
 */
export class NextAnonymousStore extends StatelessAnonymousStore<CookieContext> {
  readonly #cookieHandler: NextCookieHandler;
  readonly #name: string;
  readonly #deleteOptions: CookieSerializeOptions;
  readonly #requireSecret: SecretCheck;

  constructor({
    cookieHandler,
    name,
    deleteOptions,
    requireSecret,
    ...options
  }: NextAnonymousStoreOptions) {
    super(options, withChunkCookieNames(cookieHandler, name));

    this.#requireSecret = requireSecret;
    this.#cookieHandler = cookieHandler;
    this.#name = name;
    this.#deleteOptions = deleteOptions;
  }

  override async set(
    identifier: string,
    anonymousStateData: AnonymousStateData,
    removeIfExists?: boolean,
    ctx?: CookieContext
  ): Promise<void> {
    await this.#withChunkClearing("set", ctx, () =>
      super.set(identifier, anonymousStateData, removeIfExists, ctx)
    );
  }

  override async delete(
    identifier: string,
    ctx?: CookieContext
  ): Promise<void> {
    await this.#withChunkClearing("delete", ctx, () =>
      super.delete(identifier, ctx)
    );
  }

  protected override async encrypt<TData extends JWTPayload>(
    identifier: string,
    stateData: TData,
    expiration: number
  ) {
    this.#requireSecret();
    return super.encrypt(identifier, stateData, expiration);
  }

  /**
   * A legacy anonymous cookie (a JWE without `kid`) and an expired one are treated as no anonymous
   * session, where the engine throws (see `decryptCurrent`). The legacy cookie is not read: the
   * visitor gets a new anonymous session once.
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
      { name: this.#name, deleteOptions: this.#deleteOptions, operation },
      run
    );
  }
}

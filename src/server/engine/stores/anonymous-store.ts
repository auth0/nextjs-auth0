import {
  StatelessAnonymousStore,
  type AnonymousStateData,
  type CookieSerializeOptions,
  type StatelessAnonymousStoreOptions
} from "@auth0/auth0-server-js";

import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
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

  constructor({
    cookieHandler,
    name,
    deleteOptions,
    ...options
  }: NextAnonymousStoreOptions) {
    super(options, withChunkCookieNames(cookieHandler, name));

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

  /**
   * A legacy anonymous cookie (a JWE without `kid`) and an expired one are treated as no anonymous
   * session, where the engine throws (see `decryptCurrent`). The legacy cookie is not read: the
   * visitor gets a new anonymous session once.
   */
  protected override decrypt<TData>(
    identifier: string,
    encryptedStateData: string
  ): Promise<TData | undefined> {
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

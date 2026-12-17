import {
  StatelessPoppyGuestStore,
  type PoppyGuestData
} from "@auth0/auth0-server-js";

import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
import type { SecretCheck } from "../secret-check.js";

export interface NextPoppyGuestStoreOptions {
  secret: string;
  cookieHandler: NextCookieHandler;
  /**
   * The `secure` attribute of the guest cookie. With `true` the cookie is named
   * `__Host-a0_poppy.<n>`; with `false` (a plain `http` app, for local development) it is
   * `__a0_poppy.<n>`, because a browser refuses the `__Host-` prefix without `Secure`.
   */
  secure: boolean;
  /**
   * Throws for a missing or empty secret, run before a guest cookie is encrypted or decrypted.
   */
  requireSecret: SecretCheck;
}

/**
 * Keeps the guest of an agent's browser in an encrypted cookie of this app, as the engine's
 * `StatelessPoppyGuestStore` does, and refuses a missing or empty secret like every other store.
 *
 * The guest has its own cookie and never shares the session cookie: a guest is not a user, so
 * `getSession()` does not see it. The cookie lasts until the guest's deadline.
 */
export class NextPoppyGuestStore extends StatelessPoppyGuestStore<CookieContext> {
  readonly #requireSecret: SecretCheck;

  constructor({
    secret,
    cookieHandler,
    secure,
    requireSecret
  }: NextPoppyGuestStoreOptions) {
    super({ secret, cookie: { secure } }, cookieHandler);

    this.#requireSecret = requireSecret;
  }

  override async get(
    identifier: string,
    options?: CookieContext
  ): Promise<PoppyGuestData | undefined> {
    this.#requireSecret();
    return super.get(identifier, options);
  }

  override async set(
    identifier: string,
    data: PoppyGuestData,
    removeIfExists?: boolean,
    options?: CookieContext
  ): Promise<void> {
    this.#requireSecret();
    return super.set(identifier, data, removeIfExists, options);
  }
}

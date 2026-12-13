import {
  AbstractTransactionStore,
  type CookieSerializeOptions,
  type TransactionData
} from "@auth0/auth0-server-js";

import {
  DEFAULT_TRANSACTION_MAX_AGE,
  MAX_TRANSACTION_FIELD_BYTES,
  TRANSACTION_COOKIE_PREFIX
} from "../../../utils/constants.js";
import type { TransactionCookieOptions } from "../../types/transaction.js";
import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
import type { SecretCheck } from "../secret-check.js";
import { decryptCurrent } from "./store-decrypt.js";

// Maximum total byte size of all transaction cookies combined. When the projected total meets or
// exceeds this, the oldest cookies are evicted (FIFO by the `{ts}:` value prefix) before the new
// one is written. A JWE is ~450-555 bytes, so this allows ~6 concurrent in-flight logins while
// staying well under browser and proxy request header limits.
const MAX_TRANSACTION_COOKIE_BYTES = 3500;

// The login request supplies `audience`, which the transaction stores, so it is capped to keep the
// cookie small (`MAX_TRANSACTION_FIELD_BYTES`).
const clampWarnedFields = new Set<string>();

// Under prefetch or bot traffic set() runs repeatedly, so warn once per process. Separate flags so
// an operator sees the right diagnostic (accumulation versus a single oversized cookie).
let txnEvictionWarningEmitted = false;
let txnOversizeWarningEmitted = false;

/**
 * The transaction without an oversized `audience` or `scope`: the field is left out, and the
 * request to Auth0 keeps it. Each field warns once per process.
 */
function clampOversizedFields(
  transactionData: TransactionData
): TransactionData {
  let clamped = transactionData;
  for (const field of ["scope", "audience"] as const) {
    const value = transactionData[field];
    if (
      value === undefined ||
      new TextEncoder().encode(value).length <= MAX_TRANSACTION_FIELD_BYTES
    ) {
      continue;
    }
    if (!clampWarnedFields.has(field)) {
      clampWarnedFields.add(field);
      console.warn(
        `[auth0] ${field} value exceeds ${MAX_TRANSACTION_FIELD_BYTES} bytes; clamping to undefined to keep the transaction cookie under the header size limit. Shorten the ${field} value in your application.`
      );
    }
    clamped = { ...clamped, [field]: undefined };
  }
  return clamped;
}

export interface NextTransactionStoreOptions {
  secret: string;
  cookieHandler: NextCookieHandler;
  /**
   * The `transactionCookie` options, resolved by the caller (`secure` from the base URL, `path`
   * from the base path, `domain` from `AUTH0_COOKIE_DOMAIN`).
   */
  cookieOptions?: TransactionCookieOptions;
  /**
   * Throws for a missing or empty secret, run before a transaction cookie is encrypted or
   * decrypted.
   */
  requireSecret: SecretCheck;
}

/**
 * Holds the login state between `/auth/login` and `/auth/callback`, in the engine format, under
 * the name the engine passes (`__txn_{state}`, or `__txn_` with parallel transactions off).
 *
 * Adds what the engine's own cookie store lacks:
 * - the configured cookie options on write and delete (`secure`, `sameSite`, `path`, `domain`,
 *   `maxAge`)
 * - a `{ts}:` value prefix and FIFO eviction, keeping all transaction cookies under
 *   {@link MAX_TRANSACTION_COOKIE_BYTES}
 * - `deleteAll`, used by logout
 *
 * Expired, tampered and legacy transaction cookies give no transaction. A login started by an
 * earlier SDK version cannot finish on the engine anyway: it sends a `nonce`, which the engine
 * rejects.
 */
export class NextTransactionStore extends AbstractTransactionStore<CookieContext> {
  readonly #cookieHandler: NextCookieHandler;
  readonly #prefix: string;
  readonly #maxAge: number;
  readonly #deleteOptions: CookieSerializeOptions;
  readonly #requireSecret: SecretCheck;

  constructor({
    secret,
    cookieHandler,
    cookieOptions,
    requireSecret
  }: NextTransactionStoreOptions) {
    super({ secret });

    this.#requireSecret = requireSecret;
    this.#cookieHandler = cookieHandler;
    this.#prefix = cookieOptions?.prefix ?? TRANSACTION_COOKIE_PREFIX;
    // `||`: a `maxAge` of 0 gives the default.
    this.#maxAge = cookieOptions?.maxAge || DEFAULT_TRANSACTION_MAX_AGE;
    this.#deleteOptions = {
      httpOnly: true,
      // `lax` is required so the cookie is sent on the callback redirect.
      sameSite: cookieOptions?.sameSite ?? "lax",
      secure: cookieOptions?.secure ?? false,
      path: cookieOptions?.path ?? "/",
      ...(cookieOptions?.domain ? { domain: cookieOptions.domain } : {})
    };
  }

  async set(
    identifier: string,
    transactionData: TransactionData,
    // Writing a cookie with the same name replaces it, as in the engine's store.
    _removeIfExists?: boolean,
    ctx?: CookieContext
  ): Promise<void> {
    if (!ctx?.resCookies) {
      return;
    }

    this.#requireSecret();
    const now = Math.floor(Date.now() / 1000);
    // The key is tied to the prefix, not to the full name, so a cookie reads under any
    // `__txn_*` name; the callback then compares its `state` with the URL's.
    const jwe = await this.encrypt(
      this.#prefix,
      clampOversizedFields(transactionData),
      now + this.#maxAge
    );
    const value = `${now}:${jwe}`;

    this.#evictOldest(ctx, identifier, value);

    this.#cookieHandler.setCookie(
      identifier,
      value,
      { ...this.#deleteOptions, maxAge: this.#maxAge },
      ctx
    );
  }

  async get(
    identifier: string,
    ctx?: CookieContext
  ): Promise<TransactionData | undefined> {
    const cookieValue = this.#cookieHandler.getCookie(identifier, ctx);
    if (!cookieValue) {
      return undefined;
    }

    this.#requireSecret();
    // Strip the `{ts}:` prefix; a bare value (no colon) is used as is.
    const colonIdx = cookieValue.indexOf(":");
    const jwe = colonIdx !== -1 ? cookieValue.slice(colonIdx + 1) : cookieValue;

    // The engine throws for a JWE without `kid` and for an expired one; both are no transaction.
    return decryptCurrent(jwe, (value) =>
      this.decrypt<TransactionData>(this.#prefix, value)
    );
  }

  async delete(identifier: string, ctx?: CookieContext): Promise<void> {
    this.#cookieHandler.deleteCookie(identifier, ctx, this.#deleteOptions);
  }

  /**
   * Deletes every transaction cookie in the request. Not part of the engine interface.
   */
  deleteAll(ctx: CookieContext): void {
    for (const { name } of this.#transactionCookies(ctx)) {
      this.#cookieHandler.deleteCookie(name, ctx, this.#deleteOptions);
    }
  }

  /**
   * Evicts the oldest transaction cookies so that all of them, including the one about to be
   * written, stay under {@link MAX_TRANSACTION_COOKIE_BYTES}. The cookie about to be (re)written
   * is never evicted.
   */
  #evictOldest(ctx: CookieContext, newName: string, newValue: string): void {
    const txnCookies = this.#transactionCookies(ctx);

    // A cookie with the same name as the new one is replaced, so its bytes are not added.
    const existingBytes = txnCookies.reduce(
      (sum, c) => (c.name === newName ? sum : sum + sizeOf(c.name, c.value)),
      0
    );
    const projectedBytes = existingBytes + sizeOf(newName, newValue);

    if (projectedBytes < MAX_TRANSACTION_COOKIE_BYTES) {
      return;
    }

    const sorted = [...txnCookies].sort(
      (a, b) => parseCookieTimestamp(a.value) - parseCookieTimestamp(b.value)
    );

    let freed = 0;
    const target = projectedBytes - MAX_TRANSACTION_COOKIE_BYTES + 1;
    for (const c of sorted) {
      if (c.name === newName) continue;
      this.#cookieHandler.deleteCookie(c.name, ctx, this.#deleteOptions);
      freed += sizeOf(c.name, c.value);
      if (freed >= target) break;
    }

    if (freed > 0) {
      if (!txnEvictionWarningEmitted) {
        txnEvictionWarningEmitted = true;
        console.warn(
          `[auth0] Evicted the oldest transaction cookie(s) — projected total size ${projectedBytes} bytes ` +
            `reached the ${MAX_TRANSACTION_COOKIE_BYTES} byte limit. This usually means many ` +
            `login flows were started but never completed (e.g. prefetches or abandoned logins); ` +
            `reduce transactionCookie.maxAge if in-flight logins are being evicted too aggressively.`
        );
      }
    } else if (!txnOversizeWarningEmitted) {
      txnOversizeWarningEmitted = true;
      console.warn(
        `[auth0] Transaction cookie exceeds the ${MAX_TRANSACTION_COOKIE_BYTES} byte limit ` +
          `on its own (projected size ${projectedBytes} bytes). returnTo, scope and audience values ` +
          `over ${MAX_TRANSACTION_FIELD_BYTES} bytes are already left out of the cookie, so look at the ` +
          `other values stored with the login. The cookie was still written but may be rejected by the ` +
          `browser or a proxy.`
      );
    }
  }

  // The request cookies whose names start with the transaction prefix.
  #transactionCookies(ctx: CookieContext): { name: string; value: string }[] {
    return ctx.reqCookies
      .getAll()
      .filter((c) => c.name.startsWith(this.#prefix));
  }
}

function sizeOf(name: string, value: string): number {
  return new TextEncoder().encode(`${name}=${value}`).length;
}

// The creation time from a `{ts}:{jwe}` value. A bare value (no colon) sorts first (0). Split on
// the first colon so a bare JWE that starts with digits is never read as a timestamp.
function parseCookieTimestamp(value: string): number {
  const colonIdx = value.indexOf(":");
  if (colonIdx === -1) {
    return 0;
  }
  const ts = Number(value.slice(0, colonIdx));
  return Number.isFinite(ts) ? ts : 0;
}

import type { TransactionData } from "@auth0/auth0-server-js";
import { RequestCookies, ResponseCookies } from "@edge-runtime/cookies";

import { RESPONSE_TYPES } from "../types/index.js";
import { TRANSACTION_COOKIE_PREFIX } from "../utils/constants.js";
import type { CookieContext } from "./engine/adapters/context.js";
import { NextCookieHandler } from "./engine/adapters/cookie-handler.js";
import { createSecretCheck } from "./engine/secret-check.js";
import { NextTransactionStore } from "./engine/stores/transaction-store.js";
import type { ReadonlyRequestCookies } from "./types/cookies.js";
import type {
  TransactionState,
  TransactionStoreOptions
} from "./types/transaction.js";

type ReqCookies = RequestCookies | ReadonlyRequestCookies;

/**
 * The login state in the form the engine's transaction store keeps. The fields the engine does
 * not name are kept as they are, and `returnTo` also goes in `appState`, where the SDK's own
 * login puts it.
 */
function toTransactionData(transaction: TransactionState): TransactionData {
  const { originDomain, ...rest } = transaction;
  return {
    ...rest,
    ...(originDomain !== undefined ? { domain: originDomain } : {}),
    appState: { returnTo: transaction.returnTo }
  };
}

/**
 * The inverse of {@link toTransactionData}. Also reads a transaction the SDK's login wrote, which
 * has no `responseType` and keeps `returnTo` in `appState`.
 */
function toTransactionState(
  data: TransactionData,
  state: string
): TransactionState {
  const { appState, domain, ...rest } = data;
  const returnTo = (appState as { returnTo?: string } | undefined)?.returnTo;
  return {
    responseType: RESPONSE_TYPES.CODE,
    returnTo: returnTo ?? "",
    ...rest,
    state: data.state ?? state,
    ...(domain !== undefined ? { originDomain: domain } : {})
  };
}

/**
 * TransactionStore is responsible for storing the state required to successfully complete
 * an authentication transaction. The store relies on encrypted, stateless cookies to store
 * the transaction state.
 *
 * It is the same store `Auth0Client` uses for the login transaction (cookie format, `__txn_`
 * name, size limit and eviction of the oldest cookies), with the methods below.
 *
 * @category Login & Logout
 */
export class TransactionStore {
  private readonly store: NextTransactionStore;
  private readonly transactionCookiePrefix: string;
  private readonly enableParallelTransactions: boolean;

  constructor({
    secret,
    cookieOptions,
    enableParallelTransactions
  }: TransactionStoreOptions) {
    this.transactionCookiePrefix =
      cookieOptions?.prefix ?? TRANSACTION_COOKIE_PREFIX;
    this.enableParallelTransactions = enableParallelTransactions ?? true;
    this.store = new NextTransactionStore({
      secret,
      cookieHandler: new NextCookieHandler({
        sessionName: this.transactionCookiePrefix
      }),
      cookieOptions,
      requireSecret: createSecretCheck(secret)
    });
  }

  /**
   * Returns the name of the cookie used to store the transaction state.
   * The cookie name is derived from the state parameter to prevent collisions
   * between different transactions.
   */
  private getTransactionCookieName(state: string) {
    return this.enableParallelTransactions
      ? `${this.transactionCookiePrefix}${state}`
      : `${this.transactionCookiePrefix}`;
  }

  /**
   * Returns the configured prefix for transaction cookies.
   */
  public getCookiePrefix(): string {
    return this.transactionCookiePrefix;
  }

  /**
   * Saves the transaction state to an encrypted cookie.
   *
   * @param resCookies - The response cookies object to set the transaction cookie on
   * @param transactionState - The transaction state to save
   * @param reqCookies - Optional request cookies. When provided, enables FIFO
   *                     eviction of accumulated transaction cookies (capped at
   *                     3,500 bytes) before writing the new cookie.
   * @throws {Error} When transaction state is missing required state parameter
   */
  async save(
    resCookies: ResponseCookies,
    transactionState: TransactionState,
    reqCookies?: ReqCookies
  ) {
    if (!transactionState.state) {
      throw new Error("Transaction state is required");
    }

    await this.store.set(
      this.getTransactionCookieName(transactionState.state),
      toTransactionData(transactionState),
      undefined,
      this.context(reqCookies, resCookies)
    );
  }

  /**
   * Reads and decrypts the transaction saved for the given `state`. Resolves to `null` when there
   * is none, or when the cookie has expired or cannot be decrypted. The transaction is in
   * `payload`.
   */
  async get(
    reqCookies: RequestCookies,
    state: string
  ): Promise<{ payload: TransactionState } | null> {
    const data = await this.store.get(this.getTransactionCookieName(state), {
      reqCookies
    });
    return data ? { payload: toTransactionState(data, state) } : null;
  }

  async delete(resCookies: ResponseCookies, state: string) {
    await this.store.delete(
      this.getTransactionCookieName(state),
      this.context(undefined, resCookies)
    );
  }

  /**
   * Deletes all transaction cookies based on the configured prefix.
   */
  async deleteAll(reqCookies: RequestCookies, resCookies: ResponseCookies) {
    this.store.deleteAll(this.context(reqCookies, resCookies));
  }

  // Without request cookies there is nothing to evict, and no cookie to forget after a delete.
  private context(
    reqCookies: ReqCookies | undefined,
    resCookies: ResponseCookies
  ): CookieContext {
    return {
      reqCookies: reqCookies ?? new RequestCookies(new Headers()),
      resCookies
    };
  }
}

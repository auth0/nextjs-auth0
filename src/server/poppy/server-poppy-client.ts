import type { NextRequest } from "next/server.js";

import type {
  ParseLoginInitiationOptions,
  PoppyConfigIssue,
  PoppyContext,
  PoppyDiscoveryDocument,
  PoppyLoginInitiation,
  PoppyVisitor,
  TokenSet
} from "../../types/index.js";
import { readContext } from "../engine/adapters/context.js";
import type { EngineSetup } from "../engine/create-engine.js";
import type { PagesRouterRequest } from "../types/index.js";
import {
  getPoppyContext,
  getPoppyDiscoveryDocument,
  getPoppyGuestAccessToken,
  getPoppyVisitor,
  parsePoppyLoginInitiation,
  verifyPoppyConfig
} from "./poppy-operations.js";

/**
 * Server-side Poppy (Personal Agent Protocol) API, available as
 * `auth0.poppy`. Beta and subject to change.
 *
 * @example App Router
 * ```ts
 * const poppy = await auth0.poppy.getContext();
 * if (poppy.kind === "agent") {
 *   // act.sub is the agent: its Auth0 agent ID, or its client metadata URL.
 *   await saveOrder(cart, { placedVia: poppy.act.sub });
 * }
 * ```
 *
 * @category Session
 */
export class ServerPoppyClient {
  #setup: EngineSetup;

  /** @internal Reached through `Auth0Client.poppy`. */
  constructor(setup: EngineSetup) {
    this.#setup = setup;
  }

  /**
   * getContext says who is driving the current request: a person, or a
   * Personal Agent as a guest or signed in to the customer's account.
   *
   * Always `{ kind: "human" }` when the `poppy` option is not set. Mirrors
   * `getSession()`, and throws what it throws.
   *
   * Use in Server Components, Server Actions, and Route Handlers in the **App Router**.
   */
  async getContext(): Promise<PoppyContext>;

  /**
   * getContext says who is driving the current request.
   *
   * Use in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getContext(
    req: PagesRouterRequest | NextRequest
  ): Promise<PoppyContext>;

  async getContext(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<PoppyContext> {
    const { ctx } = await readContext(req);
    return getPoppyContext(this.#setup, ctx);
  }

  /**
   * getVisitor says who is behind the current request, for a website that
   * uses anonymous sessions and Poppy: nobody, an anonymous session, a user
   * (with the agent, when one joined the session) or a guest.
   *
   * Needs the `poppy` option.
   *
   * Use in Server Components, Server Actions, and Route Handlers in the **App Router**.
   */
  async getVisitor(): Promise<PoppyVisitor>;

  /**
   * getVisitor says who is behind the current request.
   *
   * Use in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getVisitor(
    req: PagesRouterRequest | NextRequest
  ): Promise<PoppyVisitor>;

  async getVisitor(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<PoppyVisitor> {
    const { ctx } = await readContext(req);
    return getPoppyVisitor(this.#setup, ctx);
  }

  /**
   * getGuestAccessToken gives the access token of the guest in the browser,
   * or `undefined` when there is no guest or its token has expired. The token
   * is never refreshed.
   *
   * Needs the `poppy` option.
   *
   * Use in Server Components, Server Actions, and Route Handlers in the **App Router**.
   */
  async getGuestAccessToken(): Promise<TokenSet | undefined>;

  /**
   * getGuestAccessToken gives the access token of the guest in the browser.
   *
   * Use in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getGuestAccessToken(
    req: PagesRouterRequest | NextRequest
  ): Promise<TokenSet | undefined>;

  async getGuestAccessToken(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<TokenSet | undefined> {
    const { ctx } = await readContext(req);
    return getPoppyGuestAccessToken(this.#setup, ctx);
  }

  /**
   * verifyConfig compares the config with Auth0's metadata the way an agent
   * does, and returns the problems it finds, which can be an empty list. An
   * agent that finds a mismatch does not use the files of the website, and it
   * does not say so. Call it once when the website starts, and log what it
   * returns.
   *
   * Needs the `poppy` option.
   */
  async verifyConfig(): Promise<PoppyConfigIssue[]> {
    return verifyPoppyConfig(this.#setup);
  }

  /**
   * getDiscoveryDocument gives the document that the website serves at
   * `/.well-known/poppy.json` or `/.well-known/oauth-protected-resource`, or
   * `undefined` for any other path, or when the `poppy` option is not set.
   * The middleware serves both already: use this to serve them yourself, for
   * example behind a rewrite.
   *
   * @param path The path of the request, without its query.
   */
  async getDiscoveryDocument(
    path: string
  ): Promise<PoppyDiscoveryDocument | undefined> {
    return getPoppyDiscoveryDocument(this.#setup, path);
  }

  /**
   * parseLoginInitiation checks the query of a login request that Auth0's
   * browser join sent (`iss` and `target_link_uri`), and returns where to land
   * and the parameters left for the authorization request. The login route
   * does this already: use it when you start the login yourself.
   *
   * Needs the `poppy` option.
   *
   * @throws {InvalidRequestError} When `iss` is not the issuer this app uses.
   */
  async parseLoginInitiation(
    url: URL,
    options: ParseLoginInitiationOptions
  ): Promise<PoppyLoginInitiation> {
    return parsePoppyLoginInitiation(this.#setup, url, options);
  }
}

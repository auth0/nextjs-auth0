import type { NextRequest } from "next/server.js";

import type { PoppyContext } from "../../types/index.js";
import { readContext } from "../engine/adapters/context.js";
import type { EngineSetup } from "../engine/create-engine.js";
import type { PagesRouterRequest } from "../types/index.js";
import { getPoppyContext } from "./poppy-operations.js";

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
}

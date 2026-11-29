import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { vi } from "vitest";

import type { AnonymousSession } from "../types/index.js";
import type { Browser, FlowServer } from "./flow-harness.js";

/**
 * Helpers for the anonymous session flow tests (`src/server/anonymous-session.flow.test.ts`).
 * They only use the public API and the harness: an MSW mock of the tenant's `/anonymous/token`
 * and `/anonymous/logout` endpoints, an unsigned access token, and a fake `Date` to move time.
 */

/** An unsigned JWT (the SDK only decodes the anonymous access token). */
export function mockJwt(
  sub: string,
  expiresIn = 3600,
  claims: Record<string, unknown> = {}
): string {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({ sub, iat: now, exp: now + expiresIn, ...claims })
  ).toString("base64url");
  return `${header}.${payload}.signature`;
}

export type AnonymousCallKind = "create" | "renew" | "mint";

export interface AnonymousCall {
  kind: AnonymousCallKind;
  /** The JSON body the SDK sent to `POST /anonymous/token`. */
  body: Record<string, any>;
}

type Answer = Record<string, unknown> | Response;

export interface AnonymousTenant {
  /** Every `POST /anonymous/token` the tenant received since the last reset, oldest first. */
  calls: AnonymousCall[];
  /** The calls of one kind. */
  callsOf(kind: AnonymousCallKind): AnonymousCall[];
  /** The bodies of the `POST /anonymous/logout` requests received. */
  logoutCalls: Record<string, any>[];
  /** Answer of a create (no `session_token`, no transfer audience). */
  create: (body: Record<string, any>, count: number) => Answer;
  /** Answer of a renewal (a `session_token`). */
  renew: (body: Record<string, any>, count: number) => Answer;
  /** Answer of a transfer ticket mint (audience `urn:auth0:anon_transfer`). */
  mint: (body: Record<string, any>) => Answer;
  /** Answer of `POST /anonymous/logout`. */
  logout: (body: Record<string, any>) => Answer;
}

export const TRANSFER_TICKET = "mock-transfer-ticket-xyz";
export const TRANSFER_AUDIENCE = "urn:auth0:anon_transfer";

const onAnyTenant = (path: string) =>
  new RegExp(`^https://flow-\\d+\\.auth0\\.com${path}$`);

/**
 * Makes the tenant answer `/anonymous/token` and `/anonymous/logout`. Call it in a `beforeEach`
 * (the harness resets MSW handlers after each test). Replace `create`, `renew`, `mint` or `logout`
 * on the returned object to change an answer.
 *
 * Defaults: a create returns a new session token and an access token for `anon@uuid-<n>`; a renew
 * returns an access token for the same identity and no `session_token`; a mint returns the ticket.
 */
export function mockAnonymousEndpoints(tenant: FlowServer): AnonymousTenant {
  const identities = new Map<string, string>();
  let creates = 0;
  let renewals = 0;
  const anon: AnonymousTenant = {
    calls: [],
    callsOf: (kind) => anon.calls.filter((call) => call.kind === kind),
    logoutCalls: [],
    create: (body) => {
      creates += 1;
      const sessionToken = `session-${creates}`;
      const sub = `anon@uuid-${creates}`;
      identities.set(sessionToken, sub);
      return {
        token_type: "Bearer",
        session_token: sessionToken,
        access_token: mockJwt(sub, 3600),
        expires_in: 3600,
        scope: body.scope ?? "read:catalog",
        ...(body.metadata && { metadata: body.metadata })
      };
    },
    renew: (body) => {
      renewals += 1;
      return {
        token_type: "Bearer",
        access_token: mockJwt(
          identities.get(body.session_token) ?? "anon@uuid-unknown",
          3600,
          { renewal: renewals }
        ),
        expires_in: 3600,
        scope: body.scope ?? "read:catalog"
      };
    },
    mint: () => ({
      anon_transfer_token: TRANSFER_TICKET,
      token_type: "N_A",
      expires_in: 30
    }),
    logout: () => ({ ok: true })
  };

  tenant.server.use(
    http.post(onAnyTenant("/anonymous/token"), async ({ request }) => {
      const body = (await request.json()) as Record<string, any>;
      const kind: AnonymousCallKind =
        body.audience === TRANSFER_AUDIENCE
          ? "mint"
          : body.session_token
            ? "renew"
            : "create";
      anon.calls.push({ kind, body });
      const answer =
        kind === "mint"
          ? anon.mint(body)
          : kind === "renew"
            ? anon.renew(body, anon.callsOf("renew").length)
            : anon.create(body, anon.callsOf("create").length);
      return answer instanceof Response ? answer : HttpResponse.json(answer);
    }),
    http.post(onAnyTenant("/anonymous/logout"), async ({ request }) => {
      const body = (await request.json().catch(() => ({}))) as Record<
        string,
        any
      >;
      anon.logoutCalls.push(body);
      const answer = anon.logout(body);
      return answer instanceof Response ? answer : HttpResponse.json(answer);
    })
  );
  return anon;
}

/** A JSON error answer of the tenant. */
export function anonymousError(
  status: number,
  error: string,
  description?: string
): Response {
  return HttpResponse.json(
    { error, ...(description && { error_description: description }) },
    { status }
  );
}

/**
 * Creates an anonymous session for the browser (the request/response form of
 * `createAnonymousSession`) and keeps the cookies it sets.
 */
export async function createAnonymous(
  browser: Browser,
  options?: {
    metadata?: Record<string, unknown>;
    audience?: string;
    scope?: string;
  }
): Promise<{ session: AnonymousSession; res: NextResponse }> {
  const res = NextResponse.next();
  const session = await browser.client.createAnonymousSession(
    browser.request("/"),
    res,
    options
  );
  browser.apply(res);
  return { session, res };
}

/** Names of the browser's anonymous session cookies (`auth0_anon`, `auth0_anon__N`). */
export function anonymousCookieNames(
  browser: Browser,
  name = "auth0_anon"
): string[] {
  return browser.cookieNames.filter((n) => n.startsWith(name));
}

/**
 * Freezes only `Date` so a test can move time (`advance(seconds)`) without stopping timers or
 * the network mock. Call `vi.useRealTimers()` after the test (`restoreDate`).
 */
export function fakeDate() {
  vi.useFakeTimers({ toFake: ["Date"] });
  return {
    advance: (seconds: number) => {
      vi.setSystemTime(Date.now() + seconds * 1000);
    }
  };
}

export function restoreDate() {
  vi.useRealTimers();
}

/** The error a promise rejects with (fails the test when it resolves). */
export async function rejection(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("expected the promise to reject");
}

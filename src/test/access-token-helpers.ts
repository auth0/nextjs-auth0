import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import type { NextResponse } from "next/server.js";
import { vi } from "vitest";

import type { Browser, FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the access token flow tests: a `cookies()` store backed by the test's `Browser`
 * (the App Router form of `getAccessToken`), fake Pages Router objects, and a token endpoint
 * that answers a refresh by what the call asked for.
 */

type Jar = {
  get(name: string): { name: string; value: string } | undefined;
  getAll(name?: string): { name: string; value: string }[];
  has(name: string): boolean;
  set(name: string, value: string, options?: Record<string, unknown>): unknown;
  delete(name: string): unknown;
};

declare global {
  var __accessTokenFlowJar: Jar | undefined;
}

/**
 * The mock of `next/headers.js` for the test file:
 *
 *   vi.mock("next/headers.js", () => nextHeadersMock());
 *
 * `cookies()` answers the jar set by {@link useAppRouterCookies}; with none set it is empty.
 */
export function nextHeadersMock() {
  return {
    headers: vi.fn(async () => new Headers()),
    cookies: vi.fn(async () => globalThis.__accessTokenFlowJar ?? emptyJar)
  };
}

const emptyJar: Jar = {
  get: () => undefined,
  getAll: () => [],
  has: () => false,
  set: () => undefined,
  delete: () => undefined
};

/** Stops `cookies()` from answering for a browser (call after each test that used it). */
export function releaseAppRouterCookies() {
  globalThis.__accessTokenFlowJar = undefined;
}

export interface AppRouterCookies {
  /** The cookies written through `cookies().set` / `delete`, oldest first. */
  writes: { name: string; value: string; options?: Record<string, unknown> }[];
  /** Stop answering for the browser (the next `cookies()` is empty). */
  release(): void;
}

/**
 * Makes `cookies()` (what an App Router call reads) the cookie jar of the browser: it reads what the
 * browser holds and a write goes into the browser, as a Server Action or Route Handler would.
 * `readOnly` makes a write throw, as in a Server Component.
 */
export function useAppRouterCookies(
  browser: Browser,
  { readOnly = false }: { readOnly?: boolean } = {}
): AppRouterCookies {
  const writes: AppRouterCookies["writes"] = [];
  const jar: Jar = {
    get: (name) => {
      const value = browser.cookies.get(name);
      return value === undefined ? undefined : { name, value };
    },
    getAll: (name) =>
      [...browser.cookies]
        .filter(([n]) => name === undefined || n === name)
        .map(([n, value]) => ({ name: n, value })),
    has: (name) => browser.cookies.has(name),
    set: (name, value, options) => {
      if (readOnly) {
        throw new Error(
          "Cookies can only be modified in a Server Action or Route Handler."
        );
      }
      writes.push({ name, value, options });
      if (!value || options?.maxAge === 0) {
        browser.cookies.delete(name);
      } else {
        browser.cookies.set(name, value);
      }
    },
    delete: (name) => jar.set(name, "", { maxAge: 0 })
  };
  globalThis.__accessTokenFlowJar = jar;
  return {
    writes,
    release: () => {
      globalThis.__accessTokenFlowJar = undefined;
    }
  };
}

/** A Pages Router request carrying the cookies the browser holds. */
export function pagesRequest(browser: Browser, url = "/api/token") {
  const req = new IncomingMessage(new Socket());
  req.url = url;
  req.method = "GET";
  req.headers = { host: new URL(browser.baseUrl).host };
  if (browser.cookies.size) {
    req.headers.cookie = browser.cookieHeader;
  }
  return req;
}

/** A Pages Router response. */
export function pagesResponse(
  req: IncomingMessage = new IncomingMessage(new Socket())
) {
  return new ServerResponse(req);
}

/** The `Set-Cookie` header values of a Pages Router response. */
export function pagesSetCookies(res: ServerResponse): string[] {
  const value = res.getHeader("set-cookie");
  if (value === undefined) return [];
  return Array.isArray(value) ? value.map(String) : [String(value)];
}

/** A `Browser` applies a `Set-Cookie` list as if it came from a response. */
export function applySetCookies(browser: Browser, setCookies: string[]) {
  const headers = new Headers();
  for (const value of setCookies) {
    headers.append("set-cookie", value);
  }
  browser.apply(new Response(null, { headers }));
}

export interface RefreshCall {
  /** The `audience` sent, if any. */
  audience: string | null;
  /** The `scope` sent, if any. */
  scope: string | null;
  refreshToken: string | null;
  /** 1 for the first refresh of the test. */
  count: number;
  call: TokenEndpointCall;
}

export const LOGIN_SCOPE = "openid profile email offline_access";

/** The refresh requests the token endpoint received (`grant_type=refresh_token`), oldest first. */
export function refreshCalls(tenant: FlowServer): URLSearchParams[] {
  return tenant.tokenCalls
    .filter((c) => c.body.get("grant_type") === "refresh_token")
    .map((c) => c.body);
}

/**
 * Makes the token endpoint answer a refresh with `respond` and every other grant (the login
 * code exchange) with `loginResponse`, normally the harness default saved before the test.
 */
export function answerRefreshWith(
  tenant: FlowServer,
  loginResponse: FlowServer["tokenResponse"],
  respond: (
    refresh: RefreshCall
  ) =>
    | Promise<Record<string, unknown> | Response>
    | Record<string, unknown>
    | Response
) {
  let count = 0;
  tenant.tokenResponse = (call) => {
    if (call.body.get("grant_type") !== "refresh_token") {
      return loginResponse(call);
    }
    count += 1;
    return respond({
      audience: call.body.get("audience"),
      scope: call.body.get("scope"),
      refreshToken: call.body.get("refresh_token"),
      count,
      call
    });
  };
}

/** A token endpoint success body. */
export function tokenBody(fields: {
  accessToken: string;
  scope?: string;
  expiresIn?: number;
  refreshToken?: string;
  idToken?: string;
  tokenType?: string;
}) {
  return {
    access_token: fields.accessToken,
    token_type: fields.tokenType ?? "Bearer",
    expires_in: fields.expiresIn ?? 3600,
    ...(fields.scope !== undefined && { scope: fields.scope }),
    ...(fields.refreshToken && { refresh_token: fields.refreshToken }),
    ...(fields.idToken && { id_token: fields.idToken })
  };
}

/** `Cache-Control` headers set on a response that carries a session cookie. */
export const NO_STORE =
  "private, no-cache, no-store, must-revalidate, max-age=0";

export function cacheHeaders(res: NextResponse | Response) {
  return {
    cacheControl: res.headers.get("cache-control"),
    pragma: res.headers.get("pragma"),
    expires: res.headers.get("expires")
  };
}

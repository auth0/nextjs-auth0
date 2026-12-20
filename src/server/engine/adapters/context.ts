import { cookies, headers } from "next/headers.js";
import { NextResponse, type NextRequest } from "next/server.js";
import type { StateData } from "@auth0/auth0-server-js";
import { RequestCookies, ResponseCookies } from "@edge-runtime/cookies";

import type { ReadonlyRequestCookies } from "../../types/cookies.js";
import type { PagesRouterRequest } from "../../types/index.js";
import {
  toHeadersFromIncomingMessage,
  toNextRequest,
  toUrlFromPagesRouter
} from "../../utils/next-compat.js";

/**
 * Per-request cookie access handed to the engine as its store options.
 *
 * In a Server Action both fields are the same `cookies()` store from `next/headers`.
 */
export interface CookieContext {
  reqCookies: RequestCookies | ReadonlyRequestCookies;
  /**
   * Where writes and deletes go. When absent, writes and deletes are skipped (read-only call).
   */
  resCookies?: ResponseCookies | ReadonlyRequestCookies;
  /**
   * When `true`, a write that throws (a Server Component cannot set cookies) is ignored and
   * `writeFailed` is set instead, so the caller can still return its result.
   */
  ignoreWriteErrors?: boolean;
  /**
   * Set by the cookie handler when a write was ignored because of `ignoreWriteErrors`.
   */
  writeFailed?: boolean;
  /**
   * When `true`, a session that cannot be read (a store that throws, a cookie the engine cannot
   * decrypt) counts as no session. Set for the login callback, which does not read the old
   * session: the login replaces it.
   */
  ignoreReadErrors?: boolean;
  /**
   * The session an SDK function has just read, handed to the engine's next read of the same
   * identifier, so that one call does not read the same session twice from the app's store. Used
   * once and then cleared; a write or a delete through the stateful store clears it as well, and
   * the function that sets it clears it when it is done. Set only by `readSession` with `handOff`,
   * right before the engine call: nothing is awaited in between that could change the session.
   * The engine's later reads (the check that a logout did not happen during a refresh, the check
   * after the hook) always go to the store.
   */
  prefetched?: { identifier: string; state: StateData };
  /**
   * Request headers, passed to the user's domain resolver.
   */
  headers?: Headers;
  /**
   * Request URL, passed to the user's domain resolver. Absent in Server Components and Server Actions.
   */
  url?: URL;
}

/**
 * The context for a middleware call: reads from the request, writes to the response returned.
 */
export function middlewareContext(
  req: NextRequest,
  res: NextResponse
): CookieContext {
  return {
    reqCookies: req.cookies,
    resCookies: res.cookies,
    headers: req.headers,
    url: req.nextUrl
  };
}

export interface ReadContext {
  /**
   * Read-only: no `resCookies`, so any write the engine attempts is skipped.
   */
  ctx: CookieContext;
  /**
   * The request as a `NextRequest`, when one was given (not for the Pages Router or `cookies()`).
   */
  nextReq?: NextRequest;
}

/**
 * The context for a call that only reads: a Route Handler or middleware request, a Pages Router
 * request, or no request at all (Server Components and Actions, where cookies and headers come
 * from `next/headers`).
 */
export async function readContext(
  input?: Request | PagesRouterRequest | NextRequest
): Promise<ReadContext> {
  if (input instanceof Request) {
    const nextReq = toNextRequest(input);
    return {
      ctx: {
        reqCookies: nextReq.cookies,
        headers: nextReq.headers,
        url: nextReq.nextUrl
      },
      nextReq
    };
  }

  if (input) {
    return { ctx: pagesRouterReadContext(input) };
  }

  return {
    ctx: { reqCookies: await cookies(), headers: await headers() }
  };
}

/**
 * The context for a Pages Router call that writes: reads from the request, writes to `written`,
 * whose `set-cookie` values the caller puts on the response (`setPagesRouterCookies` or
 * `appendPagesRouterCookies`).
 */
export function pagesRouterContext(req: PagesRouterRequest): {
  ctx: CookieContext;
  written: Headers;
} {
  const written = new Headers();
  return {
    ctx: {
      ...pagesRouterReadContext(req),
      resCookies: new ResponseCookies(written)
    },
    written
  };
}

function pagesRouterReadContext(req: PagesRouterRequest): CookieContext {
  const headers = toHeadersFromIncomingMessage(req);
  return {
    reqCookies: new RequestCookies(headers),
    headers,
    url: toUrlFromPagesRouter(req)
  };
}

export interface RequestContext extends ReadContext {
  /**
   * Holds the cookies the engine wrote; copy them onto the response with `transferCookies`.
   * The response a route returns is not known until the engine is done, so writes go here.
   */
  scratch: NextResponse;
}

/**
 * Like {@link readContext}, and writes go to a scratch response.
 */
export async function requestContext(
  input?: Request | PagesRouterRequest | NextRequest
): Promise<RequestContext> {
  const scratch = NextResponse.next();
  const { ctx, nextReq } = await readContext(input);
  return {
    ctx: {
      ...ctx,
      // With no request, the request cookies are the framework's live `cookies()` store. The engine
      // also writes each cookie it sets to the request side, so later reads see it. That must not
      // reach the live store: a Server Component refuses the write and a Server Action would send
      // a bare copy. A private copy takes it instead.
      reqCookies: input ? ctx.reqCookies : copyOf(ctx.reqCookies),
      resCookies: scratch.cookies
    },
    scratch,
    nextReq
  };
}

function copyOf(
  cookies: RequestCookies | ReadonlyRequestCookies
): RequestCookies {
  const header = cookies
    .getAll()
    .map(({ name, value }) => `${name}=${encodeURIComponent(value)}`)
    .join("; ");
  return new RequestCookies(new Headers({ cookie: header }));
}

/**
 * Dev warning when a refreshed token set could not be saved to the cookies.
 */
export const TOKEN_SET_NOT_SAVED_WARNING =
  "Failed to persist the updated token set. `getAccessToken()` was likely called from a Server Component which cannot set cookies.";

/**
 * Copies the cookies written to `scratch` onto the framework's live `cookies()` store, for a call
 * with no request object. In a Server Action the `NextResponse` a function returns is not what
 * the browser gets (the app usually reads its `location` and calls `redirect()`), so a cookie that
 * is only on it is lost; the live store is sent. When Next.js refuses the write (middleware, a
 * Server Component) the rest is skipped: the response returned carries the cookies.
 *
 * With `warnOnFailure`, a skipped write logs {@link TOKEN_SET_NOT_SAVED_WARNING} in development.
 */
export async function copyToCookieStore(
  scratch: NextResponse,
  { warnOnFailure = false }: { warnOnFailure?: boolean } = {}
): Promise<void> {
  try {
    const store = (await cookies()) as unknown as ResponseCookies;
    for (const cookie of scratch.cookies.getAll()) {
      store.set(cookie);
    }
  } catch {
    if (warnOnFailure && process.env.NODE_ENV === "development") {
      console.warn(TOKEN_SET_NOT_SAVED_WARNING);
    }
  }
}

/**
 * The context for a call with no response object (Server Actions, Route Handlers): reads and
 * writes go to the same `cookies()` store. A write Next.js refuses (a Server Component) throws,
 * unless `ignoreWriteErrors` is set.
 */
export async function sharedJarContext({
  ignoreWriteErrors
}: { ignoreWriteErrors?: boolean } = {}): Promise<CookieContext> {
  const jar = await cookies();
  return {
    reqCookies: jar,
    resCookies: jar,
    headers: await headers(),
    ...(ignoreWriteErrors && { ignoreWriteErrors })
  };
}

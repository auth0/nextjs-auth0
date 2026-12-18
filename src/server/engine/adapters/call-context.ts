import { cookies } from "next/headers.js";
import { NextResponse, type NextRequest } from "next/server.js";
import { ResponseCookies } from "@edge-runtime/cookies";

import { isRequest } from "../../../utils/request.js";
import type {
  PagesRouterRequest,
  PagesRouterResponse
} from "../../types/index.js";
import { toNextRequest } from "../../utils/next-compat.js";
import { appendPagesRouterCookies } from "../../utils/pages-router.js";
import {
  middlewareContext,
  pagesRouterContext,
  readContext,
  sharedJarContext,
  TOKEN_SET_NOT_SAVED_WARNING,
  type CookieContext
} from "./context.js";

/**
 * Runs `run` with the cookies of each call form of the public methods that take an optional
 * `(req, res)`:
 * - no `res`: the App Router form; writes go to `cookies()`, and a write Next.js refuses (a Server
 *   Component) is skipped with a dev warning, so the result is still returned. With a
 *   `req` (`requestSessionTransferToken(req, undefined, options)`), the session is read from it.
 *   With `ignoreWriteErrors: false` that write throws instead (`mfa.verify`).
 * - `NextRequest` / `Request` and a `NextResponse`: middleware; writes go to the response.
 * - otherwise the Pages Router: writes are appended to `res` as `Set-Cookie`.
 */
export async function withCallContext<T>(
  req: PagesRouterRequest | NextRequest | undefined,
  res: PagesRouterResponse | NextResponse | undefined,
  run: (ctx: CookieContext) => Promise<T>,
  { ignoreWriteErrors = true }: { ignoreWriteErrors?: boolean } = {}
): Promise<T> {
  if (!req || !res) {
    let ctx: CookieContext;
    // Writes to here only when `cookies()` is not available (the Pages Router); they are lost.
    const dropped = new Headers();
    if (req) {
      const { ctx: read } = await readContext(req);
      let jar: Awaited<ReturnType<typeof cookies>> | undefined;
      try {
        jar = await cookies();
      } catch {
        jar = undefined;
      }
      ctx = {
        ...read,
        resCookies: jar ?? new ResponseCookies(dropped),
        ...(ignoreWriteErrors && { ignoreWriteErrors })
      };
    } else {
      ctx = await sharedJarContext({ ignoreWriteErrors });
    }
    try {
      return await run(ctx);
    } finally {
      if (
        (ctx.writeFailed || dropped.has("set-cookie")) &&
        process.env.NODE_ENV === "development"
      ) {
        console.warn(TOKEN_SET_NOT_SAVED_WARNING);
      }
    }
  }

  if (isRequest(req) && res instanceof NextResponse) {
    // Middleware.
    return run(middlewareContext(toNextRequest(req), res));
  }

  // Pages Router: the cookies are written to a holder, then appended to the response.
  const { ctx, written } = pagesRouterContext(req as PagesRouterRequest);
  try {
    return await run(ctx);
  } finally {
    appendPagesRouterCookies(res as PagesRouterResponse, written);
  }
}

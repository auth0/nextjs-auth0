import { RequestCookies, ResponseCookies } from "@edge-runtime/cookies";

import type { CookieContext } from "../server/engine/adapters/context.js";

/**
 * A `CookieContext` over the real `@edge-runtime/cookies` classes, as the middleware builds it:
 * `req` holds the request cookies, `res` collects what the code under test writes.
 */
export function createCookieContext(
  requestCookies: Record<string, string> = {},
  extra: Partial<CookieContext> = {}
) {
  const req = requestCookiesFrom(requestCookies);
  const res = new ResponseCookies(new Headers());
  const ctx: CookieContext = { reqCookies: req, resCookies: res, ...extra };
  return { ctx, req, res };
}

export function requestCookiesFrom(
  jar: Record<string, string>
): RequestCookies {
  const header = Object.entries(jar)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
  return new RequestCookies(new Headers(header ? { cookie: header } : {}));
}

/**
 * The cookies in `res` that are live (a value and no `maxAge: 0` / past `expires`), by name.
 */
export function writtenCookies(res: ResponseCookies): Record<string, string> {
  const out: Record<string, string> = {};
  for (const cookie of res.getAll()) {
    if (!isDeletion(cookie)) {
      out[cookie.name] = cookie.value;
    }
  }
  return out;
}

/**
 * The names in `res` that were deleted (empty value, `maxAge: 0` or an `expires` in the past).
 */
export function deletedCookies(res: ResponseCookies): string[] {
  return res
    .getAll()
    .filter(isDeletion)
    .map((c) => c.name);
}

function isDeletion(cookie: {
  value: string;
  maxAge?: number;
  expires?: number | Date;
}): boolean {
  return (
    cookie.value === "" ||
    cookie.maxAge === 0 ||
    (cookie.expires !== undefined && new Date(cookie.expires).getTime() <= 0)
  );
}

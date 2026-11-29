import { NextResponse } from "next/server.js";
import * as jose from "jose";
import { vi } from "vitest";

import type { OnCallbackHook } from "../server/types/hooks.js";
import type { SessionData } from "../types/index.js";
import {
  Browser,
  FLOW,
  locationOf,
  login,
  setCookies,
  type FlowServer
} from "./flow-harness.js";

/**
 * Helpers for the callback flow tests (`src/server/callback.flow.test.ts`). They only use the
 * public API and the harness.
 */

/** The session the browser would be read with, as `getSession(req)` returns it. */
export function sessionOf(browser: Browser): Promise<SessionData | null> {
  return browser.client.getSession(browser.request("/"));
}

/** Claims of a signed token, without checking it. */
export function claimsOf(token: string): jose.JWTPayload {
  return jose.decodeJwt(token);
}

/**
 * Changes what the default token response does with its ID token: `claims` gets the claims of the
 * token it would have signed (the nonce `main` sends is among them) and returns the ones to sign;
 * `options` is passed to `tenant.idToken`. Other fields of the response are replaced by
 * `response`.
 */
export function reissueIdToken(
  tenant: FlowServer,
  change: {
    claims?: (claims: jose.JWTPayload) => Record<string, unknown>;
    options?: { audience?: string; issuer?: string; expiresIn?: string };
    response?: (response: Record<string, unknown>) => Record<string, unknown>;
  }
) {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    const response = (await base(call)) as Record<string, unknown>;
    const { iss, aud, iat, exp, ...claims } = claimsOf(
      response.id_token as string
    );
    void iss;
    void aud;
    void iat;
    void exp;
    const signed = await tenant.idToken(
      change.claims ? change.claims(claims) : claims,
      change.options
    );
    const next = { ...response, id_token: signed };
    return change.response ? change.response(next) : next;
  };
}

/** An `onCallback` that records its calls and answers with a redirect to `path`. */
export function onCallbackSpy(path = "/other-path") {
  return vi.fn<OnCallbackHook>(async () =>
    NextResponse.redirect(new URL(path, FLOW.appBaseUrl))
  );
}

/** Starts a login (the browser keeps the transaction cookie) and returns its `state`. */
export async function startLogin(
  browser: Browser,
  query: Record<string, string> = {}
): Promise<string> {
  const params = new URLSearchParams(query).toString();
  const res = await browser.get(`/auth/login${params ? `?${params}` : ""}`);
  const state = locationOf(res).searchParams.get("state");
  if (!state) throw new Error("the login sent no state");
  return state;
}

/** `GET /auth/callback` with a code and the state. */
export function callback(
  browser: Browser,
  state: string | null,
  extra: Record<string, string> = {}
) {
  const params = new URLSearchParams({
    code: "auth-code-1",
    ...(state ? { state } : {}),
    ...extra
  });
  return browser.get(`/auth/callback?${params}`);
}

export { login };

/** The `Set-Cookie` line that deletes the cookie, or `undefined`. */
export function deletion(res: Response, name: string): string | undefined {
  return res.headers
    .getSetCookie()
    .find((line) => line.startsWith(`${name}=;`) && /Max-Age=0/i.test(line));
}

/** True when the response deletes the cookie (empty value, `Max-Age=0`). */
export function isDeleted(res: Response, name: string): boolean {
  return deletion(res, name) !== undefined;
}

/**
 * The session cookie (or its first chunk) a response sets: the `Set-Cookie` with a value whose
 * name starts with the prefix.
 */
export function sessionCookie(res: Response, prefix = "__session") {
  return Object.values(setCookies(res)).find(
    (cookie) => cookie.name.startsWith(prefix) && cookie.value
  );
}

import { NextResponse } from "next/server.js";
import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../errors/index.js";
import {
  callback,
  claimsOf,
  deletion,
  isDeleted,
  onCallbackSpy,
  reissueIdToken,
  sessionCookie,
  sessionOf,
  startLogin
} from "../test/callback-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import type { SessionData } from "../types/index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const defaultTokenResponse = tenant.tokenResponse;
beforeEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
});
afterEach(() => vi.useRealTimers());

const nowSeconds = () => Math.floor(Date.now() / 1000);

const sessionCookieNames = (browser: Browser) =>
  browser.cookieNames.filter((n) => n.startsWith("__session"));
const txnCookieNames = (browser: Browser) =>
  browser.cookieNames.filter((n) => n.startsWith("__txn_"));

/** What the token endpoint answers with the n-th call: distinct tokens for each login. */
function numberedTokens() {
  let n = 0;
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    n += 1;
    return {
      ...((await base(call)) as Record<string, unknown>),
      access_token: `access-token-${n}`,
      refresh_token: `refresh-token-${n}`
    };
  };
}

/** The error `onCallback` was called with (first call). */
function errorOf(spy: ReturnType<typeof onCallbackSpy>) {
  return spy.mock.calls[0][0] as
    | (Error & { code: string; cause?: { code?: string; message?: string } })
    | null;
}

/** An in-memory `SessionDataStore`. */
function memoryStore() {
  const rows = new Map<string, SessionData>();
  return {
    rows,
    get: vi.fn(async (id: string) => rows.get(id) ?? null),
    set: vi.fn(async (id: string, session: SessionData) => {
      rows.set(id, session);
    }),
    delete: vi.fn(async (id: string) => {
      rows.delete(id);
    })
  };
}

/** The message a popup page posts to the opener. */
function popupMessage(html: string) {
  const match = html.match(
    /postMessage\((\{.*?\}), window\.location\.origin\)/
  );
  if (!match) throw new Error(`No postMessage in the page: ${html}`);
  return JSON.parse(match[1]);
}

describe("GET /auth/callback", () => {
  describe("a login that works", () => {
    it("redirects to the returnTo stored at login, with 307", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).href).toBe(`${FLOW.appBaseUrl}/dashboard`);
    });

    it("redirects to the root when the login had no returnTo", async () => {
      const { callbackRes } = await login(new Browser(createClient()));

      expect(locationOf(callbackRes).href).toBe(`${FLOW.appBaseUrl}/`);
    });

    it("redirects under the Next.js base path", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const browser = new Browser(
        createClient(),
        FLOW.appBaseUrl,
        "/base-path"
      );

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).pathname).toBe("/base-path/dashboard");
      expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/base-path/auth/callback`
      );
    });

    it("is served on a custom callback route, and the token request carries that route", async () => {
      const browser = new Browser(
        createClient({ routes: { callback: "/custom/cb" } })
      );
      const state = await startLogin(browser);

      const res = await browser.get(`/custom/cb?code=c1&state=${state}`);

      expect(res.status).toBe(307);
      expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/custom/cb`
      );
    });

    it("sends no-cache headers with the redirect", async () => {
      const { callbackRes } = await login(new Browser(createClient()));

      expect(callbackRes.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
      expect(callbackRes.headers.get("pragma")).toBe("no-cache");
      expect(callbackRes.headers.get("expires")).toBe("0");
    });

    it("works for an appBaseUrl that is not the root", async () => {
      const client = createClient({
        appBaseUrl: `${FLOW.appBaseUrl}/dashboard`
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/orders" }
      });

      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/dashboard/auth/callback`
      );
    });

    it("uses signInReturnToPath when the login had no returnTo", async () => {
      const client = createClient({ signInReturnToPath: "/home" });

      const { callbackRes } = await login(new Browser(client));

      expect(locationOf(callbackRes).pathname).toBe("/home");
    });
  });

  describe("the request to the token endpoint", () => {
    it("sends the code, the PKCE verifier, the redirect_uri and the client credentials", async () => {
      const browser = new Browser(createClient());

      await login(browser, { callbackQuery: { code: "the-code" } });

      expect(tenant.tokenCalls).toHaveLength(1);
      const body = tenant.tokenCalls[0].body;
      expect(body.get("grant_type")).toBe("authorization_code");
      expect(body.get("code")).toBe("the-code");
      expect(body.get("redirect_uri")).toBe(`${FLOW.appBaseUrl}/auth/callback`);
      expect(body.get("code_verifier")).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
      expect(body.get("client_id")).toBe(FLOW.clientId);
      expect(body.get("client_secret")).toBe(FLOW.clientSecret);
    });

    it("sends the code_verifier whose S256 challenge went to /authorize", async () => {
      const browser = new Browser(createClient());

      const { authorizeUrl } = await login(browser);

      const verifier = tenant.tokenCalls[0].body.get("code_verifier")!;
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(verifier)
      );
      expect(Buffer.from(digest).toString("base64url")).toBe(
        authorizeUrl.searchParams.get("code_challenge")
      );
    });

    it("signs a client assertion when a clientAssertionSigningKey is set (private_key_jwt)", async () => {
      const { privateKey } = await jose.generateKeyPair("RS256");
      const client = createClient({
        clientSecret: undefined,
        clientAssertionSigningKey: privateKey as CryptoKey,
        clientAssertionSigningAlg: "RS256"
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).pathname).toBe("/dashboard");
      const body = tenant.tokenCalls[0].body;
      expect(body.get("client_secret")).toBeNull();
      expect(body.get("client_assertion_type")).toBe(
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
      );
      const assertion = jose.decodeJwt(body.get("client_assertion")!);
      expect(assertion.iss).toBe(FLOW.clientId);
      expect(assertion.sub).toBe(FLOW.clientId);
      expect(assertion.aud).toContain(tenant.domain);
      expect(await sessionOf(browser)).not.toBeNull();
    });

    it("makes exactly one token request for one callback", async () => {
      await login(new Browser(createClient()));

      expect(tenant.tokenCalls).toHaveLength(1);
    });
  });

  describe("the session saved", () => {
    it("holds the user, the tokens, the refresh token and the session id", async () => {
      const browser = new Browser(createClient());
      const before = nowSeconds();

      await login(browser);

      const session = await sessionOf(browser);
      expect(session).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: {
          accessToken: "access-token-1",
          refreshToken: "refresh-token-1",
          idToken: expect.stringMatching(/^eyJ.+\..+\..+$/),
          expiresAt: expect.any(Number)
        },
        internal: { sid: FLOW.sid, createdAt: expect.any(Number) }
      });
      expect(session!.tokenSet.expiresAt).toBeGreaterThanOrEqual(
        before + 86400 - 5
      );
      expect(session!.tokenSet.expiresAt).toBeLessThanOrEqual(
        nowSeconds() + 86400 + 5
      );
      expect(session!.internal.createdAt).toBeGreaterThanOrEqual(before);
      expect(session!.internal.createdAt).toBeLessThanOrEqual(nowSeconds());
      // The ID token kept is the one the tenant signed.
      expect(claimsOf(session!.tokenSet.idToken!)).toMatchObject({
        sub: FLOW.sub,
        sid: FLOW.sid
      });
    });

    it("holds only `sub` in user for an ID token with no profile claims", async () => {
      const browser = new Browser(createClient());

      await login(browser);

      expect((await sessionOf(browser))!.user).toEqual({ sub: FLOW.sub });
    });

    // Differs from main: SM-7 the stored token has `token_type` and `internal.mcd` is added.
    it("records the token type and the domain of the login", async () => {
      const browser = new Browser(createClient());

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.tokenSet.token_type).toBe("bearer");
      expect(session!.internal).toMatchObject({
        mcd: {
          domain: tenant.domain,
          issuer: tenant.issuer
        }
      });
    });

    // Differs from main: SM-2 `main` also stored the scope that was asked (`requestedScope`).
    it("stores no requestedScope next to the scope Auth0 granted", async () => {
      const browser = new Browser(createClient());

      await login(browser);

      expect(
        (await sessionOf(browser))!.tokenSet.requestedScope
      ).toBeUndefined();
    });

    it("keeps the scope Auth0 granted", async () => {
      tenant.tokenResponse = async (call) => ({
        ...((await defaultTokenResponse(call)) as Record<string, unknown>),
        scope: "openid email"
      });
      const browser = new Browser(createClient());

      await login(browser);

      expect((await sessionOf(browser))!.tokenSet.scope).toBe("openid email");
    });

    it("keeps the audience asked at login", async () => {
      const browser = new Browser(createClient());

      await login(browser, { query: { audience: "https://api.example.com" } });

      expect((await sessionOf(browser))!.tokenSet.audience).toBe(
        "https://api.example.com"
      );
    });

    it("keeps the audience of the configuration", async () => {
      const browser = new Browser(
        createClient({
          authorizationParameters: {
            audience: "https://configured.example.com"
          }
        })
      );

      await login(browser);

      expect((await sessionOf(browser))!.tokenSet.audience).toBe(
        "https://configured.example.com"
      );
    });

    it("has no refresh token when Auth0 sent none", async () => {
      tenant.tokenResponse = async (call) => {
        const { refresh_token: _drop, ...rest } = (await defaultTokenResponse(
          call
        )) as Record<string, unknown>;
        return rest;
      };
      const browser = new Browser(createClient());

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.tokenSet.refreshToken).toBeUndefined();
      expect(session!.tokenSet.accessToken).toBe("access-token-1");
    });

    it("has no internal.sid when the ID token has no sid claim", async () => {
      tenant.idTokenClaims = { sid: undefined };
      const browser = new Browser(createClient());

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.internal.sid).toBeUndefined();
      expect(session!.internal.createdAt).toEqual(expect.any(Number));
    });

    it("keeps only the default claims of the ID token in user", async () => {
      tenant.idTokenClaims = {
        name: "Ann Lee",
        nickname: "ann",
        given_name: "Ann",
        family_name: "Lee",
        picture: "https://example.com/a.png",
        email: "ann@example.com",
        email_verified: true,
        custom_claim: "dropped",
        auth_time: nowSeconds(),
        acr: "dropped"
      };
      const browser = new Browser(createClient());

      await login(browser);

      expect((await sessionOf(browser))!.user).toEqual({
        sub: FLOW.sub,
        name: "Ann Lee",
        nickname: "ann",
        given_name: "Ann",
        family_name: "Lee",
        picture: "https://example.com/a.png",
        email: "ann@example.com",
        email_verified: true
      });
    });

    it("persists the `act` claim of the ID token in user", async () => {
      const act = { sub: "agent|abc123" };
      tenant.idTokenClaims = { act };
      const browser = new Browser(createClient());

      await login(browser);

      expect((await sessionOf(browser))!.user).toEqual({ sub: FLOW.sub, act });
    });

    it("sends the user to the session of the login: getSession answers with it, no other request is needed", async () => {
      const browser = new Browser(createClient());
      await login(browser);
      const before = tenant.requests.length;

      await sessionOf(browser);
      await sessionOf(browser);

      expect(tenant.requests.length).toBe(before);
    });

    it("serves the profile of the new session", async () => {
      tenant.idTokenClaims = { email: "ann@example.com" };
      const browser = new Browser(createClient());
      await login(browser);

      const res = await browser.get("/auth/profile");

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        sub: FLOW.sub,
        email: "ann@example.com"
      });
    });
  });

  describe("the session cookie", () => {
    // Differs from main: CH-5 / SS-1 the cookie is always chunked: `__session__0` (and the others
    // are cleared), where `main` wrote `__session` until the session was large.
    it("is written as `__session__0`, HttpOnly, Lax, on `/`, for 24 hours", async () => {
      const { callbackRes } = await login(new Browser(createClient()));

      const cookie = sessionCookie(callbackRes);
      expect(cookie?.name).toBe("__session__0");
      expect(cookie).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 86400
      });
      expect(cookie!.secure).toBeFalsy();
    });

    it("is HttpOnly, Lax, on `/`, for 24 hours, under whatever name", async () => {
      const { callbackRes } = await login(new Browser(createClient()));

      expect(sessionCookie(callbackRes)).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 86400
      });
    });

    it("is marked Secure for an https appBaseUrl", async () => {
      const client = createClient({ appBaseUrl: "https://app.example.com" });
      const browser = new Browser(client, "https://app.example.com");

      const { callbackRes } = await login(browser);

      expect(sessionCookie(callbackRes)!.secure).toBe(true);
    });

    it("is an encrypted token that does not show the claims or the tokens", async () => {
      const browser = new Browser(createClient());

      await login(browser);

      const value = browser.cookies.get(sessionCookieNames(browser)[0])!;
      expect(value.split(".")).toHaveLength(5);
      expect(value).not.toContain("access-token-1");
      expect(value).not.toContain("refresh-token-1");
      expect(
        Buffer.from(value.split(".")[1] ?? "", "base64url").toString()
      ).not.toContain(FLOW.sub);
    });

    it("follows the session cookie options", async () => {
      const client = createClient({
        session: {
          cookie: {
            name: "app_session",
            sameSite: "strict",
            path: "/app",
            domain: "example.com",
            secure: true
          }
        }
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(sessionCookie(callbackRes, "app_session")).toMatchObject({
        httpOnly: true,
        sameSite: "strict",
        path: "/app",
        domain: "example.com",
        secure: true
      });
      expect(sessionCookie(callbackRes)).toBeUndefined();
    });

    it("has no expiry for a transient session cookie", async () => {
      const client = createClient({ session: { cookie: { transient: true } } });

      const { callbackRes } = await login(new Browser(client));

      const cookie = sessionCookie(callbackRes)!;
      expect(cookie.maxAge).toBeUndefined();
      expect(cookie.expires).toBeUndefined();
    });

    it("lasts as long as the inactivity duration", async () => {
      const client = createClient({
        session: { inactivityDuration: 600, absoluteDuration: 3600 }
      });

      const { callbackRes } = await login(new Browser(client));

      expect(sessionCookie(callbackRes)!.maxAge).toBe(600);
    });

    // Differs from main: SS-2 the lifetime is also capped at the time left to the ceiling.
    it("does not outlive the session_expiry ceiling", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 600 };

      const { callbackRes } = await login(new Browser(createClient()));

      const maxAge = sessionCookie(callbackRes)!.maxAge!;
      expect(maxAge).toBeGreaterThan(500);
      expect(maxAge).toBeLessThanOrEqual(600);
    });

    it("is split in chunks when the session is large", async () => {
      tenant.idTokenClaims = { name: "x".repeat(6000) };
      const client = createClient({
        beforeSessionSaved: async (session) => session
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect(sessionCookieNames(browser).length).toBeGreaterThan(1);
      expect((await sessionOf(browser))!.user.name).toBe("x".repeat(6000));
    });
  });

  describe("the transaction cookie", () => {
    it("is deleted by the callback that finishes the login", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);
      expect(txnCookieNames(browser)).toEqual([`__txn_${state}`]);

      const res = await callback(browser, state);

      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("leaves the transactions of other logins in progress", async () => {
      const browser = new Browser(createClient());
      const first = await startLogin(browser, { returnTo: "/one" });
      const second = await startLogin(browser, { returnTo: "/two" });

      const res = await callback(browser, first);

      expect(locationOf(res).pathname).toBe("/one");
      expect(txnCookieNames(browser)).toEqual([`__txn_${second}`]);
      const done = await callback(browser, second);
      expect(locationOf(done).pathname).toBe("/two");
    });

    it("cannot be used for a second callback once the browser dropped it", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);
      await callback(browser, state);

      const again = await callback(browser, state);

      expect(again.status).toBe(500);
      expect(await again.text()).toMatch(/^The state parameter is invalid/);
    });

    it("is deleted when the callback fails", async () => {
      tenant.tokenResponse = () =>
        HttpResponse.json({ error: "invalid_grant" }, { status: 400 });
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(res.status).toBe(500);
      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("is deleted when Auth0 sends an error", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, {
        error: "access_denied"
      });

      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
    });

    it("follows the transactionCookie options when it is deleted", async () => {
      const client = createClient({
        transactionCookie: { prefix: "tx_", path: "/app" }
      });
      const browser = new Browser(client);
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(isDeleted(res, `tx_${state}`)).toBe(true);
      expect(deletion(res, `tx_${state}`)).toContain("Path=/app");
    });

    it("expires with the cookie: a callback an hour and more after the login finds no transaction", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 2 * 3600 * 1000);
      const res = await callback(browser, state);

      expect(res.status).toBe(500);
      expect(await res.text()).toMatch(/^The state parameter is invalid/);
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  describe("without parallel transactions", () => {
    // Differs from main: E7 / TS-4 no `state` is sent, so none comes back (`main` sends one and
    // refuses a callback without it).
    it("finishes a login with one fixed transaction and no state", async () => {
      const client = createClient({ enableParallelTransactions: false });
      const browser = new Browser(client);
      await browser.get("/auth/login?returnTo=/after");

      const res = await browser.get("/auth/callback?code=c1");

      expect(locationOf(res).pathname).toBe("/after");
      expect(txnCookieNames(browser)).toEqual([]);
      expect(await sessionOf(browser)).not.toBeNull();
    });

    // Differs from main: E7 / TS-4 (and TS-8 for the text) `main` sends a state, so a callback with
    // none is a missing state.
    it("answers a callback with no transaction as an invalid state", async () => {
      const client = createClient({ enableParallelTransactions: false });

      const res = await new Browser(client).get("/auth/callback?code=c1");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "The state parameter is invalid or the transaction is missing."
      );
    });
  });

  describe("errors in the authorization response", () => {
    it("answers 500 when the state is missing", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/callback?code=c1"
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe("The state parameter is missing.");
    });

    // Differs from main: TS-8 the text says "or the transaction is missing".
    it("answers 500 with the invalid state text when no transaction cookie matches the state", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/callback?code=c1&state=transaction-state"
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "The state parameter is invalid or the transaction is missing."
      );
      expect(tenant.requests).toEqual([]);
    });

    it("answers 500 when the transaction cookie belongs to another state", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);
      // The cookie of this login, sent under the name of another state.
      const value = browser.cookies.get(`__txn_${state}`)!;
      browser.cookies.delete(`__txn_${state}`);
      browser.cookies.set("__txn_other-state", value);

      const res = await callback(browser, "other-state");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("answers 500 when Auth0 sends an error, and never asks for tokens", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await browser.get(
        `/auth/callback?error=some-error-code&error_description=some-error-description&state=${state}`
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("answers 500 for an access_denied with no description", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, { error: "access_denied" });

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
    });

    it("answers 500 when an error comes with a code, and ignores the code", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, {
        error: "login_required",
        error_description: "Login required"
      });

      expect(res.status).toBe(500);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    // Same class and code as main; only the message differs (LG-14 / E26), and it is not asserted.
    it("gives onCallback a request error when the response has a valid state and no code", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      const state = await startLogin(browser);

      const res = await browser.get(`/auth/callback?state=${state}`);

      expect(locationOf(res).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_code_grant_request_error");
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("leaves a session that is already there as it was", async () => {
      const browser = new Browser(createClient());
      await login(browser);
      const cookiesBefore = browser.cookiesWithPrefix("__session");
      const state = await startLogin(browser);

      await callback(browser, state, { error: "access_denied" });

      expect(browser.cookiesWithPrefix("__session")).toEqual(cookiesBefore);
      expect(await sessionOf(browser)).not.toBeNull();
    });
  });

  describe("the iss of the authorization response", () => {
    it("accepts the issuer of the tenant", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, { iss: tenant.issuer });

      expect(res.status).toBe(307);
    });

    it("accepts a callback with no iss when the tenant does not promise one", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(res.status).toBe(307);
    });

    it("refuses another issuer, before asking for tokens", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      const state = await startLogin(browser);

      const res = await callback(browser, state, {
        iss: "https://evil.example.com/"
      });

      expect(locationOf(res).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_error");
      expect(tenant.tokenCalls).toHaveLength(0);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("refuses an issuer without the trailing slash", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, {
        iss: `https://${tenant.domain}`
      });

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
    });

    it("refuses a callback with no iss when the tenant says it always sends one", async () => {
      tenant.metadata = {
        authorization_response_iss_parameter_supported: true
      };
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("accepts the issuer when the tenant says it always sends one", async () => {
      tenant.metadata = {
        authorization_response_iss_parameter_supported: true
      };
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, { iss: tenant.issuer });

      expect(res.status).toBe(307);
    });

    // Differs from main: E14 / LG-10 an empty `iss=` was accepted.
    it("refuses an empty iss", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await callback(browser, state, { iss: "" });

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
    });
  });

  describe("errors from the token endpoint", () => {
    const json = (body: unknown, status: number) =>
      HttpResponse.json(body as Record<string, unknown>, { status });

    it.each([
      [
        "400 with a description",
        () =>
          json(
            {
              error: "invalid_grant",
              error_description: "Invalid authorization code"
            },
            400
          )
      ],
      ["400 with only an error", () => json({ error: "invalid_request" }, 400)],
      ["400 with an empty object", () => json({}, 400)],
      ["401 invalid_client", () => json({ error: "invalid_client" }, 401)],
      ["403 with JSON", () => json({ error: "access_denied" }, 403)],
      [
        "403 with HTML",
        () =>
          new HttpResponse("<html>forbidden</html>", {
            status: 403,
            headers: { "content-type": "text/html" }
          })
      ],
      ["429", () => json({ error: "too_many_requests" }, 429)],
      [
        "500 with HTML",
        () =>
          new HttpResponse("<html>oops</html>", {
            status: 500,
            headers: { "content-type": "text/html" }
          })
      ],
      ["500 with no body", () => new HttpResponse(null, { status: 500 })],
      [
        "200 that is not JSON",
        () =>
          new HttpResponse("<html>ok</html>", {
            status: 200,
            headers: { "content-type": "text/html" }
          })
      ],
      [
        "200 without an access_token",
        () => json({ token_type: "Bearer", expires_in: 86400 }, 200)
      ],
      [
        "200 with an error",
        () =>
          json(
            {
              error: "some-error-code",
              error_description: "some-error-description"
            },
            200
          )
      ]
    ])("answers 500 and saves nothing for a %s", async (_name, response) => {
      tenant.tokenResponse = response;
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("gives onCallback an AuthorizationCodeGrantError with the OAuth error of Auth0", async () => {
      tenant.tokenResponse = () =>
        json(
          {
            error: "invalid_grant",
            error_description: "Invalid authorization code"
          },
          400
        );
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/orders" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      const [, ctx, session] = spy.mock.calls[0];
      const error = errorOf(spy)!;
      expect(error.code).toBe("authorization_code_grant_error");
      expect(error.cause?.code).toBe("invalid_grant");
      expect(error.cause?.message).toBe("Invalid authorization code");
      expect(ctx).toEqual({
        responseType: "code",
        returnTo: "/orders",
        challengeMode: "redirect",
        appBaseUrl: FLOW.appBaseUrl,
        anonymousSessionLinked: false
      });
      expect(session).toBeNull();
    });

    it("gives onCallback an authorization_code_grant_request_error when the token endpoint cannot be reached", async () => {
      tenant.server.use(
        http.post(`https://${tenant.domain}/oauth/token`, () =>
          HttpResponse.error()
        )
      );
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const { callbackRes } = await login(browser);

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_code_grant_request_error");
      expect(sessionCookieNames(browser)).toEqual([]);
    });
  });

  describe("the ID token", () => {
    it("is checked for its issuer", async () => {
      reissueIdToken(tenant, {
        options: { issuer: "https://evil.example.com/" }
      });
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("is checked for its audience", async () => {
      reissueIdToken(tenant, { options: { audience: "another-client" } });
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("is checked for expiry", async () => {
      reissueIdToken(tenant, { options: { expiresIn: "-1h" } });
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("must have a sub", async () => {
      reissueIdToken(tenant, {
        claims: (claims) => ({ ...claims, sub: undefined })
      });
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it.each([
      ["an empty string", ""],
      ["garbage", "not-a-token"],
      [
        "an unsigned token",
        `${Buffer.from('{"alg":"none"}').toString("base64url")}.${Buffer.from(`{"sub":"${FLOW.sub}","iss":"https://x/","aud":"${FLOW.clientId}"}`).toString("base64url")}.`
      ]
    ])("is refused when it is %s", async (_name, token) => {
      tenant.tokenResponse = async (call) => ({
        ...((await defaultTokenResponse(call)) as Record<string, unknown>),
        id_token: token
      });
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("is required: a token response without one saves nothing", async () => {
      tenant.tokenResponse = async (call) => {
        const { id_token: _drop, ...rest } = (await defaultTokenResponse(
          call
        )) as Record<string, unknown>;
        return rest;
      };
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const { callbackRes } = await login(browser);

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_code_grant_error");
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("is required even when a session is already there: nothing replaces the stored session", async () => {
      const browser = new Browser(createClient());
      await login(browser);
      const stored = browser.cookiesWithPrefix("__session");
      tenant.tokenResponse = async (call) => {
        const { id_token: _drop, ...rest } = (await defaultTokenResponse(
          call
        )) as Record<string, unknown>;
        return { ...rest, access_token: "another-user-token" };
      };

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(browser.cookiesWithPrefix("__session")).toEqual(stored);
      expect((await sessionOf(browser))!.tokenSet.accessToken).toBe(
        "access-token-1"
      );
    });

    it("is refused when it carries a nonce this login did not send", async () => {
      tenant.idTokenClaims = { nonce: "attacker-supplied-nonce" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("gives the error to onCallback for a bad token, with the context of the login", async () => {
      reissueIdToken(tenant, { options: { audience: "another-client" } });
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      await login(browser, { query: { returnTo: "/orders" } });

      expect(errorOf(spy)!.code).toBe("authorization_code_grant_error");
      expect(spy.mock.calls[0][1]).toMatchObject({ returnTo: "/orders" });
      expect(spy.mock.calls[0][2]).toBeNull();
    });
  });

  describe("max_age", () => {
    it("refuses an ID token whose auth_time is older than max_age=0", async () => {
      tenant.idTokenClaims = { auth_time: nowSeconds() - 7200 };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { max_age: "0" }
      });

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("accepts a fresh auth_time with max_age=0", async () => {
      tenant.idTokenClaims = { auth_time: nowSeconds() };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { max_age: "0" }
      });

      expect(callbackRes.status).toBe(307);
    });

    it("accepts an auth_time within max_age", async () => {
      tenant.idTokenClaims = { auth_time: nowSeconds() - 30 };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { max_age: "3600" }
      });

      expect(callbackRes.status).toBe(307);
    });

    it("refuses an ID token with no auth_time when max_age was asked", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { max_age: "60" }
      });

      expect(callbackRes.status).toBe(500);
    });

    it("applies the max_age of the configuration", async () => {
      tenant.idTokenClaims = { auth_time: nowSeconds() - 7200 };
      const client = createClient({
        authorizationParameters: { max_age: 60 }
      });

      const { callbackRes } = await login(new Browser(client));

      expect(callbackRes.status).toBe(500);
    });
  });

  describe("organizations", () => {
    it("accepts an ID token whose org_id is the organization of the login", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(browser))!.user.org_id).toBe("org_123");
    });

    it("accepts an organization name that matches org_name, ignoring case", async () => {
      tenant.idTokenClaims = { org_name: "acme" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "ACME" }
      });

      expect(callbackRes.status).toBe(307);
    });

    // Differs from main: E2 / LG-2 `main` never checked the organization claim.
    it("refuses an ID token with another org_id", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    // Differs from main: E2 / LG-2.
    it("refuses an ID token with no org_id", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    // Differs from main: E2 / LG-2.
    it("refuses an org_name that is another organization", async () => {
      tenant.idTokenClaims = { org_name: "other" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "acme" }
      });

      expect(callbackRes.status).toBe(500);
    });

    it("checks the organization configured on the server", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const client = createClient({
        authorizationParameters: { organization: "org_123" }
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(browser))!.user.org_id).toBe("org_123");
    });

    // Differs from main: E2 / LG-2.
    it("refuses a login on the configured organization when the ID token has another", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const client = createClient({
        authorizationParameters: { organization: "org_123" }
      });

      const { callbackRes } = await login(new Browser(client));

      expect(callbackRes.status).toBe(500);
    });

    it("finishes a login with an organization and an invitation", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { callbackRes, authorizeUrl } = await login(browser, {
        query: { organization: "org_123", invitation: "inv_456" }
      });

      expect(authorizeUrl.searchParams.get("invitation")).toBe("inv_456");
      expect(callbackRes.status).toBe(307);
    });

    it("lets a login with no organization take an ID token that has one", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(browser))!.user.org_id).toBe("org_123");
    });
  });

  describe("session_expiry (the IPSIE ceiling)", () => {
    it("is stamped on the session as internal.sessionExpiresAt", async () => {
      const ceiling = nowSeconds() + 7200;
      tenant.idTokenClaims = { session_expiry: ceiling };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/dashboard");
      expect((await sessionOf(browser))!.internal.sessionExpiresAt).toBe(
        ceiling
      );
    });

    it("refuses a login whose ceiling is already past: no redirect, no session", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() - 3600 };
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("session_expired");
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("answers 500 with the default onCallback when the ceiling is past", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() - 3600 };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("refuses a ceiling inside the 30 second leeway", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 10 };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("keeps no ceiling when the claim is absent", async () => {
      const browser = new Browser(createClient());

      await login(browser);

      expect(
        (await sessionOf(browser))!.internal.sessionExpiresAt
      ).toBeUndefined();
    });

    it("ends the session when the ceiling is reached: getSession answers null and the profile 401", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 120 };
      const browser = new Browser(createClient());
      await login(browser);
      expect(await sessionOf(browser)).not.toBeNull();

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 100 * 1000);

      expect(await sessionOf(browser)).toBeNull();
      expect((await browser.get("/auth/profile")).status).toBe(401);
    });

    it("keeps a session with no ceiling readable an hour later", async () => {
      const browser = new Browser(createClient());
      await login(browser);

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 3600 * 1000);

      expect(await sessionOf(browser)).not.toBeNull();
    });

    it("keeps the session while the ceiling is comfortably ahead", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 7200 };
      const browser = new Browser(createClient());
      await login(browser);

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 3600 * 1000);

      expect(await sessionOf(browser)).not.toBeNull();
    });

    it("deletes the stored session of a stateful store when the ceiling is reached", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 120 };
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));
      await login(browser);
      expect(store.rows.size).toBe(1);

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 100 * 1000);
      const session = await sessionOf(browser);

      expect(session).toBeNull();
      // The delete is not awaited by the read.
      await vi.waitFor(() => expect(store.delete).toHaveBeenCalledTimes(1));
      expect(store.rows.size).toBe(0);
    });

    it("keeps the stored session of a stateful store while the ceiling is ahead", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() + 7200 };
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));
      await login(browser);

      expect(await sessionOf(browser)).not.toBeNull();
      expect(store.delete).not.toHaveBeenCalled();
    });
  });

  describe("onCallback", () => {
    it("is called with no error, the context of the login and the session", async () => {
      const spy = onCallbackSpy("/other-path");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).pathname).toBe("/other-path");
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenCalledWith(
        null,
        {
          responseType: "code",
          returnTo: "/dashboard",
          challengeMode: "redirect",
          appBaseUrl: FLOW.appBaseUrl,
          anonymousSessionLinked: false
        },
        expect.objectContaining({
          user: expect.objectContaining({ sub: FLOW.sub }),
          tokenSet: expect.objectContaining({
            accessToken: "access-token-1",
            refreshToken: "refresh-token-1",
            idToken: expect.any(String),
            expiresAt: expect.any(Number)
          }),
          internal: expect.objectContaining({
            sid: FLOW.sid,
            createdAt: expect.any(Number)
          })
        })
      );
    });

    it("still saves the session when it answers with its own response", async () => {
      const spy = onCallbackSpy("/other-path");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.user.sub).toBe(FLOW.sub);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("keeps the cookies and headers of its own response next to the session cookie", async () => {
      const client = createClient({
        onCallback: async () => {
          const res = NextResponse.redirect(
            new URL("/welcome", FLOW.appBaseUrl)
          );
          res.cookies.set("app_flag", "1", { path: "/" });
          res.headers.set("x-custom", "yes");
          return res;
        }
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.headers.get("x-custom")).toBe("yes");
      expect(browser.cookies.get("app_flag")).toBe("1");
      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);
      expect(callbackRes.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
    });

    it("can answer with something that is not a redirect", async () => {
      const client = createClient({
        onCallback: async () =>
          NextResponse.json({ welcome: true }, { status: 201 })
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(201);
      expect(await callbackRes.json()).toEqual({ welcome: true });
      expect(await sessionOf(browser)).not.toBeNull();
    });

    it("is called with MissingStateError when the state is missing", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));

      const res = await browser.get("/auth/callback?code=c1");

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/error-page");
      expect(spy).toHaveBeenCalledWith(expect.any(Error), {}, null);
      expect(errorOf(spy)!.code).toBe("missing_state");
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("is called with InvalidStateError when the transaction cannot be found", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      await startLogin(browser);

      const res = await callback(browser, "non-existent-state");

      expect(locationOf(res).pathname).toBe("/error-page");
      expect(spy).toHaveBeenCalledWith(expect.any(Error), {}, null);
      expect(errorOf(spy)!.code).toBe("invalid_state");
      expect(sessionCookieNames(browser)).toEqual([]);
      // The transaction of the other login is not touched.
      expect(txnCookieNames(browser)).toHaveLength(1);
    });

    it("is called with an AuthorizationError when Auth0 sends an error", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      const state = await startLogin(browser, { returnTo: "/orders" });

      const res = await browser.get(
        `/auth/callback?error=access_denied&error_description=User%20declined&state=${state}`
      );

      expect(locationOf(res).pathname).toBe("/error-page");
      const error = errorOf(spy)!;
      expect(error.code).toBe("authorization_error");
      expect(error.cause).toMatchObject({
        code: "access_denied",
        message: "User declined"
      });
      expect(spy.mock.calls[0][1]).toEqual({
        responseType: "code",
        returnTo: "/orders",
        challengeMode: "redirect",
        appBaseUrl: FLOW.appBaseUrl,
        anonymousSessionLinked: false
      });
      expect(spy.mock.calls[0][2]).toBeNull();
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("deletes the transaction on the response of an error", async () => {
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      const state = await startLogin(browser);

      const res = await callback(browser, state, { error: "access_denied" });

      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
    });

    it("is not called twice for one callback", async () => {
      const spy = onCallbackSpy();
      const browser = new Browser(createClient({ onCallback: spy as never }));

      await login(browser);

      expect(spy).toHaveBeenCalledTimes(1);
    });

    it("saves nothing, and its error reaches the app as thrown", async () => {
      const failure = new Error("onCallback failed");
      const client = createClient({
        onCallback: async () => {
          throw failure;
        }
      });
      const browser = new Browser(client);

      await expect(login(browser)).rejects.toBe(failure);

      expect(sessionCookieNames(browser)).toEqual([]);
    });

    // Differs from main: LG-10 `main` throws a TypeError; the branch an InvalidConfigurationError.
    it("fails when it returns nothing outside Enterprise Connect, and sends no cookie", async () => {
      const client = createClient({
        onCallback: (async () => undefined) as never
      });
      const browser = new Browser(client);

      await expect(login(browser)).rejects.toBeInstanceOf(
        InvalidConfigurationError
      );

      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("does not call itself again with its own error", async () => {
      const spy = vi.fn(async () => {
        throw new Error("boom");
      });
      const client = createClient({ onCallback: spy as never });
      const browser = new Browser(client);

      await expect(login(browser)).rejects.toThrow("boom");

      expect(spy).toHaveBeenCalledTimes(1);
    });

    it("leaves a session that is there as it was when it throws", async () => {
      let fail = false;
      const client = createClient({
        onCallback: async () => {
          if (fail) throw new Error("boom");
          return NextResponse.redirect(new URL("/", FLOW.appBaseUrl));
        }
      });
      const browser = new Browser(client);
      await login(browser);
      const stored = browser.cookiesWithPrefix("__session");
      fail = true;

      await expect(login(browser)).rejects.toThrow("boom");

      expect(browser.cookiesWithPrefix("__session")).toEqual(stored);
    });

    it("sees the session before the cookie is written: the browser has none yet", async () => {
      let cookieNamesInHook: string[] = [];
      const browser = new Browser(
        createClient({
          onCallback: async () => {
            cookieNamesInHook = sessionCookieNames(browser);
            return NextResponse.redirect(new URL("/", FLOW.appBaseUrl));
          }
        })
      );

      await login(browser);

      expect(cookieNamesInHook).toEqual([]);
      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);
    });
  });

  describe("beforeSessionSaved", () => {
    it("is called with the session and the ID token", async () => {
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await login(browser);

      expect(hook).toHaveBeenCalledTimes(1);
      const [session, idToken] = hook.mock.calls[0] as unknown as [
        SessionData,
        string
      ];
      expect(session).toMatchObject({
        user: expect.objectContaining({ sub: FLOW.sub }),
        tokenSet: {
          accessToken: "access-token-1",
          refreshToken: "refresh-token-1",
          idToken: expect.any(String),
          expiresAt: expect.any(Number)
        },
        internal: { sid: FLOW.sid, createdAt: expect.any(Number) }
      });
      expect(idToken).toBe(session.tokenSet.idToken);
      expect(claimsOf(idToken).sub).toBe(FLOW.sub);
    });

    it("saves what it returns", async () => {
      const client = createClient({
        beforeSessionSaved: async (session) => ({
          ...session,
          user: {
            sub: FLOW.sub,
            name: "John Doe",
            email: "john@example.com",
            custom: "value"
          }
        })
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/dashboard");
      expect((await sessionOf(browser))!.user).toEqual({
        sub: FLOW.sub,
        name: "John Doe",
        email: "john@example.com",
        custom: "value"
      });
      expect((await sessionOf(browser))!.tokenSet.accessToken).toBe(
        "access-token-1"
      );
    });

    // Differs from main: SM-14 the user has no `nonce` claim (no nonce is sent).
    it("sees no nonce claim in user", async () => {
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await login(browser);

      const [session] = hook.mock.calls[0] as unknown as [SessionData];
      expect(session.user.nonce).toBeUndefined();
    });

    it("gets the claims of the ID token that the default filter would drop", async () => {
      tenant.idTokenClaims = { custom_claim: "kept-for-the-hook" };
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await login(browser);

      const [session] = hook.mock.calls[0] as unknown as [SessionData];
      expect(session.user.custom_claim).toBe("kept-for-the-hook");
      // What it returns is saved as it is: the default filter does not run.
      expect((await sessionOf(browser))!.user.custom_claim).toBe(
        "kept-for-the-hook"
      );
    });

    it("cannot overwrite the internal session data", async () => {
      const client = createClient({
        beforeSessionSaved: (async (session: SessionData) => ({
          ...session,
          user: { sub: FLOW.sub, custom: "value" },
          internal: null
        })) as never
      });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      const session = await sessionOf(browser);
      expect(session!.user).toEqual({ sub: FLOW.sub, custom: "value" });
      expect(session!.internal).toMatchObject({
        sid: FLOW.sid,
        createdAt: expect.any(Number)
      });
    });

    it("is not called when the session is not established", async () => {
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await browser.get("/auth/callback");
      const state = await startLogin(browser);
      await callback(browser, state, { error: "access_denied" });

      expect(hook).not.toHaveBeenCalled();
    });

    it("is not called when the token request fails", async () => {
      tenant.tokenResponse = () =>
        HttpResponse.json({ error: "invalid_grant" }, { status: 400 });
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await login(browser);

      expect(hook).not.toHaveBeenCalled();
    });

    it("runs after onCallback and before the save", async () => {
      const order: string[] = [];
      const client = createClient({
        onCallback: async () => {
          order.push("onCallback");
          return NextResponse.redirect(new URL("/", FLOW.appBaseUrl));
        },
        beforeSessionSaved: async (session) => {
          order.push("beforeSessionSaved");
          return session;
        }
      });
      const browser = new Browser(client);

      await login(browser);

      expect(order).toEqual(["onCallback", "beforeSessionSaved"]);
    });

    it("saves nothing when it throws, and the error reaches the app as thrown", async () => {
      const failure = new Error("hook failed");
      const onCallback = onCallbackSpy();
      const client = createClient({
        onCallback: onCallback as never,
        beforeSessionSaved: async () => {
          throw failure;
        }
      });
      const browser = new Browser(client);

      await expect(login(browser)).rejects.toBe(failure);

      expect(sessionCookieNames(browser)).toEqual([]);
      // `onCallback` ran with the session, and is not told about this error.
      expect(onCallback).toHaveBeenCalledTimes(1);
      expect(onCallback.mock.calls[0][0]).toBeNull();
    });

    it("does not get the session of the next callback: one call per login", async () => {
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(createClient({ beforeSessionSaved: hook }));

      await login(browser);
      await login(browser);

      expect(hook).toHaveBeenCalledTimes(2);
    });
  });

  describe("Enterprise Connect", () => {
    const enterprise = (onCallback = onCallbackSpy("/welcome")) => ({
      onCallback: onCallback as never,
      enterpriseConnect: true as const
    });

    it("uses the response of onCallback and saves no session cookie", async () => {
      const spy = onCallbackSpy("/welcome");
      const browser = new Browser(createClient(enterprise(spy)));

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/welcome");
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(spy).toHaveBeenCalledWith(
        null,
        expect.objectContaining({ returnTo: "/dashboard" }),
        expect.objectContaining({
          user: expect.objectContaining({ sub: FLOW.sub })
        })
      );
    });

    it("gives onCallback the tokens and the claims of the login", async () => {
      tenant.idTokenClaims = { custom_claim: "unfiltered", name: "Ann" };
      const spy = onCallbackSpy("/welcome");
      const browser = new Browser(createClient(enterprise(spy)));

      await login(browser);

      const session = spy.mock.calls[0][2] as SessionData;
      expect(session.user).toMatchObject({
        sub: FLOW.sub,
        name: "Ann",
        custom_claim: "unfiltered"
      });
      expect(session.tokenSet).toMatchObject({
        accessToken: "access-token-1",
        idToken: expect.any(String),
        expiresAt: expect.any(Number)
      });
      expect(session.internal).toMatchObject({ sid: FLOW.sid });
    });

    // Differs from main: LG-6 / E10 the session given to onCallback has no refresh token.
    it("gives onCallback a session with no refresh token", async () => {
      const spy = onCallbackSpy("/welcome");
      const browser = new Browser(createClient(enterprise(spy)));

      await login(browser);

      const session = spy.mock.calls[0][2] as SessionData;
      expect(session.tokenSet.refreshToken).toBeUndefined();
    });

    it("deletes the transaction cookie on the response", async () => {
      const browser = new Browser(createClient(enterprise()));
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("lets onCallback set the cookie of the app", async () => {
      const client = createClient({
        enterpriseConnect: true,
        onCallback: async () => {
          const res = NextResponse.redirect(
            new URL("/welcome", FLOW.appBaseUrl)
          );
          res.cookies.set("app_session", "abc", { path: "/" });
          return res;
        }
      });
      const browser = new Browser(client);

      await login(browser);

      expect(browser.cookies.get("app_session")).toBe("abc");
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("does not run beforeSessionSaved", async () => {
      const hook = vi.fn(async (session: SessionData) => session);
      const browser = new Browser(
        createClient({ ...enterprise(), beforeSessionSaved: hook })
      );

      await login(browser);

      expect(hook).not.toHaveBeenCalled();
    });

    it("does not add the no-cache headers of a saved session", async () => {
      const browser = new Browser(createClient(enterprise()));

      const { callbackRes } = await login(browser);

      expect(callbackRes.headers.get("cache-control")).toBeNull();
    });

    // Differs from main, not recorded: TP-CALLBACK-1 `main`'s middleware returns `undefined` for a
    // falsy `onCallback` (Next.js continues to the app); the branch answers with a pass-through
    // `NextResponse.next()` (status 200, `x-middleware-next`), which does the same.
    it("warns when onCallback returns nothing, and sends no cookie of the login", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const client = createClient({
        enterpriseConnect: true,
        onCallback: (async () => undefined) as never
      });
      const browser = new Browser(client);
      const state = await startLogin(browser);

      const res = await callback(browser, state);

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("onCallback returned a falsy value")
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(res.headers.get("location")).toBeNull();
      expect(sessionCookieNames(browser)).toEqual([]);
      warn.mockRestore();
    });

    it("gives the error of a failed exchange to onCallback", async () => {
      tenant.tokenResponse = () =>
        HttpResponse.json({ error: "invalid_grant" }, { status: 400 });
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient(enterprise(spy)));

      const { callbackRes } = await login(browser);

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_code_grant_error");
      expect(spy.mock.calls[0][2]).toBeNull();
    });

    it("refuses a token response with no ID token", async () => {
      tenant.tokenResponse = async (call) => {
        const { id_token: _drop, ...rest } = (await defaultTokenResponse(
          call
        )) as Record<string, unknown>;
        return rest;
      };
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient(enterprise(spy)));

      const { callbackRes } = await login(browser);

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("authorization_code_grant_error");
    });

    it("refuses a ceiling that is already past: onCallback gets session_expired", async () => {
      tenant.idTokenClaims = { session_expiry: nowSeconds() - 3600 };
      const spy = onCallbackSpy("/error-page");
      const browser = new Browser(createClient(enterprise(spy)));

      const { callbackRes } = await login(browser);

      expect(locationOf(callbackRes).pathname).toBe("/error-page");
      expect(errorOf(spy)!.code).toBe("session_expired");
      expect(spy.mock.calls[0][2]).toBeNull();
    });

    it("gives onCallback the ceiling of a future session_expiry", async () => {
      const ceiling = nowSeconds() + 7200;
      tenant.idTokenClaims = { session_expiry: ceiling };
      const spy = onCallbackSpy("/welcome");
      const browser = new Browser(createClient(enterprise(spy)));

      await login(browser);

      expect((spy.mock.calls[0][2] as SessionData).internal).toMatchObject({
        sessionExpiresAt: ceiling
      });
    });

    it("writes the session cookie again when Enterprise Connect is off", async () => {
      const browser = new Browser(
        createClient({ onCallback: onCallbackSpy("/welcome") as never })
      );

      await login(browser);

      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);
    });
  });

  describe("a second login on a browser that has a session", () => {
    it("replaces the session of the same user: new tokens, and one set of cookies", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.user.sub).toBe(FLOW.sub);
      expect(session!.tokenSet.refreshToken).toBe("refresh-token-2");
      expect(session!.tokenSet.accessToken).toBe("access-token-2");
      expect(sessionCookieNames(browser)).toHaveLength(1);
    });

    // Differs from main: LG-1 / E1 `main` builds a fresh session from the new login; the engine
    // merges: the token set of the latest login is the session's own, the token of the first
    // login stays in `accessTokens`.
    it("makes the latest login the token set and keeps the token of the first login in accessTokens", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);

      await login(browser, { query: { audience: "https://api2.example.com" } });

      const session = await sessionOf(browser);
      expect(session!.tokenSet).toMatchObject({
        accessToken: "access-token-2",
        audience: "https://api2.example.com"
      });
      expect(session!.accessTokens).toEqual([
        expect.objectContaining({ accessToken: "access-token-1" })
      ]);
    });

    // Differs from main: LG-1 / E1 `main` builds a fresh session, which has no refresh token when
    // the second response sends none.
    it("keeps the refresh token of the first login when the second sends none", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      const second = tenant.tokenResponse;
      tenant.tokenResponse = async (call) => {
        const { refresh_token: _drop, ...rest } = (await second(
          call
        )) as Record<string, unknown>;
        return rest;
      };

      await login(browser);

      expect((await sessionOf(browser))!.tokenSet.refreshToken).toBe(
        "refresh-token-1"
      );
    });

    it("starts a fresh session for another user", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser, { query: { audience: "https://api2.example.com" } });
      await login(browser, { query: { audience: "https://api3.example.com" } });
      tenant.idTokenClaims = { sub: "auth0|user_2" };

      await login(browser);

      const session = await sessionOf(browser);
      expect(session!.user.sub).toBe("auth0|user_2");
      expect(session!.accessTokens).toBeUndefined();
      expect(session!.tokenSet.accessToken).toBe("access-token-3");
      expect(session!.tokenSet.refreshToken).toBe("refresh-token-3");
    });

    it("starts a fresh session when the organization changes", async () => {
      numberedTokens();
      tenant.idTokenClaims = { org_id: "org_a" };
      const browser = new Browser(createClient());
      await login(browser, { query: { organization: "org_a" } });
      tenant.idTokenClaims = { org_id: "org_b" };

      await login(browser, {
        query: { organization: "org_b", audience: "https://api2.example.com" }
      });

      const session = await sessionOf(browser);
      expect(session!.user.org_id).toBe("org_b");
      expect(session!.tokenSet.accessToken).toBe("access-token-2");
      expect(session!.accessTokens).toBeUndefined();
    });

    it("starts a fresh session when the user leaves an organization", async () => {
      numberedTokens();
      tenant.idTokenClaims = { org_id: "org_a" };
      const browser = new Browser(createClient());
      await login(browser, { query: { organization: "org_a" } });
      tenant.idTokenClaims = {};

      await login(browser, { query: { audience: "https://api2.example.com" } });

      const session = await sessionOf(browser);
      expect(session!.user.org_id).toBeUndefined();
      expect(session!.tokenSet.accessToken).toBe("access-token-2");
    });

    // Differs from main: LG-1 / E1 the hooks get the merged session (the first login's token is
    // in `accessTokens`); on `main` it is the fresh one.
    it("gives beforeSessionSaved the merged session", async () => {
      numberedTokens();
      const seen: SessionData[] = [];
      const client = createClient({
        beforeSessionSaved: async (session) => {
          seen.push(structuredClone(session));
          return session;
        }
      });
      const browser = new Browser(client);
      await login(browser);

      await login(browser, { query: { audience: "https://api2.example.com" } });

      expect(seen).toHaveLength(2);
      expect(seen[1].user.sub).toBe(FLOW.sub);
      expect(seen[1].tokenSet.accessToken).toBe("access-token-2");
      expect(seen[1].accessTokens).toEqual([
        expect.objectContaining({ accessToken: "access-token-1" })
      ]);
    });

    it("keeps createdAt of the first login for the same user", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      const first = (await sessionOf(browser))!.internal.createdAt;
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 3600 * 1000);

      await login(browser);

      const second = (await sessionOf(browser))!.internal.createdAt;
      expect(second).toBeGreaterThanOrEqual(first);
    });
  });

  describe("a popup login (challengeMode=popup)", () => {
    const popupLogin = (browser: Browser, query: Record<string, string> = {}) =>
      login(browser, { query: { challengeMode: "popup", ...query } });

    it("answers with the page that posts the result to the opener, not a redirect", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await popupLogin(browser);

      expect(callbackRes.status).toBe(200);
      expect(callbackRes.headers.get("content-type")).toMatch(/^text\/html/);
      expect(callbackRes.headers.get("location")).toBeNull();
      expect(callbackRes.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
      const html = await callbackRes.text();
      expect(html).toContain("window.opener.postMessage");
      expect(popupMessage(html)).toEqual({
        type: "auth_complete",
        success: true,
        user: { sub: FLOW.sub }
      });
    });

    it("tells the opener the email of the user", async () => {
      tenant.idTokenClaims = { email: "ann@example.com" };
      const browser = new Browser(createClient());

      const { callbackRes } = await popupLogin(browser);

      expect(popupMessage(await callbackRes.text()).user).toEqual({
        sub: FLOW.sub,
        email: "ann@example.com"
      });
    });

    it("builds a session when there was none (it ended while the window was open)", async () => {
      const browser = new Browser(createClient());

      await popupLogin(browser);

      const session = await sessionOf(browser);
      expect(session).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: {
          accessToken: "access-token-1",
          refreshToken: "refresh-token-1"
        },
        internal: { sid: FLOW.sid, createdAt: expect.any(Number) }
      });
      expect(txnCookieNames(browser)).toEqual([]);
    });

    it("does not send the session in the page", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await popupLogin(browser);

      const html = await callbackRes.text();
      expect(html).not.toContain("access-token-1");
      expect(html).not.toContain("refresh-token-1");
    });

    it("adds the token of the audience to the session that exists, and keeps the login token", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      const first = (await sessionOf(browser))!;

      const { callbackRes } = await popupLogin(browser, {
        audience: "https://api.example.com"
      });

      expect(callbackRes.status).toBe(200);
      const session = (await sessionOf(browser))!;
      expect(session.tokenSet).toMatchObject({
        accessToken: first.tokenSet.accessToken,
        scope: first.tokenSet.scope,
        expiresAt: first.tokenSet.expiresAt
      });
      expect(session.accessTokens).toEqual([
        expect.objectContaining({
          audience: "https://api.example.com",
          accessToken: "access-token-2"
        })
      ]);
      expect(session.internal.createdAt).toBe(first.internal.createdAt);
      expect(session.internal.sid).toBe(first.internal.sid);
    });

    it("replaces the entry of an audience that is already there", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      await popupLogin(browser, { audience: "https://api.example.com" });

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.accessTokens).toHaveLength(1);
      expect(session.accessTokens![0]).toMatchObject({
        audience: "https://api.example.com",
        accessToken: "access-token-3"
      });
    });

    it("keeps one entry for each audience", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      await popupLogin(browser, { audience: "https://a.example.com" });

      await popupLogin(browser, { audience: "https://b.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.accessTokens!.map((t) => t.audience)).toEqual([
        "https://a.example.com",
        "https://b.example.com"
      ]);
    });

    it("takes the new refresh token, and keeps the old one when there is none", async () => {
      numberedTokens();
      const browser = new Browser(createClient());
      await login(browser);
      await popupLogin(browser, { audience: "https://a.example.com" });
      expect((await sessionOf(browser))!.tokenSet.refreshToken).toBe(
        "refresh-token-2"
      );
      const numbered = tenant.tokenResponse;
      tenant.tokenResponse = async (call) => {
        const { refresh_token: _drop, ...rest } = (await numbered(
          call
        )) as Record<string, unknown>;
        return rest;
      };

      await popupLogin(browser, { audience: "https://b.example.com" });

      expect((await sessionOf(browser))!.tokenSet.refreshToken).toBe(
        "refresh-token-2"
      );
    });

    it("adds the claims of the new ID token to the user, over the old ones", async () => {
      numberedTokens();
      tenant.idTokenClaims = { name: "Old Name", email: "old@example.com" };
      const browser = new Browser(createClient());
      await login(browser);
      tenant.idTokenClaims = { name: "New Name", nickname: "nick" };

      await popupLogin(browser, { audience: "https://api.example.com" });

      expect((await sessionOf(browser))!.user).toEqual({
        sub: FLOW.sub,
        name: "New Name",
        nickname: "nick",
        email: "old@example.com"
      });
    });

    it("saves a new session when another organization comes back", async () => {
      numberedTokens();
      tenant.idTokenClaims = { org_id: "org_a" };
      const browser = new Browser(createClient());
      await login(browser);
      tenant.idTokenClaims = { org_id: "org_b" };

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.user.org_id).toBe("org_b");
      expect(session.tokenSet.accessToken).toBe("access-token-2");
      expect(session.accessTokens).toBeUndefined();
    });

    it("replaces the ID token with the one of the popup login", async () => {
      numberedTokens();
      tenant.idTokenClaims = { custom_claim: "first" };
      const browser = new Browser(createClient());
      await login(browser);
      tenant.idTokenClaims = { custom_claim: "second" };

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(claimsOf(session.tokenSet.idToken!).custom_claim).toBe("second");
    });

    it("saves a new session for a login of another user, and runs beforeSessionSaved without a previousSession", async () => {
      numberedTokens();
      const spy = vi.fn(async (...args: unknown[]) => args[0] as SessionData);
      const browser = new Browser(
        createClient({ beforeSessionSaved: spy as never })
      );
      await login(browser);
      spy.mockClear();
      tenant.idTokenClaims = { sub: "auth0|user_2" };

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.user.sub).toBe("auth0|user_2");
      expect(session.tokenSet.accessToken).toBe("access-token-2");
      expect(session.accessTokens).toBeUndefined();
      expect(spy.mock.calls[0][2]).toBeUndefined();
    });

    it("saves a new session for a login of the same user from another issuer", async () => {
      numberedTokens();
      // `iss` is not kept by default; the first login adds it, as an app that keeps it would.
      let first = true;
      const browser = new Browser(
        createClient({
          beforeSessionSaved: (async (session: SessionData) => {
            if (!first) return session;
            first = false;
            return {
              ...session,
              user: { ...session.user, iss: "https://other.example.com/" }
            };
          }) as never
        })
      );
      await login(browser);
      expect((await sessionOf(browser))!.user.iss).toBe(
        "https://other.example.com/"
      );

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.user.sub).toBe(FLOW.sub);
      expect(session.user.iss).not.toBe("https://other.example.com/");
      expect(session.tokenSet.accessToken).toBe("access-token-2");
      expect(session.accessTokens).toBeUndefined();
    });

    it("deletes the transaction and writes the session cookie on the page", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser, { challengeMode: "popup" });

      const res = await callback(browser, state);

      const cookies = setCookies(res);
      expect(isDeleted(res, `__txn_${state}`)).toBe(true);
      expect(cookies["__session__0"]).toMatchObject({
        httpOnly: true,
        sameSite: "lax"
      });
    });

    it("runs onCallback with the popup mode and the merged session; its response is not used", async () => {
      numberedTokens();
      const spy = onCallbackSpy("/should-not-be-used");
      const browser = new Browser(createClient({ onCallback: spy as never }));
      await login(browser);
      spy.mockClear();

      const { callbackRes } = await popupLogin(browser, {
        audience: "https://api.example.com",
        returnTo: "/after"
      });

      expect(callbackRes.status).toBe(200);
      expect(callbackRes.headers.get("location")).toBeNull();
      expect(spy).toHaveBeenCalledTimes(1);
      const [error, ctx, session] = spy.mock.calls[0];
      expect(error).toBeNull();
      expect(ctx).toEqual({
        responseType: "code",
        returnTo: "/after",
        challengeMode: "popup",
        appBaseUrl: FLOW.appBaseUrl,
        anonymousSessionLinked: false
      });
      expect((session as SessionData).accessTokens).toEqual([
        expect.objectContaining({ accessToken: "access-token-2" })
      ]);
    });

    it("runs beforeSessionSaved on the merged session, and saves what it returns", async () => {
      numberedTokens();
      const client = createClient({
        beforeSessionSaved: async (session) => ({
          ...session,
          user: { ...session.user, via: "hook" }
        })
      });
      const browser = new Browser(client);
      await login(browser);

      await popupLogin(browser, { audience: "https://api.example.com" });

      const session = (await sessionOf(browser))!;
      expect(session.user.via).toBe("hook");
      expect(session.accessTokens).toHaveLength(1);
    });

    it("lets the error of onCallback reach the app, and saves nothing", async () => {
      let fail = false;
      const client = createClient({
        onCallback: async () => {
          if (fail) throw new Error("boom");
          return NextResponse.redirect(new URL("/", FLOW.appBaseUrl));
        }
      });
      const browser = new Browser(client);
      fail = true;

      await expect(popupLogin(browser)).rejects.toThrow("boom");

      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("lets the error of beforeSessionSaved reach the app", async () => {
      const client = createClient({
        beforeSessionSaved: async () => {
          throw new Error("hook failed");
        }
      });

      await expect(popupLogin(new Browser(client))).rejects.toThrow(
        "hook failed"
      );
    });

    describe("when it fails", () => {
      it("posts the error of Auth0 to the opener and runs onCallback for the record", async () => {
        const spy = onCallbackSpy("/should-not-be-used");
        const browser = new Browser(createClient({ onCallback: spy as never }));
        const state = await startLogin(browser, { challengeMode: "popup" });

        const res = await callback(browser, state, {
          error: "access_denied",
          error_description: "User declined"
        });

        expect(res.status).toBe(200);
        expect(res.headers.get("content-type")).toMatch(/^text\/html/);
        expect(popupMessage(await res.text())).toEqual({
          type: "auth_complete",
          success: false,
          error: {
            code: "authorization_error",
            message: "An error occurred during the authorization flow."
          }
        });
        expect(errorOf(spy)!.code).toBe("authorization_error");
        expect(spy.mock.calls[0][1]).toMatchObject({ challengeMode: "popup" });
        expect(isDeleted(res, `__txn_${state}`)).toBe(true);
        expect(sessionCookieNames(browser)).toEqual([]);
      });

      it("posts a failed code exchange to the opener", async () => {
        tenant.tokenResponse = () =>
          HttpResponse.json({ error: "invalid_grant" }, { status: 400 });
        const browser = new Browser(createClient());

        const { callbackRes } = await popupLogin(browser);

        expect(callbackRes.status).toBe(200);
        expect(popupMessage(await callbackRes.text())).toMatchObject({
          success: false,
          error: { code: "authorization_code_grant_error" }
        });
        expect(sessionCookieNames(browser)).toEqual([]);
      });

      it("keeps the session that exists when the exchange fails", async () => {
        const browser = new Browser(createClient());
        await login(browser);
        const stored = browser.cookiesWithPrefix("__session");
        tenant.tokenResponse = () =>
          HttpResponse.json({ error: "invalid_grant" }, { status: 400 });

        await popupLogin(browser, { audience: "https://api.example.com" });

        expect(browser.cookiesWithPrefix("__session")).toEqual(stored);
      });

      it("posts a token response with no ID token to the opener, and keeps the session", async () => {
        const browser = new Browser(createClient());
        await login(browser);
        const stored = browser.cookiesWithPrefix("__session");
        tenant.tokenResponse = async (call) => {
          const { id_token: _drop, ...rest } = (await defaultTokenResponse(
            call
          )) as Record<string, unknown>;
          return rest;
        };

        const { callbackRes } = await popupLogin(browser, {
          audience: "https://api.example.com"
        });

        expect(popupMessage(await callbackRes.text())).toMatchObject({
          success: false,
          error: { code: "authorization_code_grant_error" }
        });
        expect(browser.cookiesWithPrefix("__session")).toEqual(stored);
      });

      it("posts a session_expiry that is already past to the opener", async () => {
        tenant.idTokenClaims = { session_expiry: nowSeconds() - 3600 };
        const browser = new Browser(createClient());

        const { callbackRes } = await popupLogin(browser);

        expect(popupMessage(await callbackRes.text())).toMatchObject({
          success: false,
          error: { code: "session_expired" }
        });
        expect(sessionCookieNames(browser)).toEqual([]);
      });

      it("answers a callback with no transaction as a plain 500, as for a redirect login", async () => {
        const res = await new Browser(createClient()).get(
          "/auth/callback?code=c1&state=none"
        );

        expect(res.status).toBe(500);
        expect(res.headers.get("content-type")).toMatch(/^text\/plain/);
      });
    });

    describe("the page", () => {
      it("puts the CSP nonce on the script", async () => {
        const browser = new Browser(createClient({ cspNonce: "abc123==" }));

        const { callbackRes } = await popupLogin(browser);

        expect(await callbackRes.text()).toContain('<script nonce="abc123==">');
      });

      it("has no nonce attribute when none is configured", async () => {
        const { callbackRes } = await popupLogin(new Browser(createClient()));

        const html = await callbackRes.text();
        expect(html).toContain("<script>");
        expect(html).not.toContain("nonce=");
      });

      it("refuses a CSP nonce that is not base64", async () => {
        const browser = new Browser(createClient({ cspNonce: 'a"b' }));

        await expect(popupLogin(browser)).rejects.toBeInstanceOf(
          InvalidConfigurationError
        );
      });

      it("cannot be broken out of by a claim: `<` is escaped in the message", async () => {
        tenant.idTokenClaims = { email: "</script><script>alert(1)</script>" };
        const browser = new Browser(createClient());

        const { callbackRes } = await popupLogin(browser);

        const html = await callbackRes.text();
        expect(html.match(/<\/script>/g)).toHaveLength(1);
        expect(popupMessage(html).user.email).toBe(
          "</script><script>alert(1)</script>"
        );
      });

      it("cannot be broken out of by an error message", async () => {
        const browser = new Browser(createClient());
        const state = await startLogin(browser, { challengeMode: "popup" });

        const res = await callback(browser, state, {
          error: "</script><b>x</b>"
        });

        const html = await res.text();
        expect(html.match(/<\/script>/g)).toHaveLength(1);
      });
    });

    describe("in resolver mode", () => {
      const resolver = (domains: { value: string }) =>
        createClient({
          domain: async () => domains.value
        });

      it("saves the domain of the login with the session", async () => {
        const browser = new Browser(resolver({ value: tenant.domain }));

        await popupLogin(browser);

        expect((await sessionOf(browser))!.internal.mcd).toEqual({
          domain: tenant.domain,
          issuer: tenant.issuer
        });
      });

      it("posts session_domain_mismatch when the session was stored for another domain", async () => {
        const second = tenant.newDomain();
        const domains = { value: tenant.domain };
        const browser = new Browser(resolver(domains));
        await login(browser);
        const stored = browser.cookiesWithPrefix("__session");
        domains.value = second;
        reissueIdToken(tenant, {
          options: { issuer: `https://${second}/` }
        });

        const { callbackRes } = await popupLogin(browser, {
          audience: "https://api.example.com"
        });

        expect(popupMessage(await callbackRes.text())).toMatchObject({
          success: false,
          error: { code: "session_domain_mismatch" }
        });
        expect(browser.cookiesWithPrefix("__session")).toEqual(stored);
      });
    });

    it("is refused at login in Enterprise Connect mode", async () => {
      const client = createClient({ enterpriseConnect: true });

      const res = await new Browser(client).get(
        "/auth/login?challengeMode=popup"
      );

      expect(res.status).toBe(400);
    });
  });

  describe("resolver mode (a domain function)", () => {
    it("saves the domain and the issuer of the login in internal.mcd", async () => {
      const browser = new Browser(
        createClient({ domain: async () => tenant.domain })
      );

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(browser))!.internal.mcd).toEqual({
        domain: tenant.domain,
        issuer: tenant.issuer
      });
    });

    it("exchanges the code at the domain of the login, even when the function now answers another", async () => {
      const second = tenant.newDomain();
      let current = tenant.domain;
      const first = tenant.domain;
      const browser = new Browser(
        createClient({ domain: async () => current })
      );
      const state = await startLogin(browser);
      current = second;

      const res = await callback(browser, state);

      expect(res.status).toBe(307);
      expect(tenant.requests.filter((r) => r.includes("/oauth/token"))).toEqual(
        [`POST https://${first}/oauth/token`]
      );
    });

    it("refuses an ID token issued by another domain", async () => {
      reissueIdToken(tenant, {
        options: { issuer: `https://${tenant.newDomain()}/` }
      });
      const browser = new Browser(
        createClient({ domain: async () => tenant.domain })
      );

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(await callbackRes.text()).toBe(
        "An error occurred while trying to exchange the authorization code."
      );
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("refuses a callback whose iss is another domain", async () => {
      const browser = new Browser(
        createClient({ domain: async () => tenant.domain })
      );
      const state = await startLogin(browser);

      const res = await callback(browser, state, {
        iss: `https://${tenant.newDomain()}/`
      });

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("accepts a callback whose iss is the domain of the login", async () => {
      const browser = new Browser(
        createClient({ domain: async () => tenant.domain })
      );
      const state = await startLogin(browser);

      const res = await callback(browser, state, { iss: tenant.issuer });

      expect(res.status).toBe(307);
    });

    it("keeps internal.mcd when beforeSessionSaved returns an internal without it", async () => {
      const client = createClient({
        domain: async () => tenant.domain,
        beforeSessionSaved: async (session) => ({
          ...session,
          internal: { ...session.internal, mcd: undefined }
        })
      });
      const browser = new Browser(client);

      await login(browser);

      expect((await sessionOf(browser))!.internal.mcd).toEqual({
        domain: tenant.domain,
        issuer: tenant.issuer
      });
    });

    it("refuses an onCallback that removes internal.mcd from the session it was given", async () => {
      const client = createClient({
        domain: async () => tenant.domain,
        onCallback: async (_error, _ctx, session) => {
          delete session!.internal.mcd;
          return NextResponse.redirect(new URL("/", FLOW.appBaseUrl));
        }
      });
      const browser = new Browser(client);

      await expect(login(browser)).rejects.toThrow(
        /must not remove the internal\.mcd field/
      );

      expect(sessionCookieNames(browser)).toEqual([]);
    });

    // Known: P2-discussion-login-across-custom-domains / P1-login-on-existing-session (#24), point
    // 5. `main` starts a fresh session here; the engine merges into the session of the other
    // domain and relabels it, because the default claim filter keeps `iss` out of the stored user.
    // The latest login's token is the session's own and the first domain's token is dropped.
    it("merges a login on another domain into the session of the first one and relabels it", async () => {
      numberedTokens();
      const second = tenant.newDomain();
      const domains = { value: tenant.domain };
      const browser = new Browser(
        createClient({ domain: async () => domains.value })
      );
      await login(browser);
      domains.value = second;
      reissueIdToken(tenant, { options: { issuer: `https://${second}/` } });

      await login(browser, { query: { audience: "https://api.example.com" } });

      const session = (await sessionOf(browser))!;
      expect(session.internal.mcd).toEqual({
        domain: second,
        issuer: `https://${second}/`
      });
      expect(session.tokenSet.accessToken).toBe("access-token-2");
      expect(session.accessTokens).toBeUndefined();
    });
  });

  describe("a stateful session store", () => {
    it("saves the session in the store and a session id in the cookie", async () => {
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).pathname).toBe("/dashboard");
      expect(store.set).toHaveBeenCalledTimes(1);
      const [[id, saved]] = store.rows;
      expect(id).toBeTruthy();
      expect(saved).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: { accessToken: "access-token-1" },
        internal: { sid: FLOW.sid }
      });
      const cookie = setCookies(callbackRes)["__session"];
      expect(cookie).toBeDefined();
      expect(cookie.value).not.toContain("access-token-1");
      expect((await sessionOf(browser))!.user.sub).toBe(FLOW.sub);
    });

    it("saves nothing in the store when the login fails", async () => {
      tenant.tokenResponse = () =>
        HttpResponse.json({ error: "invalid_grant" }, { status: 400 });
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));

      await login(browser);

      expect(store.set).not.toHaveBeenCalled();
      expect(store.rows.size).toBe(0);
    });

    it("saves nothing in the store when beforeSessionSaved throws", async () => {
      const store = memoryStore();
      const client = createClient({
        sessionStore: store,
        beforeSessionSaved: async () => {
          throw new Error("hook failed");
        }
      });

      await expect(login(new Browser(client))).rejects.toThrow("hook failed");

      expect(store.set).not.toHaveBeenCalled();
    });

    it("saves what beforeSessionSaved returns in the store", async () => {
      const store = memoryStore();
      const client = createClient({
        sessionStore: store,
        beforeSessionSaved: async (session) => ({
          ...session,
          user: { sub: FLOW.sub, custom: "stored" }
        })
      });

      await login(new Browser(client));

      const [[, saved]] = store.rows;
      expect(saved.user).toEqual({ sub: FLOW.sub, custom: "stored" });
    });

    it("keeps one row after a second login of the same user", async () => {
      numberedTokens();
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));
      await login(browser);

      await login(browser);

      expect(store.rows.size).toBe(1);
      expect((await sessionOf(browser))!.tokenSet.accessToken).toBe(
        "access-token-2"
      );
    });

    it("saves the session of a popup login in the store", async () => {
      numberedTokens();
      const store = memoryStore();
      const browser = new Browser(createClient({ sessionStore: store }));
      await login(browser);

      const { callbackRes } = await login(browser, {
        query: { challengeMode: "popup", audience: "https://api.example.com" }
      });

      expect(callbackRes.status).toBe(200);
      const session = (await sessionOf(browser))!;
      expect(session.accessTokens).toEqual([
        expect.objectContaining({ accessToken: "access-token-2" })
      ]);
    });
  });

  describe("cookies that cannot be read", () => {
    it("treats a transaction cookie that is not a token as no transaction", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_abc", "garbage");

      const res = await callback(browser, "abc");

      expect(res.status).toBe(500);
      expect(await res.text()).toMatch(/^The state parameter is invalid/);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("treats a transaction cookie of another secret as no transaction", async () => {
      const other = new Browser(createClient({ secret: "b".repeat(64) }));
      const state = await startLogin(other);
      const browser = new Browser(createClient());
      browser.cookies.set(
        `__txn_${state}`,
        other.cookies.get(`__txn_${state}`)!
      );

      const res = await callback(browser, state);

      expect(res.status).toBe(500);
      expect(await res.text()).toMatch(/^The state parameter is invalid/);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("finishes a login on a browser whose session cookie cannot be read, and replaces it", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__session", "garbage");

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).pathname).toBe("/dashboard");
      expect((await sessionOf(browser))!.user.sub).toBe(FLOW.sub);
    });

    it("finishes a login on a browser with a session cookie of another secret", async () => {
      const other = new Browser(createClient({ secret: "b".repeat(64) }));
      await login(other);
      const browser = new Browser(createClient());
      for (const [name, value] of other.cookies) {
        if (name.startsWith("__session")) browser.cookies.set(name, value);
      }

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(browser))!.user.sub).toBe(FLOW.sub);
    });
  });

  describe("the application base URL", () => {
    it("gives onCallback the base URL inferred from the request when none is configured", async () => {
      const spy = onCallbackSpy("/after");
      const client = createClient({
        appBaseUrl: undefined,
        onCallback: spy as never
      });
      const browser = new Browser(client, "http://myapp.example.com:4000");

      await login(browser);

      expect(spy.mock.calls[0][1]).toMatchObject({
        appBaseUrl: "http://myapp.example.com:4000"
      });
    });

    it("redirects within the configured base URL that matches the request", async () => {
      const client = createClient({
        appBaseUrl: ["http://localhost:3000", "http://localhost:3001"]
      });
      const browser = new Browser(client, "http://localhost:3001");

      const { callbackRes } = await login(browser, {
        query: { returnTo: "/dashboard" }
      });

      expect(locationOf(callbackRes).href).toBe(
        "http://localhost:3001/dashboard"
      );
      expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
        "http://localhost:3001/auth/callback"
      );
    });
  });

  describe("routing", () => {
    it("answers only GET", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await browser.post(`/auth/callback?code=c1&state=${state}`);

      expect(res.headers.get("location")).toBeNull();
      expect(tenant.tokenCalls).toHaveLength(0);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("ignores a trailing slash", async () => {
      const browser = new Browser(createClient());
      const state = await startLogin(browser);

      const res = await browser.get(`/auth/callback/?code=c1&state=${state}`);

      expect(res.status).toBe(307);
      expect(await sessionOf(browser)).not.toBeNull();
    });

    it("is not served on the default route when a custom one is set", async () => {
      const browser = new Browser(
        createClient({ routes: { callback: "/custom/cb" } })
      );
      const state = await startLogin(browser);

      const res = await browser.get(`/auth/callback?code=c1&state=${state}`);

      expect(res.headers.get("location")).toBeNull();
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  describe("a callback that is not a Next.js base-path request", () => {
    it("builds redirect_uri from the request host when appBaseUrl is not configured", async () => {
      const client = createClient({ appBaseUrl: undefined });
      const browser = new Browser(client, "http://myapp.example.com:4000");

      await login(browser);

      expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
        "http://myapp.example.com:4000/auth/callback"
      );
    });
  });
});

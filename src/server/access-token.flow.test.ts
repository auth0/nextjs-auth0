import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  answerRefreshWith,
  applySetCookies,
  cacheHeaders,
  LOGIN_SCOPE,
  nextHeadersMock,
  NO_STORE,
  pagesRequest,
  pagesResponse,
  pagesSetCookies,
  refreshCalls,
  releaseAppRouterCookies,
  tokenBody,
  useAppRouterCookies,
  type RefreshCall
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setCookies,
  setupFlowServer,
  type FlowServer
} from "../test/flow-harness.js";
import { generateSessionCookie } from "../testing/generate-session-cookie.js";
import { decryptMfaToken } from "../utils/mfa-utils.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

const defaultLogin = tenant.tokenResponse;

const API1 = "https://api1.example.com";
const API2 = "https://api2.example.com";
const ROUTE = "/auth/access-token";

beforeEach(() => {
  tenant.tokenResponse = defaultLogin;
});
afterEach(() => {
  releaseAppRouterCookies();
  vi.useRealTimers();
});

/** The login code exchange answer, with some fields replaced (`undefined` removes one). */
function loginWith(
  overrides: Record<string, unknown>
): FlowServer["tokenResponse"] {
  return async (call) => {
    const body = (await defaultLogin(call)) as Record<string, unknown>;
    const merged = { ...body, ...overrides };
    for (const [key, value] of Object.entries(merged)) {
      if (value === undefined) delete merged[key];
    }
    return merged;
  };
}

/** A refresh answer numbered by order (`at-1`, `at-2`), granting the scope that was asked. */
const numbered = (r: RefreshCall) =>
  tokenBody({ accessToken: `at-${r.count}`, scope: r.scope ?? LOGIN_SCOPE });

/** A refresh answer named by what was asked, so the same ask gives the same token. */
const byAsk = (r: RefreshCall) =>
  tokenBody({
    accessToken: `at-${r.audience ?? "login"}-${r.scope ?? "plain"}`,
    scope: r.scope ?? LOGIN_SCOPE
  });

interface SignIn {
  /** `Auth0Client` options. */
  options?: Parameters<typeof createClient>[0];
  /** Fields of the login token response to replace. */
  login?: Record<string, unknown>;
  /** The refresh answer. */
  refresh?: Parameters<typeof answerRefreshWith>[2];
  loginQuery?: Record<string, string>;
}

/** A browser signed in through the real login flow. */
async function signIn({
  options,
  login: loginOverrides = {},
  refresh = numbered,
  loginQuery
}: SignIn = {}) {
  answerRefreshWith(tenant, loginWith(loginOverrides), refresh);
  const browser = new Browser(createClient(options));
  await login(browser, { query: loginQuery });
  return browser;
}

const sessionOf = async (browser: Browser) =>
  (await browser.client.getSession(browser.request("/"))) as any;

/** Moves the clock (only `Date`) forward, as time passing. */
function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

const now = () => Math.floor(Date.now() / 1000);

const refreshes = () => refreshCalls(tenant);

/** The error an async call rejects with. */
async function caught(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("expected the call to reject");
}

describe("GET /auth/access-token", () => {
  describe("a token that is still valid", () => {
    it("answers 200 with the token, its scope and its expiry, without calling Auth0", async () => {
      const browser = await signIn();
      const calls = tenant.tokenCalls.length;

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        token: "access-token-1",
        scope: LOGIN_SCOPE,
        expires_at: expect.any(Number),
        expires_in: expect.any(Number)
      });
      expect(tenant.tokenCalls).toHaveLength(calls);
    });

    // Differs from main: SM-7 the login token carries token_type "bearer" (main sets it only
    // after a refresh).
    it("includes the token type", async () => {
      const browser = await signIn();

      const body = await (await browser.get(ROUTE)).json();

      expect(body.token_type).toBe("bearer");
    });

    it("computes expires_in from the server clock", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({ login: { expires_in: 3600 } });
      advance(600);

      const body = await (await browser.get(ROUTE)).json();

      expect(body.expires_at).toBe(now() + 3000);
      expect(body.expires_in).toBe(3000);
    });

    it("writes no cookie and sets no cache headers when the session did not change", async () => {
      const browser = await signIn();

      const res = await browser.get(ROUTE);

      expect(setCookies(res)).toEqual({});
      expect(res.headers.get("cache-control")).toBeNull();
      expect(res.headers.get("pragma")).toBeNull();
    });

    it("answers with JSON", async () => {
      const browser = await signIn();

      const res = await browser.get(ROUTE);

      expect(res.headers.get("content-type")).toContain("application/json");
    });
  });

  describe("a token that has expired", () => {
    it("refreshes it and answers with the new token", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        token: "at-1",
        scope: LOGIN_SCOPE,
        expires_at: expect.any(Number),
        expires_in: 3600,
        token_type: "bearer"
      });
    });

    it("sends Auth0 the refresh token and nothing else for a plain refresh", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      await browser.get(ROUTE);

      const [refresh] = refreshes();
      expect(refreshes()).toHaveLength(1);
      expect(refresh.get("grant_type")).toBe("refresh_token");
      expect(refresh.get("refresh_token")).toBe("refresh-token-1");
      expect(refresh.has("audience")).toBe(false);
      expect(refresh.has("scope")).toBe(false);
    });

    it("computes expires_at and expires_in from the new token", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const body = await (await browser.get(ROUTE)).json();

      expect(body.expires_at).toBe(now() + 3600);
      expect(body.expires_in).toBe(3600);
    });

    it("stores the refreshed token in the session cookie", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      await browser.get(ROUTE);

      expect((await sessionOf(browser)).tokenSet.accessToken).toBe("at-1");
    });

    it("serves the refreshed token on the next call without calling Auth0 again", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      await browser.get(ROUTE);

      const second = await browser.get(ROUTE);

      expect((await second.json()).token).toBe("at-1");
      expect(refreshes()).toHaveLength(1);
    });

    it("marks the refresh response as not cacheable, with the session cookie on it", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const res = await browser.get(ROUTE);

      expect(cacheHeaders(res)).toEqual({
        cacheControl: NO_STORE,
        pragma: "no-cache",
        expires: "0"
      });
      const cookies = Object.keys(setCookies(res));
      expect(cookies.some((name) => name.startsWith("__session"))).toBe(true);
    });

    it("writes the session cookie HttpOnly, Lax and on the root path", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const res = await browser.get(ROUTE);

      const cookies = Object.values(setCookies(res)).filter(
        (c) => c.name.startsWith("__session") && c.value
      );
      expect(cookies.length).toBeGreaterThan(0);
      for (const cookie of cookies) {
        expect(cookie).toMatchObject({
          httpOnly: true,
          sameSite: "lax",
          path: "/"
        });
        expect(cookie.maxAge).toBeGreaterThan(0);
      }
    });

    // Differs from main: CH-5 the session cookie is `__session__0` (a chunk); main writes
    // `__session` when it fits in one cookie.
    it("names the session cookie as a chunk", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const res = await browser.get(ROUTE);

      const live = Object.values(setCookies(res)).filter(
        (c) => c.name.startsWith("__session") && c.value
      );
      expect(live.map((c) => c.name)).toEqual(["__session__0"]);
    });

    it("keeps the user and the refresh token in the session", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      await browser.get(ROUTE);

      const session = await sessionOf(browser);
      expect(session.user.sub).toBe(FLOW.sub);
      expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
    });
  });

  describe("an unknown expiry", () => {
    // Differs from main, not recorded: TP-TOKEN-1 a login token with no `expires_in` and no
    // refresh token: main serves it (expires_at 0, expires_in 0), the branch answers 401
    // missing_refresh_token (a token with no expiry counts as expired).
    it("answers 401 for a token with no expiry and no refresh token", async () => {
      const browser = await signIn({
        login: { expires_in: undefined, refresh_token: undefined }
      });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect((await res.json()).error.code).toBe("missing_refresh_token");
    });

    // Differs from main, not recorded: TP-TOKEN-1 same as above for a session built by hand
    // (`generateSessionCookie`), main's own test: a token set with no `expiresAt` and no refresh
    // token answers 200 with expires_at 0 and expires_in 0 on main.
    it("answers 401 for a session built by hand with no expiry and no refresh token", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set(
        "__session",
        await generateSessionCookie(
          {
            user: { sub: FLOW.sub },
            tokenSet: {
              accessToken: "access-token-1",
              scope: "openid profile email"
            } as never
          },
          { secret: FLOW.secret }
        )
      );

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect((await res.json()).error.code).toBe("missing_refresh_token");
    });

    it("refreshes a token with no expiry when there is a refresh token", async () => {
      const browser = await signIn({ login: { expires_in: undefined } });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect((await res.json()).token).toBe("at-1");
      expect(refreshes()).toHaveLength(1);
    });
  });

  describe("errors", () => {
    it("answers 401 missing_session when there is no session", async () => {
      const browser = new Browser(createClient());

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({
        error: {
          message: "The user does not have an active session.",
          code: "missing_session"
        }
      });
      expect(setCookies(res)).toEqual({});
    });

    it("answers 401 missing_refresh_token for an expired token with no refresh token", async () => {
      const browser = await signIn({
        login: { expires_in: 600, refresh_token: undefined }
      });
      advance(700);
      const before = browser.cookiesWithPrefix("__session");

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({
        error: {
          message:
            "The access token has expired and a refresh token was not provided. The user needs to re-authenticate.",
          code: "missing_refresh_token"
        }
      });
      expect(setCookies(res)).toEqual({});
      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });

    it("answers 401 failed_to_refresh_token when Auth0 refuses the refresh", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: () =>
          Response.json(
            {
              error: "some-error-code",
              error_description: "some-error-description"
            },
            { status: 400 }
          )
      });
      advance(700);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({
        error: {
          message:
            "The access token has expired and there was an error while trying to refresh it.",
          code: "failed_to_refresh_token"
        }
      });
      expect(setCookies(res)).toEqual({});
    });

    it("keeps the session after a failed refresh", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: () =>
          Response.json({ error: "invalid_grant" }, { status: 403 })
      });
      advance(700);
      await browser.get(ROUTE);

      const session = await sessionOf(browser);

      expect(session.tokenSet.accessToken).toBe("access-token-1");
      expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
    });

    it("answers 401 discovery_error when the discovery document cannot be fetched", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set(
        "__session",
        await generateSessionCookie(
          {
            user: { sub: FLOW.sub },
            tokenSet: {
              accessToken: "expired",
              refreshToken: "refresh-token-1",
              expiresAt: now() - 3600
            }
          },
          { secret: FLOW.secret }
        )
      );
      tenant.server.use(
        http.get(
          /^https:\/\/flow-\d+\.auth0\.com\/\.well-known\/openid-configuration$/,
          () => new HttpResponse(null, { status: 500 })
        )
      );

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect((await res.json()).error.code).toBe("discovery_error");
    });

    it("does not set cache headers on a 401", async () => {
      const browser = new Browser(createClient());

      const res = await browser.get(ROUTE);

      expect(res.headers.get("cache-control")).toBeNull();
    });
  });

  describe("audience and scope", () => {
    it("refreshes for the audience in the query and sends it to Auth0", async () => {
      const browser = await signIn();

      const res = await browser.get(`${ROUTE}?audience=${API1}`);

      expect(res.status).toBe(200);
      expect((await res.json()).token).toBe("at-1");
      const [refresh] = refreshes();
      expect(refresh.get("audience")).toBe(API1);
      expect(refresh.has("scope")).toBe(false);
    });

    it("merges the configured scope with the scope in the query", async () => {
      const browser = await signIn();

      const body = await (
        await browser.get(`${ROUTE}?audience=${API1}&scope=read:messages`)
      ).json();

      const [refresh] = refreshes();
      expect(refresh.get("scope")).toBe(`${LOGIN_SCOPE} read:messages`);
      expect(body.scope).toBe(`${LOGIN_SCOPE} read:messages`);
    });

    it("sends only the scope in the query with mergeScopes=false", async () => {
      const browser = await signIn();

      const body = await (
        await browser.get(
          `${ROUTE}?audience=${API1}&scope=read:messages&mergeScopes=false`
        )
      ).json();

      expect(refreshes()[0].get("scope")).toBe("read:messages");
      expect(body.scope).toBe("read:messages");
    });

    it("merges the scopes for any mergeScopes value other than false", async () => {
      const browser = await signIn();

      await browser.get(
        `${ROUTE}?audience=${API1}&scope=read:messages&mergeScopes=true`
      );

      expect(refreshes()[0].get("scope")).toBe(`${LOGIN_SCOPE} read:messages`);
    });

    it("serves a token it already holds for the audience and scope", async () => {
      const browser = await signIn({ refresh: byAsk });
      const url = `${ROUTE}?audience=${API1}&scope=read:messages`;
      await browser.get(url);

      const res = await browser.get(url);

      expect((await res.json()).token).toBe(
        `at-${API1}-${LOGIN_SCOPE} read:messages`
      );
      expect(refreshes()).toHaveLength(1);
      expect(cacheHeaders(res).cacheControl).toBeNull();
    });

    it("keeps one token per audience in the session", async () => {
      const browser = await signIn({ refresh: byAsk });

      await browser.get(`${ROUTE}?audience=${API1}`);
      await browser.get(`${ROUTE}?audience=${API2}`);

      const session = await sessionOf(browser);
      const audiences = [session.tokenSet, ...(session.accessTokens ?? [])].map(
        (t: any) => t.audience
      );
      expect(audiences).toEqual(expect.arrayContaining([API1, API2]));
      expect(refreshes()).toHaveLength(2);
    });

    it("an empty audience in the query is the same as none", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);

      const res = await browser.get(`${ROUTE}?audience=`);

      expect(res.status).toBe(200);
      expect(refreshes()[0].has("audience")).toBe(false);
    });
  });

  describe("multi-factor authentication", () => {
    const mfaRequired = () =>
      Response.json(
        {
          error: "mfa_required",
          error_description: "Multifactor authentication required",
          mfa_token: "raw-mfa-token",
          mfa_requirements: { challenge: [{ type: "otp" }] }
        },
        { status: 403 }
      );

    it("answers 403 with the error, an encrypted mfa_token and the requirements", async () => {
      const browser = await signIn({ refresh: mfaRequired });

      const res = await browser.get(`${ROUTE}?audience=${API1}`);

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: "mfa_required",
        error_description: "Multifactor authentication required",
        mfa_token: expect.any(String),
        mfa_requirements: { challenge: [{ type: "otp" }] }
      });
    });

    it("seals the audience and the scope of the call in the mfa_token", async () => {
      const browser = await signIn({ refresh: mfaRequired });

      const body = await (
        await browser.get(`${ROUTE}?audience=${API1}&scope=read:messages`)
      ).json();

      expect(body.mfa_token).not.toContain("raw-mfa-token");
      const context = await decryptMfaToken(body.mfa_token, FLOW.secret);
      expect(context).toMatchObject({
        mfaToken: "raw-mfa-token",
        audience: API1,
        scope: "read:messages",
        mfaRequirements: { challenge: [{ type: "otp" }] }
      });
    });

    it("seals an empty audience when the call has none", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: mfaRequired
      });
      advance(700);

      const body = await (await browser.get(ROUTE)).json();

      const context = await decryptMfaToken(body.mfa_token, FLOW.secret);
      expect(context.audience).toBe("");
      expect(context.scope).toBe("");
    });

    it("marks the 403 as not cacheable", async () => {
      const browser = await signIn({ refresh: mfaRequired });

      const res = await browser.get(`${ROUTE}?audience=${API1}`);

      expect(cacheHeaders(res)).toEqual({
        cacheControl: NO_STORE,
        pragma: "no-cache",
        expires: "0"
      });
    });

    it("keeps the session as it was", async () => {
      const browser = await signIn({ refresh: mfaRequired });

      await browser.get(`${ROUTE}?audience=${API1}`);

      const session = await sessionOf(browser);
      expect(session.tokenSet.accessToken).toBe("access-token-1");
      expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
    });
  });

  describe("the session ceiling", () => {
    it("answers 401 missing_session once the ceiling has passed, without calling Auth0", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      tenant.idTokenClaims = { session_expiry: now() + 7200 };
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(7300);
      const calls = tenant.tokenCalls.length;

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(401);
      expect((await res.json()).error.code).toBe("missing_session");
      expect(tenant.tokenCalls).toHaveLength(calls);
    });

    it("serves the token while the ceiling is in the future", async () => {
      tenant.idTokenClaims = { session_expiry: now() + 7200 };
      const browser = await signIn();

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
    });
  });

  describe("configuration", () => {
    it("is not served with enableAccessTokenEndpoint false", async () => {
      const browser = await signIn({
        options: { enableAccessTokenEndpoint: false }
      });

      const res = await browser.get(ROUTE);

      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(res.headers.get("content-type") ?? "").not.toContain("json");
    });

    it("still returns tokens from getAccessToken with enableAccessTokenEndpoint false", async () => {
      const browser = await signIn({
        options: { enableAccessTokenEndpoint: false }
      });
      useAppRouterCookies(browser);

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("access-token-1");
    });

    it("is served on a custom route, and no longer on the default one", async () => {
      const browser = await signIn({
        options: { routes: { accessToken: "/api/token" } }
      });

      const custom = await browser.get("/api/token");
      const standard = await browser.get(ROUTE);

      expect(custom.status).toBe(200);
      expect((await custom.json()).token).toBe("access-token-1");
      expect(standard.headers.get("x-middleware-next")).toBe("1");
    });

    it("answers only GET", async () => {
      const browser = await signIn();

      const res = await browser.post(ROUTE);

      expect(res.headers.get("x-middleware-next")).toBe("1");
    });

    it("is served under the Next.js base path", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const browser = new Browser(
        createClient(),
        FLOW.appBaseUrl,
        "/base-path"
      );
      answerRefreshWith(tenant, defaultLogin, numbered);
      await login(browser);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect((await res.json()).token).toBe("access-token-1");
    });
  });

  describe("beforeSessionSaved", () => {
    it("receives the refreshed token and its changes reach the session cookie", async () => {
      const seen: string[] = [];
      const browser = await signIn({
        login: { expires_in: 600 },
        options: {
          beforeSessionSaved: async (session) => {
            seen.push(session.tokenSet.accessToken);
            return { ...session, user: { ...session.user, enriched: true } };
          }
        }
      });
      seen.length = 0;
      advance(700);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect((await res.json()).token).toBe("at-1");
      expect(seen).toEqual(["at-1"]);
      const session = await sessionOf(browser);
      expect(session.user.enriched).toBe(true);
      expect(session.tokenSet.accessToken).toBe("at-1");
      expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
    });

    it("gets the session as stored before the refresh as previousSession, and only a refresh has one", async () => {
      const calls: any[][] = [];
      const browser = await signIn({
        login: { expires_in: 600 },
        options: {
          beforeSessionSaved: async (...args: any[]) => {
            calls.push(args);
            return args[0];
          }
        }
      });
      // The login builds a new session: the hook has two arguments, no previous session.
      expect(calls).toHaveLength(1);
      expect(calls[0]).toHaveLength(2);
      const stored = await sessionOf(browser);
      calls.length = 0;
      advance(700);

      await browser.get(ROUTE);

      expect(calls).toHaveLength(1);
      expect(calls[0]).toHaveLength(3);
      const [session, , previous] = calls[0];
      expect(session.tokenSet.accessToken).toBe("at-1");
      // What was stored before the refresh: the token of the login, its user and session id.
      expect(previous.tokenSet.accessToken).toBe("access-token-1");
      expect(previous.tokenSet.accessToken).toBe(stored.tokenSet.accessToken);
      expect(previous.user.sub).toBe(stored.user.sub);
      expect(previous.internal.sid).toBe(stored.internal.sid);
    });

    it("gives each refresh the session as it was before that refresh, and lets the hook carry a value over", async () => {
      const previousTokens: (string | undefined)[] = [];
      const browser = await signIn({
        login: { expires_in: 600 },
        // Short-lived, so the second `advance` needs a second refresh.
        refresh: (r) =>
          tokenBody({
            accessToken: `at-${r.count}`,
            scope: r.scope ?? LOGIN_SCOPE,
            expiresIn: 600
          }),
        options: {
          beforeSessionSaved: async (session, _idToken, previous) => {
            previousTokens.push(previous?.tokenSet.accessToken);
            return {
              ...session,
              user: {
                ...session.user,
                runs: ((previous?.user.runs as number | undefined) ?? 0) + 1
              }
            };
          }
        }
      });
      advance(700);
      await browser.get(ROUTE);
      advance(700);
      await browser.get(ROUTE);

      // Login: none. First refresh: the login's token. Second refresh: the first refresh's token.
      expect(previousTokens).toEqual([undefined, "access-token-1", "at-1"]);
      expect((await sessionOf(browser)).user.runs).toBe(3);
    });

    it("is not called when the token is served from the session", async () => {
      const hook = vi.fn(async (session) => session);
      const browser = await signIn({ options: { beforeSessionSaved: hook } });
      hook.mockClear();

      await browser.get(ROUTE);

      expect(hook).not.toHaveBeenCalled();
    });

    it("an error it throws reaches the caller and the session is not saved", async () => {
      let throws = false;
      const browser = await signIn({
        login: { expires_in: 600 },
        options: {
          beforeSessionSaved: async (session) => {
            if (throws) throw new Error("hook failed");
            return session;
          }
        }
      });
      advance(700);
      throws = true;
      const before = browser.cookiesWithPrefix("__session");

      await expect(browser.get(ROUTE)).rejects.toThrow("hook failed");

      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });
  });
});

describe("getAccessToken() in the App Router", () => {
  describe("a session with a valid token", () => {
    it("returns the token of the session without calling Auth0", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);
      const calls = tenant.tokenCalls.length;

      const result = await browser.client.getAccessToken();

      expect(result).toMatchObject({
        token: "access-token-1",
        scope: LOGIN_SCOPE,
        expiresAt: expect.any(Number)
      });
      expect(tenant.tokenCalls).toHaveLength(calls);
    });

    // Differs from main: SM-7 the login token carries token_type "bearer" (main sets it only
    // after a refresh).
    it("returns the token type of the login token", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);

      const result = await browser.client.getAccessToken();

      expect(result.token_type).toBe("bearer");
    });

    it("writes no cookie", async () => {
      const browser = await signIn();
      const cookies = useAppRouterCookies(browser);

      await browser.client.getAccessToken();

      expect(cookies.writes).toEqual([]);
    });

    it("throws missing_session when there is no session", async () => {
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const error = await caught(browser.client.getAccessToken());

      expect(error.name).toBe("AccessTokenError");
      expect(error.code).toBe("missing_session");
      expect(error.message).toBe("The user does not have an active session.");
    });

    it("throws missing_session once the session ceiling has passed", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      tenant.idTokenClaims = { session_expiry: now() + 7200 };
      const browser = await signIn({ login: { expires_in: 600 } });
      useAppRouterCookies(browser);
      advance(7300);

      const error = await caught(browser.client.getAccessToken());

      expect(error.code).toBe("missing_session");
      expect(refreshes()).toHaveLength(0);
    });
  });

  describe("refresh: true", () => {
    it("refreshes a token that is still valid and saves the session", async () => {
      const browser = await signIn({
        refresh: async (r) => ({
          ...numbered(r),
          id_token: await tenant.idToken({ name: "updatedName" })
        })
      });
      const cookies = useAppRouterCookies(browser);

      const result = await browser.client.getAccessToken({ refresh: true });

      expect(result.token).toBe("at-1");
      expect(result.expiresAt).toBeGreaterThanOrEqual(now() + 3600 - 2);
      expect(result.expiresAt).toBeLessThanOrEqual(now() + 3600 + 2);
      expect(cookies.writes.length).toBeGreaterThan(0);
      const session = await sessionOf(browser);
      expect(session.tokenSet.accessToken).toBe("at-1");
      expect(session.user.name).toBe("updatedName");
    });

    it("refreshes every time it is asked", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);

      const first = await browser.client.getAccessToken({ refresh: true });
      const second = await browser.client.getAccessToken({ refresh: true });

      expect([first.token, second.token]).toEqual(["at-1", "at-2"]);
      expect(refreshes()).toHaveLength(2);
    });

    it("serves the refreshed token to a later call that does not ask for a refresh", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);
      await browser.client.getAccessToken({ refresh: true });

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("at-1");
      expect(refreshes()).toHaveLength(1);
    });
  });

  describe("an expired token", () => {
    it("refreshes it, saves the session and returns the new token", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      const cookies = useAppRouterCookies(browser);
      advance(700);

      const result = await browser.client.getAccessToken();

      expect(result).toMatchObject({
        token: "at-1",
        scope: LOGIN_SCOPE,
        token_type: "bearer"
      });
      expect(cookies.writes.length).toBeGreaterThan(0);
      expect((await sessionOf(browser)).tokenSet.accessToken).toBe("at-1");
    });

    it("throws missing_refresh_token when the session has no refresh token", async () => {
      const browser = await signIn({
        login: { expires_in: 600, refresh_token: undefined }
      });
      useAppRouterCookies(browser);
      advance(700);

      const error = await caught(browser.client.getAccessToken());

      expect(error.name).toBe("AccessTokenError");
      expect(error.code).toBe("missing_refresh_token");
      expect(error.message).toBe(
        "The access token has expired and a refresh token was not provided. The user needs to re-authenticate."
      );
    });

    it("throws failed_to_refresh_token when Auth0 refuses the refresh", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: () =>
          Response.json(
            {
              error: "some-error-code",
              error_description: "some-error-description"
            },
            { status: 400 }
          )
      });
      const cookies = useAppRouterCookies(browser);
      advance(700);

      const error = await caught(browser.client.getAccessToken());

      expect(error.name).toBe("AccessTokenError");
      expect(error.code).toBe("failed_to_refresh_token");
      expect(error.message).toBe(
        "The access token has expired and there was an error while trying to refresh it."
      );
      expect(cookies.writes).toEqual([]);
    });

    it("carries the error Auth0 answered with as the cause", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: () =>
          Response.json(
            {
              error: "some-error-code",
              error_description: "some-error-description"
            },
            { status: 400 }
          )
      });
      useAppRouterCookies(browser);
      advance(700);

      const error = await caught(browser.client.getAccessToken());

      expect(error.cause).toMatchObject({
        code: "some-error-code",
        message: "some-error-description"
      });
    });

    it("throws discovery_error when the discovery document cannot be fetched", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set(
        "__session",
        await generateSessionCookie(
          {
            user: { sub: FLOW.sub },
            tokenSet: {
              accessToken: "expired",
              refreshToken: "refresh-token-1",
              expiresAt: now() - 3600
            }
          },
          { secret: FLOW.secret }
        )
      );
      useAppRouterCookies(browser);
      tenant.server.use(
        http.get(
          /^https:\/\/flow-\d+\.auth0\.com\/\.well-known\/openid-configuration$/,
          () => new HttpResponse(null, { status: 500 })
        )
      );

      const error = await caught(browser.client.getAccessToken());

      expect(error.code).toBe("discovery_error");
    });

    it("throws the MFA error with an encrypted mfa_token when Auth0 requires MFA", async () => {
      const browser = await signIn({
        refresh: () =>
          Response.json(
            {
              error: "mfa_required",
              error_description: "Multifactor authentication required",
              mfa_token: "raw-mfa-token",
              mfa_requirements: { challenge: [{ type: "otp" }] }
            },
            { status: 403 }
          )
      });
      const cookies = useAppRouterCookies(browser);

      const error = await caught(
        browser.client.getAccessToken({ audience: API1, scope: "read:x" })
      );

      expect(error.name).toBe("MfaRequiredError");
      expect(error.code).toBe("mfa_required");
      expect(error.error_description).toBe(
        "Multifactor authentication required"
      );
      expect(error.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
      expect(error.mfa_token).not.toContain("raw-mfa-token");
      expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject(
        {
          mfaToken: "raw-mfa-token",
          audience: API1,
          scope: "read:x"
        }
      );
      // The session is saved again as it was.
      expect(cookies.writes.length).toBeGreaterThan(0);
      expect((await sessionOf(browser)).tokenSet.accessToken).toBe(
        "access-token-1"
      );
    });
  });

  describe("tokenRefreshBuffer", () => {
    it("refreshes a token that expires within the buffer", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({
        options: { tokenRefreshBuffer: 60 },
        login: { expires_in: 100 }
      });
      useAppRouterCookies(browser);
      advance(70);

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("at-1");
      expect(refreshes()).toHaveLength(1);
    });

    it("does not refresh a token that expires after the buffer", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({
        options: { tokenRefreshBuffer: 60 },
        login: { expires_in: 200 }
      });
      useAppRouterCookies(browser);
      advance(70);

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("access-token-1");
      expect(refreshes()).toHaveLength(0);
    });

    it("does not treat near expiry as expired when there is no refresh token", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({
        options: { tokenRefreshBuffer: 60 },
        login: { expires_in: 100, refresh_token: undefined }
      });
      useAppRouterCookies(browser);
      advance(70);

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("access-token-1");
    });

    it("still throws when the token has expired and there is no refresh token", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({
        options: { tokenRefreshBuffer: 60 },
        login: { expires_in: 100, refresh_token: undefined }
      });
      useAppRouterCookies(browser);
      advance(110);

      const error = await caught(browser.client.getAccessToken());

      expect(error.code).toBe("missing_refresh_token");
    });

    // Differs from main: D25 main serves the valid token. The branch passes `refresh` to the
    // engine, which throws missing_refresh_token, and asks Auth0 for nothing.
    it("throws missing_refresh_token when refresh is true and there is no refresh token", async () => {
      const browser = await signIn({ login: { refresh_token: undefined } });
      useAppRouterCookies(browser);

      const error = await caught(
        browser.client.getAccessToken({ refresh: true })
      );

      expect(error.code).toBe("missing_refresh_token");
      expect(tenant.tokenCalls).toHaveLength(1);
    });

    it("refreshes a token inside the buffer through the route as well", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const browser = await signIn({
        options: { tokenRefreshBuffer: 60 },
        login: { expires_in: 100 }
      });
      advance(70);

      const res = await browser.get(ROUTE);

      expect((await res.json()).token).toBe("at-1");
    });
  });

  describe("the refresh token", () => {
    it("stores the rotated refresh token with the refreshed token", async () => {
      const browser = await signIn({
        login: { expires_in: 600 },
        refresh: (r) => ({ ...numbered(r), refresh_token: "rt_456" })
      });
      useAppRouterCookies(browser);
      advance(700);

      await browser.client.getAccessToken();

      const session = await sessionOf(browser);
      expect(session.tokenSet.accessToken).toBe("at-1");
      expect(session.tokenSet.refreshToken).toBe("rt_456");
    });

    it("sends the rotated refresh token on the next refresh", async () => {
      const browser = await signIn({
        refresh: (r) => ({ ...numbered(r), refresh_token: `rt-${r.count + 1}` })
      });
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });
      await browser.client.getAccessToken({ refresh: true });

      expect(refreshes().map((r) => r.get("refresh_token"))).toEqual([
        "refresh-token-1",
        "rt-2"
      ]);
    });

    it("keeps the refresh token when Auth0 sends no new one", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });
      await browser.client.getAccessToken({ refresh: true });

      expect(refreshes().map((r) => r.get("refresh_token"))).toEqual([
        "refresh-token-1",
        "refresh-token-1"
      ]);
      expect((await sessionOf(browser)).tokenSet.refreshToken).toBe(
        "refresh-token-1"
      );
    });
  });

  describe("the user and the ID token after a refresh", () => {
    it("updates the user from the claims of the new ID token", async () => {
      const browser = await signIn({
        refresh: async (r) => ({
          ...numbered(r),
          id_token: await tenant.idToken({ name: "Updated", nickname: "up" })
        })
      });
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });

      const session = await sessionOf(browser);
      expect(session.user).toMatchObject({
        sub: FLOW.sub,
        name: "Updated",
        nickname: "up"
      });
      expect(session.user.iss).toBeUndefined();
      expect(session.user.aud).toBeUndefined();
      expect(session.user.exp).toBeUndefined();
      expect(session.user.iat).toBeUndefined();
    });

    // Differs from main: AT-6 a refresh answer with no ID token drops the stored ID token on
    // main; the branch keeps the old one.
    it("keeps the stored ID token when the refresh answer has none", async () => {
      const browser = await signIn();
      useAppRouterCookies(browser);
      const before = (await sessionOf(browser)).tokenSet.idToken;

      await browser.client.getAccessToken({ refresh: true });

      const session = await sessionOf(browser);
      expect(before).toEqual(expect.any(String));
      expect(session.tokenSet.idToken).toBe(before);
      expect(session.user.sub).toBe(FLOW.sub);
    });
  });

  describe("in a Server Component", () => {
    it("returns the refreshed token although the cookie cannot be written", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      useAppRouterCookies(browser, { readOnly: true });
      advance(700);
      const before = browser.cookiesWithPrefix("__session");

      const result = await browser.client.getAccessToken();

      expect(result.token).toBe("at-1");
      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });

    it("refreshes again on the next call, as nothing was saved", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      useAppRouterCookies(browser, { readOnly: true });
      advance(700);

      await browser.client.getAccessToken();
      const second = await browser.client.getAccessToken();

      expect(second.token).toBe("at-2");
      expect(refreshes()).toHaveLength(2);
    });
  });

  describe("beforeSessionSaved", () => {
    it("receives the refreshed access token", async () => {
      let seen: string | undefined;
      const browser = await signIn({
        options: {
          beforeSessionSaved: async (session) => {
            seen = session.tokenSet.accessToken;
            return session;
          }
        }
      });
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });

      expect(seen).toBe("at-1");
    });

    it("honours a change it makes to the token set", async () => {
      const browser = await signIn({
        options: {
          beforeSessionSaved: async (session) => ({
            ...session,
            tokenSet: { ...session.tokenSet, idToken: "modified_id_token" }
          })
        }
      });
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });

      expect((await sessionOf(browser)).tokenSet.idToken).toBe(
        "modified_id_token"
      );
    });

    it("sees the user of the new ID token", async () => {
      let user: Record<string, unknown> | undefined;
      const browser = await signIn({
        refresh: async (r) => ({
          ...numbered(r),
          id_token: await tenant.idToken({ name: "Updated" })
        }),
        options: {
          beforeSessionSaved: async (session) => {
            user = session.user;
            return session;
          }
        }
      });
      useAppRouterCookies(browser);

      await browser.client.getAccessToken({ refresh: true });

      expect(user).toMatchObject({ name: "Updated" });
    });

    it("an error it throws reaches the caller unchanged and nothing is saved", async () => {
      const failure = new Error("hook failed");
      let throws = false;
      const browser = await signIn({
        options: {
          beforeSessionSaved: async (session) => {
            if (throws) throw failure;
            return session;
          }
        }
      });
      const cookies = useAppRouterCookies(browser);
      throws = true;

      const error = await caught(
        browser.client.getAccessToken({ refresh: true })
      );

      expect(error).toBe(failure);
      expect(cookies.writes).toEqual([]);
    });
  });
});

describe("with a stateful session store", () => {
  function memoryStore() {
    const rows = new Map<string, any>();
    return {
      rows,
      store: {
        get: async (id: string) => rows.get(id) ?? null,
        set: async (id: string, session: any) => {
          rows.set(id, structuredClone(session));
        },
        delete: async (id: string) => {
          rows.delete(id);
        }
      }
    };
  }

  it("saves the refreshed token in the store", async () => {
    const { rows, store } = memoryStore();
    const browser = await signIn({
      login: { expires_in: 600 },
      options: { sessionStore: store }
    });
    advance(700);
    const cookie = browser.cookiesWithPrefix("__session");

    const res = await browser.get(ROUTE);

    expect(res.status).toBe(200);
    expect((await res.json()).token).toBe("at-1");
    expect([...rows.values()]).toHaveLength(1);
    expect([...rows.values()][0].tokenSet.accessToken).toBe("at-1");
    expect(Object.keys(browser.cookiesWithPrefix("__session"))).toEqual(
      Object.keys(cookie)
    );
    expect((await sessionOf(browser)).tokenSet.accessToken).toBe("at-1");
  });

  it("throws the errors of the stateless store as well", async () => {
    const { store } = memoryStore();
    const browser = await signIn({
      login: { expires_in: 600, refresh_token: undefined },
      options: { sessionStore: store }
    });
    useAppRouterCookies(browser);
    advance(700);

    const error = await caught(browser.client.getAccessToken());

    expect(error.code).toBe("missing_refresh_token");
  });
});

describe("what a refresh sends to Auth0", () => {
  it("sends no audience and no scope for a plain refresh", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ refresh: true });

    const [refresh] = refreshes();
    expect(refresh.has("audience")).toBe(false);
    expect(refresh.has("scope")).toBe(false);
  });

  it("sends the audience, and no scope, when only the audience is given", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ audience: API1 });

    const [refresh] = refreshes();
    expect(refresh.get("audience")).toBe(API1);
    expect(refresh.has("scope")).toBe(false);
  });

  it("sends the configured scope merged with the scope given", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ scope: "read:messages" });

    const [refresh] = refreshes();
    expect(refresh.has("audience")).toBe(false);
    expect(refresh.get("scope")).toBe(`${LOGIN_SCOPE} read:messages`);
  });

  it("sends the audience and the merged scope when both are given", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages"
    });

    const [refresh] = refreshes();
    expect(refresh.get("audience")).toBe(API1);
    expect(refresh.get("scope")).toBe(`${LOGIN_SCOPE} read:messages`);
  });

  it("sends only the scope given with mergeScopes false", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages",
      mergeScopes: false
    });

    expect(refreshes()[0].get("scope")).toBe("read:messages");
  });

  it("merges a scope given as a space separated list without repeating a scope", async () => {
    const browser = await signIn();
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({
      audience: API1,
      scope: "openid read:a read:b"
    });

    expect(refreshes()[0].get("scope")).toBe(`${LOGIN_SCOPE} read:a read:b`);
  });

  it("uses the scope configured for the audience when the scope is a map", async () => {
    const browser = await signIn({
      options: {
        authorizationParameters: {
          audience: "custom_audience",
          scope: {
            custom_audience: "openid custom:default_scope",
            [API1]: "openid read:api1"
          }
        }
      }
    });
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ audience: API1, scope: "write:x" });

    const [refresh] = refreshes();
    expect(refresh.get("audience")).toBe(API1);
    expect(refresh.get("scope")).toBe("openid read:api1 write:x");
  });

  it("uses the scope of the configured audience when no audience is given", async () => {
    const browser = await signIn({
      options: {
        authorizationParameters: {
          audience: "custom_audience",
          scope: { custom_audience: "openid custom:default_scope" }
        }
      }
    });
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ scope: "write:x" });

    const [refresh] = refreshes();
    expect(refresh.has("audience")).toBe(false);
    expect(refresh.get("scope")).toBe("openid custom:default_scope write:x");
  });
});

describe("tokens for several audiences (MRRT)", () => {
  const scope1 = "read:api1";
  const scope2 = "read:api2";

  async function entries(browser: Browser) {
    const session = await sessionOf(browser);
    return [session.tokenSet, ...(session.accessTokens ?? [])] as any[];
  }

  it("gets and stores a token for each audience, called one after the other", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const second = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });

    expect(first.token).not.toBe(second.token);
    const stored = await entries(browser);
    const one = stored.find((t) => t.audience === API1);
    const two = stored.find((t) => t.audience === API2);
    expect(one).toMatchObject({
      accessToken: first.token,
      scope: `${LOGIN_SCOPE} ${scope1}`
    });
    expect(two).toMatchObject({
      accessToken: second.token,
      scope: `${LOGIN_SCOPE} ${scope2}`
    });
  });

  it("returns the audience and scope of each token", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const result = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });

    expect(result).toMatchObject({
      audience: API1,
      scope: `${LOGIN_SCOPE} ${scope1}`
    });
  });

  it("serves each token from the session once it is stored", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);
    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const second = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });
    const calls = tenant.tokenCalls.length;

    const again1 = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const again2 = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });

    expect(again1.token).toBe(first.token);
    expect(again2.token).toBe(second.token);
    expect(tenant.tokenCalls).toHaveLength(calls);
  });

  it("refreshes only the audience whose token expired", async () => {
    const browser = await signIn({
      refresh: (r) =>
        tokenBody({
          accessToken: `at-${r.audience}-${r.count}`,
          scope: r.scope ?? LOGIN_SCOPE,
          expiresIn: r.audience === API2 ? 100 : 3600
        })
    });
    useAppRouterCookies(browser);
    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const second = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });
    advance(200);

    const again1 = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const again2 = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });

    expect(again1.token).toBe(first.token);
    expect(again2.token).not.toBe(second.token);
    expect(refreshes()).toHaveLength(3);
    const stored = await entries(browser);
    expect(stored.find((t) => t.audience === API1).accessToken).toBe(
      first.token
    );
    expect(stored.find((t) => t.audience === API2).accessToken).toBe(
      again2.token
    );
  });

  it("refreshes a token for an audience inside the buffer and serves one outside it", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
    const browser = await signIn({
      options: { tokenRefreshBuffer: 60 },
      refresh: (r) =>
        tokenBody({
          accessToken: `at-${r.audience}-${r.count}`,
          scope: r.scope ?? LOGIN_SCOPE,
          expiresIn: r.audience === API1 ? 100 : 200
        })
    });
    useAppRouterCookies(browser);
    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const second = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });
    advance(70);

    const again1 = await browser.client.getAccessToken({
      audience: API1,
      scope: scope1
    });
    const again2 = await browser.client.getAccessToken({
      audience: API2,
      scope: scope2
    });

    expect(again1.token).not.toBe(first.token);
    expect(again2.token).toBe(second.token);
  });

  it("keeps a token per scope for the same audience", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const read = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages"
    });
    const write = await browser.client.getAccessToken({
      audience: API1,
      scope: "write:messages"
    });
    const readAgain = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages"
    });

    expect(read.token).not.toBe(write.token);
    expect(readAgain.token).toBe(read.token);
    expect(refreshes()).toHaveLength(2);
  });

  it("does not use a token of another audience", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);
    await browser.client.getAccessToken({ audience: API1, scope: scope1 });

    const other = await browser.client.getAccessToken({
      audience: API2,
      scope: scope1
    });

    expect(other.token).toBe(`at-${API2}-${LOGIN_SCOPE} ${scope1}`);
    expect(refreshes()).toHaveLength(2);
  });

  it("serves a stored token whose scope covers the scope asked", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);
    const wide = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:a write:a"
    });

    const narrow = await browser.client.getAccessToken({
      audience: API1,
      scope: "write:a"
    });

    expect(narrow.token).toBe(wide.token);
    expect(refreshes()).toHaveLength(1);
  });

  it("does not depend on the order of the scopes", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);
    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:a write:a"
    });

    const reordered = await browser.client.getAccessToken({
      audience: API1,
      scope: "write:a read:a"
    });

    expect(reordered.token).toBe(first.token);
    expect(refreshes()).toHaveLength(1);
  });

  describe("without a refresh token", () => {
    it("serves the login token of the configured audience while it has not expired", async () => {
      const browser = await signIn({
        login: { refresh_token: undefined },
        options: { authorizationParameters: { audience: API1 } }
      });
      useAppRouterCookies(browser);

      const result = await browser.client.getAccessToken({ audience: API1 });

      expect(result.token).toBe("access-token-1");
      expect(tenant.tokenCalls).toHaveLength(1);
    });

    it("throws missing_refresh_token for an audience with no token", async () => {
      const browser = await signIn({ login: { refresh_token: undefined } });
      useAppRouterCookies(browser);

      const error = await caught(
        browser.client.getAccessToken({ audience: API1, scope: scope1 })
      );

      expect(error.code).toBe("missing_refresh_token");
      expect(error.message).toBe(
        "No access token found and a refresh token was not provided. The user needs to re-authenticate."
      );
    });

    it("throws missing_refresh_token when the token of the audience has expired", async () => {
      const browser = await signIn({
        login: { refresh_token: undefined, expires_in: 600 }
      });
      useAppRouterCookies(browser);
      advance(700);

      const error = await caught(
        browser.client.getAccessToken({ audience: API1 })
      );

      expect(error.code).toBe("missing_refresh_token");
    });
  });

  describe("an error for an audience", () => {
    it("throws failed_to_refresh_token when Auth0 refuses the audience", async () => {
      const browser = await signIn({
        refresh: () =>
          Response.json(
            {
              error: "some-error-code",
              error_description: "some-error-description"
            },
            { status: 400 }
          )
      });
      const cookies = useAppRouterCookies(browser);

      const error = await caught(
        browser.client.getAccessToken({
          audience: API1,
          scope: "write:messages"
        })
      );

      expect(error.code).toBe("failed_to_refresh_token");
      expect(cookies.writes).toEqual([]);
    });
  });
});

describe("concurrent calls", () => {
  it("returns a token to each of several calls for the same audience and scope", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const results = await Promise.all([
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" }),
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" }),
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" })
    ]);

    const expected = `at-${API1}-${LOGIN_SCOPE} read:messages`;
    expect(results.map((r) => r.token)).toEqual([expected, expected, expected]);
    const stored = (await sessionOf(browser)).accessTokens ?? [];
    expect(
      stored.filter(
        (t: any) => t.audience === API1 && t.accessToken === expected
      )
    ).toHaveLength(1);
  });

  it("does not combine the calls into one request to Auth0", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    await Promise.all([
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" }),
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" }),
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" })
    ]);

    expect(refreshes()).toHaveLength(3);
  });

  it("returns the right token to calls for different audiences", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const [one, two] = await Promise.all([
      browser.client.getAccessToken({ audience: API1, scope: "read:api1" }),
      browser.client.getAccessToken({ audience: API2, scope: "read:api2" })
    ]);

    expect(one).toMatchObject({
      token: `at-${API1}-${LOGIN_SCOPE} read:api1`,
      audience: API1
    });
    expect(two).toMatchObject({
      token: `at-${API2}-${LOGIN_SCOPE} read:api2`,
      audience: API2
    });
  });

  it("returns the right token when calls for different audiences are mixed with identical ones", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const results = await Promise.all([
      browser.client.getAccessToken({ audience: API1, scope: "read:api1" }),
      browser.client.getAccessToken({ audience: API2, scope: "read:api2" }),
      browser.client.getAccessToken({ audience: API1, scope: "read:api1" }),
      browser.client.getAccessToken({ audience: API2, scope: "read:api2" })
    ]);

    const token1 = `at-${API1}-${LOGIN_SCOPE} read:api1`;
    const token2 = `at-${API2}-${LOGIN_SCOPE} read:api2`;
    expect(results.map((r) => r.token)).toEqual([
      token1,
      token2,
      token1,
      token2
    ]);
  });

  it("returns the scope asked to calls for the same audience and different scopes", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const [read, both] = await Promise.all([
      browser.client.getAccessToken({ audience: API1, scope: "read:messages" }),
      browser.client.getAccessToken({
        audience: API1,
        scope: "read:messages write:messages"
      })
    ]);

    expect(read.token).not.toBe(both.token);
    expect(read.scope).toBe(`${LOGIN_SCOPE} read:messages`);
    expect(both.scope).toBe(`${LOGIN_SCOPE} read:messages write:messages`);
  });

  it("each middleware call keeps the token it fetched in its own response cookie", async () => {
    const browser = await signIn({ refresh: byAsk });
    const call = async (audience: string, scope: string) => {
      const res = NextResponse.next();
      const result = await browser.client.getAccessToken(
        browser.request("/"),
        res,
        { audience, scope }
      );
      const own = new Browser(browser.client);
      own.apply(res);
      return { result, session: await sessionOf(own) };
    };

    const [one, two] = await Promise.all([
      call(API1, "read:api1"),
      call(API2, "read:api2")
    ]);

    expect(one.session.accessTokens.map((t: any) => t.audience)).toContain(
      API1
    );
    expect(two.session.accessTokens.map((t: any) => t.audience)).toContain(
      API2
    );
    expect(one.result.audience).toBe(API1);
    expect(two.result.audience).toBe(API2);
  });
});

describe("the call forms", () => {
  describe("in middleware, with a request and a response", () => {
    it("writes the refreshed session cookie to the response", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      const res = NextResponse.next();

      const result = await browser.client.getAccessToken(
        browser.request("/"),
        res
      );

      expect(result.token).toBe("at-1");
      expect(
        Object.keys(setCookies(res)).some((name) =>
          name.startsWith("__session")
        )
      ).toBe(true);
      browser.apply(res);
      expect((await sessionOf(browser)).tokenSet.accessToken).toBe("at-1");
    });

    it("writes nothing when the token is served from the session", async () => {
      const browser = await signIn();
      const res = NextResponse.next();

      const result = await browser.client.getAccessToken(
        browser.request("/"),
        res
      );

      expect(result.token).toBe("access-token-1");
      expect(setCookies(res)).toEqual({});
    });

    it("refreshes with refresh: true and reads the options of the third argument", async () => {
      const browser = await signIn();
      const res = NextResponse.next();

      const result = await browser.client.getAccessToken(
        browser.request("/"),
        res,
        { refresh: true, audience: API1 }
      );

      expect(result.token).toBe("at-1");
      expect(refreshes()[0].get("audience")).toBe(API1);
    });

    it("works with a plain Request as well", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      const res = NextResponse.next();
      const request = new Request("http://localhost:3000/api/test", {
        headers: { cookie: browser.cookieHeader }
      });

      const result = await browser.client.getAccessToken(
        request as never,
        res,
        {
          refresh: true
        }
      );

      expect(result.token).toBe("at-1");
      expect(Object.keys(setCookies(res)).length).toBeGreaterThan(0);
    });

    it("throws missing_session with no session", async () => {
      const browser = new Browser(createClient());

      const error = await caught(
        browser.client.getAccessToken(browser.request("/"), NextResponse.next())
      );

      expect(error.code).toBe("missing_session");
      expect(error.message).toBe("The user does not have an active session.");
    });

    it("throws an error from Auth0 as the other forms do", async () => {
      const browser = await signIn({
        refresh: () =>
          Response.json({ error: "invalid_grant" }, { status: 403 })
      });

      const error = await caught(
        browser.client.getAccessToken(
          browser.request("/"),
          NextResponse.next(),
          {
            refresh: true
          }
        )
      );

      expect(error.code).toBe("failed_to_refresh_token");
    });

    it("gives the session saved again to a later read of the same request", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      const res = NextResponse.next();

      await browser.client.getAccessToken(browser.request("/"), res);
      browser.apply(res);

      const again = await browser.client.getAccessToken(
        browser.request("/"),
        NextResponse.next()
      );
      expect(again.token).toBe("at-1");
      expect(refreshes()).toHaveLength(1);
    });
  });

  describe("in the Pages Router", () => {
    it("sets the refreshed session cookie on the response", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      const req = pagesRequest(browser);
      const res = pagesResponse(req);

      const result = await browser.client.getAccessToken(
        req as never,
        res as never
      );

      expect(result.token).toBe("at-1");
      const cookies = pagesSetCookies(res);
      expect(cookies.some((c) => c.startsWith("__session"))).toBe(true);
      applySetCookies(browser, cookies);
      expect((await sessionOf(browser)).tokenSet.accessToken).toBe("at-1");
    });

    it("keeps a Set-Cookie the app already put on the response", async () => {
      const browser = await signIn({ login: { expires_in: 600 } });
      advance(700);
      const req = pagesRequest(browser);
      const res = pagesResponse(req);
      res.setHeader("set-cookie", "theme=dark; Path=/");

      await browser.client.getAccessToken(req as never, res as never);

      const cookies = pagesSetCookies(res);
      expect(cookies).toContain("theme=dark; Path=/");
      expect(cookies.some((c) => c.startsWith("__session"))).toBe(true);
    });

    it("sets nothing when the token is served from the session", async () => {
      const browser = await signIn();
      const req = pagesRequest(browser);
      const res = pagesResponse(req);

      const result = await browser.client.getAccessToken(
        req as never,
        res as never
      );

      expect(result.token).toBe("access-token-1");
      expect(pagesSetCookies(res)).toEqual([]);
    });

    it("throws missing_session when the request carries no session", async () => {
      const browser = new Browser(createClient());
      const req = pagesRequest(browser);

      const error = await caught(
        browser.client.getAccessToken(req as never, pagesResponse(req) as never)
      );

      expect(error.code).toBe("missing_session");
    });

    it("refreshes with refresh: true", async () => {
      const browser = await signIn();
      const req = pagesRequest(browser);
      const res = pagesResponse(req);

      const result = await browser.client.getAccessToken(
        req as never,
        res as never,
        { refresh: true }
      );

      expect(result.token).toBe("at-1");
      expect(pagesSetCookies(res).length).toBeGreaterThan(0);
    });
  });

  describe("the arguments", () => {
    it("throws a TypeError when the response is missing", async () => {
      const browser = await signIn();

      const error = await caught(
        browser.client.getAccessToken(browser.request("/") as never)
      );

      expect(error).toBeInstanceOf(TypeError);
      expect(error.message).toBe(
        "getAccessToken(req, res): The 'res' argument is missing. Both 'req' and 'res' must be provided together for Pages Router or middleware usage."
      );
    });

    it("throws a TypeError for options followed by another argument", async () => {
      const browser = await signIn();

      const error = await caught(
        (browser.client.getAccessToken as any)(
          { refresh: true },
          NextResponse.next()
        )
      );

      expect(error).toBeInstanceOf(TypeError);
      expect(error.message).toBe(
        "getAccessToken: Invalid arguments. Valid signatures are getAccessToken(), getAccessToken(options), or getAccessToken(req, res, options)."
      );
    });
  });
});

describe("how the lookup follows what Auth0 granted", () => {
  // AT-1 the same call is served from the session when Auth0 did not grant the scope asked, as on
  // main.
  it("serves the same call from the session for a scope Auth0 did not grant", async () => {
    const browser = await signIn({
      refresh: (r) =>
        tokenBody({
          accessToken: `at-${r.count}`,
          scope: "openid profile email offline_access"
        })
    });
    useAppRouterCookies(browser);

    const first = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages"
    });
    const second = await browser.client.getAccessToken({
      audience: API1,
      scope: "read:messages"
    });

    expect([first.token, second.token]).toEqual(["at-1", "at-1"]);
    expect(refreshes()).toHaveLength(1);
  });

  // AT-2 an answer with no `scope` is stored with the scope that was asked, so the same call is
  // served from the session, as on main.
  it("serves the same call from the session when Auth0's answer has no scope", async () => {
    const browser = await signIn({
      refresh: (r) => tokenBody({ accessToken: `at-${r.count}` })
    });
    useAppRouterCookies(browser);

    await browser.client.getAccessToken({ audience: API1, scope: "read:x" });
    await browser.client.getAccessToken({ audience: API1, scope: "read:x" });

    expect(refreshes()).toHaveLength(1);
  });

  // Differs from main: AT-4 with no audience configured, main cannot find the token it stored
  // and refreshes on both calls; the branch refreshes once.
  it("serves the token it stored for a scope when no audience is configured", async () => {
    const browser = await signIn({ refresh: byAsk });
    useAppRouterCookies(browser);

    const first = await browser.client.getAccessToken({ scope: "read:x" });
    const second = await browser.client.getAccessToken({ scope: "read:x" });

    expect(second.token).toBe(first.token);
    expect(refreshes()).toHaveLength(1);
  });

  // AT-12 the login granted less than the client asks for (no `offline_access`, so no refresh
  // token): the login token is served while it is valid, as on main.
  it("serves a valid login token whose scope does not cover the configured scope when there is no refresh token", async () => {
    const browser = await signIn({
      login: { scope: "openid profile email", refresh_token: undefined }
    });
    useAppRouterCookies(browser);

    const result = await browser.client.getAccessToken();

    expect(result.token).toBe("access-token-1");
    expect(refreshes()).toHaveLength(0);
  });

  // AT-3 no audience configured and a login with its own audience (`/auth/login?audience=`): the
  // login token is served for `getAccessToken()`, as on main.
  it("serves the login token for a call with no audience when the login token carries its own", async () => {
    const browser = await signIn({ loginQuery: { audience: API2 } });
    useAppRouterCookies(browser);

    const first = await browser.client.getAccessToken();
    const second = await browser.client.getAccessToken();

    expect([first.token, second.token]).toEqual([
      "access-token-1",
      "access-token-1"
    ]);
    expect(refreshes()).toHaveLength(0);
  });

  // Differs from main: AT-7 two stored tokens cover one ask: main serves the one with the
  // smallest scope, the branch serves the first stored one that covers it.
  it("serves the first stored token that covers the scope asked", async () => {
    const browser = await signIn({
      refresh: (r) =>
        tokenBody({
          accessToken: `at-${r.count}`,
          // Auth0 grants only `A` when `A B` is asked.
          scope: r.scope?.includes("B")
            ? `${LOGIN_SCOPE} A`
            : (r.scope ?? undefined)
        })
    });
    useAppRouterCookies(browser);
    const wide = await browser.client.getAccessToken({
      audience: API1,
      scope: "A C"
    });
    const narrow = await browser.client.getAccessToken({
      audience: API1,
      scope: "A B"
    });

    const served = await browser.client.getAccessToken({
      audience: API1,
      scope: "A"
    });

    expect([wide.token, narrow.token]).toEqual(["at-1", "at-2"]);
    expect(served.token).toBe("at-1");
    expect(refreshes()).toHaveLength(2);
  });

  // Differs from main: AT-10 a plain refresh when the client's configured audience differs from
  // the audience of the login token: main overwrites the login token (its audience becomes
  // empty); the branch overwrites it too but keeps the login audience on it.
  it("overwrites the login token and keeps its audience on a plain refresh", async () => {
    const browser = await signIn({
      options: { authorizationParameters: { audience: API1 } },
      loginQuery: { audience: API2 }
    });
    useAppRouterCookies(browser);

    const result = await browser.client.getAccessToken({ refresh: true });

    const session = await sessionOf(browser);
    expect(result.token).toBe("at-1");
    expect(session.tokenSet).toMatchObject({
      accessToken: "at-1",
      audience: API2
    });
    expect(session.accessTokens ?? []).toEqual([]);
  });

  it("returns the configured audience for a token fetched without one", async () => {
    const browser = await signIn({
      options: { authorizationParameters: { audience: API1 } }
    });
    useAppRouterCookies(browser);

    const result = await browser.client.getAccessToken({ refresh: true });

    expect(result.audience).toBe(API1);
  });
});

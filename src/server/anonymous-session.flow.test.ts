import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../errors/index.js";
import {
  nextHeadersMock,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  anonymousCookieNames,
  anonymousError,
  createAnonymous,
  fakeDate,
  mockAnonymousEndpoints,
  mockJwt,
  rejection,
  restoreDate,
  TRANSFER_TICKET,
  type AnonymousTenant
} from "../test/anonymous-helpers.js";
import {
  Browser,
  createClient,
  deletedCookies,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

let anon: AnonymousTenant;
beforeEach(() => {
  anon = mockAnonymousEndpoints(tenant);
});
afterEach(() => {
  restoreDate();
  releaseAppRouterCookies();
  vi.unstubAllEnvs();
});

const NO_STORE = "private, no-cache, no-store, must-revalidate, max-age=0";
const ROUTE = "/auth/anonymous-session";
const LOGOUT_ROUTE = "/auth/anonymous-session/logout";

type AnonymousOptions = Record<string, unknown>;

const enabledClient = (
  anonymousSession: AnonymousOptions = {},
  options: Record<string, unknown> = {}
) =>
  createClient({
    anonymousSession: { enabled: true, ...anonymousSession },
    ...options
  } as never);

/** The cookies of a response that carry an anonymous session (a value, not a deletion). */
const anonCookiesSet = (res: Response) =>
  Object.values(setCookies(res)).filter(
    (cookie) => cookie.name.startsWith("auth0_anon") && cookie.value
  );

const anonCookiesDeleted = (res: Response) =>
  deletedCookies(res).filter((name) => name.startsWith("auth0_anon"));

/** A browser with an anonymous session whose access token has expired. */
async function expiredSession(
  anonymousSession: AnonymousOptions = {},
  options: { metadata?: Record<string, unknown> } = {}
) {
  const browser = new Browser(enabledClient(anonymousSession));
  const created = await createAnonymous(browser, options);
  const clock = fakeDate();
  clock.advance(3600 + 5);
  return { browser, clock, ...created };
}

describe("GET /auth/anonymous-session", () => {
  describe("reading the session", () => {
    it("answers 204 with an empty body and no-store headers when there is no session", async () => {
      const browser = new Browser(enabledClient());

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(204);
      expect(await res.text()).toBe("");
      expect(res.headers.get("cache-control")).toBe(NO_STORE);
      expect(anon.calls).toEqual([]);
    });

    it("answers 200 with id, accessToken, expiresAt and the metadata", async () => {
      const browser = new Browser(enabledClient());
      const { session } = await createAnonymous(browser, {
        metadata: { cart: { items: 2 } }
      });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe(NO_STORE);
      const body = await res.json();
      expect(body).toEqual({
        id: session.id,
        accessToken: session.accessToken,
        expiresAt: session.expiresAt,
        metadata: { cart: { items: 2 } }
      });
      expect(body.id).toMatch(/^anon@/);
    });

    it("leaves out metadata when the session has none", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const body = await (await browser.get(ROUTE)).json();

      expect(Object.keys(body).sort()).toEqual([
        "accessToken",
        "expiresAt",
        "id"
      ]);
    });

    it("does not send a request to Auth0 while the access token is valid", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect(anon.calls.map((c) => c.kind)).toEqual(["create"]);
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("never shows the session token", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const text = await (await browser.get(ROUTE)).text();

      expect(text).not.toContain("session-1");
      expect(text).not.toMatch(/session_?token/i);
    });

    it.each([
      ["auth0_anon", "not-a-valid-jwe"],
      ["auth0_anon__0", "not-a-valid-jwe"]
    ])(
      "answers 204 without a request to Auth0 for a cookie that cannot be read (%s)",
      async (name, value) => {
        const browser = new Browser(enabledClient());
        browser.cookies.set(name, value);

        const res = await browser.get(ROUTE);

        expect(res.status).toBe(204);
        expect(anon.calls).toEqual([]);
      }
    );

    it("answers 204 when the cookie was made with another secret", async () => {
      const other = new Browser(
        createClient({
          secret: "b".repeat(64),
          anonymousSession: { enabled: true }
        })
      );
      await createAnonymous(other);
      const browser = new Browser(enabledClient());
      for (const [name, value] of other.cookies) {
        browser.cookies.set(name, value);
      }

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(204);
    });
  });

  describe("when the feature is off", () => {
    it("answers 404 when anonymousSession.enabled is false", async () => {
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: false } })
      );

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(404);
      expect(anon.calls).toEqual([]);
    });

    it("answers 404 when anonymousSession is not configured", async () => {
      const browser = new Browser(createClient());

      expect((await browser.get(ROUTE)).status).toBe(404);
      expect((await browser.post(LOGOUT_ROUTE)).status).toBe(404);
    });

    it("answers 404 on the logout route too", async () => {
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: false } })
      );

      const res = await browser.post(LOGOUT_ROUTE);

      expect(res.status).toBe(404);
    });

    it("does not stop a login from working", async () => {
      const client = createClient({ anonymousSession: { enabled: false } });
      const browser = new Browser(client);

      await login(browser);

      const session = await client.getSession(browser.request("/"));
      expect(session?.user.sub).toBe(FLOW.sub);
    });
  });

  describe("renewing an expired access token", () => {
    it("renews it and answers 200 with the new token and the same identity", async () => {
      const { browser, session } = await expiredSession();

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.id).toBe(session.id);
      expect(body.accessToken).not.toBe(session.accessToken);
      expect(anon.callsOf("renew")).toHaveLength(1);
    });

    it("sends the session token and the client id in the renewal", async () => {
      const { browser } = await expiredSession();

      await browser.get(ROUTE);

      const [renewal] = anon.callsOf("renew");
      expect(renewal.body.session_token).toBe("session-1");
      expect(renewal.body.client_id).toBe(FLOW.clientId);
      expect(renewal.body).not.toHaveProperty("metadata");
    });

    it("puts the renewed cookie on the response, HttpOnly", async () => {
      const { browser } = await expiredSession();

      const res = await browser.get(ROUTE);

      const cookies = anonCookiesSet(res);
      expect(cookies.length).toBeGreaterThan(0);
      for (const cookie of cookies) {
        expect(cookie.httpOnly).toBe(true);
      }
      expect(res.headers.get("cache-control")).toBe(NO_STORE);
    });

    it("keeps the session token when the renewal answer has none", async () => {
      const { browser, clock } = await expiredSession();
      await browser.get(ROUTE);
      clock.advance(3600 + 5);

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      const renewals = anon.callsOf("renew");
      expect(renewals).toHaveLength(2);
      expect(renewals[1].body.session_token).toBe("session-1");
    });

    // Differs from main: AN-9 the metadata sent at creation is kept; main took Auth0's.
    it("keeps the metadata that was sent at creation when Auth0 answers another", async () => {
      const { browser } = await expiredSession(
        {},
        { metadata: { caller: "value" } }
      );
      anon.renew = () => ({
        token_type: "Bearer",
        access_token: mockJwt("anon@uuid-1", 3600),
        expires_in: 3600,
        metadata: { server: "wins" }
      });

      const body = await (await browser.get(ROUTE)).json();

      expect(body.metadata).toEqual({ caller: "value" });
    });

    // Differs from main, not recorded: TP-ANON-1 a session_token in a renewal answer is ignored (main stored it).
    it("keeps its own session token when a renewal answer carries another", async () => {
      const { browser, clock } = await expiredSession();
      anon.renew = () => ({
        token_type: "Bearer",
        session_token: "rotated-by-server",
        access_token: mockJwt("anon@uuid-1", 3600),
        expires_in: 3600
      });
      await browser.get(ROUTE);
      clock.advance(3600 + 5);

      await browser.get(ROUTE);

      expect(anon.callsOf("renew")[1].body.session_token).toBe("session-1");
    });

    it("sends the configured audience and scope in the create and the renewal", async () => {
      const { browser } = await expiredSession({
        audience: "https://api.example.com",
        scope: "read:data write:data"
      });

      await browser.get(ROUTE);

      const [create] = anon.callsOf("create");
      const [renewal] = anon.callsOf("renew");
      expect(create.body.audience).toBe("https://api.example.com");
      expect(create.body.scope).toBe("read:data write:data");
      expect(renewal.body.audience).toBe("https://api.example.com");
      expect(renewal.body.scope).toBe("read:data write:data");
      expect(renewal.body.session_token).toBe("session-1");
    });

    // The creation sends neither; the renewal asks for the stored token by the scope Auth0 granted
    // it (the engine request of the GET route), and still sends no audience.
    it("sends no audience and no scope in the create when none is configured", async () => {
      const { browser } = await expiredSession();

      await browser.get(ROUTE);

      const [create] = anon.callsOf("create");
      expect(create.body).not.toHaveProperty("audience");
      expect(create.body).not.toHaveProperty("scope");
      const [renewal] = anon.callsOf("renew");
      expect(renewal.body).not.toHaveProperty("audience");
      expect(renewal.body.scope).toBe("read:catalog");
    });

    // AN-2 the login audience is not the default audience of the anonymous token, as on main.
    it("sends no audience when anonymousSession.audience is not set, whatever the login audience", async () => {
      const browser = new Browser(
        createClient({
          anonymousSession: { enabled: true },
          authorizationParameters: { audience: "https://login.example.com" }
        })
      );

      await createAnonymous(browser);

      expect(anon.callsOf("create")[0].body).not.toHaveProperty("audience");
    });

    it("answers with both the JSON and the renewed cookie when two requests renew at once", async () => {
      const { browser } = await expiredSession();

      const [first, second] = await Promise.all([
        browser.get(ROUTE),
        browser.get(ROUTE)
      ]);

      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      const ids = [(await first.json()).id, (await second.json()).id];
      expect(ids[0]).toMatch(/^anon@/);
      expect(ids[1]).toBe(ids[0]);
    });

    it("answers 204 when the renewed token is not for an anonymous identity", async () => {
      const { browser } = await expiredSession();
      anon.renew = () => ({
        token_type: "Bearer",
        access_token: mockJwt("user@123", 3600),
        expires_in: 3600
      });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(204);
    });

    // Differs from main: AN-5 the cookie lifetime is fixed (createdAt + maxAge), not rolling.
    it("does not extend the cookie lifetime on a renewal", async () => {
      const { browser } = await expiredSession();

      const res = await browser.get(ROUTE);

      const [cookie] = anonCookiesSet(res);
      expect(cookie.maxAge).toBeLessThan(2592000);
      expect(cookie.maxAge).toBeGreaterThan(2592000 - 3700);
    });

    // Differs from main: AN-11 an expired anonymous token is renewed tokenRefreshBuffer early.
    it("renews tokenRefreshBuffer seconds before the access token expires", async () => {
      const browser = new Browser(
        createClient({
          anonymousSession: { enabled: true },
          tokenRefreshBuffer: 120
        })
      );
      await createAnonymous(browser);
      fakeDate().advance(3600 - 60);

      await browser.get(ROUTE);

      expect(anon.callsOf("renew")).toHaveLength(1);
    });
  });

  describe("errors", () => {
    it.each([
      ["session_expired", 400, 400],
      ["invalid_session_token", 400, 400],
      ["invalid_client", 401, 401],
      ["feature_not_enabled", 403, 403],
      ["unauthorized_client", 403, 403],
      ["server_error", 500, 500],
      ["invalid_target", 400, 400],
      ["invalid_scope", 400, 400],
      ["invalid_request", 400, 400]
    ])(
      "answers %s from the renewal with status %i",
      async (code, authStatus, status) => {
        const { browser } = await expiredSession();
        anon.renew = () => anonymousError(authStatus, code, `about ${code}`);

        const res = await browser.get(ROUTE);

        expect(res.status).toBe(status);
        const body = await res.json();
        expect(body.error).toBe(code);
        expect(typeof body.error_description).toBe("string");
        expect(res.headers.get("cache-control")).toBe(NO_STORE);
      }
    );

    it.each(["session_expired", "invalid_session_token"])(
      "deletes the anonymous cookie when Auth0 answers %s",
      async (code) => {
        const { browser } = await expiredSession();
        anon.renew = () => anonymousError(400, code);

        const res = await browser.get(ROUTE);

        expect(res.status).toBe(400);
        expect(anonCookiesDeleted(res).length).toBeGreaterThan(0);
        expect(anonymousCookieNames(browser)).toEqual([]);
      }
    );

    it.each([
      ["invalid_client", 401],
      ["feature_not_enabled", 403],
      ["server_error", 500]
    ])(
      "keeps the anonymous cookie when Auth0 answers %s",
      async (code, status) => {
        const { browser } = await expiredSession();
        const before = anonymousCookieNames(browser);
        anon.renew = () => anonymousError(status, code);

        const res = await browser.get(ROUTE);

        expect(anonCookiesDeleted(res)).toEqual([]);
        expect(anonymousCookieNames(browser)).toEqual(before);
      }
    );

    it("answers 400 with the unknown code for a code it does not know", async () => {
      const { browser } = await expiredSession();
      anon.renew = () => anonymousError(400, "weird_code");

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("weird_code");
    });

    // Differs from main: AN-8 a non-JSON error answer is server_error (500); main kept http_<status>.
    it("answers server_error for an error answer that is not JSON", async () => {
      const { browser } = await expiredSession();
      anon.renew = () => new Response("bad gateway", { status: 502 });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(500);
      expect((await res.json()).error).toBe("server_error");
    });

    it("lets a session that cannot be renewed be created again", async () => {
      const { browser } = await expiredSession();
      anon.renew = () => anonymousError(400, "session_expired");
      await browser.get(ROUTE);

      const { session } = await createAnonymous(browser);

      expect(session.id).toMatch(/^anon@/);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });
  });
});

describe("POST /auth/anonymous-session/logout", () => {
  it("answers 200 { ok: true } and deletes the anonymous cookie", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);

    const res = await browser.post(LOGOUT_ROUTE);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(anonCookiesDeleted(res).length).toBeGreaterThan(0);
    expect(anonymousCookieNames(browser)).toEqual([]);
    expect(res.headers.get("cache-control")).toBe(NO_STORE);
  });

  it("makes the GET route answer 204 afterwards", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);
    await browser.post(LOGOUT_ROUTE);

    expect((await browser.get(ROUTE)).status).toBe(204);
  });

  it("answers 200 when there is no session", async () => {
    const browser = new Browser(enabledClient());

    const res = await browser.post(LOGOUT_ROUTE);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
  });

  it("can be called twice", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);

    expect((await browser.post(LOGOUT_ROUTE)).status).toBe(200);
    expect((await browser.post(LOGOUT_ROUTE)).status).toBe(200);
  });

  it("deletes every chunk of a large anonymous cookie", async () => {
    const browser = new Browser(enabledClient());
    anon.create = () => ({
      token_type: "Bearer",
      session_token: "session-big",
      access_token: mockJwt("anon@uuid-big", 3600, { pad: "x".repeat(9000) }),
      expires_in: 3600
    });
    await createAnonymous(browser);
    const stored = anonymousCookieNames(browser);
    expect(stored.length).toBeGreaterThan(1);

    const res = await browser.post(LOGOUT_ROUTE);

    expect(res.status).toBe(200);
    for (const name of stored) {
      expect(deletedCookies(res)).toContain(name);
    }
    expect(anonymousCookieNames(browser)).toEqual([]);
  });

  // Differs from main: AN-4 no request to Auth0 /anonymous/logout (main posted it).
  it("sends no request to Auth0", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);

    await browser.post(LOGOUT_ROUTE);

    expect(anon.logoutCalls).toEqual([]);
  });

  it.each([
    ["400", () => anonymousError(400, "invalid_token")],
    ["500", () => anonymousError(500, "server_error")]
  ])(
    "answers 200 and deletes the cookie when Auth0's logout fails with %s",
    async (_status, failure) => {
      anon.logout = failure;
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.post(LOGOUT_ROUTE);

      expect(res.status).toBe(200);
      expect(anonymousCookieNames(browser)).toEqual([]);
    }
  );

  it("does not touch the user session", async () => {
    const client = enabledClient();
    const browser = new Browser(client);
    await login(browser);
    await createAnonymous(browser);

    await browser.post(LOGOUT_ROUTE);

    expect((await client.getSession(browser.request("/")))?.user.sub).toBe(
      FLOW.sub
    );
  });
});

describe("client.createAnonymousSession", () => {
  describe("the session and the cookie", () => {
    it("returns id, accessToken and expiresAt, and the id is the access token's sub", async () => {
      const browser = new Browser(enabledClient());

      const { session } = await createAnonymous(browser);

      expect(session.id).toMatch(/^anon@/);
      const [, payload] = session.accessToken.split(".");
      expect(JSON.parse(Buffer.from(payload, "base64url").toString()).sub).toBe(
        session.id
      );
      expect(session.expiresAt).toBeGreaterThan(Date.now() / 1000);
      expect(session).not.toHaveProperty("sessionToken");
    });

    it("writes the cookie HttpOnly, Lax, Secure, on `/`, for 30 days", async () => {
      const browser = new Browser(enabledClient());

      const { res } = await createAnonymous(browser);

      const cookies = anonCookiesSet(res);
      expect(cookies.length).toBeGreaterThan(0);
      for (const cookie of cookies) {
        expect(cookie).toMatchObject({
          httpOnly: true,
          sameSite: "lax",
          path: "/",
          secure: true,
          maxAge: 2592000
        });
        expect(cookie.domain).toBeUndefined();
      }
    });

    // Differs from main: AN-1 the cookie is auth0_anon__0 (engine encryption); main wrote auth0_anon.
    it("stores a small session in auth0_anon__0", async () => {
      const browser = new Browser(enabledClient());

      await createAnonymous(browser);

      expect(anonymousCookieNames(browser)).toEqual(["auth0_anon__0"]);
    });

    it("applies the cookie maxAge option", async () => {
      const browser = new Browser(enabledClient({ cookie: { maxAge: 7200 } }));

      const { res } = await createAnonymous(browser);

      expect(anonCookiesSet(res)[0].maxAge).toBe(7200);
    });

    it("applies the cookie name option", async () => {
      const browser = new Browser(
        enabledClient({ cookie: { name: "my_anon" } })
      );

      await createAnonymous(browser);

      expect(anonymousCookieNames(browser, "my_anon").length).toBeGreaterThan(
        0
      );
      expect(anonymousCookieNames(browser)).toEqual([]);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });

    it("applies the sameSite and secure options", async () => {
      const browser = new Browser(
        enabledClient({ cookie: { sameSite: "strict", secure: false } })
      );

      const { res } = await createAnonymous(browser);

      const [cookie] = anonCookiesSet(res);
      expect(cookie.sameSite).toBe("strict");
      expect(cookie.secure).toBeFalsy();
    });

    it("forces Secure on when appBaseUrl is https, even with secure: false", async () => {
      const client = enabledClient(
        { cookie: { secure: false } },
        { appBaseUrl: "https://app.example.com" }
      );
      const browser = new Browser(client, "https://app.example.com");

      const { res } = await createAnonymous(browser);

      expect(anonCookiesSet(res)[0].secure).toBe(true);
    });

    it("refuses an insecure anonymous cookie in production without an appBaseUrl", () => {
      vi.stubEnv("NODE_ENV", "production");

      expect(() =>
        createClient({
          appBaseUrl: undefined,
          anonymousSession: { enabled: true, cookie: { secure: false } }
        } as never)
      ).toThrow(InvalidConfigurationError);
    });

    // Differs from main: AN-1/CH-3 main's unchunked auth0_anon cookie is deleted at the first save.
    it("deletes a leftover auth0_anon cookie when it saves the session", async () => {
      const browser = new Browser(enabledClient());
      browser.cookies.set("auth0_anon", "left-by-an-older-version");

      const { res } = await createAnonymous(browser);

      expect(deletedCookies(res)).toContain("auth0_anon");
      expect(browser.cookies.has("auth0_anon")).toBe(false);
    });

    it("replaces an existing session with a new one", async () => {
      const browser = new Browser(enabledClient());
      const first = await createAnonymous(browser);

      const second = await createAnonymous(browser);

      expect(second.session.id).not.toBe(first.session.id);
      expect((await (await browser.get(ROUTE)).json()).id).toBe(
        second.session.id
      );
    });

    it("works with a Pages Router request and a NextResponse", async () => {
      const { pagesRequest } = await import("../test/access-token-helpers.js");
      const browser = new Browser(enabledClient());
      const res = NextResponse.next();

      const session = await browser.client.createAnonymousSession(
        pagesRequest(browser) as never,
        res
      );
      browser.apply(res);

      expect(session.id).toMatch(/^anon@/);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });
  });

  describe("the Server Action form", () => {
    it("creates the session and writes the cookie through cookies()", async () => {
      const browser = new Browser(enabledClient());
      const jar = useAppRouterCookies(browser);

      const session = await browser.client.createAnonymousSession({
        metadata: { source: "action" }
      });

      expect(session.id).toMatch(/^anon@/);
      expect(session.metadata).toEqual({ source: "action" });
      expect(jar.writes.length).toBeGreaterThan(0);
      expect(anonymousCookieNames(browser).length).toBeGreaterThan(0);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });

    it("throws when the cookie store cannot be written (a Server Component)", async () => {
      const browser = new Browser(enabledClient());
      useAppRouterCookies(browser, { readOnly: true });

      const error = await rejection(browser.client.createAnonymousSession());

      expect(error).toBeInstanceOf(Error);
    });

    it("throws a TypeError when the request has no response", async () => {
      const browser = new Browser(enabledClient());

      const error = await rejection(
        (
          browser.client.createAnonymousSession as (
            req: unknown
          ) => Promise<unknown>
        ).call(browser.client, browser.request("/"))
      );

      expect(error).toBeInstanceOf(TypeError);
      expect(error.message).toContain("'res' argument is missing");
    });
  });

  describe("the request to Auth0", () => {
    it("sends the client id and no session token and no metadata", async () => {
      const browser = new Browser(enabledClient());

      await createAnonymous(browser);

      const [create] = anon.callsOf("create");
      expect(create.body.client_id).toBe(FLOW.clientId);
      expect(create.body).not.toHaveProperty("session_token");
      expect(create.body).not.toHaveProperty("metadata");
    });

    it("posts to /anonymous/token of the tenant", async () => {
      const browser = new Browser(enabledClient());

      await createAnonymous(browser);

      expect(tenant.requests).toContain(
        `POST https://${tenant.domain}/anonymous/token`
      );
    });

    it("sends the metadata as given", async () => {
      const browser = new Browser(enabledClient());
      const metadata = { cart: { items: 2 }, prefs: { theme: "dark" } };

      await createAnonymous(browser, { metadata });

      expect(anon.callsOf("create")[0].body.metadata).toEqual(metadata);
    });

    it("sends the call's audience and scope over the configured ones", async () => {
      const browser = new Browser(
        enabledClient({ audience: "https://api.example.com", scope: "a b" })
      );

      await createAnonymous(browser, {
        audience: "https://other.example.com",
        scope: "c"
      });

      const [create] = anon.callsOf("create");
      expect(create.body.audience).toBe("https://other.example.com");
      expect(create.body.scope).toBe("c");
    });

    // Differs from main: AN-9 the metadata that was sent is kept, Auth0's answer is not read.
    it("returns the metadata that was sent when Auth0 answers other metadata", async () => {
      const browser = new Browser(enabledClient());
      anon.create = () => ({
        token_type: "Bearer",
        session_token: "session-1",
        access_token: mockJwt("anon@uuid-1", 3600),
        expires_in: 3600,
        metadata: { server: "wins" }
      });

      const { session } = await createAnonymous(browser, {
        metadata: { sent: "value" }
      });

      expect(session.metadata).toEqual({ sent: "value" });
    });

    // AN-13 the GET route serves the token of the audience the session was created for, as on main.
    it("serves the token of the audience the session was created for when another is configured", async () => {
      const browser = new Browser(
        enabledClient({ audience: "https://api.example.com" })
      );
      await createAnonymous(browser, { audience: "https://other.example.com" });

      const res = await browser.get(ROUTE);

      expect(res.status).toBe(200);
      expect(anon.callsOf("renew")).toHaveLength(0);
    });
  });

  describe("metadata checks (before any request)", () => {
    it("accepts metadata of exactly 1024 bytes", async () => {
      const browser = new Browser(enabledClient());
      const metadata = { m: "x".repeat(1016) };
      expect(new TextEncoder().encode(JSON.stringify(metadata)).length).toBe(
        1024
      );

      const { session } = await createAnonymous(browser, { metadata });

      expect(session.id).toMatch(/^anon@/);
    });

    it("rejects metadata of 1025 bytes with metadata_too_large and sends nothing", async () => {
      const browser = new Browser(enabledClient());

      const error = await rejection(
        createAnonymous(browser, { metadata: { m: "x".repeat(1017) } })
      );

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("metadata_too_large");
      expect(error.message).toMatch(/metadata.*1KB/i);
      expect(anon.calls).toEqual([]);
      expect(browser.cookies.size).toBe(0);
    });

    it("counts bytes, not characters", async () => {
      const browser = new Browser(enabledClient());
      const metadata = { data: "\u{1F600}".repeat(260) };
      const json = JSON.stringify(metadata);
      expect(json.length).toBeLessThanOrEqual(1024);
      expect(new TextEncoder().encode(json).length).toBeGreaterThan(1024);

      const error = await rejection(createAnonymous(browser, { metadata }));

      expect(error.code).toBe("metadata_too_large");
      expect(anon.calls).toEqual([]);
    });

    it.each([
      ["a string", "invalid-string"],
      ["an array", [1, 2, 3]],
      ["a number", 42],
      ["null", null]
    ])(
      "rejects metadata that is %s with invalid_request",
      async (_n, value) => {
        const browser = new Browser(enabledClient());

        const error = await rejection(
          createAnonymous(browser, { metadata: value as never })
        );

        expect(error.code).toBe("invalid_request");
        expect(error.message).toContain("plain object");
        expect(anon.calls).toEqual([]);
      }
    );
  });

  describe("errors", () => {
    it("throws unauthorized_client without a request when the feature is off", async () => {
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: false } })
      );

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("unauthorized_client");
      expect(error.message).toMatch(/not enabled/);
      expect(anon.calls).toEqual([]);
    });

    it("throws invalid_client when Auth0 refuses the client", async () => {
      anon.create = () => anonymousError(401, "invalid_client");
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("invalid_client");
      expect(browser.cookies.size).toBe(0);
    });

    it("carries Auth0's description and the body as cause", async () => {
      anon.create = () =>
        anonymousError(
          403,
          "feature_not_enabled",
          "Anonymous sessions not enabled for this tenant"
        );
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.code).toBe("feature_not_enabled");
      expect(error.description).toBe(
        "Anonymous sessions not enabled for this tenant"
      );
      expect(error.cause).toBeTruthy();
    });

    it.each(["unauthorized_client", "invalid_target", "invalid_scope"])(
      "throws %s as the code Auth0 answered",
      async (code) => {
        anon.create = () => anonymousError(400, code, "because");
        const browser = new Browser(enabledClient());

        const error = await rejection(createAnonymous(browser));

        expect(error.code).toBe(code);
      }
    );

    it("throws for an error answer with an unknown code", async () => {
      anon.create = () => anonymousError(500, "internal_error");
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("internal_error");
    });

    // Differs from main: AN-8 a non-JSON error is server_error (main: http_<status>).
    it("throws server_error for an error answer that is not JSON", async () => {
      anon.create = () => new Response("bad gateway", { status: 502 });
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("server_error");
    });

    it("throws when the network fails", async () => {
      tenant.server.use(
        http.post(/^https:\/\/flow-\d+\.auth0\.com\/anonymous\/token$/, () =>
          HttpResponse.error()
        )
      );
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error).toBeInstanceOf(Error);
      expect(browser.cookies.size).toBe(0);
    });

    // Differs from main: AN-8 a missing session_token is server_error (main: invalid_response).
    it("throws AnonymousSessionError when the answer has no session_token", async () => {
      anon.create = () => ({
        token_type: "Bearer",
        access_token: mockJwt("anon@uuid-1", 3600),
        expires_in: 3600
      });
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("server_error");
      expect(browser.cookies.size).toBe(0);
    });

    // Differs from main: AN-8/AN-14 an unusable expires_in is server_error (main: invalid_response).
    it.each([0, -1, -10, 999999999])(
      "throws AnonymousSessionError for expires_in %s",
      async (expiresIn) => {
        anon.create = () => ({
          token_type: "Bearer",
          session_token: "session-x",
          access_token: mockJwt("anon@uuid-x", 3600),
          expires_in: expiresIn
        });
        const browser = new Browser(enabledClient());

        const error = await rejection(createAnonymous(browser));

        expect(error.name).toBe("AnonymousSessionError");
        expect(error.code).toBe("server_error");
        expect(browser.cookies.size).toBe(0);
      }
    );

    it("throws invalid_session_token when the access token is not for an anonymous identity", async () => {
      anon.create = () => ({
        token_type: "Bearer",
        session_token: "session-x",
        access_token: mockJwt("user@123", 3600),
        expires_in: 3600
      });
      const browser = new Browser(enabledClient());

      const error = await rejection(createAnonymous(browser));

      expect(error.name).toBe("AnonymousSessionError");
      expect(error.code).toBe("invalid_session_token");
    });
  });
});

describe("client.getAnonymousSession", () => {
  it("returns null when there is no session", async () => {
    const browser = new Browser(enabledClient());

    expect(
      await browser.client.getAnonymousSession(browser.request("/"))
    ).toBeNull();
    expect(anon.calls).toEqual([]);
  });

  it("returns the session with its metadata", async () => {
    const browser = new Browser(enabledClient());
    const { session } = await createAnonymous(browser, {
      metadata: { a: "b" }
    });

    const read = await browser.client.getAnonymousSession(browser.request("/"));

    expect(read).toEqual(session);
  });

  it("returns null without a request when the feature is off", async () => {
    const browser = new Browser(
      createClient({ anonymousSession: { enabled: false } })
    );
    browser.cookies.set("auth0_anon__0", "x");

    expect(
      await browser.client.getAnonymousSession(browser.request("/"))
    ).toBeNull();
    expect(anon.calls).toEqual([]);
  });

  it("returns null for a cookie that cannot be read", async () => {
    const browser = new Browser(enabledClient());
    browser.cookies.set("auth0_anon__0", "not-a-valid-jwe");

    expect(
      await browser.client.getAnonymousSession(browser.request("/"))
    ).toBeNull();
  });

  it("returns the stored session as is, without renewing, when the access token has expired", async () => {
    const { browser, session } = await expiredSession();

    const read = await browser.client.getAnonymousSession(browser.request("/"));

    expect(read?.id).toBe(session.id);
    expect(read?.accessToken).toBe(session.accessToken);
    expect(anon.callsOf("renew")).toEqual([]);
  });

  it("reads through cookies() in the App Router form", async () => {
    const browser = new Browser(enabledClient());
    const { session } = await createAnonymous(browser);
    useAppRouterCookies(browser);

    const read = await browser.client.getAnonymousSession();

    expect(read?.id).toBe(session.id);
  });

  it("does not return the user session, and the user session does not return it", async () => {
    const client = enabledClient();
    const browser = new Browser(client);
    await createAnonymous(browser);

    expect(await client.getSession(browser.request("/"))).toBeNull();
  });
});

describe("linking an anonymous session to a login", () => {
  /** A client whose onCallback records the context it gets and redirects home. */
  function linkingClient(anonymousSession: AnonymousOptions = {}) {
    const onCallback = vi.fn(async () =>
      NextResponse.redirect(new URL("/done", FLOW.appBaseUrl))
    );
    const client = enabledClient(anonymousSession, {
      onCallback: onCallback as never
    });
    return { client, onCallback };
  }
  const linked = (spy: ReturnType<typeof linkingClient>["onCallback"]) =>
    (
      spy.mock.calls[0] as unknown as [
        unknown,
        { anonymousSessionLinked?: boolean }
      ]
    )[1].anonymousSessionLinked;

  describe("the ticket on the authorize URL", () => {
    it("adds anon_transfer_token and never the session token", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.get("/auth/login");

      const url = locationOf(res);
      expect(url.searchParams.get("anon_transfer_token")).toBe(TRANSFER_TICKET);
      expect(url.searchParams.has("session_token")).toBe(false);
      expect(url.toString()).not.toContain("session-1");
    });

    it("mints the ticket from the session token, for the transfer audience", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      await browser.get("/auth/login");

      const [mint] = anon.callsOf("mint");
      expect(mint.body.audience).toBe("urn:auth0:anon_transfer");
      expect(mint.body.session_token).toBe("session-1");
      expect(mint.body.client_id).toBe(FLOW.clientId);
    });

    it("mints no ticket when there is no anonymous session", async () => {
      const browser = new Browser(enabledClient());

      const res = await browser.get("/auth/login");

      expect(locationOf(res).searchParams.has("anon_transfer_token")).toBe(
        false
      );
      expect(anon.calls).toEqual([]);
    });

    it("mints no ticket when the feature is off", async () => {
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: false } })
      );
      browser.cookies.set("auth0_anon__0", "x");

      const res = await browser.get("/auth/login");

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.has("anon_transfer_token")).toBe(
        false
      );
      expect(anon.calls).toEqual([]);
    });

    it("mints no ticket for a cookie that cannot be read, and the login goes on", async () => {
      const browser = new Browser(enabledClient());
      browser.cookies.set("auth0_anon__0", "not-a-valid-jwe");

      const res = await browser.get("/auth/login");

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.has("anon_transfer_token")).toBe(
        false
      );
      expect(anon.callsOf("mint")).toEqual([]);
    });

    it.each(["samlp", "waad", "adfs", "google-oauth2"])(
      "mints the ticket for the connection %s",
      async (connection) => {
        const browser = new Browser(enabledClient());
        await createAnonymous(browser);

        const res = await browser.get(`/auth/login?connection=${connection}`);

        const url = locationOf(res);
        expect(url.searchParams.get("connection")).toBe(connection);
        expect(url.searchParams.get("anon_transfer_token")).toBe(
          TRANSFER_TICKET
        );
      }
    );

    it.each([
      ["a 401", () => anonymousError(401, "invalid_client")],
      ["a 500", () => anonymousError(500, "internal_error")],
      ["a network error", () => Response.error()],
      ["no anon_transfer_token", () => ({ token_type: "N_A", expires_in: 30 })],
      [
        "a ticket that is not a string",
        () => ({ anon_transfer_token: 42, token_type: "N_A", expires_in: 30 })
      ]
    ])(
      "goes on without a ticket when the mint answers %s",
      async (_name, answer) => {
        const browser = new Browser(enabledClient());
        await createAnonymous(browser);
        anon.mint = answer as never;

        const res = await browser.get("/auth/login");

        expect(res.status).toBe(307);
        expect(locationOf(res).searchParams.has("anon_transfer_token")).toBe(
          false
        );
        expect(anon.callsOf("mint")).toHaveLength(1);
      }
    );

    it("keeps the anonymous cookie at the login redirect, whatever the clear setting", async () => {
      for (const setting of [undefined, true, false]) {
        const browser = new Browser(
          enabledClient(
            setting === undefined
              ? {}
              : { clearAnonymousSessionOnLogin: setting }
          )
        );
        await createAnonymous(browser);
        const before = anonymousCookieNames(browser);

        const res = await browser.get("/auth/login");

        expect(anonCookiesDeleted(res)).toEqual([]);
        expect(anonymousCookieNames(browser)).toEqual(before);
      }
    });
  });

  describe("stripping caller input", () => {
    it("drops session_token and anon_transfer_token from the query string", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.get(
        "/auth/login?session_token=attacker&anon_transfer_token=caller-ticket"
      );

      const url = locationOf(res);
      expect(url.toString()).not.toContain("attacker");
      expect(url.toString()).not.toContain("caller-ticket");
      expect(url.searchParams.get("anon_transfer_token")).toBe(TRANSFER_TICKET);
    });

    it("drops session_token and anon_transfer_token from authorizationParameters", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.client.startInteractiveLogin(
        {
          returnTo: "/",
          authorizationParameters: {
            session_token: "attacker-injected",
            anon_transfer_token: "caller-supplied-ticket"
          }
        },
        browser.request("/auth/login")
      );

      const url = locationOf(res);
      expect(url.toString()).not.toContain("attacker-injected");
      expect(url.toString()).not.toContain("caller-supplied-ticket");
      expect(url.searchParams.get("anon_transfer_token")).toBe(TRANSFER_TICKET);
    });

    it("sends no ticket and does not fail when a caller sends a session_token with no session", async () => {
      const browser = new Browser(enabledClient());

      const res = await browser.get("/auth/login?session_token=attacker");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.searchParams.has("session_token")).toBe(false);
      expect(url.searchParams.has("anon_transfer_token")).toBe(false);
    });

    it("works with startInteractiveLogin for a request from a Route Handler", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const res = await browser.client.startInteractiveLogin(
        { returnTo: "/" },
        browser.request("/auth/login")
      );

      expect(locationOf(res).searchParams.get("anon_transfer_token")).toBe(
        TRANSFER_TICKET
      );
    });
  });

  describe("anonymousSessionLinked at the callback", () => {
    it("is true when the ticket was minted", async () => {
      const { client, onCallback } = linkingClient();
      const browser = new Browser(client);
      await createAnonymous(browser);

      await login(browser);

      expect(linked(onCallback)).toBe(true);
    });

    it("is false when there is no anonymous session", async () => {
      const { client, onCallback } = linkingClient();
      const browser = new Browser(client);

      await login(browser);

      expect(linked(onCallback)).toBe(false);
    });

    it("is false when the mint fails", async () => {
      const { client, onCallback } = linkingClient();
      const browser = new Browser(client);
      await createAnonymous(browser);
      anon.mint = () => anonymousError(401, "invalid_client");

      await login(browser);

      expect(linked(onCallback)).toBe(false);
    });

    it("is false when the feature is off", async () => {
      const onCallback = vi.fn(async () =>
        NextResponse.redirect(new URL("/done", FLOW.appBaseUrl))
      );
      const browser = new Browser(
        createClient({
          anonymousSession: { enabled: false },
          onCallback: onCallback as never
        })
      );

      await login(browser);

      expect(linked(onCallback)).toBe(false);
    });

    it("is false when the anonymous cookie is another session's at the callback (cookie swap)", async () => {
      const { client, onCallback } = linkingClient();
      const browser = new Browser(client);
      await createAnonymous(browser);
      const attacker = new Browser(enabledClient());
      await createAnonymous(attacker);
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state")!;
      for (const name of anonymousCookieNames(browser)) {
        browser.cookies.delete(name);
      }
      for (const [name, value] of attacker.cookies) {
        browser.cookies.set(name, value);
      }

      await browser.get(`/auth/callback?code=auth-code-1&state=${state}`);

      expect(onCallback).toHaveBeenCalledTimes(1);
      expect(linked(onCallback)).toBe(false);
    });

    it("is false when the anonymous cookie is gone at the callback", async () => {
      const { client, onCallback } = linkingClient();
      const browser = new Browser(client);
      await createAnonymous(browser);
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state")!;
      for (const name of anonymousCookieNames(browser)) {
        browser.cookies.delete(name);
      }

      await browser.get(`/auth/callback?code=auth-code-1&state=${state}`);

      expect(linked(onCallback)).toBe(false);
    });
  });

  describe("clearAnonymousSessionOnLogin", () => {
    it("deletes the anonymous cookie at the callback by default, with its attributes", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);

      const { callbackRes } = await login(browser);

      expect(anonCookiesDeleted(callbackRes).length).toBeGreaterThan(0);
      const header = callbackRes.headers
        .getSetCookie()
        .find(
          (line) => line.startsWith("auth0_anon") && /Max-Age=0/i.test(line)
        )!;
      expect(header).toMatch(/HttpOnly/i);
      expect(header).toMatch(/Path=\//i);
      expect(anonymousCookieNames(browser)).toEqual([]);
    });

    it("makes the GET route answer 204 after a login", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);
      await login(browser);

      expect((await browser.get(ROUTE)).status).toBe(204);
    });

    it("also deletes it when the mint failed", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);
      anon.mint = () => anonymousError(500, "internal_error");

      await login(browser);

      expect(anonymousCookieNames(browser)).toEqual([]);
    });

    it("keeps it at the callback with clearAnonymousSessionOnLogin: false", async () => {
      const browser = new Browser(
        enabledClient({ clearAnonymousSessionOnLogin: false })
      );
      await createAnonymous(browser);
      const before = anonymousCookieNames(browser);

      const { callbackRes } = await login(browser);

      expect(anonCookiesDeleted(callbackRes)).toEqual([]);
      expect(anonymousCookieNames(browser)).toEqual(before);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });

    it("keeps it when the login is abandoned", async () => {
      const browser = new Browser(enabledClient());
      await createAnonymous(browser);
      const before = anonymousCookieNames(browser);

      await browser.get("/auth/login");

      expect(anonymousCookieNames(browser)).toEqual(before);
      expect((await browser.get(ROUTE)).status).toBe(200);
    });

    it("does nothing when there is no anonymous cookie", async () => {
      const browser = new Browser(enabledClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect(anonymousCookieNames(browser)).toEqual([]);
      expect(
        (await browser.client.getSession(browser.request("/")))?.user.sub
      ).toBe(FLOW.sub);
    });
  });
});

describe("GET /auth/logout and the anonymous session", () => {
  // Differs from main: AN-6/LO-5 /auth/logout deletes the anonymous cookie (main kept it).
  it("deletes the anonymous cookie", async () => {
    const browser = new Browser(enabledClient());
    await login(browser);
    await createAnonymous(browser);

    const res = await browser.get("/auth/logout");

    expect(anonCookiesDeleted(res).length).toBeGreaterThan(0);
    expect(anonymousCookieNames(browser)).toEqual([]);
    expect((await browser.get(ROUTE)).status).toBe(204);
  });

  // Differs from main: AN-6/LO-5 the logout clears it whatever clearAnonymousSessionOnLogin says.
  it("deletes it with clearAnonymousSessionOnLogin: false too", async () => {
    const browser = new Browser(
      enabledClient({ clearAnonymousSessionOnLogin: false })
    );
    await login(browser);
    await createAnonymous(browser);

    await browser.get("/auth/logout");

    expect(anonymousCookieNames(browser)).toEqual([]);
  });
});

describe("resolver mode", () => {
  // Differs from main: AN-10 another domain's anonymous session is hidden (main shared one cookie).
  it("does not return a session created for another domain", async () => {
    const second = tenant.newDomain();
    const domains = { value: tenant.domain };
    const browser = new Browser(
      createClient({
        domain: async () => domains.value,
        anonymousSession: { enabled: true }
      })
    );
    await createAnonymous(browser);
    expect((await browser.get(ROUTE)).status).toBe(200);

    domains.value = second;
    const other = await browser.get(ROUTE);
    domains.value = tenant.domain;
    const back = await browser.get(ROUTE);

    expect(other.status).toBe(204);
    expect(back.status).toBe(200);
  });

  it("creates and renews against the domain of the request", async () => {
    const second = tenant.newDomain();
    const browser = new Browser(
      createClient({
        domain: async () => second,
        anonymousSession: { enabled: true }
      })
    );

    await createAnonymous(browser);

    expect(tenant.requests).toContain(`POST https://${second}/anonymous/token`);
  });
});

describe("base path and custom routes", () => {
  it("serves both routes under the app's basePath", async () => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
    const client = enabledClient();
    const browser = new Browser(client, FLOW.appBaseUrl, "/base-path");
    const res = NextResponse.next();
    await client.createAnonymousSession(browser.request("/"), res);
    browser.apply(res);

    expect((await browser.get(ROUTE)).status).toBe(200);
    expect((await browser.post(LOGOUT_ROUTE)).status).toBe(200);
    expect((await browser.get(ROUTE)).status).toBe(204);
  });

  it("serves the routes from the routes option", async () => {
    const client = createClient({
      anonymousSession: { enabled: true },
      routes: {
        anonymousSession: "/api/anon",
        anonymousSessionLogout: "/api/anon/out"
      }
    });
    const browser = new Browser(client);
    await createAnonymous(browser);

    const res = await browser.get("/api/anon");
    const out = await browser.post("/api/anon/out");

    expect(res.status).toBe(200);
    expect((await res.json()).id).toMatch(/^anon@/);
    expect(out.status).toBe(200);
    expect(await out.json()).toEqual({ ok: true });
    expect(anonymousCookieNames(browser)).toEqual([]);
  });

  it("no longer serves the default path once the route is changed", async () => {
    const client = createClient({
      anonymousSession: { enabled: true },
      routes: { anonymousSession: "/api/anon" }
    });
    const browser = new Browser(client);
    await createAnonymous(browser);

    const res = await browser.get(ROUTE);

    // The middleware lets the request through to the app.
    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(res.headers.get("content-type") ?? "").not.toContain("json");
  });

  it("reads the routes from the environment variables", async () => {
    vi.stubEnv("NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE", "/env/anon");
    vi.stubEnv("NEXT_PUBLIC_ANONYMOUS_SESSION_LOGOUT_ROUTE", "/env/anon/out");
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);

    expect((await browser.get("/env/anon")).status).toBe(200);
    expect((await browser.post("/env/anon/out")).status).toBe(200);
    expect((await browser.get("/env/anon")).status).toBe(204);
  });
});

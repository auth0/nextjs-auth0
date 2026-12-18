import {
  cookies as nextCookies,
  headers as nextHeaders
} from "next/headers.js";
import { NextRequest, NextResponse } from "next/server.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  actionStore,
  applyCookieLines,
  chunkV4,
  deletedCookieNames,
  encryptV4,
  MemoryStore,
  pagesResponse,
  signV3,
  v3Payload,
  v4Session,
  writtenSessionCookies
} from "../test/session-helpers.js";
import type { SessionData } from "../types/index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn(),
  cookies: vi.fn()
}));

const tenant = setupFlowServer();
isolateEnvironment();

// The harness keeps a replaced token response between tests; put the default back.
const defaultTokenResponse = tenant.tokenResponse;
afterEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
});

beforeEach(() => {
  vi.mocked(nextHeaders).mockResolvedValue(new Headers() as never);
  vi.mocked(nextCookies).mockResolvedValue(
    actionStore({ cookies: new Map() } as unknown as Browser) as never
  );
});
afterEach(() => {
  vi.useRealTimers();
});

type ClientOptions = NonNullable<Parameters<typeof createClient>[0]>;

/** A client and a browser that went through a real login. */
async function loggedIn(options: ClientOptions = {}) {
  const client = createClient(options);
  const browser = new Browser(client);
  const { callbackRes } = await login(browser);
  return { client, browser, callbackRes };
}

/** What the SDK reads for the browser's cookies, with a plain `NextRequest`. */
const sessionOf = (client: ReturnType<typeof createClient>, browser: Browser) =>
  client.getSession(browser.request("/"));

const sessionCookieOf = (res: Response) => {
  const written = Object.values(writtenSessionCookies(res));
  return written.length === 1 ? written[0] : undefined;
};

/**
 * Whether the SDK answered the request itself. A request that matches no SDK route continues to
 * the app (`x-middleware-next: 1`).
 */
const fellThrough = (res: Response) =>
  res.headers.get("x-middleware-next") === "1";

describe("GET /auth/profile", () => {
  // Ported from main: handleProfile, "should return the user attributes stored in the session".
  it("answers the user stored in the session", async () => {
    tenant.idTokenClaims = {
      name: "John Doe",
      email: "john@example.com",
      picture: "https://example.com/john.jpg"
    };
    const { browser } = await loggedIn();

    const res = await browser.get("/auth/profile");

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({
      sub: FLOW.sub,
      name: "John Doe",
      email: "john@example.com",
      picture: "https://example.com/john.jpg"
    });
  });

  it("is not cacheable", async () => {
    const { browser } = await loggedIn();

    const res = await browser.get("/auth/profile");

    expect(res.headers.get("cache-control")).toBe(
      "private, no-cache, no-store, must-revalidate, max-age=0"
    );
    expect(res.headers.get("pragma")).toBe("no-cache");
    expect(res.headers.get("expires")).toBe("0");
  });

  it("writes no cookie (a read does not roll the session)", async () => {
    const { browser } = await loggedIn();

    const res = await browser.get("/auth/profile");

    expect(res.headers.getSetCookie()).toEqual([]);
  });

  // Ported from main: "should return a 401 if the user is not authenticated".
  it("answers 401 with no body when there is no session", async () => {
    const res = await new Browser(createClient()).get("/auth/profile");

    expect(res.status).toBe(401);
    expect(res.body).toBeNull();
  });

  // Ported from main: "should return a 204 ... noContentProfileResponseWhenUnauthenticated".
  it("answers 204 with no body when there is no session and noContentProfileResponseWhenUnauthenticated is set", async () => {
    const client = createClient({
      noContentProfileResponseWhenUnauthenticated: true
    });

    const res = await new Browser(client).get("/auth/profile");

    expect(res.status).toBe(204);
    expect(res.body).toBeNull();
  });

  it("still answers 200 for a session when noContentProfileResponseWhenUnauthenticated is set", async () => {
    const { browser } = await loggedIn({
      noContentProfileResponseWhenUnauthenticated: true
    });

    expect((await browser.get("/auth/profile")).status).toBe(200);
  });

  it("answers 401 for a cookie that is not a session (garbage, or made with another secret)", async () => {
    const browser = new Browser(createClient());
    const foreign = await encryptV4(v4Session() as never, "b".repeat(64));

    for (const value of ["garbage", foreign]) {
      browser.cookies.set("__session", value);
      expect((await browser.get("/auth/profile")).status).toBe(401);
    }
  });

  it("answers 401 after the session is gone (logout)", async () => {
    const { browser } = await loggedIn();
    expect((await browser.get("/auth/profile")).status).toBe(200);

    await browser.get("/auth/logout");

    expect((await browser.get("/auth/profile")).status).toBe(401);
  });

  it("answers only GET: a POST goes on to the app", async () => {
    const { browser } = await loggedIn();

    const res = await browser.post("/auth/profile");

    expect(fellThrough(res)).toBe(true);
  });

  it("serves a custom profile route, and no longer the default one", async () => {
    const { browser } = await loggedIn({
      routes: { profile: "/custom-profile" }
    });

    const custom = await browser.get("/custom-profile");
    const old = await browser.get("/auth/profile");

    expect(custom.status).toBe(200);
    expect(await custom.json()).toEqual({ sub: FLOW.sub });
    expect(fellThrough(old)).toBe(true);
  });

  it("answers 401 for a session past its ceiling (session_expiry)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const ceiling = Math.floor(Date.now() / 1000) + 600;
    tenant.idTokenClaims = { session_expiry: ceiling };
    const { browser } = await loggedIn();
    expect((await browser.get("/auth/profile")).status).toBe(200);

    // The ceiling counts 30 seconds early.
    vi.setSystemTime((ceiling - 20) * 1000);

    expect((await browser.get("/auth/profile")).status).toBe(401);
  });

  describe("in resolver mode (several domains)", () => {
    it("answers 401 for a session made on another domain, and 200 on its own domain", async () => {
      const domainA = tenant.domain;
      const domainB = tenant.newDomain();
      let current = domainA;
      const client = createClient({ domain: async () => current });
      const browser = new Browser(client);
      await login(browser);
      expect((await browser.get("/auth/profile")).status).toBe(200);

      current = domainB;

      expect((await browser.get("/auth/profile")).status).toBe(401);
      current = domainA;
      expect((await browser.get("/auth/profile")).status).toBe(200);
    });
  });
});

describe("getSession", () => {
  describe("with a request", () => {
    it("returns the session of a login: user, token set and internal data", async () => {
      const { client, browser } = await loggedIn();

      const session = await sessionOf(client, browser);

      expect(session).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: {
          accessToken: "access-token-1",
          refreshToken: "refresh-token-1",
          scope: "openid profile email offline_access",
          expiresAt: expect.any(Number)
        },
        internal: { sid: FLOW.sid, createdAt: expect.any(Number) }
      });
      expect(session!.tokenSet.idToken).toEqual(expect.any(String));
    });

    it("returns null when there is no session cookie", async () => {
      const client = createClient();

      expect(
        await client.getSession(new Browser(client).request("/"))
      ).toBeNull();
    });

    it("returns null for a cookie that does not decrypt (garbage, another secret)", async () => {
      const client = createClient();
      const browser = new Browser(client);
      const foreign = await encryptV4(v4Session() as never, "b".repeat(64));

      for (const value of ["garbage", foreign]) {
        browser.cookies.set("__session", value);
        expect(await sessionOf(client, browser)).toBeNull();
      }
    });

    it("accepts a plain Request (Next 16 Node runtime)", async () => {
      const { client, browser } = await loggedIn();

      const session = await client.getSession(
        new Request("http://localhost:3000/api/test", {
          headers: { cookie: browser.cookieHeader }
        }) as never
      );

      expect(session?.user.sub).toBe(FLOW.sub);
    });

    it("accepts a Pages Router request", async () => {
      const { client, browser } = await loggedIn();

      const session = await client.getSession({
        headers: { cookie: browser.cookieHeader },
        url: "/api/test"
      } as never);

      expect(session?.user.sub).toBe(FLOW.sub);
    });

    it("returns null once the cookie has expired, even though the browser still sends it", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await loggedIn({
        session: { absoluteDuration: 7200, inactivityDuration: 1800 }
      });
      expect(await sessionOf(client, browser)).not.toBeNull();

      // The cookie lasts the inactivity duration; a transient cookie or a clock-skewed browser
      // can still send it later.
      vi.setSystemTime(Date.now() + (1800 + 60) * 1000);

      expect(await sessionOf(client, browser)).toBeNull();
    });
  });

  describe("without a request (Server Components, Server Actions)", () => {
    it("reads the session from cookies()", async () => {
      const { client, browser } = await loggedIn();
      vi.mocked(nextCookies).mockResolvedValue(actionStore(browser) as never);

      const session = await client.getSession();

      expect(session?.user.sub).toBe(FLOW.sub);
    });

    it("returns null when cookies() holds no session", async () => {
      const client = createClient();

      expect(await client.getSession()).toBeNull();
    });
  });

  describe("a session ceiling (session_expiry)", () => {
    it("returns null once the ceiling is reached, 30 seconds early", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const ceiling = Math.floor(Date.now() / 1000) + 3600;
      tenant.idTokenClaims = { session_expiry: ceiling };
      const { client, browser } = await loggedIn();

      vi.setSystemTime((ceiling - 120) * 1000);
      expect(await sessionOf(client, browser)).not.toBeNull();

      vi.setSystemTime((ceiling - 20) * 1000);
      expect(await sessionOf(client, browser)).toBeNull();
    });

    it("does not roll a session that is past its ceiling", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const ceiling = Math.floor(Date.now() / 1000) + 3600;
      tenant.idTokenClaims = { session_expiry: ceiling };
      const { browser } = await loggedIn();
      vi.setSystemTime((ceiling - 20) * 1000);

      const res = await browser.get("/dashboard");

      expect(fellThrough(res)).toBe(true);
      expect(sessionCookieOf(res)).toBeUndefined();
    });
  });

  describe("in resolver mode (several domains)", () => {
    it("throws SessionDomainMismatchError for a session made on another domain", async () => {
      let current = tenant.domain;
      const client = createClient({ domain: async () => current });
      const browser = new Browser(client);
      await login(browser);

      current = tenant.newDomain();

      await expect(sessionOf(client, browser)).rejects.toMatchObject({
        code: "session_domain_mismatch"
      });
    });

    it("returns the session on the domain it was made on", async () => {
      const current = tenant.domain;
      const client = createClient({ domain: async () => current });
      const browser = new Browser(client);
      await login(browser);

      expect((await sessionOf(client, browser))?.user.sub).toBe(FLOW.sub);
    });

    it("takes the domain of a session that has none from the `iss` of its ID token, and binds it to that domain at the first save", async () => {
      const home = tenant.domain;
      let current = home;
      const client = createClient({ domain: async () => current });
      const browser = new Browser(client);
      // A session saved before several domains were used: no stored domain, an ID token of `home`.
      const session = v4Session({
        tokenSet: {
          accessToken: "at",
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          idToken: await tenant.idToken()
        }
      });
      browser.cookies.set(
        "__session",
        (await encryptV4(session as never, FLOW.secret)).toString()
      );
      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );

      browser.apply(await browser.get("/dashboard"));
      current = tenant.newDomain();

      await expect(sessionOf(client, browser)).rejects.toMatchObject({
        code: "session_domain_mismatch"
      });
    });

    it("takes the current domain for a session with no stored domain and no ID token", async () => {
      const client = createClient({ domain: async () => tenant.domain });
      const browser = new Browser(client);
      browser.cookies.set(
        "__session",
        (await encryptV4(v4Session() as never, FLOW.secret)).toString()
      );

      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );
    });

    it("does not roll a session made on another domain, and answers the request", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      let current = tenant.domain;
      const client = createClient({ domain: async () => current });
      const browser = new Browser(client);
      await login(browser);
      current = tenant.newDomain();

      const res = await browser.get("/dashboard");

      expect(fellThrough(res)).toBe(true);
      expect(sessionCookieOf(res)).toBeUndefined();
      warn.mockRestore();
    });
  });

  // Differs from main: SM-15. With one fixed domain the branch does not compare the domain stored
  // in the session (as the engine does); main throws SessionDomainMismatchError.
  describe("with one fixed domain", () => {
    it("returns a session that carries the stored domain of another tenant (made with several domains)", async () => {
      const maker = createClient({ domain: async () => tenant.domain });
      const browser = new Browser(maker);
      await login(browser);
      const fixed = createClient({ domain: tenant.newDomain() });

      const session = await fixed.getSession(browser.request("/"));

      expect(session?.user.sub).toBe(FLOW.sub);
    });

    it("updates and rolls it too", async () => {
      const maker = createClient({ domain: async () => tenant.domain });
      const browser = new Browser(maker);
      await login(browser);
      const fixed = createClient({ domain: tenant.newDomain() });
      const fixedBrowser = new Browser(fixed);
      for (const [name, value] of browser.cookies) {
        fixedBrowser.cookies.set(name, value);
      }

      const res = await fixedBrowser.get("/dashboard");

      expect(sessionCookieOf(res)).toBeDefined();
    });
  });
});

describe("updateSession", () => {
  const updated = (session: SessionData, extra: Partial<SessionData> = {}) =>
    ({
      ...session,
      user: { ...session.user, nickname: "updated" },
      ...extra
    }) as SessionData;

  describe("in the middleware (a NextRequest and a NextResponse)", () => {
    it("saves the session into the response, and the next request reads it", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(browser.request("/x"), res, updated(session));
      browser.apply(res);

      expect((await sessionOf(client, browser))?.user).toMatchObject({
        sub: FLOW.sub,
        nickname: "updated"
      });
    });

    it("keeps the sid and the creation time of the session, whatever the caller passes", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(
        browser.request("/x"),
        res,
        updated(session, { internal: { sid: "forged", createdAt: 1 } })
      );
      browser.apply(res);

      expect((await sessionOf(client, browser))?.internal).toMatchObject({
        sid: session.internal.sid,
        createdAt: session.internal.createdAt
      });
    });

    it("keeps custom top-level fields", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(
        browser.request("/x"),
        res,
        updated(session, { theme: "dark", nested: { a: [1, 2] } } as never)
      );
      browser.apply(res);

      expect(await sessionOf(client, browser)).toMatchObject({
        theme: "dark",
        nested: { a: [1, 2] }
      });
    });

    it("saves the cookie with the session cookie attributes", async () => {
      const { client, browser } = await loggedIn({
        session: { inactivityDuration: 900, absoluteDuration: 3600 }
      });
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(browser.request("/x"), res, updated(session));

      expect(sessionCookieOf(res)).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 900
      });
    });

    it("throws 'The user is not authenticated.' when there is no session", async () => {
      const client = createClient();
      const browser = new Browser(client);

      await expect(
        client.updateSession(
          browser.request("/x"),
          NextResponse.next(),
          v4Session()
        )
      ).rejects.toThrow("The user is not authenticated.");
    });

    it("throws 'The session data is missing.' when no session is given, before it looks for one", async () => {
      const client = createClient();
      const browser = new Browser(client);

      await expect(
        client.updateSession(
          browser.request("/x"),
          NextResponse.next(),
          undefined as never
        )
      ).rejects.toThrow("The session data is missing.");
    });
  });

  describe("with plain Request and Response objects", () => {
    it("saves the session without throwing, and leaves the caller's Response untouched", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const req = new Request("http://localhost:3000/api/update", {
        method: "POST",
        headers: { cookie: browser.cookieHeader }
      });
      const res = new Response();

      await client.updateSession(req as never, res as never, updated(session));

      // As on main (D7): the cookies go to a converted copy, not to the object the caller holds.
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("accepts a plain Request with a NextResponse, which receives the cookies", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const req = new Request("http://localhost:3000/api/update", {
        method: "POST",
        headers: { cookie: browser.cookieHeader }
      });
      const res = NextResponse.next();

      await client.updateSession(req as never, res, updated(session));
      browser.apply(res);

      expect((await sessionOf(client, browser))?.user.nickname).toBe("updated");
    });
  });

  describe("in a Server Action or Route Handler (no request, no response)", () => {
    it("saves the session into cookies(), and the next read sees it", async () => {
      const { client, browser } = await loggedIn();
      const store = actionStore(browser);
      vi.mocked(nextCookies).mockResolvedValue(store as never);
      const session = (await client.getSession())!;

      await client.updateSession(updated(session));

      expect(store.writes.length).toBeGreaterThan(0);
      expect((await client.getSession())?.user.nickname).toBe("updated");
    });

    it("writes the session cookie with all of its attributes, not a bare copy (alias guard)", async () => {
      const client = createClient({
        appBaseUrl: "https://app.example.com",
        session: {
          cookie: { domain: ".example.com", sameSite: "strict" },
          inactivityDuration: 1200,
          absoluteDuration: 3600
        }
      });
      const browser = new Browser(client, "https://app.example.com");
      await login(browser);
      const store = actionStore(browser);
      vi.mocked(nextCookies).mockResolvedValue(store as never);
      const session = (await client.getSession())!;

      await client.updateSession(updated(session));

      const written = store.writes.filter(
        (w) =>
          w.name.startsWith("__session") && w.value && w.options.maxAge !== 0
      );
      expect(written.length).toBeGreaterThan(0);
      for (const write of written) {
        expect(write.options).toMatchObject({
          httpOnly: true,
          secure: true,
          sameSite: "strict",
          domain: ".example.com",
          path: "/",
          maxAge: 1200
        });
      }
    });

    it("throws 'The user is not authenticated.' when there is no session", async () => {
      const client = createClient();

      await expect(client.updateSession(v4Session())).rejects.toThrow(
        "The user is not authenticated."
      );
    });

    it("throws 'The session data is missing.' when a session exists and none is given", async () => {
      const { client, browser } = await loggedIn();
      vi.mocked(nextCookies).mockResolvedValue(actionStore(browser) as never);

      await expect(client.updateSession(undefined as never)).rejects.toThrow(
        "The session data is missing."
      );
    });

    it("throws the error of a write Next refuses (a Server Component)", async () => {
      const { client, browser } = await loggedIn();
      const store = actionStore(browser);
      const readOnly = {
        ...store,
        set: () => {
          throw new Error("Cookies can only be modified in a Server Action");
        },
        delete: () => {
          throw new Error("Cookies can only be modified in a Server Action");
        }
      };
      vi.mocked(nextCookies).mockResolvedValue(readOnly as never);
      const session = (await client.getSession())!;

      await expect(client.updateSession(updated(session))).rejects.toThrow(
        "Cookies can only be modified"
      );
    });
  });

  describe("in the Pages Router (req, res, session)", () => {
    const pagesReq = (browser: Browser) => ({
      headers: { cookie: browser.cookieHeader },
      url: "/api/update"
    });

    // Ported from main: updateSession-header-fix.test.ts, "multiple set-cookie headers".
    it("sets every session cookie as one set-cookie array, and the next read sees the update", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();

      await client.updateSession(
        pagesReq(browser) as never,
        res as never,
        updated(session)
      );

      expect(Array.isArray(res.headers["set-cookie"])).toBe(true);
      expect(res.setCookies.length).toBeGreaterThan(0);
      applyCookieLines(browser, res.setCookies);
      expect((await sessionOf(client, browser))?.user.nickname).toBe("updated");
    });

    // Ported from main: updateSession-header-fix.test.ts, "legacy deletion cookies".
    it("keeps the deletion cookies of the clean-up next to the session cookie", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();

      await client.updateSession(
        pagesReq(browser) as never,
        res as never,
        updated(session)
      );

      const lines = res.setCookies;
      expect(lines.some((l) => /^__session(__0)?=[^;]+/.test(l))).toBe(true);
      expect(lines.some((l) => /Max-Age=0/i.test(l))).toBe(true);
    });

    it("sets set-cookie once (setHeader), not through appendHeader", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();

      await client.updateSession(
        pagesReq(browser) as never,
        res as never,
        updated(session)
      );

      expect(res.setHeaderCalls.filter((h) => h === "set-cookie")).toHaveLength(
        1
      );
    });

    // Same as main (3.4.2 D3): a set-cookie already on the response is replaced.
    it("replaces a set-cookie header the app already put on the response", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();
      res.setHeader("set-cookie", ["probe=1; Path=/"]);

      await client.updateSession(
        pagesReq(browser) as never,
        res as never,
        updated(session)
      );

      expect(res.setCookies.some((l) => l.startsWith("probe="))).toBe(false);
      expect(res.setCookies.length).toBeGreaterThan(0);
    });

    it("does not touch other headers", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();
      res.setHeader("x-custom", "kept");

      await client.updateSession(
        pagesReq(browser) as never,
        res as never,
        updated(session)
      );

      expect(res.headers["x-custom"]).toBe("kept");
      expect(Object.keys(res.headers).sort()).toEqual([
        "set-cookie",
        "x-custom"
      ]);
    });

    it("throws 'The user is not authenticated.' when there is no session", async () => {
      const client = createClient();

      await expect(
        client.updateSession(
          { headers: {}, url: "/" } as never,
          pagesResponse() as never,
          v4Session()
        )
      ).rejects.toThrow("The user is not authenticated.");
    });

    it("throws 'The session data is missing.' before looking for the session", async () => {
      const client = createClient();

      await expect(
        client.updateSession(
          { headers: {}, url: "/" } as never,
          pagesResponse() as never,
          undefined as never
        )
      ).rejects.toThrow("The session data is missing.");
    });
  });

  describe("what a session may hold", () => {
    // Same as main (SM-10): a session saved without `tokenSet` or `user` is read back without it.
    it("round-trips a session saved without a tokenSet", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();
      const { tokenSet: _tokenSet, ...rest } = session;

      await client.updateSession(browser.request("/x"), res, rest as never);
      browser.apply(res);

      const read = await sessionOf(client, browser);
      expect(read?.user.sub).toBe(FLOW.sub);
      expect(read?.tokenSet).toBeUndefined();
    });

    it("round-trips a session saved without a user, and the profile route then fails", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();
      const { user: _user, ...rest } = session;

      await client.updateSession(browser.request("/x"), res, rest as never);
      browser.apply(res);

      const read = await sessionOf(client, browser);
      expect(read?.user).toBeUndefined();
      expect(read?.tokenSet.accessToken).toBe("access-token-1");
    });

    // Differs from main: SM-8 (the engine's own field names are dropped), 3.4.2 E2.
    it("drops custom top-level fields named like the engine's own (idToken, refreshToken, tokenSets, domain, sessionExpiresAt)", async () => {
      const { client, browser } = await loggedIn();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(
        browser.request("/x"),
        res,
        updated(session, {
          idToken: "custom",
          refreshToken: "custom",
          tokenSets: ["custom"],
          domain: "custom.example.com",
          sessionExpiresAt: 1,
          foo: "kept"
        } as never)
      );
      browser.apply(res);

      const read = (await sessionOf(client, browser)) as Record<
        string,
        unknown
      >;
      expect(read.foo).toBe("kept");
      for (const name of [
        "idToken",
        "refreshToken",
        "tokenSets",
        "domain",
        "sessionExpiresAt"
      ]) {
        expect(read[name]).toBeUndefined();
      }
    });

    // Differs from main: SM-13 (the configured audience is added to a token set saved without one).
    it("adds the configured audience to a token set saved without one", async () => {
      const { client, browser } = await loggedIn({
        authorizationParameters: { audience: "https://api.example.com" }
      });
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();
      const { audience: _audience, ...tokenSet } =
        session.tokenSet as never as {
          audience?: string;
        };

      await client.updateSession(
        browser.request("/x"),
        res,
        updated(session, { tokenSet } as never)
      );
      browser.apply(res);

      expect((await sessionOf(client, browser))?.tokenSet).toMatchObject({
        audience: "https://api.example.com"
      });
    });
  });
});

describe("rolling sessions (a request that matches no auth route)", () => {
  const DASHBOARD = "/dashboard/projects";

  // Ported from main: "should update the session expiry if a session exists".
  it("writes the session again, with the inactivity duration as its lifetime", async () => {
    const { client, browser } = await loggedIn({
      session: {
        rolling: true,
        absoluteDuration: 3600,
        inactivityDuration: 1800
      }
    });

    const res = await browser.get(DASHBOARD);

    expect(fellThrough(res)).toBe(true);
    const cookie = sessionCookieOf(res);
    expect(cookie).toBeDefined();
    expect(cookie!.maxAge).toBe(1800);
    expect(await sessionOf(client, browser)).toMatchObject({
      user: { sub: FLOW.sub },
      tokenSet: {
        accessToken: "access-token-1",
        refreshToken: "refresh-token-1"
      },
      internal: { sid: FLOW.sid }
    });
  });

  it("rolls by default", async () => {
    const { browser } = await loggedIn();

    const res = await browser.get(DASHBOARD);

    expect(sessionCookieOf(res)).toBeDefined();
  });

  it("makes the response not cacheable", async () => {
    const { browser } = await loggedIn();

    const res = await browser.get(DASHBOARD);

    expect(res.headers.get("cache-control")).toBe(
      "private, no-cache, no-store, must-revalidate, max-age=0"
    );
  });

  it("keeps the session cookie attributes", async () => {
    const { browser } = await loggedIn({
      session: { cookie: { sameSite: "strict", path: "/" } }
    });

    const cookie = sessionCookieOf(await browser.get(DASHBOARD));

    expect(cookie).toMatchObject({
      httpOnly: true,
      sameSite: "strict",
      path: "/"
    });
  });

  it("does not change the session it saves again", async () => {
    const { client, browser } = await loggedIn();
    const before = await sessionOf(client, browser);

    browser.apply(await browser.get(DASHBOARD));

    const after = await sessionOf(client, browser);
    expect({ ...after, exp: undefined }).toEqual({ ...before, exp: undefined });
  });

  // Ported from main: "should pass the request through if there is no session".
  it("passes the request through with no cookie when there is no session", async () => {
    const res = await new Browser(createClient()).get(DASHBOARD);

    expect(fellThrough(res)).toBe(true);
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(tenant.requests).toEqual([]);
  });

  it("passes the request through with no cookie for a cookie that is not a session", async () => {
    const browser = new Browser(createClient());
    browser.cookies.set("__session", "garbage");

    const res = await browser.get(DASHBOARD);

    expect(fellThrough(res)).toBe(true);
    expect(sessionCookieOf(res)).toBeUndefined();
  });

  it("makes no call to Auth0", async () => {
    const { browser } = await loggedIn();
    tenant.requests.length = 0;
    tenant.tokenCalls.length = 0;

    await browser.get(DASHBOARD);

    expect(tenant.tokenCalls).toEqual([]);
  });

  // Ported from main: "should not update the session expiry when rolling sessions are disabled".
  it("does not touch the session cookie when rolling is off", async () => {
    const { browser } = await loggedIn({
      session: { rolling: false, absoluteDuration: 3600 }
    });

    const res = await browser.get(DASHBOARD);

    expect(fellThrough(res)).toBe(true);
    expect(res.headers.getSetCookie()).toEqual([]);
  });

  it("gives a login cookie the absolute duration as its lifetime when rolling is off", async () => {
    const client = createClient({
      session: {
        rolling: false,
        absoluteDuration: 3600,
        inactivityDuration: 600
      }
    });
    const browser = new Browser(client);

    const { callbackRes } = await login(browser);

    expect(sessionCookieOf(callbackRes)?.maxAge).toBe(3600);
  });

  it("treats `rolling: undefined` as on", async () => {
    const { browser } = await loggedIn({ session: { rolling: undefined } });

    expect(sessionCookieOf(await browser.get(DASHBOARD))).toBeDefined();
  });

  describe("the lifetime of the cookie", () => {
    it("is the inactivity duration, until the absolute duration is near", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { browser } = await loggedIn({
        session: { absoluteDuration: 7200, inactivityDuration: 1800 }
      });

      vi.setSystemTime(Date.now() + 1000 * 1000);
      const res = await browser.get(DASHBOARD);

      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
    });

    it("is cut to what is left of the absolute duration", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { browser } = await loggedIn({
        session: { absoluteDuration: 3600, inactivityDuration: 1800 }
      });
      // Roll every 1,000 seconds, as a user active the whole time.
      for (let i = 0; i < 3; i++) {
        vi.setSystemTime(Date.now() + 1000 * 1000);
        browser.apply(await browser.get(DASHBOARD));
      }

      // 3,000 seconds in: 600 left.
      const res = await browser.get(DASHBOARD);

      const maxAge = sessionCookieOf(res)?.maxAge;
      expect(maxAge).toBeGreaterThan(590);
      expect(maxAge).toBeLessThanOrEqual(600);
    });

    it("never goes past the absolute duration, however often the session is used", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await loggedIn({
        session: { absoluteDuration: 3600, inactivityDuration: 1800 }
      });
      const loginTime = Date.now();

      // Active every 1,000 seconds until the absolute duration is over.
      for (let i = 0; i < 5; i++) {
        vi.setSystemTime(Date.now() + 1000 * 1000);
        browser.apply(await browser.get(DASHBOARD));
      }

      expect(Date.now() - loginTime).toBeGreaterThan(3600 * 1000);
      expect(await sessionOf(client, browser)).toBeNull();
    });

    it("lets a session expire after the inactivity duration, though the browser still sends the cookie", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await loggedIn({
        session: { absoluteDuration: 7200, inactivityDuration: 1800 }
      });
      vi.setSystemTime(Date.now() + 1000 * 1000);
      browser.apply(await browser.get(DASHBOARD));

      vi.setSystemTime(Date.now() + (1800 + 60) * 1000);

      expect(await sessionOf(client, browser)).toBeNull();
      expect((await browser.get("/auth/profile")).status).toBe(401);
      expect(sessionCookieOf(await browser.get(DASHBOARD))).toBeUndefined();
    });

    it("keeps a session alive as long as it is used within the inactivity duration", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await loggedIn({
        session: { absoluteDuration: 7200, inactivityDuration: 1800 }
      });

      for (let i = 0; i < 3; i++) {
        vi.setSystemTime(Date.now() + 1500 * 1000);
        browser.apply(await browser.get(DASHBOARD));
      }

      // 4,500 seconds after the login, past the first cookie's 1,800.
      expect(await sessionOf(client, browser)).not.toBeNull();
    });
  });

  describe("beforeSessionRolled", () => {
    const rollWith = (hook: (req: NextRequest) => boolean | Promise<boolean>) =>
      loggedIn({
        session: {
          rolling: true,
          absoluteDuration: 3600,
          inactivityDuration: 1800,
          beforeSessionRolled: hook
        }
      });

    it("rolls the session when the hook returns true", async () => {
      const hook = vi.fn().mockReturnValue(true);
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
    });

    it("does not roll the session when the hook returns false", async () => {
      const hook = vi.fn().mockReturnValue(false);
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("rolls the session and warns when the hook throws", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const hook = vi.fn().mockImplementation(() => {
        throw new Error("hook failure");
      });
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(warn).toHaveBeenCalled();
      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
      warn.mockRestore();
    });

    it("awaits an async hook that resolves true", async () => {
      const hook = vi.fn().mockResolvedValue(true);
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
    });

    it("awaits an async hook that resolves false", async () => {
      const hook = vi.fn().mockResolvedValue(false);
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("rolls the session and warns when an async hook rejects", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const hook = vi.fn().mockRejectedValue(new Error("async hook failure"));
      const { browser } = await rollWith(hook);

      const res = await browser.get(DASHBOARD);

      expect(hook).toHaveBeenCalledOnce();
      expect(warn).toHaveBeenCalled();
      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
      warn.mockRestore();
    });

    it("hands the request to the hook", async () => {
      const hook = vi.fn().mockReturnValue(true);
      const { browser } = await rollWith(hook);

      await browser.get("/dashboard/projects?tab=1");

      const req = hook.mock.calls[0][0] as NextRequest;
      expect(req.nextUrl.pathname).toBe("/dashboard/projects");
      expect(req.nextUrl.searchParams.get("tab")).toBe("1");
    });

    it("is not asked when rolling is off", async () => {
      const hook = vi.fn().mockReturnValue(true);
      const { browser } = await loggedIn({
        session: { rolling: false, beforeSessionRolled: hook }
      });

      await browser.get(DASHBOARD);

      expect(hook).not.toHaveBeenCalled();
    });

    it("writes no cookie when there is no session, whatever the hook says", async () => {
      const hook = vi.fn().mockReturnValue(true);
      const client = createClient({ session: { beforeSessionRolled: hook } });

      const res = await new Browser(client).get(DASHBOARD);

      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("does not stop a write the session itself needs: updateSession saves whatever the hook says", async () => {
      const hook = vi.fn().mockReturnValue(false);
      const { client, browser } = await rollWith(hook);
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(browser.request("/x"), res, {
        ...session,
        user: { ...session.user, nickname: "still saved" }
      });

      expect(hook).not.toHaveBeenCalled();
      expect(sessionCookieOf(res)).toBeDefined();
    });
  });
});

describe("custom routes", () => {
  const ROUTES = {
    login: "/custom-login",
    logout: "/custom-logout",
    callback: "/custom-callback",
    profile: "/custom-profile",
    accessToken: "/custom-access-token",
    backChannelLogout: "/custom-bcl"
  };

  // Ported from main: handler, "with custom routes" (the handler is observed by its answer).
  it.each([
    ["login", "GET", "/auth/login", ROUTES.login],
    ["logout", "GET", "/auth/logout", ROUTES.logout],
    ["callback", "GET", "/auth/callback", ROUTES.callback],
    ["profile", "GET", "/auth/profile", ROUTES.profile],
    ["access token", "GET", "/auth/access-token", ROUTES.accessToken],
    [
      "back-channel logout",
      "POST",
      "/auth/backchannel-logout",
      ROUTES.backChannelLogout
    ]
  ])(
    "serves %s at the configured route, and no longer at the default one",
    async (_name, method, defaultPath, customPath) => {
      const custom = new Browser(createClient({ routes: ROUTES }));
      const reference = new Browser(createClient());
      const send = (b: Browser, path: string) =>
        method === "POST"
          ? b.post(path, "logout_token=x", {
              "content-type": "application/x-www-form-urlencoded"
            })
          : b.get(path);

      const atCustom = await send(custom, customPath);
      const atDefault = await send(custom, defaultPath);
      const expected = await send(reference, defaultPath);

      expect(fellThrough(atCustom)).toBe(false);
      expect(atCustom.status).toBe(expected.status);
      expect(fellThrough(atDefault)).toBe(true);
    }
  );

  it("redirects the callback to the custom route", async () => {
    const client = createClient({ routes: ROUTES });
    const browser = new Browser(client);

    const res = await browser.get("/custom-login");

    expect(
      new URL(res.headers.get("location")!).searchParams.get("redirect_uri")
    ).toBe(`${FLOW.appBaseUrl}/custom-callback`);
  });

  it("completes a login and a logout on the custom routes", async () => {
    const client = createClient({ routes: ROUTES });
    const browser = new Browser(client);
    const loginRes = await browser.get("/custom-login");
    const state = new URL(loginRes.headers.get("location")!).searchParams.get(
      "state"
    );

    const callbackRes = await browser.get(
      `/custom-callback?code=c&state=${state}`
    );

    expect(callbackRes.status).toBe(307);
    expect((await browser.get("/custom-profile")).status).toBe(200);
    await browser.get("/custom-logout");
    expect((await browser.get("/custom-profile")).status).toBe(401);
  });

  it("does not serve the access token endpoint when enableAccessTokenEndpoint is false", async () => {
    const browser = new Browser(
      createClient({ enableAccessTokenEndpoint: false })
    );

    expect(fellThrough(await browser.get("/auth/access-token"))).toBe(true);
  });

  it("serves the access token endpoint by default", async () => {
    const browser = new Browser(createClient());

    const res = await browser.get("/auth/access-token");

    expect(fellThrough(res)).toBe(false);
    expect(res.status).toBe(401);
  });

  it("serves the access token endpoint when enableAccessTokenEndpoint is true", async () => {
    const browser = new Browser(
      createClient({ enableAccessTokenEndpoint: true })
    );

    expect(fellThrough(await browser.get("/auth/access-token"))).toBe(false);
  });
});

describe("with a base path", () => {
  const basePath = "/base-path";
  const onBasePath = (options: ClientOptions = {}) => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", basePath);
    const client = createClient(options);
    return { client, browser: new Browser(client, FLOW.appBaseUrl, basePath) };
  };

  // Ported from main: handler, "should call the appropriate handlers when routes are called with base path".
  it.each([
    ["login", "GET", "/auth/login"],
    ["logout", "GET", "/auth/logout"],
    ["callback", "GET", "/auth/callback"],
    ["profile", "GET", "/auth/profile"],
    ["access token", "GET", "/auth/access-token"],
    ["back-channel logout", "POST", "/auth/backchannel-logout"]
  ])("serves %s under the base path", async (_name, method, path) => {
    const { browser } = onBasePath();
    const reference = new Browser(createClient());

    const res =
      method === "POST"
        ? await browser.post(path, "logout_token=x", {
            "content-type": "application/x-www-form-urlencoded"
          })
        : await browser.get(path);
    const expected =
      method === "POST"
        ? await reference.post(path, "logout_token=x", {
            "content-type": "application/x-www-form-urlencoded"
          })
        : await reference.get(path);

    expect(fellThrough(res)).toBe(false);
    expect(res.status).toBe(expected.status);
  });

  // Ported from main: "should handle requests without basePath (backward compatibility)".
  it("serves the routes without a base path when the request has none", async () => {
    const browser = new Browser(createClient());

    expect(fellThrough(await browser.get("/auth/login"))).toBe(false);
  });

  // Ported from main: "should handle hardcoded /me routes with basePath".
  it("serves the /me proxy under the base path", async () => {
    const { browser } = onBasePath();

    const res = await browser.get("/me/profile");

    expect(fellThrough(res)).toBe(false);
    expect(res.status).toBe(401);
  });

  // Ported from main: "should handle hardcoded /my-org routes with basePath".
  it("serves the /my-org proxy under the base path", async () => {
    const { browser } = onBasePath();

    const res = await browser.get("/my-org/members");

    expect(fellThrough(res)).toBe(false);
    expect(res.status).toBe(401);
  });

  it("completes a login and reads the profile under the base path", async () => {
    const { browser } = onBasePath();

    await login(browser);

    const res = await browser.get("/auth/profile");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ sub: FLOW.sub });
  });

  it("rolls the session under the base path", async () => {
    const { browser } = onBasePath();
    await login(browser);

    const res = await browser.get("/dashboard");

    expect(fellThrough(res)).toBe(true);
    expect(sessionCookieOf(res)).toBeDefined();
  });
});

describe("stateful sessions (a sessionStore)", () => {
  const OPTIONS = {
    session: { absoluteDuration: 3600, inactivityDuration: 1800 }
  };

  async function statefulLogin(
    storeOptions: ConstructorParameters<typeof MemoryStore>[0] = {},
    options: ClientOptions = {}
  ) {
    const store = new MemoryStore(storeOptions);
    const client = createClient({
      sessionStore: store,
      ...OPTIONS,
      ...options
    });
    const browser = new Browser(client);
    const { callbackRes } = await login(browser);
    const [id] = [...store.rows.keys()];
    return { store, client, browser, callbackRes, id };
  }

  describe("login", () => {
    it("stores the session in the store, and puts only an id in one session cookie", async () => {
      const { store, callbackRes, id } = await statefulLogin();

      expect(store.rows.size).toBe(1);
      expect(store.rows.get(id)).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: {
          accessToken: "access-token-1",
          refreshToken: "refresh-token-1"
        },
        internal: { sid: FLOW.sid }
      });
      const cookie = sessionCookieOf(callbackRes)!;
      expect(cookie).toBeDefined();
      expect(cookie.value!.length).toBeLessThan(500);
      expect(callbackRes.headers.getSetCookie().join()).not.toContain(
        "access-token-1"
      );
    });

    it("writes the id cookie HttpOnly, Lax, on `/`, for the inactivity duration", async () => {
      const { callbackRes } = await statefulLogin();

      expect(sessionCookieOf(callbackRes)).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 1800
      });
    });

    it("gives the id cookie the absolute duration when rolling is off", async () => {
      const { callbackRes } = await statefulLogin(
        {},
        {
          session: {
            rolling: false,
            absoluteDuration: 3600,
            inactivityDuration: 600
          }
        }
      );

      expect(sessionCookieOf(callbackRes)?.maxAge).toBe(3600);
    });

    // Ported from main: stateful-session-store, "session fixation: should generate a new session ID".
    it("gives a new id at every login and deletes the row of the id the browser held", async () => {
      const { store, browser, id: first } = await statefulLogin();

      await login(browser);

      expect(store.rows.size).toBe(1);
      const [second] = [...store.rows.keys()];
      expect(second).not.toBe(first);
      expect(store.callsOf("delete")).toContain(`delete:${first}`);
    });
  });

  describe("reading", () => {
    // Ported from main: "should call the store.get method with the session ID".
    it("getSession reads the row the id cookie points to", async () => {
      const { store, client, browser, id } = await statefulLogin();
      store.calls.length = 0;

      const session = await sessionOf(client, browser);

      expect(store.callsOf("get")).toContain(`get:${id}`);
      expect(session).toMatchObject({
        user: { sub: FLOW.sub },
        tokenSet: { accessToken: "access-token-1" },
        internal: { sid: FLOW.sid }
      });
    });

    it("the profile route answers the user of the row", async () => {
      const { store, browser, id } = await statefulLogin();
      store.rows.set(id, {
        ...store.rows.get(id)!,
        user: { sub: FLOW.sub, name: "From the store" }
      });

      const res = await browser.get("/auth/profile");

      expect(await res.json()).toEqual({
        sub: FLOW.sub,
        name: "From the store"
      });
    });

    it("reads a change made to the row by the app", async () => {
      const { store, client, browser, id } = await statefulLogin();
      store.rows.set(id, {
        ...store.rows.get(id)!,
        flag: "set by the app"
      } as never);

      expect(await sessionOf(client, browser)).toMatchObject({
        flag: "set by the app"
      });
    });

    // Ported from main: "should return null if no session cookie exists".
    it("returns null with no id cookie, and does not read the store", async () => {
      const store = new MemoryStore();
      const client = createClient({ sessionStore: store });

      expect(
        await client.getSession(new Browser(client).request("/"))
      ).toBeNull();
      expect(store.calls).toEqual([]);
    });

    // Ported from main: "should return null if no matching session exists in the DB".
    it("returns null when the row is not in the store", async () => {
      const { store, client, browser } = await statefulLogin();
      store.rows.clear();

      expect(await sessionOf(client, browser)).toBeNull();
      expect((await browser.get("/auth/profile")).status).toBe(401);
    });

    // Differs from main: SF-3 (the engine deletes a stateful cookie whose row is gone; main left it).
    it("deletes the id cookie when its row is gone", async () => {
      const { store, browser } = await statefulLogin();
      store.rows.clear();

      const res = await browser.get("/dashboard");

      expect(fellThrough(res)).toBe(true);
      expect(deletedCookieNames(res)).toContain("__session");
      expect(browser.cookieNames).not.toContain("__session");
    });

    it("returns null for an id cookie that is garbage or made with another secret", async () => {
      const store = new MemoryStore();
      const client = createClient({ sessionStore: store });
      const browser = new Browser(client);
      const foreign = await encryptV4({ id: "row-1" }, "b".repeat(64));

      for (const value of ["garbage", foreign]) {
        browser.cookies.set("__session", value);
        expect(await sessionOf(client, browser)).toBeNull();
      }
    });

    it("returns null once the id cookie has expired, though the browser still sends it", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await statefulLogin();

      vi.setSystemTime(Date.now() + (1800 + 60) * 1000);

      expect(await sessionOf(client, browser)).toBeNull();
    });

    it("returns null once the session ceiling is reached, and deletes the row", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const ceiling = Math.floor(Date.now() / 1000) + 3600;
      tenant.idTokenClaims = { session_expiry: ceiling };
      const { store, client, browser, id } = await statefulLogin(
        {},
        { session: { absoluteDuration: 7200, inactivityDuration: 7200 } }
      );
      vi.setSystemTime((ceiling - 20) * 1000);

      expect(await sessionOf(client, browser)).toBeNull();

      await vi.waitFor(() => expect(store.rows.has(id)).toBe(false));
    });
  });

  describe("rolling", () => {
    // Ported from main: "should extend the cookie lifetime by the inactivity duration".
    it("writes the id cookie again with the inactivity duration, and saves the row again with the same id", async () => {
      const { store, browser, id } = await statefulLogin();
      store.calls.length = 0;

      const res = await browser.get("/dashboard");

      expect(sessionCookieOf(res)?.maxAge).toBe(1800);
      expect(store.callsOf("set")).toEqual([`set:${id}`]);
      expect([...store.rows.keys()]).toEqual([id]);
    });

    it("keeps the same row id across rolls, and the session stays readable", async () => {
      const { store, client, browser, id } = await statefulLogin();

      browser.apply(await browser.get("/dashboard"));
      browser.apply(await browser.get("/dashboard"));

      expect([...store.rows.keys()]).toEqual([id]);
      expect((await sessionOf(client, browser))?.user.sub).toBe(FLOW.sub);
    });

    // Ported from main: "should use store.update() atomically when implemented".
    it("saves through update() when the store has it, and does not call set()", async () => {
      const { store, browser, id } = await statefulLogin({ withUpdate: true });
      store.calls.length = 0;

      const res = await browser.get("/dashboard");

      expect(sessionCookieOf(res)).toBeDefined();
      expect(store.callsOf("update")).toEqual([`update:${id}`]);
      expect(store.callsOf("set")).toEqual([]);
    });

    it("does not call the store when rolling is off", async () => {
      const { store, browser } = await statefulLogin(
        {},
        { session: { rolling: false, absoluteDuration: 3600 } }
      );
      store.calls.length = 0;

      const res = await browser.get("/dashboard");

      expect(res.headers.getSetCookie()).toEqual([]);
      expect(store.callsOf("set")).toEqual([]);
    });

    it("does not call the store when beforeSessionRolled says no", async () => {
      const { store, browser } = await statefulLogin(
        {},
        {
          session: { beforeSessionRolled: () => false, absoluteDuration: 3600 }
        }
      );
      store.calls.length = 0;

      const res = await browser.get("/dashboard");

      expect(res.headers.getSetCookie()).toEqual([]);
      expect(store.callsOf("set")).toEqual([]);
    });

    // Ported from main: "should not re-create a session that was deleted by a concurrent logout".
    it("does not bring back a row that a concurrent logout deleted during the request", async () => {
      const { store, browser, id } = await statefulLogin();
      store.calls.length = 0;
      // The row disappears right after the request read it.
      const read = store.get.bind(store);
      store.get = async (rowId) => {
        const row = await read(rowId);
        store.rows.delete(rowId);
        return row;
      };

      await browser.get("/dashboard");

      expect(store.rows.has(id)).toBe(false);
      expect(store.callsOf("set")).toEqual([]);
    });

    // Ported from main: "should use store.update() atomically and bail if it returns false".
    it("does not bring back a row that update() reports as gone", async () => {
      const { store, browser, id } = await statefulLogin({ withUpdate: true });
      store.calls.length = 0;
      const read = store.get.bind(store);
      store.get = async (rowId) => {
        const row = await read(rowId);
        store.rows.delete(rowId);
        return row;
      };

      await browser.get("/dashboard");

      expect(store.rows.has(id)).toBe(false);
      expect(store.callsOf("set")).toEqual([]);
    });

    it("never goes past the absolute duration: the id cookie ends with it", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { client, browser } = await statefulLogin();
      const loginTime = Date.now();
      for (let i = 0; i < 5; i++) {
        vi.setSystemTime(Date.now() + 1000 * 1000);
        browser.apply(await browser.get("/dashboard"));
      }

      expect(Date.now() - loginTime).toBeGreaterThan(3600 * 1000);
      expect(await sessionOf(client, browser)).toBeNull();
    });
  });

  describe("updateSession", () => {
    it("saves the row under the same id, in the middleware", async () => {
      const { store, client, browser, id } = await statefulLogin();
      const session = (await sessionOf(client, browser))!;
      const res = NextResponse.next();

      await client.updateSession(browser.request("/x"), res, {
        ...session,
        user: { ...session.user, nickname: "updated" }
      });
      browser.apply(res);

      expect([...store.rows.keys()]).toEqual([id]);
      expect(store.rows.get(id)?.user).toMatchObject({ nickname: "updated" });
      expect((await sessionOf(client, browser))?.user.nickname).toBe("updated");
    });

    it("saves the row in a Server Action, and writes the id cookie with all of its attributes (alias guard)", async () => {
      const { store, client, browser, id } = await statefulLogin(
        {},
        {
          appBaseUrl: "https://app.example.com",
          session: {
            cookie: { domain: ".example.com" },
            inactivityDuration: 1200,
            absoluteDuration: 3600
          }
        }
      );
      const action = actionStore(browser);
      vi.mocked(nextCookies).mockResolvedValue(action as never);
      const session = (await client.getSession())!;

      await client.updateSession({
        ...session,
        user: { ...session.user, nickname: "from an action" }
      });

      expect(store.rows.get(id)?.user).toMatchObject({
        nickname: "from an action"
      });
      const write = action.lastWrite("__session");
      expect(write?.options).toMatchObject({
        httpOnly: true,
        domain: ".example.com",
        path: "/",
        maxAge: 1200
      });
    });

    it("saves the row in the Pages Router, and sets the id cookie", async () => {
      const { store, client, browser, id } = await statefulLogin();
      const session = (await sessionOf(client, browser))!;
      const res = pagesResponse();

      await client.updateSession(
        { headers: { cookie: browser.cookieHeader }, url: "/api/x" } as never,
        res as never,
        { ...session, user: { ...session.user, nickname: "pages" } }
      );

      expect(store.rows.get(id)?.user).toMatchObject({ nickname: "pages" });
      expect(res.setCookies.some((l) => l.startsWith("__session="))).toBe(true);
    });

    it("throws 'The user is not authenticated.' when the row is gone", async () => {
      const { store, client, browser } = await statefulLogin();
      store.rows.clear();

      await expect(
        client.updateSession(
          browser.request("/x"),
          NextResponse.next(),
          v4Session()
        )
      ).rejects.toThrow("The user is not authenticated.");
    });

    // Same as main (SM-10): a row saved without a tokenSet or a user has none.
    it("stores a session saved without a tokenSet as it is", async () => {
      const { store, client, browser, id } = await statefulLogin();
      const session = (await sessionOf(client, browser))!;
      const { tokenSet: _tokenSet, ...rest } = session;

      await client.updateSession(
        browser.request("/x"),
        NextResponse.next(),
        rest as never
      );

      expect(store.rows.get(id)?.tokenSet).toBeUndefined();
      expect(store.rows.get(id)?.user.sub).toBe(FLOW.sub);
    });
  });

  describe("logout", () => {
    it("deletes the row and the id cookie", async () => {
      const { store, browser, id } = await statefulLogin();

      const res = await browser.get("/auth/logout");

      expect(store.rows.has(id)).toBe(false);
      expect(deletedCookieNames(res)).toContain("__session");
      expect(
        browser.cookieNames.filter((n) => n.startsWith("__session"))
      ).toEqual([]);
    });

    it("leaves the rows of other users alone", async () => {
      const { store, browser, id } = await statefulLogin();
      store.rows.set("other-row", v4Session());

      await browser.get("/auth/logout");

      expect([...store.rows.keys()]).toEqual(["other-row"]);
      expect(store.rows.has(id)).toBe(false);
    });
  });

  describe("logout, in detail", () => {
    // Ported from main: "should not throw an error if the cookie does not exist".
    it("answers the redirect and calls no delete when there is no id cookie", async () => {
      const store = new MemoryStore();
      const client = createClient({ sessionStore: store });

      const res = await new Browser(client).get("/auth/logout");

      expect(res.status).toBe(307);
      expect(store.callsOf("delete")).toEqual([]);
    });

    // Ported from main: "should delete the legacy cookie if it exists".
    it("also deletes a v3 `appSession` cookie, and its row", async () => {
      const { store, browser, id } = await statefulLogin();
      store.rows.set("v3-row", v4Session());
      browser.cookies.set(
        "appSession",
        await signV3("appSession", "v3-row", FLOW.secret)
      );

      const res = await browser.get("/auth/logout");

      expect(deletedCookieNames(res)).toEqual(
        expect.arrayContaining(["__session", "appSession"])
      );
      expect(store.rows.has(id)).toBe(false);
    });

    // Ported from main: "should not delete the legacy cookie if session cookie name matches LEGACY_COOKIE_NAME".
    it("deletes the id cookie once when the session is named `appSession`", async () => {
      const { store, browser, id } = await statefulLogin(
        {},
        { session: { cookie: { name: "appSession" } } }
      );

      const res = await browser.get("/auth/logout");

      expect(store.rows.has(id)).toBe(false);
      expect(
        res.headers.getSetCookie().filter((l) => l.startsWith("appSession="))
      ).toHaveLength(1);
      expect(browser.cookieNames).not.toContain("appSession");
    });

    it("keeps the session when the middleware saves a session named `appSession`", async () => {
      const { client, browser } = await statefulLogin(
        {},
        { session: { cookie: { name: "appSession" } } }
      );

      browser.apply(await browser.get("/dashboard"));

      expect((await sessionOf(client, browser))?.user.sub).toBe(FLOW.sub);
    });
  });

  describe("the session as the store holds it", () => {
    it("hands the store the SDK's own session shape (user, tokenSet, internal)", async () => {
      const { store, id } = await statefulLogin();

      const row = store.rows.get(id)!;
      expect(Object.keys(row).sort()).toEqual(
        expect.arrayContaining(["internal", "tokenSet", "user"])
      );
      expect(row.internal.createdAt).toEqual(expect.any(Number));
    });
  });
});

describe("a session saved by v4 is still read after the upgrade", () => {
  const SECRET = FLOW.secret;
  const DASHBOARD = "/dashboard";

  /** The jar's session cookie names (what the app would see in the browser). */
  const sessionCookieNames = (browser: Browser) =>
    browser.cookieNames.filter((n) => /^(__session|appSession)/.test(n));

  describe("stateless", () => {
    async function v4Browser(session = v4Session(), name = "__session") {
      const client = createClient();
      const browser = new Browser(client);
      browser.cookies.set(
        name,
        (await encryptV4(session as never, SECRET)).toString()
      );
      return { client, browser, session };
    }

    it("getSession reads the v4 cookie", async () => {
      const { client, browser, session } = await v4Browser();

      expect(await sessionOf(client, browser)).toMatchObject({
        user: session.user,
        tokenSet: {
          accessToken: "v4-access-token",
          refreshToken: "v4-refresh-token",
          scope: "openid profile email offline_access"
        },
        internal: { sid: "v4-sid", createdAt: session.internal.createdAt }
      });
    });

    it("the profile route answers the user of the v4 cookie", async () => {
      const { browser, session } = await v4Browser();

      const res = await browser.get("/auth/profile");

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual(session.user);
    });

    it("the first request that rolls the session rewrites it, and the user stays signed in", async () => {
      const { client, browser, session } = await v4Browser();

      const res = await browser.get(DASHBOARD);
      browser.apply(res);

      expect(sessionCookieOf(res)).toBeDefined();
      expect(await sessionOf(client, browser)).toMatchObject({
        user: session.user,
        tokenSet: {
          accessToken: "v4-access-token",
          refreshToken: "v4-refresh-token"
        },
        internal: { sid: "v4-sid" }
      });
    });

    // Differs from main: CH-5 (always `__session__0`, never `__session`; the unchunked name is deleted).
    it("rewrites a v4 `__session` as `__session__0` and deletes `__session`", async () => {
      const { browser } = await v4Browser();

      const res = await browser.get(DASHBOARD);
      browser.apply(res);

      expect(Object.keys(writtenSessionCookies(res))).toEqual(["__session__0"]);
      expect(sessionCookieNames(browser)).toEqual(["__session__0"]);
    });

    // Differs from main: SS-1 (the cookie is a JWE with a key id; main's has none).
    it("rewrites in the new cookie format: a v4 reader can no longer read it", async () => {
      const { browser } = await v4Browser();
      const res = await browser.get(DASHBOARD);

      const value = sessionCookieOf(res)!.value;

      // The v4 format is a JWE with no key id; the new one carries one.
      const header = JSON.parse(
        Buffer.from(value!.split(".")[0], "base64url").toString()
      );
      expect(header.kid).toBeDefined();
    });

    it("reads a v4 session that was chunked (`__session__0..N`), and rewrites it", async () => {
      const big = v4Session({
        user: { sub: "auth0|big", blob: "x".repeat(9000) }
      });
      const client = createClient();
      const browser = new Browser(client);
      const value = (await encryptV4(big as never, SECRET)).toString();
      const chunks = chunkV4(value);
      expect(Object.keys(chunks).length).toBeGreaterThan(2);
      for (const [name, v] of Object.entries(chunks))
        browser.cookies.set(name, v);

      expect((await sessionOf(client, browser))?.user.sub).toBe("auth0|big");
      browser.apply(await browser.get(DASHBOARD));

      expect((await sessionOf(client, browser))?.user.blob).toBe(
        "x".repeat(9000)
      );
      // The v4 chunks left over from a bigger value are swept.
      const names = sessionCookieNames(browser);
      expect(names).toEqual(names.filter((n) => /^__session__\d+$/.test(n)));
    });

    it("ignores an expired v4 cookie", async () => {
      const client = createClient();
      const browser = new Browser(client);
      browser.cookies.set(
        "__session",
        (
          await encryptV4(v4Session() as never, SECRET, {
            expiresInSeconds: -120
          })
        ).toString()
      );

      expect(await sessionOf(client, browser)).toBeNull();
      expect((await browser.get("/auth/profile")).status).toBe(401);
    });

    it("does not roll a v4 cookie made with another secret", async () => {
      const client = createClient();
      const browser = new Browser(client);
      browser.cookies.set(
        "__session",
        (await encryptV4(v4Session() as never, "b".repeat(64))).toString()
      );

      const res = await browser.get(DASHBOARD);

      expect(sessionCookieOf(res)).toBeUndefined();
    });

    it("the rewrite keeps the session cookie lifetime of the new configuration", async () => {
      const client = createClient({
        session: { inactivityDuration: 900, absoluteDuration: 3600 }
      });
      const browser = new Browser(client);
      browser.cookies.set(
        "__session",
        (await encryptV4(v4Session() as never, SECRET)).toString()
      );

      const res = await browser.get(DASHBOARD);

      expect(sessionCookieOf(res)?.maxAge).toBe(900);
    });

    it("a refresh of the v4 session's token still works: the refresh token is kept", async () => {
      const { client, browser } = await v4Browser(
        v4Session({
          tokenSet: {
            accessToken: "expired-v4-token",
            refreshToken: "v4-refresh-token",
            expiresAt: Math.floor(Date.now() / 1000) - 100
          }
        })
      );
      tenant.tokenResponse = () => ({
        access_token: "new-access-token",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "v4-refresh-token-2"
      });

      const { token } = await client.getAccessToken(
        browser.request("/api"),
        NextResponse.next()
      );

      expect(token).toBe("new-access-token");
      expect(tenant.tokenCalls[0].body.get("refresh_token")).toBe(
        "v4-refresh-token"
      );
    });

    describe("v3 cookies (`appSession`)", () => {
      async function v3Browser(chunked = false) {
        const { headers, payload } = v3Payload();
        const client = createClient();
        const browser = new Browser(client);
        const value = (
          await encryptV4(payload, SECRET, { headers })
        ).toString();
        if (chunked) {
          browser.cookies.set("appSession.0", value.slice(0, 1500));
          browser.cookies.set("appSession.1", value.slice(1500));
        } else {
          browser.cookies.set("appSession", value);
        }
        return { client, browser, headers, payload };
      }

      it("getSession reads a v3 `appSession` cookie and returns it in today's shape", async () => {
        const { client, browser, headers } = await v3Browser();

        const session = await sessionOf(client, browser);

        expect(session).toMatchObject({
          user: { sub: "auth0|v3_user", sid: "v3-sid" },
          tokenSet: {
            accessToken: "v3-access-token",
            refreshToken: "v3-refresh-token",
            scope: "openid profile",
            expiresAt: headers.iat + 3600
          },
          internal: { sid: "v3-sid", createdAt: headers.iat }
        });
      });

      it("reads v3 `appSession.N` chunks", async () => {
        const { client, browser } = await v3Browser(true);

        expect((await sessionOf(client, browser))?.user.sub).toBe(
          "auth0|v3_user"
        );
      });

      it("the first rolled request writes the new cookie and deletes `appSession`", async () => {
        const { client, browser } = await v3Browser();

        const res = await browser.get(DASHBOARD);
        browser.apply(res);

        expect(deletedCookieNames(res)).toContain("appSession");
        expect(browser.cookieNames).not.toContain("appSession");
        expect(sessionCookieOf(res)).toBeDefined();
        expect((await sessionOf(client, browser))?.user.sub).toBe(
          "auth0|v3_user"
        );
      });

      it("the first rolled request deletes `appSession.N` chunks", async () => {
        const { browser } = await v3Browser(true);

        const res = await browser.get(DASHBOARD);
        browser.apply(res);

        expect(deletedCookieNames(res)).toEqual(
          expect.arrayContaining(["appSession.0", "appSession.1"])
        );
        expect(
          browser.cookieNames.filter((n) => n.startsWith("appSession"))
        ).toEqual([]);
      });

      it("the profile route answers the user of the v3 cookie", async () => {
        const { browser } = await v3Browser();

        const res = await browser.get("/auth/profile");

        expect(await res.json()).toMatchObject({ sub: "auth0|v3_user" });
      });
    });

    // Differs from main: LC-1. A session named `appSession`, saved by the middleware, is deleted by
    // main's v3 clean-up and the session is lost; the branch writes `appSession__0` and keeps it.
    describe("a session cookie named `appSession`", () => {
      it("keeps the session when the middleware saves it", async () => {
        const client = createClient({
          session: { cookie: { name: "appSession" } }
        });
        const browser = new Browser(client);
        await login(browser);
        expect(await sessionOf(client, browser)).not.toBeNull();

        browser.apply(await browser.get(DASHBOARD));

        expect((await sessionOf(client, browser))?.user.sub).toBe(FLOW.sub);
        expect((await browser.get("/auth/profile")).status).toBe(200);
      });
    });

    // Differs from main: LC-2. A `__FC_<n>` connection token cookie is read into the session once
    // and then deleted; main keeps it beside the session.
    describe("connection token cookies (`__FC_<n>`)", () => {
      const connectionTokenSet = {
        accessToken: "connection-access-token",
        scope: "read:calendar",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        connection: "google-oauth2"
      };

      it("reads them into the session, and deletes them at the first save", async () => {
        const { client, browser } = await (async () => {
          const client = createClient();
          const browser = new Browser(client);
          browser.cookies.set(
            "__session",
            (await encryptV4(v4Session() as never, SECRET)).toString()
          );
          browser.cookies.set(
            "__FC_0",
            (await encryptV4(connectionTokenSet, SECRET)).toString()
          );
          return { client, browser };
        })();

        expect((await sessionOf(client, browser))?.connectionTokenSets).toEqual(
          [expect.objectContaining(connectionTokenSet)]
        );
        const res = await browser.get(DASHBOARD);
        browser.apply(res);

        expect(deletedCookieNames(res)).toContain("__FC_0");
        expect(browser.cookieNames).not.toContain("__FC_0");
        expect((await sessionOf(client, browser))?.connectionTokenSets).toEqual(
          [expect.objectContaining(connectionTokenSet)]
        );
      });
    });
  });

  describe("stateful", () => {
    const row = () => v4Session();

    async function v4StatefulBrowser({
      cookie = "__session",
      sessionName,
      signed = false,
      stored = row() as unknown
    }: {
      cookie?: string;
      sessionName?: string;
      signed?: boolean;
      stored?: unknown;
    } = {}) {
      const store = new MemoryStore();
      const client = createClient({
        sessionStore: store,
        ...(sessionName && { session: { cookie: { name: sessionName } } })
      });
      const browser = new Browser(client);
      store.rows.set("row-1", stored as never);
      browser.cookies.set(
        cookie,
        signed
          ? await signV3(cookie, "row-1", SECRET)
          : (await encryptV4({ id: "row-1" }, SECRET)).toString()
      );
      return { store, client, browser };
    }

    it("reads the row a v4 id cookie points to", async () => {
      const { client, browser } = await v4StatefulBrowser();

      expect(await sessionOf(client, browser)).toMatchObject({
        user: { sub: "auth0|v4_user" },
        internal: { sid: "v4-sid" }
      });
    });

    it("the first rolled request rewrites the id cookie and keeps the row (same id, no new row)", async () => {
      const { store, client, browser } = await v4StatefulBrowser();
      const before = browser.cookies.get("__session");

      const res = await browser.get(DASHBOARD);
      browser.apply(res);

      expect(sessionCookieOf(res)).toBeDefined();
      expect(browser.cookies.get("__session")).not.toBe(before);
      expect([...store.rows.keys()]).toEqual(["row-1"]);
      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );
    });

    it("reads a v3 signed `appSession` id cookie", async () => {
      const { client, browser } = await v4StatefulBrowser({
        cookie: "appSession",
        signed: true
      });

      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );
    });

    it("reads a v3 signed id cookie under a custom session name", async () => {
      const { client, browser } = await v4StatefulBrowser({
        cookie: "customSession",
        sessionName: "customSession",
        signed: true
      });

      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );
    });

    // Differs from main: SF-1. The v3 row is deleted at the first save; main leaves it forever.
    it("at the first save, writes the new id cookie, and deletes the v3 cookie and the v3 row", async () => {
      const { store, client, browser } = await v4StatefulBrowser({
        cookie: "appSession",
        signed: true
      });

      const res = await browser.get(DASHBOARD);
      browser.apply(res);

      expect(browser.cookieNames).toEqual(["__session"]);
      expect(deletedCookieNames(res)).toContain("appSession");
      expect(store.rows.has("row-1")).toBe(false);
      expect(store.rows.size).toBe(1);
      expect((await sessionOf(client, browser))?.user.sub).toBe(
        "auth0|v4_user"
      );
    });

    // Ported from main: stateful-session-store, "migrate legacy session".
    describe("a v3 row (`{ header, data }`)", () => {
      const legacyRow = () => {
        const iat = Math.floor(Date.now() / 1000) - 60;
        return {
          header: { iat, uat: iat, exp: iat + 86400 },
          data: {
            user: { sub: "user_123", sid: "auth0-sid" },
            accessToken: "at_123",
            accessTokenScope: "openid profile email",
            refreshToken: "rt_123",
            accessTokenExpiresAt: 123456
          }
        };
      };

      it("converts it to the new shape", async () => {
        const store = new MemoryStore();
        const client = createClient({ sessionStore: store });
        const browser = new Browser(client);
        const legacy = legacyRow();
        store.rows.set("ses_123", legacy as never);
        browser.cookies.set(
          "appSession",
          await signV3("appSession", "ses_123", SECRET)
        );

        expect(await sessionOf(client, browser)).toMatchObject({
          user: { sub: "user_123", sid: "auth0-sid" },
          tokenSet: {
            accessToken: "at_123",
            refreshToken: "rt_123",
            expiresAt: 123456,
            scope: "openid profile email"
          },
          internal: { sid: "auth0-sid", createdAt: legacy.header.iat }
        });
      });

      it("converts it under a custom cookie name", async () => {
        const store = new MemoryStore();
        const client = createClient({
          sessionStore: store,
          session: { cookie: { name: "customSession" } }
        });
        const browser = new Browser(client);
        store.rows.set("ses_123", legacyRow() as never);
        browser.cookies.set(
          "customSession",
          await signV3("customSession", "ses_123", SECRET)
        );

        expect((await sessionOf(client, browser))?.user.sub).toBe("user_123");
      });

      it("discards the properties the row does not have", async () => {
        const store = new MemoryStore();
        const client = createClient({ sessionStore: store });
        const browser = new Browser(client);
        const legacy = legacyRow();
        store.rows.set("ses_123", {
          header: legacy.header,
          data: { user: { sub: "user_123", sid: "auth0-sid" } }
        } as never);
        browser.cookies.set(
          "appSession",
          await signV3("appSession", "ses_123", SECRET)
        );

        const session = await sessionOf(client, browser);

        expect(session?.user.sub).toBe("user_123");
        expect(session?.tokenSet.accessToken).toBeUndefined();
        expect(session?.tokenSet.refreshToken).toBeUndefined();
      });
    });
  });
});

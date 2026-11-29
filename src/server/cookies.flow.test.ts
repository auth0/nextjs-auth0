import { NextResponse } from "next/server.js";
import { describe, expect, it, vi } from "vitest";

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
import {
  actionStore,
  deletedCookieNames,
  isSessionCookieName,
  MemoryStore,
  writtenSessionCookies
} from "../test/session-helpers.js";
import type { SessionData } from "../types/index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

type ClientOptions = NonNullable<Parameters<typeof createClient>[0]>;

async function loggedIn(
  options: ClientOptions = {},
  base: string = FLOW.appBaseUrl
) {
  const client = createClient(options);
  const browser = new Browser(client, base);
  const { callbackRes } = await login(browser);
  return { client, browser, callbackRes };
}

/** The session cookie a response writes, when it writes one cookie (a small session). */
const onlySessionCookie = (res: Response, name = "__session") => {
  const written = Object.values(writtenSessionCookies(res, name));
  expect(written).toHaveLength(1);
  return written[0];
};

/** Saves a session with a custom field of `chars` characters, in the middleware. */
async function growTo(
  client: ReturnType<typeof createClient>,
  browser: Browser,
  chars: number
) {
  const session = (await client.getSession(browser.request("/")))!;
  const res = NextResponse.next();
  await client.updateSession(browser.request("/x"), res, {
    ...session,
    blob: "x".repeat(chars)
  } as SessionData);
  browser.apply(res);
  return res;
}

const sessionJar = (browser: Browser, name = "__session") =>
  Object.fromEntries(
    [...browser.cookies].filter(([n]) => isSessionCookieName(n, name))
  );

// These warnings are given once per process, so these tests go before any other that triggers them.
describe("the warnings that are given once per process", () => {
  it("warns once per process that it evicted", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    for (let i = 0; i < 2; i++) {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_old", `1000:${"j".repeat(1900)}`);
      browser.cookies.set("__txn_newer", `9999:${"j".repeat(1900)}`);
      await browser.get("/auth/login");
    }

    expect(
      warn.mock.calls.filter((c) => String(c[0]).includes("[auth0] Evicted"))
    ).toHaveLength(1);
    warn.mockRestore();
  });

  it("warns once, with the size and the 431 risk, when the cookie is large", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { client, browser } = await loggedIn();

    await growTo(client, browser, 9000);
    await growTo(client, browser, 9500);

    const sizeWarnings = warn.mock.calls.filter((c) =>
      String(c[0]).includes("431")
    );
    expect(sizeWarnings).toHaveLength(1);
    expect(String(sizeWarnings[0][0])).toMatch(/cookie size is \d+ bytes/);
    warn.mockRestore();
  });
});

describe("the session cookie", () => {
  describe("attributes", () => {
    it("is HttpOnly, Lax, on `/`, with no Domain, and lasts the inactivity duration (a day by default)", async () => {
      const { callbackRes } = await loggedIn();

      const cookie = onlySessionCookie(callbackRes);

      expect(cookie).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 86400
      });
      expect(cookie.domain).toBeUndefined();
      expect(cookie.secure).toBeFalsy();
    });

    it("is Secure for an https appBaseUrl", async () => {
      const { callbackRes } = await loggedIn(
        { appBaseUrl: "https://app.example.com" },
        "https://app.example.com"
      );

      expect(onlySessionCookie(callbackRes).secure).toBe(true);
    });

    it("applies the session.cookie options", async () => {
      const { callbackRes } = await loggedIn({
        session: {
          cookie: {
            sameSite: "strict",
            path: "/app",
            domain: "example.com",
            secure: true
          }
        }
      });

      expect(onlySessionCookie(callbackRes)).toMatchObject({
        sameSite: "strict",
        path: "/app",
        domain: "example.com",
        secure: true,
        httpOnly: true
      });
    });

    it("applies the same attributes when the session is rolled", async () => {
      const { browser } = await loggedIn({
        session: { cookie: { sameSite: "strict", domain: "example.com" } }
      });

      const res = await browser.get("/dashboard");

      expect(onlySessionCookie(res)).toMatchObject({
        sameSite: "strict",
        domain: "example.com",
        httpOnly: true
      });
    });

    it("applies the same attributes when the session is updated", async () => {
      const { client, browser } = await loggedIn({
        session: { cookie: { sameSite: "strict", domain: "example.com" } }
      });

      const res = await growTo(client, browser, 10);

      expect(onlySessionCookie(res)).toMatchObject({
        sameSite: "strict",
        domain: "example.com"
      });
    });

    // Differs from main: CH-5. The cookie is always `<name>__0` on the branch, `<name>` on main
    // while the value fits one cookie.
    it("writes a small session as one cookie named `__session__0`", async () => {
      const { callbackRes } = await loggedIn();

      expect(Object.keys(writtenSessionCookies(callbackRes))).toEqual([
        "__session__0"
      ]);
    });

    it("uses the session.cookie.name for the cookie, and reads the session back from it", async () => {
      const { client, browser, callbackRes } = await loggedIn({
        session: { cookie: { name: "my_session" } }
      });

      expect(
        Object.keys(writtenSessionCookies(callbackRes, "my_session")).length
      ).toBeGreaterThan(0);
      expect(Object.keys(writtenSessionCookies(callbackRes))).toEqual([]);
      expect((await client.getSession(browser.request("/")))?.user.sub).toBe(
        FLOW.sub
      );
      expect((await browser.get("/auth/profile")).status).toBe(200);
    });

    describe("transient", () => {
      it("has no Max-Age, and the session still works", async () => {
        const { client, browser, callbackRes } = await loggedIn({
          session: { cookie: { transient: true } }
        });

        expect(onlySessionCookie(callbackRes).maxAge).toBeUndefined();
        expect((await client.getSession(browser.request("/")))?.user.sub).toBe(
          FLOW.sub
        );
      });

      it("has no Max-Age on any chunk of a big session", async () => {
        const { client, browser } = await loggedIn({
          session: { cookie: { transient: true } }
        });

        const res = await growTo(client, browser, 8000);

        const chunks = Object.values(writtenSessionCookies(res));
        expect(chunks.length).toBeGreaterThan(1);
        for (const chunk of chunks) {
          expect(chunk.maxAge).toBeUndefined();
        }
      });

      it("has no Max-Age when it is rolled", async () => {
        const { browser } = await loggedIn({
          session: { cookie: { transient: true } }
        });

        const res = await browser.get("/dashboard");

        expect(onlySessionCookie(res).maxAge).toBeUndefined();
      });
    });

    describe("from the environment", () => {
      it("reads AUTH0_COOKIE_DOMAIN, AUTH0_COOKIE_PATH and AUTH0_COOKIE_SAME_SITE", async () => {
        vi.stubEnv("AUTH0_COOKIE_DOMAIN", "env.example.com");
        vi.stubEnv("AUTH0_COOKIE_PATH", "/env");
        vi.stubEnv("AUTH0_COOKIE_SAME_SITE", "strict");

        const { callbackRes } = await loggedIn();

        expect(onlySessionCookie(callbackRes)).toMatchObject({
          domain: "env.example.com",
          path: "/env",
          sameSite: "strict"
        });
      });

      it("reads AUTH0_COOKIE_TRANSIENT", async () => {
        vi.stubEnv("AUTH0_COOKIE_TRANSIENT", "true");

        const { callbackRes } = await loggedIn();

        expect(onlySessionCookie(callbackRes).maxAge).toBeUndefined();
      });

      it("reads AUTH0_COOKIE_SECURE on an http appBaseUrl", async () => {
        vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

        const { callbackRes } = await loggedIn();

        expect(onlySessionCookie(callbackRes).secure).toBe(true);
      });

      it("lets the options win over the environment", async () => {
        vi.stubEnv("AUTH0_COOKIE_DOMAIN", "env.example.com");
        vi.stubEnv("AUTH0_COOKIE_PATH", "/env");

        const { callbackRes } = await loggedIn({
          session: { cookie: { domain: "option.example.com", path: "/option" } }
        });

        expect(onlySessionCookie(callbackRes)).toMatchObject({
          domain: "option.example.com",
          path: "/option"
        });
      });
    });
  });

  describe("deleting it (logout)", () => {
    // Ported from main: cookie-domain-deletion.test.ts, "should delete cookies without domain by default".
    it("deletes it with Max-Age=0, and no Domain when none is configured", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      const lines = res.headers
        .getSetCookie()
        .filter((l) => /^__session(__\d+)?=/.test(l));
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines) {
        expect(line).toContain("Max-Age=0");
        expect(line).not.toContain("Domain=");
      }
      expect(Object.keys(sessionJar(browser))).toEqual([]);
    });

    // Ported from main: "should include domain when deleting cookies if domain option is provided".
    it("deletes it with the configured Domain and Path, since a browser only deletes a cookie whose Domain and Path match", async () => {
      const { browser } = await loggedIn({
        session: { cookie: { domain: "df.mydomain.com", path: "/" } }
      });

      const res = await browser.get("/auth/logout");

      const lines = res.headers
        .getSetCookie()
        .filter((l) => /^__session(__\d+)?=/.test(l));
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines) {
        expect(line).toContain("Domain=df.mydomain.com");
        expect(line).toContain("Path=/");
        expect(line).toContain("Max-Age=0");
      }
    });

    it("deletes it on the configured custom path", async () => {
      const { browser } = await loggedIn({
        session: { cookie: { path: "/app" } }
      });

      const res = await browser.get("/auth/logout");

      const lines = res.headers
        .getSetCookie()
        .filter((l) => /^__session(__\d+)?=/.test(l));
      for (const line of lines) {
        expect(line).toContain("Path=/app");
      }
    });

    // Ported from main: "should delete chunked cookies with domain when provided".
    it("deletes every chunk of a big session with the Domain", async () => {
      const { client, browser } = await loggedIn({
        session: { cookie: { domain: "df.mydomain.com" } }
      });
      await growTo(client, browser, 8000);
      expect(Object.keys(sessionJar(browser)).length).toBeGreaterThan(1);

      const res = await browser.get("/auth/logout");

      const lines = res.headers
        .getSetCookie()
        .filter((l) => /^__session(__\d+)?=/.test(l));
      expect(lines.length).toBeGreaterThanOrEqual(3);
      for (const line of lines) {
        expect(line).toContain("Domain=df.mydomain.com");
        expect(line).toContain("Max-Age=0");
      }
      expect(Object.keys(sessionJar(browser))).toEqual([]);
    });

    it("deletes the transient cookie too", async () => {
      const { browser } = await loggedIn({
        session: { cookie: { transient: true } }
      });

      await browser.get("/auth/logout");

      expect(Object.keys(sessionJar(browser))).toEqual([]);
    });
  });
});

describe("big sessions are chunked", () => {
  it("splits a session of about 10,000 characters over several cookies, each under 3,500 characters", async () => {
    const { client, browser } = await loggedIn();

    const res = await growTo(client, browser, 10000);

    const chunks = writtenSessionCookies(res);
    expect(Object.keys(chunks).length).toBeGreaterThan(2);
    for (const chunk of Object.values(chunks)) {
      expect(chunk.value!.length).toBeLessThanOrEqual(3500);
    }
  });

  it("names the chunks `__session__0`, `__session__1`, ... with no gap", async () => {
    const { client, browser } = await loggedIn();

    const res = await growTo(client, browser, 10000);

    const names = Object.keys(writtenSessionCookies(res)).sort();
    expect(names).toEqual(names.map((_, i) => `__session__${i}`));
  });

  it("writes every chunk with the session cookie attributes", async () => {
    const { client, browser } = await loggedIn(
      {
        appBaseUrl: "https://app.example.com",
        session: {
          cookie: { domain: ".example.com", sameSite: "strict" },
          inactivityDuration: 1200,
          absoluteDuration: 3600
        }
      },
      "https://app.example.com"
    );

    const res = await growTo(client, browser, 10000);

    const chunks = Object.values(writtenSessionCookies(res));
    expect(chunks.length).toBeGreaterThan(2);
    for (const chunk of chunks) {
      expect(chunk).toMatchObject({
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        domain: ".example.com",
        path: "/",
        maxAge: 1200
      });
    }
  });

  it("reads a chunked session back whole", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 10000);

    const session = await client.getSession(browser.request("/"));

    expect((session as Record<string, unknown>).blob).toBe("x".repeat(10000));
    expect(session?.user.sub).toBe(FLOW.sub);
    expect((await browser.get("/auth/profile")).status).toBe(200);
  });

  it("rolls a chunked session, and it reads back whole", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 10000);

    browser.apply(await browser.get("/dashboard"));

    expect(
      (
        (await client.getSession(browser.request("/"))) as Record<
          string,
          unknown
        >
      ).blob
    ).toBe("x".repeat(10000));
  });

  it("chunks a session that a login produces (big claims in the ID token)", async () => {
    tenant.idTokenClaims = { name: "y".repeat(5000) };

    const { client, browser, callbackRes } = await loggedIn();

    expect(
      Object.keys(writtenSessionCookies(callbackRes)).length
    ).toBeGreaterThan(1);
    expect((await client.getSession(browser.request("/")))?.user.name).toBe(
      "y".repeat(5000)
    );
  });

  // Ported from main: chunked-cookies, "shrinking a 6-chunk session leaves no high-index orphan".
  it("leaves no orphan chunk when a session of more than 5 chunks shrinks, and the value reads back", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 20000);
    expect(Object.keys(sessionJar(browser)).length).toBeGreaterThan(5);

    await growTo(client, browser, 8000);

    const names = Object.keys(sessionJar(browser)).sort();
    expect(names.length).toBeGreaterThan(1);
    expect(names.length).toBeLessThan(6);
    expect(names).toEqual(names.map((_, i) => `__session__${i}`));
    expect(
      (
        (await client.getSession(browser.request("/"))) as Record<
          string,
          unknown
        >
      ).blob
    ).toBe("x".repeat(8000));
  });

  it("leaves a single cookie when a big session shrinks to a small one", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 20000);

    await growTo(client, browser, 10);

    expect(Object.keys(sessionJar(browser))).toHaveLength(1);
    expect((await client.getSession(browser.request("/")))?.user.sub).toBe(
      FLOW.sub
    );
  });

  it("grows from one cookie to many and back, reading the right value each time", async () => {
    const { client, browser } = await loggedIn();

    for (const size of [10, 12000, 10, 6000, 20000, 100]) {
      await growTo(client, browser, size);
      expect(
        (
          (await client.getSession(browser.request("/"))) as Record<
            string,
            unknown
          >
        ).blob
      ).toBe("x".repeat(size));
    }
  });

  // Ported from main: "logout of a 6-chunk session clears every chunk".
  it("clears every chunk at logout, for a session of more than 5 chunks", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 20000);
    const count = Object.keys(sessionJar(browser)).length;
    expect(count).toBeGreaterThan(5);

    const res = await browser.get("/auth/logout");

    expect(Object.keys(sessionJar(browser))).toEqual([]);
    expect(
      deletedCookieNames(res).filter((n) => n.startsWith("__session")).length
    ).toBeGreaterThanOrEqual(count);
    expect(await client.getSession(browser.request("/"))).toBeNull();
  });

  // Ported from main: "deletes higher-index chunks even when absent from the request snapshot".
  // A parallel tab can leave chunks the request did not carry. They are swept by the next save.
  it("sweeps the chunks of a bigger session left behind by another tab, at the next login", async () => {
    const { client, browser } = await loggedIn();
    for (let i = 5; i < 9; i++)
      browser.cookies.set(`__session__${i}`, "orphan");

    await login(browser);

    expect(
      Object.keys(sessionJar(browser)).filter((n) => /__session__[1-9]/.test(n))
    ).toEqual([]);
    expect((await client.getSession(browser.request("/")))?.user.sub).toBe(
      FLOW.sub
    );
  });

  it("sweeps chunks 1 to 4 when a session that held several chunks is saved in one", async () => {
    const { client, browser } = await loggedIn();
    await growTo(client, browser, 10000);

    const res = await growTo(client, browser, 10);

    expect(deletedCookieNames(res)).toEqual(
      expect.arrayContaining([
        "__session__1",
        "__session__2",
        "__session__3",
        "__session__4"
      ])
    );
  });

  it("does not join cookies that only look like chunks (`__session_x`, `__session__a`)", async () => {
    const { client, browser } = await loggedIn();
    browser.cookies.set("__session__a", "junk");
    browser.cookies.set("__session_0", "junk");
    browser.cookies.set("__sessionX", "junk");

    const session = await client.getSession(browser.request("/"));

    expect(session?.user.sub).toBe(FLOW.sub);
  });

  it("leaves unrelated application cookies alone when it saves and when it deletes", async () => {
    const { browser } = await loggedIn();
    browser.cookies.set("theme", "dark");
    browser.cookies.set("__session_other", "keep");

    const rolled = await browser.get("/dashboard");
    const loggedOut = await browser.get("/auth/logout");

    for (const res of [rolled, loggedOut]) {
      expect(setCookies(res).theme).toBeUndefined();
      expect(setCookies(res).__session_other).toBeUndefined();
    }
    expect(browser.cookies.get("theme")).toBe("dark");
  });
});

describe("the id cookie of a stateful session", () => {
  async function statefulLogin(
    options: ClientOptions = {},
    base: string = FLOW.appBaseUrl
  ) {
    const store = new MemoryStore();
    const client = createClient({ sessionStore: store, ...options });
    const browser = new Browser(client, base);
    const { callbackRes } = await login(browser);
    return { store, client, browser, callbackRes };
  }

  it("is one cookie named `__session`, HttpOnly, Lax, on `/`, not chunked", async () => {
    const { callbackRes } = await statefulLogin();

    const cookie = onlySessionCookie(callbackRes);

    expect(Object.keys(writtenSessionCookies(callbackRes))).toEqual([
      "__session"
    ]);
    expect(cookie).toMatchObject({
      httpOnly: true,
      sameSite: "lax",
      path: "/"
    });
  });

  it("is Secure for an https appBaseUrl", async () => {
    const { callbackRes } = await statefulLogin(
      { appBaseUrl: "https://app.example.com" },
      "https://app.example.com"
    );

    expect(onlySessionCookie(callbackRes).secure).toBe(true);
  });

  it("applies the session.cookie options", async () => {
    const { callbackRes } = await statefulLogin({
      session: {
        cookie: {
          sameSite: "strict",
          path: "/app",
          domain: "example.com",
          name: "sid"
        }
      }
    });

    expect(onlySessionCookie(callbackRes, "sid")).toMatchObject({
      sameSite: "strict",
      path: "/app",
      domain: "example.com"
    });
  });

  it("stays small however big the session is", async () => {
    const { client, browser } = await statefulLogin();

    const res = await growTo(client, browser, 20000);

    expect(Object.keys(writtenSessionCookies(res))).toEqual(["__session"]);
    expect(onlySessionCookie(res).value!.length).toBeLessThan(500);
  });

  // Differs from main: CH-2. `transient` is ignored on main with a stateful store (the id cookie keeps Max-Age).
  it("has no Max-Age when transient is set", async () => {
    const { callbackRes } = await statefulLogin({
      session: { cookie: { transient: true } }
    });

    expect(onlySessionCookie(callbackRes).maxAge).toBeUndefined();
  });

  it("is deleted at logout with the configured Domain and Path", async () => {
    const { browser } = await statefulLogin({
      session: { cookie: { domain: "df.mydomain.com", path: "/" } }
    });

    const res = await browser.get("/auth/logout");

    const lines = res.headers
      .getSetCookie()
      .filter((l) => l.startsWith("__session="));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("Domain=df.mydomain.com");
    expect(lines[0]).toContain("Max-Age=0");
  });

  // Ported from main: stateful-session-store, "alias guard: preserves httpOnly, secure, domain, sameSite, maxAge".
  it("keeps all its attributes when a Server Action writes it through the shared cookies() store", async () => {
    const { client, browser } = await statefulLogin(
      {
        appBaseUrl: "https://app.example.com",
        session: { cookie: { domain: ".example.com", sameSite: "strict" } }
      },
      "https://app.example.com"
    );
    const store = actionStore(browser);
    const { cookies } = await import("next/headers.js");
    vi.mocked(cookies).mockResolvedValue(store as never);
    const session = (await client.getSession())!;

    await client.updateSession({ ...session, flag: true } as never);

    expect(store.lastWrite("__session")?.options).toMatchObject({
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      domain: ".example.com",
      path: "/"
    });
  });

  // Ported from main: "still mirrors the session cookie into reqCookies when stores are distinct".
  it("lets a Route Handler read the session it saved earlier in the same request", async () => {
    const { client, browser } = await statefulLogin();
    const res = NextResponse.next();
    const req = browser.request("/x");
    const session = (await client.getSession(req))!;

    await client.updateSession(req, res, { ...session, flag: "now" } as never);

    expect(
      ((await client.getSession(req)) as Record<string, unknown>).flag
    ).toBe("now");
  });
});

describe("the transaction cookie (the login side)", () => {
  /** A stale transaction cookie of about `size` characters, as an abandoned login leaves. */
  const stale = (ts: number, size = 1900) => `${ts}:${"j".repeat(size)}`;
  const txnNames = (res: Response) =>
    Object.keys(setCookies(res)).filter((n) => n.startsWith("__txn_"));

  describe("eviction when stale ones pile up (the 3,500 byte cap)", () => {
    it("evicts the oldest stale cookie first, and leaves the newer one out of the response", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_older", stale(1000));
      browser.cookies.set("__txn_newer", stale(9999));

      const res = await browser.get("/auth/login");

      expect(deletedCookieNames(res)).toContain("__txn_older");
      expect(setCookies(res).__txn_newer).toBeUndefined();
      expect(
        txnNames(res).filter((n) => !["__txn_older"].includes(n))
      ).toHaveLength(1);
    });

    it("evicts the two oldest first when two must go (oldest first)", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_oldest", stale(1000));
      browser.cookies.set("__txn_middle", stale(5000));
      browser.cookies.set("__txn_newest", stale(9999));

      const res = await browser.get("/auth/login");

      expect(deletedCookieNames(res)).toContain("__txn_oldest");
      expect(deletedCookieNames(res)).toContain("__txn_middle");
      expect(setCookies(res).__txn_newest).toBeUndefined();
    });

    it("counts the new cookie: evicts the one old cookie that leaves too little room", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_existing", `1000:${"j".repeat(3400)}`);

      const res = await browser.get("/auth/login");

      expect(deletedCookieNames(res)).toContain("__txn_existing");
      expect(txnNames(res)).toHaveLength(2);
    });

    it("evicts a cookie with no timestamp first, as the oldest", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_legacy", "r".repeat(1900));
      browser.cookies.set("__txn_newer", stale(9999));
      browser.cookies.set("other_cookie", "keep_me");

      const res = await browser.get("/auth/login");

      expect(deletedCookieNames(res)).toContain("__txn_legacy");
      expect(setCookies(res).other_cookie).toBeUndefined();
    });

    it("evicts nothing while the cookies stay under the cap", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_existing", "1000:short");

      const res = await browser.get("/auth/login");

      expect(setCookies(res).__txn_existing).toBeUndefined();
      expect(txnNames(res)).toHaveLength(1);
    });

    it("counts and evicts only the cookies of the configured prefix", async () => {
      const client = createClient({
        transactionCookie: { prefix: "__my_txn_" }
      });
      const browser = new Browser(client);
      browser.cookies.set("__my_txn_state1", stale(1000));
      browser.cookies.set("__my_txn_state2", stale(2000));
      browser.cookies.set("__txn_other", stale(1000));

      const res = await browser.get("/auth/login");

      expect(deletedCookieNames(res)).toContain("__my_txn_state1");
      expect(setCookies(res).__txn_other).toBeUndefined();
    });
  });

  describe("without parallel transactions", () => {
    it("overwrites a stale fixed cookie when the user starts a login again", async () => {
      const browser = new Browser(
        createClient({ enableParallelTransactions: false })
      );
      browser.cookies.set("__txn_", "stale_jwe_value");

      const res = await browser.get("/auth/login");

      const written = setCookies(res).__txn_;
      expect(written).toBeDefined();
      expect(written.value).not.toBe("stale_jwe_value");
      expect(written.value).toBeTruthy();
      expect(written.maxAge).not.toBe(0);
    });

    it("uses `__txn_` whatever the state", async () => {
      const res = await new Browser(
        createClient({ enableParallelTransactions: false })
      ).get("/auth/login");

      expect(txnNames(res)).toEqual(["__txn_"]);
    });
  });

  describe("value and lifetime", () => {
    // Ported from main: "cookie value is encoded as '{ts}:{jwe}'".
    it("encodes the value as `<timestamp>:<jwe>`", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      const [name] = txnNames(res);
      const value = setCookies(res)[name].value!;
      const colon = value.indexOf(":");
      expect(colon).toBeGreaterThan(0);
      expect(Number(value.slice(0, colon))).toBeGreaterThan(0);
      expect(value.slice(colon + 1).length).toBeGreaterThan(50);
    });

    it("lasts an hour", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      expect(setCookies(res)[txnNames(res)[0]].maxAge).toBe(3600);
    });

    it("inherits AUTH0_COOKIE_DOMAIN, and lets transactionCookie.domain win", async () => {
      vi.stubEnv("AUTH0_COOKIE_DOMAIN", "env.example.com");
      const inherited = await new Browser(createClient()).get("/auth/login");
      const explicit = await new Browser(
        createClient({ transactionCookie: { domain: "txn.example.com" } })
      ).get("/auth/login");

      expect(setCookies(inherited)[txnNames(inherited)[0]].domain).toBe(
        "env.example.com"
      );
      expect(setCookies(explicit)[txnNames(explicit)[0]].domain).toBe(
        "txn.example.com"
      );
    });
  });

  describe("the callback", () => {
    it("deletes the cookie of the login it completes", async () => {
      const browser = new Browser(createClient());
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state");

      const res = await browser.get(`/auth/callback?code=c&state=${state}`);

      expect(res.status).toBe(307);
      const deleted = res.headers
        .getSetCookie()
        .filter((l) => l.startsWith(`__txn_${state}=`));
      expect(deleted).toHaveLength(1);
      expect(deleted[0]).toContain("Max-Age=0");
      expect(browser.cookieNames.filter((n) => n.startsWith("__txn_"))).toEqual(
        []
      );
      expect(locationOf(res).href).toBe(`${FLOW.appBaseUrl}/`);
    });

    // Ported from main: "deletes only the completing flow's cookie, leaves Tab B untouched".
    it("leaves the cookie of another login in progress (another tab) alone, not even deleted", async () => {
      const browser = new Browser(createClient());
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state");
      browser.cookies.set("__txn_tabB", "9999999999:tab_b_real_login_jwe");

      const res = await browser.get(`/auth/callback?code=c&state=${state}`);

      expect(res.status).toBe(307);
      expect(setCookies(res).__txn_tabB).toBeUndefined();
      expect(browser.cookies.get("__txn_tabB")).toBe(
        "9999999999:tab_b_real_login_jwe"
      );
    });

    it("writes the session cookie, and deletes the transaction cookie, in the same response", async () => {
      const browser = new Browser(createClient());
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state");
      browser.cookies.set("__txn_old_state_1", "old_value_1");
      browser.cookies.set("__txn_old_state_2", "old_value_2");

      const res = await browser.get(`/auth/callback?code=c&state=${state}`);

      expect(Object.keys(writtenSessionCookies(res)).length).toBeGreaterThan(0);
      expect(deletedCookieNames(res)).toContain(`__txn_${state}`);
    });

    it("does not touch the application's cookies", async () => {
      const browser = new Browser(createClient());
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state");
      browser.cookies.set("other_cookie", "should_not_be_deleted");
      browser.cookies.set("user_pref", "also_should_remain");

      const res = await browser.get(`/auth/callback?code=c&state=${state}`);

      expect(setCookies(res).other_cookie).toBeUndefined();
      expect(setCookies(res).user_pref).toBeUndefined();
    });

    it("completes with no other transaction cookie in the browser", async () => {
      const browser = new Browser(createClient());
      const loginRes = await browser.get("/auth/login");
      const state = locationOf(loginRes).searchParams.get("state");

      const res = await browser.get(`/auth/callback?code=c&state=${state}`);

      expect(res.status).toBe(307);
    });

    // Ported from main: "should NOT delete transaction cookie on InvalidStateError".
    it("deletes no transaction cookie when the state is unknown", async () => {
      const browser = new Browser(createClient());
      await browser.get("/auth/login");

      const res = await browser.get(
        "/auth/callback?code=c&state=invalid-state"
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toContain("state");
      expect(
        deletedCookieNames(res).filter((n) => n.startsWith("__txn_"))
      ).toEqual([]);
      expect(Object.keys(writtenSessionCookies(res))).toEqual([]);
      expect(
        browser.cookieNames.filter((n) => n.startsWith("__txn_"))
      ).toHaveLength(1);
    });

    // Ported from main: "should NOT delete transaction cookie on MissingStateError".
    it("deletes no transaction cookie when the state is missing", async () => {
      const browser = new Browser(createClient());
      await browser.get("/auth/login");

      const res = await browser.get("/auth/callback?code=c");

      expect(res.status).toBe(500);
      expect(await res.text()).toContain("state parameter is missing");
      expect(
        deletedCookieNames(res).filter((n) => n.startsWith("__txn_"))
      ).toEqual([]);
      expect(Object.keys(writtenSessionCookies(res))).toEqual([]);
    });

    it("completes a login whose cookie is the fixed `__txn_` one", async () => {
      const client = createClient({ enableParallelTransactions: false });
      const browser = new Browser(client);

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
      expect(browser.cookieNames.filter((n) => n.startsWith("__txn_"))).toEqual(
        []
      );
    });
  });
});

import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  nextHeadersMock,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  locationOf,
  setupFlowServer
} from "../test/flow-harness.js";
import type { SessionData } from "../types/index.js";
import type { Auth0ClientOptions } from "./types/options.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

const OIDC_REL = "http://openid.net/specs/connect/1.0/issuer";
const ROUTE = "/auth/federated-domain";

interface WebFingerCall {
  resource: string | null;
  rel: string | null;
  userAgent: string | null;
}

/**
 * Answers WebFinger for a tenant host: `managed` email domains with 200 and the issuer link, the
 * others with 404, unless `answer` returns another response for the email domain. Returns the
 * calls it received.
 */
function webFinger(
  host: string,
  {
    managed = [],
    answer
  }: {
    managed?: string[];
    answer?: (emailDomain: string) => Response | undefined;
  } = {}
): WebFingerCall[] {
  const calls: WebFingerCall[] = [];
  tenant.server.use(
    http.get(`https://${host}/.well-known/webfinger`, ({ request }) => {
      const url = new URL(request.url);
      const resource = url.searchParams.get("resource");
      calls.push({
        resource,
        rel: url.searchParams.get("rel"),
        userAgent: request.headers.get("user-agent")
      });
      const emailDomain = resource?.replace("urn:auth0:discovery:domain:", "");
      const custom = answer?.(emailDomain ?? "");
      if (custom) return custom;
      return managed.includes(emailDomain ?? "")
        ? HttpResponse.json({ links: [{ rel: OIDC_REL }] })
        : new HttpResponse(null, { status: 404 });
    })
  );
  return calls;
}

const enterprise = (
  options: Partial<Auth0ClientOptions> = {}
): Partial<Auth0ClientOptions> => ({
  enterpriseConnect: true,
  authorizationParameters: { scope: "openid profile email" },
  ...options
});

const ask = (browser: Browser, email: unknown) =>
  browser.post(ROUTE, { email });

describe("POST /auth/federated-domain", () => {
  describe("the answer", () => {
    it("is { isFederated: true } for a domain Auth0 manages, and asks WebFinger about the email domain", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const res = await ask(browser, "jane@acme.com");

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ isFederated: true });
      expect(calls).toEqual([
        {
          resource: "urn:auth0:discovery:domain:acme.com",
          rel: OIDC_REL,
          userAgent: expect.any(String)
        }
      ]);
    });

    it("is { isFederated: false } for a domain Auth0 does not manage", async () => {
      webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const res = await ask(browser, "jane@gmail.com");

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ isFederated: false });
    });

    it("lower-cases the email domain before asking", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const res = await ask(browser, "Jane@ACME.com");

      expect(await res.json()).toEqual({ isFederated: true });
      expect(calls.map((c) => c.resource)).toEqual([
        "urn:auth0:discovery:domain:acme.com"
      ]);
    });

    it("sends the request through the customFetch of the client", async () => {
      webFinger(tenant.domain, { managed: ["acme.com"] });
      const customFetch = vi.fn<typeof fetch>((input, init) =>
        fetch(input, init)
      );
      const browser = new Browser(createClient(enterprise({ customFetch })));

      await ask(browser, "jane@acme.com");

      const urls = customFetch.mock.calls.map(([input]) =>
        input instanceof Request ? input.url : String(input)
      );
      expect(urls).toContainEqual(
        expect.stringContaining(
          `https://${tenant.domain}/.well-known/webfinger`
        )
      );
    });

    it("asks the domain the request resolves to, in resolver mode", async () => {
      const domains: Record<string, string> = {
        acme: tenant.domain,
        globex: tenant.newDomain()
      };
      const callsAcme = webFinger(domains.acme, { managed: ["acme.com"] });
      const callsGlobex = webFinger(domains.globex, {});
      const client = createClient(
        enterprise({
          domain: ({ headers }) => domains[headers.get("x-tenant") ?? ""]
        })
      );
      const browser = new Browser(client);

      const acme = await browser.fetch(ROUTE, {
        method: "POST",
        body: { email: "jane@acme.com" },
        headers: { "x-tenant": "acme" }
      });
      const globex = await browser.fetch(ROUTE, {
        method: "POST",
        body: { email: "jane@acme.com" },
        headers: { "x-tenant": "globex" }
      });

      expect(await acme.json()).toEqual({ isFederated: true });
      expect(await globex.json()).toEqual({ isFederated: false });
      expect(callsAcme).toHaveLength(1);
      expect(callsGlobex).toHaveLength(1);
    });
  });

  describe("a request it refuses", () => {
    it("answers 400 for a body that is not JSON, and does not ask WebFinger", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const res = await browser.fetch(ROUTE, {
        method: "POST",
        body: "not-json",
        headers: { "content-type": "application/json" }
      });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid request body" });
      expect(calls).toEqual([]);
    });

    it.each([
      ["text/plain", { "content-type": "text/plain" }],
      ["a form body", { "content-type": "application/x-www-form-urlencoded" }],
      ["no Content-Type", {}],
      [
        "a request from another site",
        {
          "content-type": "application/json",
          "sec-fetch-site": "cross-site"
        }
      ],
      [
        "a request from the same site but another origin",
        {
          "content-type": "application/json",
          "sec-fetch-site": "same-site"
        }
      ]
    ])(
      "answers 400 for %s, and does not ask WebFinger",
      async (_name, headers) => {
        const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
        const browser = new Browser(createClient(enterprise()));

        const res = await browser.fetch(ROUTE, {
          method: "POST",
          body: JSON.stringify({ email: "jane@acme.com" }),
          headers
        });

        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({ error: "invalid request body" });
        expect(calls).toEqual([]);
      }
    );

    it("accepts a same-origin request and one without Sec-Fetch-Site", async () => {
      webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const sameOrigin = await browser.fetch(ROUTE, {
        method: "POST",
        body: JSON.stringify({ email: "jane@acme.com" }),
        headers: {
          "content-type": "application/json; charset=utf-8",
          "sec-fetch-site": "same-origin"
        }
      });
      const noHeader = await browser.post(ROUTE, { email: "jane@acme.com" });

      expect(await sameOrigin.json()).toEqual({ isFederated: true });
      expect(await noHeader.json()).toEqual({ isFederated: true });
    });

    it.each([
      ["no email", {}],
      ["an email that is not a string", { email: 42 }],
      ["a value with no @", { email: "not-an-email" }],
      ["an email with no local part", { email: "@acme.com" }],
      ["an email with no domain", { email: "jane@" }],
      ["an email with two @", { email: "jane@@acme.com" }],
      ["an email with a space", { email: "jane doe@acme.com" }]
    ])(
      "answers 400 for %s, and does not ask WebFinger",
      async (_name, body) => {
        const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
        const browser = new Browser(createClient(enterprise()));

        const res = await browser.post(ROUTE, body);

        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({ error: "invalid email" });
        expect(calls).toEqual([]);
      }
    );

    it("does not answer a GET: the request goes on to the app", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      const res = await browser.get(ROUTE);

      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(calls).toEqual([]);
    });

    it("is not a route when enterpriseConnect is off", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient());

      const res = await ask(browser, "jane@acme.com");

      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(calls).toEqual([]);
    });

    it("moves with the `routes` option", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(
        createClient(
          enterprise({ routes: { federatedDomain: "/api/federated" } })
        )
      );

      const moved = await browser.post("/api/federated", {
        email: "jane@acme.com"
      });
      const old = await ask(browser, "jane@acme.com");

      expect(await moved.json()).toEqual({ isFederated: true });
      expect(old.headers.get("x-middleware-next")).toBe("1");
      expect(calls).toHaveLength(1);
    });
  });

  describe("the cache of answers", () => {
    it("keeps a yes for 60 seconds", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
        const browser = new Browser(createClient(enterprise()));
        await ask(browser, "jane@acme.com");

        vi.setSystemTime(Date.now() + 59_000);
        await ask(browser, "bob@acme.com");
        expect(calls).toHaveLength(1);

        vi.setSystemTime(Date.now() + 2_000);
        await ask(browser, "bob@acme.com");
        expect(calls).toHaveLength(2);
      } finally {
        vi.useRealTimers();
      }
    });

    it("keeps a no for 15 seconds", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const calls = webFinger(tenant.domain);
        const browser = new Browser(createClient(enterprise()));
        await ask(browser, "jane@gmail.com");

        vi.setSystemTime(Date.now() + 14_000);
        await ask(browser, "jane@gmail.com");
        expect(calls).toHaveLength(1);

        vi.setSystemTime(Date.now() + 2_000);
        await ask(browser, "jane@gmail.com");
        expect(calls).toHaveLength(2);
      } finally {
        vi.useRealTimers();
      }
    });

    it("counts the email domain in any case as one entry", async () => {
      const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
      const browser = new Browser(createClient(enterprise()));

      await ask(browser, "a@acme.com");
      await ask(browser, "b@ACME.COM");

      expect(calls).toHaveLength(1);
    });

    it("keeps an entry for each Auth0 domain", async () => {
      const second = tenant.newDomain();
      const callsFirst = webFinger(tenant.domain, { managed: ["acme.com"] });
      const callsSecond = webFinger(second, {});
      let current = tenant.domain;
      const browser = new Browser(
        createClient(enterprise({ domain: () => current }))
      );

      const first = await ask(browser, "jane@acme.com");
      current = second;
      const other = await ask(browser, "jane@acme.com");

      expect(await first.json()).toEqual({ isFederated: true });
      expect(await other.json()).toEqual({ isFederated: false });
      expect(callsFirst).toHaveLength(1);
      expect(callsSecond).toHaveLength(1);
    });
  });

  describe("when Auth0 cannot answer, the answer is no and it is not kept", () => {
    it.each([
      ["a rate limit (429)", 429],
      ["a disabled endpoint (403)", 403],
      ["a server fault (500)", 500]
    ])("%s", async (_name, status) => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      let failing = true;
      const calls = webFinger(tenant.domain, {
        answer: () =>
          failing
            ? new HttpResponse(null, { status })
            : HttpResponse.json({ links: [{ rel: OIDC_REL }] })
      });
      const browser = new Browser(createClient(enterprise()));

      const down = await ask(browser, "jane@acme.com");
      failing = false;
      const up = await ask(browser, "jane@acme.com");

      expect(await down.json()).toEqual({ isFederated: false });
      expect(await up.json()).toEqual({ isFederated: true });
      expect(calls).toHaveLength(2);
      warn.mockRestore();
    });

    it("warns about a rate limit, so it is not a silent bypass", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      webFinger(tenant.domain, {
        answer: () => new HttpResponse(null, { status: 429 })
      });
      const browser = new Browser(createClient(enterprise()));

      await ask(browser, "jane@acme.com");

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("rate limit hit (429)")
      );
      warn.mockRestore();
    });

    it("a network failure", async () => {
      let failing = true;
      const calls = webFinger(tenant.domain, {
        answer: () => (failing ? HttpResponse.error() : undefined)
      });
      const browser = new Browser(createClient(enterprise()));

      const down = await ask(browser, "jane@acme.com");
      failing = false;
      await ask(browser, "jane@acme.com");

      expect(down.status).toBe(200);
      expect(await down.json()).toEqual({ isFederated: false });
      expect(calls).toHaveLength(2);
    });
  });
});

describe("startEnterpriseLogin", () => {
  const withBrowser = (options: Partial<Auth0ClientOptions> = {}) => {
    const client = createClient(enterprise(options));
    const browser = new Browser(client);
    useAppRouterCookies(browser);
    return { client, browser };
  };
  const loginHint = (res: Response | null) =>
    locationOf(res!).searchParams.get("login_hint");

  it("redirects to Auth0 with the email as login_hint when the domain is federated", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client } = withBrowser();

    const res = await client.startEnterpriseLogin({ email: "jane@acme.com" });

    expect(res!.status).toBe(307);
    const url = locationOf(res!);
    expect(url.origin).toBe(`https://${tenant.domain}`);
    expect(url.pathname).toBe("/authorize");
    expect(url.searchParams.get("login_hint")).toBe("jane@acme.com");
    expect(url.searchParams.get("redirect_uri")).toBe(
      `${FLOW.appBaseUrl}/auth/callback`
    );
    releaseAppRouterCookies();
  });

  it("sets the transaction cookie on the response it returns", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client } = withBrowser();

    const res = await client.startEnterpriseLogin({ email: "jane@acme.com" });

    const state = locationOf(res!).searchParams.get("state");
    expect(res!.cookies.getAll().map((c) => c.name)).toContain(
      `__txn_${state}`
    );
    releaseAppRouterCookies();
  });

  it("returns null when the domain is not federated, and starts no login", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client, browser } = withBrowser();

    const res = await client.startEnterpriseLogin({ email: "jane@gmail.com" });

    expect(res).toBeNull();
    expect(browser.cookieNames).toEqual([]);
    releaseAppRouterCookies();
  });

  it("returns null for an email with no domain, and does not ask WebFinger", async () => {
    const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client } = withBrowser();

    const res = await client.startEnterpriseLogin({ email: "not-an-email" });

    expect(res).toBeNull();
    expect(calls).toEqual([]);
    releaseAppRouterCookies();
  });

  it("lower-cases the email domain before asking", async () => {
    const calls = webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client } = withBrowser();

    const res = await client.startEnterpriseLogin({ email: "Jane@ACME.com" });

    expect(calls.map((c) => c.resource)).toEqual([
      "urn:auth0:discovery:domain:acme.com"
    ]);
    expect(loginHint(res)).toBe("Jane@ACME.com");
    releaseAppRouterCookies();
  });

  it("forwards the authorization parameters, and the email wins over a login_hint of the caller", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client } = withBrowser();

    const res = await client.startEnterpriseLogin({
      email: "jane@acme.com",
      authorizationParameters: {
        organization: "org_123",
        connection: "acme-saml",
        login_hint: "someone-else@acme.com"
      }
    });

    const url = locationOf(res!);
    expect(url.searchParams.get("organization")).toBe("org_123");
    expect(url.searchParams.get("connection")).toBe("acme-saml");
    expect(url.searchParams.get("login_hint")).toBe("jane@acme.com");
    releaseAppRouterCookies();
  });

  it("runs discovery against the domain the request resolves to (resolver mode)", async () => {
    const second = tenant.newDomain();
    const callsFirst = webFinger(tenant.domain, {});
    const callsSecond = webFinger(second, { managed: ["acme.com"] });
    const { client } = withBrowser({ domain: () => second });

    const res = await client.startEnterpriseLogin({ email: "jane@acme.com" });

    expect(callsFirst).toEqual([]);
    expect(callsSecond).toHaveLength(1);
    expect(locationOf(res!).origin).toBe(`https://${second}`);
    releaseAppRouterCookies();
  });

  it("keeps one transaction when parallel transactions are off, as it sees the cookies of the request", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const { client, browser } = withBrowser({
      enableParallelTransactions: false
    });

    const first = await client.startEnterpriseLogin({ email: "jane@acme.com" });
    browser.apply(first!);
    const second = await client.startEnterpriseLogin({
      email: "jane@acme.com"
    });
    browser.apply(second!);

    expect(
      browser.cookieNames.filter((name) => name.startsWith("__txn_"))
    ).toHaveLength(1);
    releaseAppRouterCookies();
  });

  it("runs the whole login: the callback gives the session to onCallback and saves none", async () => {
    webFinger(tenant.domain, { managed: ["acme.com"] });
    const seen: SessionData[] = [];
    const { client, browser } = withBrowser({
      onCallback: async (_error, context, session) => {
        seen.push(session!);
        const res = NextResponse.redirect(
          new URL(context.returnTo ?? "/", FLOW.appBaseUrl)
        );
        res.cookies.set("app_session", "abc", { path: "/" });
        return res;
      }
    });
    const start = await client.startEnterpriseLogin({
      email: "jane@acme.com",
      returnTo: "/dashboard"
    });
    browser.apply(start!);
    const state = locationOf(start!).searchParams.get("state");

    const res = await browser.get(
      `/auth/callback?code=auth-code-1&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/dashboard");
    expect(seen[0].user.sub).toBe(FLOW.sub);
    expect(browser.cookies.get("app_session")).toBe("abc");
    expect(
      browser.cookieNames.filter((n) => n.startsWith("__session"))
    ).toEqual([]);
    releaseAppRouterCookies();
  });
});

describe("the client in Enterprise Connect mode", () => {
  const blocked: [string, (client: ReturnType<typeof ec>) => unknown][] = [
    ["getSession", (c) => c.getSession()],
    ["getAccessToken", (c) => c.getAccessToken()],
    [
      "getAccessTokenForConnection",
      (c) => c.getAccessTokenForConnection({ connection: "google-oauth2" })
    ],
    ["revokeRefreshToken", (c) => c.revokeRefreshToken()],
    [
      "requestSessionTransferToken",
      (c) => c.requestSessionTransferToken({} as never)
    ],
    [
      "updateSession",
      (c) => c.updateSession({ user: { sub: "user_1" } } as SessionData)
    ],
    [
      "connectAccount",
      (c) => c.connectAccount({ connection: "google-oauth2" })
    ],
    ["createFetcher", (c) => c.createFetcher({} as never, {} as never)]
  ];
  const ec = () =>
    createClient(enterprise()) as ReturnType<typeof createClient>;

  it.each(blocked)(
    "%s rejects with an EnterpriseConnectError that names it",
    async (name, call) => {
      const promise = call(ec()) as Promise<unknown>;

      await expect(promise).rejects.toMatchObject({
        name: "EnterpriseConnectError",
        code: "enterprise_connect_not_supported",
        message: expect.stringContaining(
          `${name}() is not available when enterpriseConnect is true`
        )
      });
    }
  );

  it("rejects, rather than throws, so await and catch work", async () => {
    const client = ec();
    let promise: Promise<unknown> | undefined;

    expect(() => {
      promise = client.getSession();
    }).not.toThrow();

    await expect(promise).rejects.toMatchObject({
      code: "enterprise_connect_not_supported"
    });
  });

  it("says what to do instead", async () => {
    const client = ec();

    await expect(client.getSession()).rejects.toThrow(
      /Read the user from the session store you populated in onCallback/
    );
    await expect(client.getAccessToken()).rejects.toThrow(
      /not issued refresh tokens/
    );
    await expect(client.revokeRefreshToken()).rejects.toThrow(
      /nothing to revoke/
    );
    await expect(
      client.updateSession({ user: { sub: "x" } } as SessionData)
    ).rejects.toThrow(/Write to your own session store instead/);
  });

  it("rejects getTokenByBackchannelAuth: CIBA needs state held across requests", async () => {
    await expect(ec().getTokenByBackchannelAuth({} as never)).rejects.toThrow(
      /auth_req_id/
    );
  });

  it.each(["passwordless", "passkey", "mfa"])(
    "throws when %s is read",
    (member) => {
      const client = ec() as unknown as Record<string, unknown>;

      expect(() => client[member]).toThrow(
        new RegExp(`${member} is not available when enterpriseConnect`)
      );
    }
  );

  it("throws at once from buildSessionTransferRedirect, which does not return a promise", () => {
    const client = ec();

    expect(() =>
      client.buildSessionTransferRedirect(
        "https://app.example.com/auth/login",
        {
          sessionTransferToken: "stt"
        } as never
      )
    ).toThrow(/buildSessionTransferRedirect\(\) is not available/);
  });

  it("keeps the members the flow needs", async () => {
    const client = ec() as unknown as Record<string, unknown>;

    expect(typeof client.middleware).toBe("function");
    expect(typeof client.startInteractiveLogin).toBe("function");
    expect(typeof client.startEnterpriseLogin).toBe("function");
    expect(typeof client.customTokenExchange).toBe("function");
    const res = await new Browser(ec()).get("/auth/login");
    expect(res.status).toBe(307);
  });

  describe("configuration warnings", () => {
    afterEach(() => vi.restoreAllMocks());
    const warnings = () =>
      vi.spyOn(console, "warn").mockImplementation(() => {});

    // Differs from main: CB-5 / ES-15 the engine words these warnings; main's started with
    // "WARNING: 'offline_access' is in scope but Enterprise Connect clients are not issued
    // refresh tokens".
    it("warns about offline_access in the scope", () => {
      const warn = warnings();

      createClient(
        enterprise({
          authorizationParameters: {
            scope: "openid profile email offline_access"
          }
        })
      );

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          '[Auth0] Enterprise Connect: "offline_access" in scope has no effect.'
        )
      );
      warn.mockRestore();
    });

    // Differs from main: TP-MCD-3 `main` looks for `offline_access` as a word of the scope; the
    // engine checks `scope.includes("offline_access")` (auth0-server-js `server-client.ts`), so a
    // scope such as `offline_access_audit` warns. Only a warning.
    it("warns about a scope that only contains the letters of offline_access (TP-MCD-3)", () => {
      const warn = warnings();

      createClient(
        enterprise({
          authorizationParameters: {
            scope: "openid profile email offline_access_audit"
          }
        })
      );

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("offline_access")
      );
      warn.mockRestore();
    });

    it("does not warn when the scope has no offline_access", () => {
      const warn = warnings();

      createClient(enterprise());

      expect(warn).not.toHaveBeenCalledWith(
        expect.stringContaining("offline_access")
      );
      warn.mockRestore();
    });

    // Differs from main: ES-15 the engine words this warning; main's contained "a static
    // 'organization' is set".
    it("warns about a static organization", () => {
      const warn = warnings();

      createClient(
        enterprise({
          authorizationParameters: {
            scope: "openid profile email",
            organization: "org_abc123"
          }
        })
      );

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          '[Auth0] Enterprise Connect: static "organization"'
        )
      );
      warn.mockRestore();
    });

    it("does not warn without enterpriseConnect", () => {
      const warn = warnings();

      createClient({ authorizationParameters: { organization: "org_abc123" } });

      expect(warn).not.toHaveBeenCalledWith(
        expect.stringContaining("Enterprise Connect")
      );
      warn.mockRestore();
    });
  });
});

import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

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
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  discoveryRequests,
  issuerOf,
  issuerPerCode,
  loginAt,
  mountPathIssuer
} from "../test/mcd-helpers.js";
import { encryptV4, v4Session } from "../test/session-helpers.js";
import type { SessionData } from "../types/index.js";
import { Auth0Client } from "./client.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

const sessionOf = (client: Auth0Client, browser: Browser) =>
  client.getSession(browser.request("/"));

/** Runs the call and returns what it rejects with (fails the test when it does not reject). */
async function rejection(call: () => Promise<unknown>) {
  try {
    await call();
  } catch (e) {
    return e as Error & { code?: string; cause?: Error };
  }
  throw new Error("expected the call to reject");
}

describe("the domain function (resolver mode)", () => {
  describe("which tenant a request is for", () => {
    it("takes the tenant from the host of the request url", async () => {
      const a = tenant.domain;
      const b = tenant.newDomain();
      const client = createClient({
        appBaseUrl: undefined,
        domain: ({ url }) => (url?.host === "brand-a.example.com" ? a : b)
      });

      const resA = await new Browser(client, "http://brand-a.example.com").get(
        "/auth/login"
      );
      const resB = await new Browser(client, "http://brand-b.example.com").get(
        "/auth/login"
      );

      expect(locationOf(resA).origin).toBe(`https://${a}`);
      expect(locationOf(resB).origin).toBe(`https://${b}`);
      // The app base url is inferred from the request, so each brand returns to its own host.
      expect(locationOf(resA).searchParams.get("redirect_uri")).toBe(
        "http://brand-a.example.com/auth/callback"
      );
      expect(locationOf(resB).searchParams.get("redirect_uri")).toBe(
        "http://brand-b.example.com/auth/callback"
      );
    });

    it("takes the tenant from a header of the request", async () => {
      const tenants: Record<string, string> = {
        acme: tenant.domain,
        globex: tenant.newDomain()
      };
      const client = createClient({
        domain: ({ headers }) => tenants[headers.get("x-tenant") ?? ""]
      });
      const browser = new Browser(client);

      const acme = await browser.get("/auth/login", { "x-tenant": "acme" });
      const globex = await browser.get("/auth/login", { "x-tenant": "globex" });

      expect(locationOf(acme).origin).toBe(`https://${tenants.acme}`);
      expect(locationOf(globex).origin).toBe(`https://${tenants.globex}`);
    });

    it("gives the function the headers and the url of the request", async () => {
      const seen: { tenant: string | null; path?: string; host?: string }[] =
        [];
      const client = createClient({
        domain: ({ headers, url }) => {
          seen.push({
            tenant: headers.get("x-tenant"),
            path: url?.pathname,
            host: url?.host
          });
          return tenant.domain;
        }
      });

      await new Browser(client).get("/auth/login?returnTo=/x", {
        "x-tenant": "acme"
      });

      expect(seen).toContainEqual({
        tenant: "acme",
        path: "/auth/login",
        host: new URL(FLOW.appBaseUrl).host
      });
    });

    it("accepts a function that returns a promise", async () => {
      const client = createClient({ domain: async () => tenant.domain });

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).origin).toBe(`https://${tenant.domain}`);
    });

    it("still reads its tenant from the environment when no domain is given and AUTH0_DOMAIN is set after construction", async () => {
      vi.stubEnv("AUTH0_CLIENT_ID", FLOW.clientId);
      vi.stubEnv("AUTH0_CLIENT_SECRET", FLOW.clientSecret);
      vi.stubEnv("AUTH0_SECRET", FLOW.secret);
      vi.stubEnv("APP_BASE_URL", FLOW.appBaseUrl);
      const client = new Auth0Client();
      vi.stubEnv("AUTH0_DOMAIN", tenant.domain);

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).origin).toBe(`https://${tenant.domain}`);
    });
  });

  describe("what the function returns is normalised", () => {
    it.each([
      ["upper case", (d: string) => d.toUpperCase()],
      ["with the scheme and a trailing slash", (d: string) => `https://${d}/`],
      ["with the scheme and no trailing slash", (d: string) => `https://${d}`],
      [
        "with an upper case scheme and host",
        (d: string) => `HTTPS://${d.toUpperCase()}/`
      ]
    ])("the domain %s is the tenant host", async (_name, shape) => {
      const client = createClient({ domain: () => shape(tenant.domain) });
      const browser = new Browser(client);

      const { loginRes, callbackRes } = await login(browser);

      expect(locationOf(loginRes).origin).toBe(`https://${tenant.domain}`);
      expect(callbackRes.status).toBe(307);
      expect((await sessionOf(client, browser))!.internal.mcd).toEqual({
        domain: tenant.domain,
        issuer: tenant.issuer
      });
    });
  });

  describe("when the function fails", () => {
    it.each([
      [
        "throws",
        () => {
          throw new Error("Resolver failed");
        }
      ],
      ["rejects", () => Promise.reject(new Error("Resolver failed"))]
    ])(
      "it %s: DomainResolutionError with the cause, and no request to Auth0",
      async (_name, resolve) => {
        const client = createClient({ domain: resolve });

        const error = await rejection(() =>
          new Browser(client).get("/auth/login")
        );

        expect(error.name).toBe("DomainResolutionError");
        expect(error.code).toBe("domain_resolution_error");
        expect(error.message).toBe("Domain resolver threw an error.");
        expect(error.cause?.message).toBe("Resolver failed");
        expect(tenant.requests).toEqual([]);
      }
    );

    it.each([
      ["a string", "just a string"],
      ["null", null],
      ["undefined", undefined]
    ])("it throws %s: the cause is an Error", async (_name, thrown) => {
      const client = createClient({
        domain: () => {
          throw thrown;
        }
      });

      const error = await rejection(() =>
        new Browser(client).get("/auth/login")
      );

      expect(error.code).toBe("domain_resolution_error");
      expect(error.cause).toBeInstanceOf(Error);
      expect(error.cause?.message).toBe(String(thrown));
    });

    it.each([
      ["an empty string", ""],
      ["null", null],
      ["undefined", undefined]
    ])("it returns %s: DomainResolutionError", async (_name, value) => {
      const client = createClient({ domain: (() => value) as never });

      const error = await rejection(() =>
        new Browser(client).get("/auth/login")
      );

      expect(error.name).toBe("DomainResolutionError");
      expect(error.code).toBe("domain_resolution_error");
      expect(error.message).toBe("Domain resolver returned an empty string.");
    });

    it("lets the error reach the app on the logout route too", async () => {
      const client = createClient({
        domain: () => {
          throw new Error("Resolver failed");
        }
      });

      const error = await rejection(() =>
        new Browser(client).get("/auth/logout")
      );

      expect(error.code).toBe("domain_resolution_error");
    });

    it("lets the error reach the app when a session cookie is there to read", async () => {
      let resolve: () => string = () => tenant.domain;
      const client = createClient({ domain: () => resolve() });
      const browser = new Browser(client);
      await login(browser);
      resolve = () => {
        throw new Error("Resolver failed");
      };

      const errors = [
        await rejection(() => sessionOf(client, browser)),
        await rejection(() => browser.get("/auth/profile"))
      ];

      for (const error of errors) {
        expect(error.code).toBe("domain_resolution_error");
        expect(error.cause?.message).toBe("Resolver failed");
      }
    });

    // Differs from main: RD-1 the function ran on every request, so an error of it broke even a
    // page with no session. The branch asks for a domain only when a route or a session needs one.
    it("does not break a page, a profile request or getSession(req) that has no session cookie", async () => {
      const client = createClient({
        domain: () => {
          throw new Error("Resolver failed");
        }
      });
      const browser = new Browser(client);

      const page = await browser.get("/dashboard");
      const profile = await browser.get("/auth/profile");
      const session = await sessionOf(client, browser);

      expect(page.status).toBe(200);
      expect(profile.status).toBe(401);
      expect(session).toBeNull();
    });

    it("answers a page with no AUTH0_DOMAIN and no domain option, and refuses a login", async () => {
      vi.stubEnv("AUTH0_CLIENT_ID", FLOW.clientId);
      vi.stubEnv("AUTH0_CLIENT_SECRET", FLOW.clientSecret);
      vi.stubEnv("AUTH0_SECRET", FLOW.secret);
      vi.stubEnv("APP_BASE_URL", FLOW.appBaseUrl);
      const client = new Auth0Client();
      const browser = new Browser(client);

      const error = await rejection(() => browser.get("/auth/login"));

      expect(error.code).toBe("domain_resolution_error");
      expect(error.cause?.name).toBe("InvalidConfigurationError");
      expect(error.cause?.message).toContain("Missing: domain");
    });
  });

  describe("a domain that is refused (SSRF)", () => {
    it.each([
      ["an IPv4 address", "192.168.1.1", "IPv4 addresses are not supported"],
      [
        "a private IPv4 address",
        "10.0.0.1",
        "IPv4 addresses are not supported"
      ],
      ["localhost", "localhost", "localhost domains are not supported"],
      ["a .local name", "internal.local", ".local domains are not supported"],
      ["a name with a port", "example.com:6379", "cannot contain ports"]
    ])(
      "%s: DomainValidationError, and no request is made",
      async (_name, value, message) => {
        const client = createClient({ domain: () => value });

        const error = await rejection(() =>
          new Browser(client).get("/auth/login")
        );

        expect(error.name).toBe("DomainValidationError");
        expect(error.code).toBe("domain_validation_error");
        expect(error.message).toContain(message);
        expect(tenant.requests).toEqual([]);
      }
    );

    it("lets the error reach the app on the logout route too", async () => {
      const client = createClient({ domain: () => "192.168.1.1" });

      const error = await rejection(() =>
        new Browser(client).get("/auth/logout")
      );

      expect(error.code).toBe("domain_validation_error");
    });
  });
});

describe("how often the domain function is called", () => {
  const counted = () => {
    const calls = { n: 0 };
    const client = createClient({
      domain: () => {
        calls.n++;
        return tenant.domain;
      }
    });
    return { calls, client, browser: new Browser(client) };
  };

  it.each([
    ["the login route", (b: Browser) => b.get("/auth/login")],
    [
      "a page the middleware rolls the session of",
      (b: Browser) => b.get("/dashboard")
    ],
    ["/auth/profile", (b: Browser) => b.get("/auth/profile")]
  ])("calls it once for %s", async (_name, run) => {
    const { calls, browser } = counted();
    await login(browser);
    calls.n = 0;

    await run(browser);

    expect(calls.n).toBe(1);
  });

  // As on main: the session read and the engine's token lookup share the call's answer.
  it("calls it once for /auth/access-token", async () => {
    const { calls, browser } = counted();
    await login(browser);
    calls.n = 0;

    await browser.get("/auth/access-token");

    expect(calls.n).toBe(1);
  });

  // Differs from main: RD-1 `main` asked once per request, also for the callback; the branch asks
  // only when it needs a domain, and the callback goes to the domain the login stored in the
  // transaction.
  it("does not call it for the callback of a login", async () => {
    const { calls, browser } = counted();
    const start = await browser.get("/auth/login");
    const state = locationOf(start).searchParams.get("state");
    calls.n = 0;

    const res = await browser.get(
      `/auth/callback?code=auth-code-1&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(calls.n).toBe(0);
  });

  it("calls it once for getSession(req)", async () => {
    const { calls, client, browser } = counted();
    await login(browser);
    useAppRouterCookies(browser);

    calls.n = 0;
    await client.getSession(browser.request("/"));
    const forSession = calls.n;
    releaseAppRouterCookies();

    expect(forSession).toBe(1);
  });

  // As on main (see /auth/access-token above).
  it("calls it once for getAccessToken()", async () => {
    const { calls, client, browser } = counted();
    await login(browser);
    useAppRouterCookies(browser);

    calls.n = 0;
    await client.getAccessToken();
    const forToken = calls.n;
    releaseAppRouterCookies();

    expect(forToken).toBe(1);
  });

  // As on main: the engine reads the session, builds the logout URL and revokes with the call's
  // answer.
  it("calls it once for a logout", async () => {
    const { calls, browser } = counted();
    await login(browser);
    calls.n = 0;

    await browser.get("/auth/logout");

    expect(calls.n).toBe(1);
  });

  it("calls it again for the next request", async () => {
    const { calls, browser } = counted();
    await login(browser);
    calls.n = 0;

    await browser.get("/auth/access-token");
    await browser.get("/auth/access-token");

    expect(calls.n).toBe(2);
  });

  it("gives each request its own domain when requests arrive together", async () => {
    const other = "other-tenant.auth0.com";
    const seen: string[] = [];
    const client = createClient({
      domain: ({ headers }) => {
        const domain =
          headers.get("x-tenant") === "other" ? other : tenant.domain;
        seen.push(domain);
        return domain;
      }
    });
    const browser = new Browser(client);
    await login(browser);

    const [ours, theirs] = await Promise.all([
      browser.get("/auth/access-token"),
      browser.get("/auth/access-token", { "x-tenant": "other" })
    ]);

    expect(ours.status).toBe(200);
    expect(theirs.status).not.toBe(200);
    expect(seen).toEqual(expect.arrayContaining([tenant.domain, other]));
  });
});

describe("an issuer with a path (an Okta custom authorization server)", () => {
  it("logs in at the discovery document and endpoints of the issuer, and keeps the issuer in the session", async () => {
    const issuer = mountPathIssuer(tenant, tenant.domain, "/oauth2/default");
    issuerPerCode(tenant);
    const client = createClient({ domain: () => issuer });
    const browser = new Browser(client);

    const { loginRes, callbackRes } = await loginAt(browser, issuer);

    expect(locationOf(loginRes).origin + locationOf(loginRes).pathname).toBe(
      `${issuer}/v1/authorize`
    );
    expect(callbackRes.status).toBe(307);
    expect(tenant.requests).toContain(`POST ${issuer}/v1/token`);
    expect((await sessionOf(client, browser))!.internal.mcd).toEqual({
      domain: tenant.domain,
      issuer
    });
  });

  it("keeps two issuers of the same host apart: each has its own discovery request", async () => {
    const first = mountPathIssuer(tenant, tenant.domain, "/oauth2/default");
    const second = mountPathIssuer(tenant, tenant.domain, "/oauth2/custom");
    let current = first;
    const client = createClient({ domain: () => current });

    await new Browser(client).get("/auth/login");
    current = second;
    await new Browser(client).get("/auth/login");
    current = first;
    await new Browser(client).get("/auth/login");

    expect(discoveryRequests(tenant)).toEqual([
      `${tenant.domain}/oauth2/default/.well-known/openid-configuration`,
      `${tenant.domain}/oauth2/custom/.well-known/openid-configuration`
    ]);
  });

  // Differs from main: RD-7 `main` compared only the host names, so a session of one issuer was
  // returned for the other on the same host. The session domain of the branch keeps the path.
  it("refuses a session of one issuer for the other issuer of the same host", async () => {
    const first = mountPathIssuer(tenant, tenant.domain, "/oauth2/default");
    const second = mountPathIssuer(tenant, tenant.domain, "/oauth2/custom");
    issuerPerCode(tenant);
    let current = first;
    const client = createClient({ domain: () => current });
    const browser = new Browser(client);
    await loginAt(browser, first);
    expect((await sessionOf(client, browser))!.user.sub).toBe(FLOW.sub);

    current = second;

    const error = await rejection(() => sessionOf(client, browser));
    expect(error.code).toBe("session_domain_mismatch");
    expect((await browser.get("/auth/profile")).status).toBe(401);
  });
});

describe("a login on two domains, and a session for each", () => {
  const twoDomains = () => {
    issuerPerCode(tenant);
    const a = tenant.domain;
    const b = tenant.newDomain();
    const current = { value: a };
    const client = createClient({ domain: () => current.value });
    return { a, b, current, client };
  };

  it("sends each login to its own domain and saves the domain with the session", async () => {
    const { a, b, current, client } = twoDomains();
    const browserA = new Browser(client);
    const browserB = new Browser(client);

    await loginAt(browserA, issuerOf(a));
    current.value = b;
    await loginAt(browserB, issuerOf(b));

    expect(tenant.requests.filter((r) => r.includes("/oauth/token"))).toEqual([
      `POST https://${a}/oauth/token`,
      `POST https://${b}/oauth/token`
    ]);
    const sessionA = await sessionOf(client, browserA).catch((e) => e);
    expect(sessionA.code).toBe("session_domain_mismatch");
    const sessionB = (await sessionOf(client, browserB))!;
    expect(sessionB.internal.mcd).toEqual({ domain: b, issuer: issuerOf(b) });
    expect(sessionB.tokenSet.accessToken).toBe(`access-token-${issuerOf(b)}`);
    current.value = a;
    const again = (await sessionOf(client, browserA))!;
    expect(again.internal.mcd).toEqual({ domain: a, issuer: issuerOf(a) });
    expect(again.tokenSet.accessToken).toBe(`access-token-${issuerOf(a)}`);
  });

  it("serves each browser on its own domain", async () => {
    const { a, b, current, client } = twoDomains();
    const browserA = new Browser(client);
    const browserB = new Browser(client);
    await loginAt(browserA, issuerOf(a));
    current.value = b;
    await loginAt(browserB, issuerOf(b));

    current.value = a;
    const profileA = await browserA.get("/auth/profile");
    const wrongForB = await browserB.get("/auth/profile");
    current.value = b;
    const profileB = await browserB.get("/auth/profile");

    expect(profileA.status).toBe(200);
    expect(profileB.status).toBe(200);
    expect(wrongForB.status).toBe(401);
  });

  it("asks each domain for its discovery document once, however many logins", async () => {
    const { a, b, current, client } = twoDomains();

    await loginAt(new Browser(client), issuerOf(a));
    await loginAt(new Browser(client), issuerOf(a));
    current.value = b;
    await loginAt(new Browser(client), issuerOf(b));
    await loginAt(new Browser(client), issuerOf(b));

    expect(discoveryRequests(tenant)).toEqual([
      `${a}/.well-known/openid-configuration`,
      `${b}/.well-known/openid-configuration`
    ]);
  });

  describe("a session of another domain", () => {
    const loggedInOnA = async () => {
      const setup = twoDomains();
      const browser = new Browser(setup.client);
      await loginAt(browser, issuerOf(setup.a));
      const stored = browser.cookieHeader;
      setup.current.value = setup.b;
      tenant.requests.length = 0;
      return { ...setup, browser, stored };
    };

    it("is not served by /auth/profile and /auth/access-token", async () => {
      const { browser } = await loggedInOnA();

      const profile = await browser.get("/auth/profile");
      const token = await browser.get("/auth/access-token");

      expect(profile.status).toBe(401);
      expect(token.status).toBe(401);
      expect((await token.json()).error.code).toBe("session_domain_mismatch");
    });

    it("makes getSession, getAccessToken and updateSession throw SessionDomainMismatchError", async () => {
      const { client, browser, a, b } = await loggedInOnA();
      useAppRouterCookies(browser);

      const errors = [
        await rejection(() => sessionOf(client, browser)),
        await rejection(() => client.getSession()),
        await rejection(() => client.getAccessToken()),
        await rejection(() =>
          client.updateSession({ user: { sub: "x" } } as SessionData)
        )
      ];
      releaseAppRouterCookies();

      for (const error of errors) {
        expect(error.name).toBe("SessionDomainMismatchError");
        expect(error.code).toBe("session_domain_mismatch");
        expect(error.message).toContain(a);
        expect(error.message).toContain(b);
      }
    });

    it("is left alone: the cookie is not changed or deleted, and neither domain is contacted", async () => {
      const { browser, stored } = await loggedInOnA();
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      const page = await browser.get("/dashboard");
      await browser.get("/auth/profile");

      expect(page.status).toBe(200);
      expect(page.headers.getSetCookie()).toEqual([]);
      expect(browser.cookieHeader).toBe(stored);
      expect(tenant.requests).toEqual([]);
      warn.mockRestore();
    });

    it("warns on the console when the middleware sees it", async () => {
      const { browser, a, b } = await loggedInOnA();
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      await browser.get("/dashboard");

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("[nextjs-auth0]")
      );
      expect(warn).toHaveBeenCalledWith(expect.stringContaining(a));
      expect(warn).toHaveBeenCalledWith(expect.stringContaining(b));
      warn.mockRestore();
    });

    it("is served again on its own domain", async () => {
      const { browser, current, a } = await loggedInOnA();
      await browser.get("/auth/profile");

      current.value = a;

      expect((await browser.get("/auth/profile")).status).toBe(200);
    });
  });
});

describe("the issuer check at the callback", () => {
  const callbackWith = async (
    options: { resolver: boolean; advertised?: boolean },
    iss: (issuer: string) => string | undefined
  ) => {
    tenant.metadata = options.advertised
      ? { authorization_response_iss_parameter_supported: true }
      : {};
    const client = createClient(
      options.resolver ? { domain: () => tenant.domain } : {}
    );
    const browser = new Browser(client);
    const state = locationOf(await browser.get("/auth/login")).searchParams.get(
      "state"
    )!;
    const issParam = iss(tenant.issuer);
    const res = await browser.get(
      `/auth/callback?${new URLSearchParams({
        code: "auth-code-1",
        state,
        ...(issParam !== undefined && { iss: issParam })
      })}`
    );
    return { res, browser, client };
  };
  const modes = [
    ["a fixed domain", false],
    ["a domain function", true]
  ] as const;

  describe.each(modes)("with %s", (_name, resolver) => {
    it("accepts the iss of the domain", async () => {
      const { res } = await callbackWith({ resolver }, (issuer) => issuer);

      expect(res.status).toBe(307);
    });

    it("accepts the iss of the domain when the tenant advertises that it sends one", async () => {
      const { res } = await callbackWith(
        { resolver, advertised: true },
        (issuer) => issuer
      );

      expect(res.status).toBe(307);
    });

    it("accepts a callback with no iss when the tenant does not advertise one", async () => {
      const { res } = await callbackWith({ resolver }, () => undefined);

      expect(res.status).toBe(307);
    });

    it("refuses the iss of another domain, and exchanges no code", async () => {
      const { res, browser } = await callbackWith(
        { resolver },
        () => `https://${tenant.newDomain()}/`
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
      expect(browser.cookieNames.some((n) => n.startsWith("__session"))).toBe(
        false
      );
    });

    // Differs from main, not recorded as such: LG-10 lists "an empty `iss=` in the callback URL
    // (`main` accepts it in static mode)"; run on `main` it is also accepted with a domain function.
    it("refuses an empty iss", async () => {
      const { res } = await callbackWith({ resolver }, () => "");

      expect(res.status).toBe(500);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("refuses a callback with no iss when the tenant advertises that it sends one", async () => {
      const { res } = await callbackWith(
        { resolver, advertised: true },
        () => undefined
      );

      expect(res.status).toBe(500);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    // Differs from main: LG-10 / E15 the same failure in resolver mode is an AuthorizationError on
    // main ("An error occurred during the authorization flow.") and a request error of the
    // engine ("invalid response encountered") on the branch; in a fixed domain both agree.
    it("refuses an iss that has no trailing slash", async () => {
      const { res } = await callbackWith({ resolver }, (issuer) =>
        issuer.slice(0, -1)
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        resolver
          ? "invalid response encountered"
          : "An error occurred during the authorization flow."
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });
});

describe("the openid scope", () => {
  const MESSAGE = "The 'openid' scope must be included in the set of scopes.";

  it("is required with a fixed domain", () => {
    expect(() =>
      createClient({ authorizationParameters: { scope: "profile email" } })
    ).toThrow(MESSAGE);
  });

  // Differs from main: ES-5 with a domain function the check ran on the first request on main; the
  // branch runs it when the client is built.
  it("is required with a domain function, when the client is built", () => {
    expect(() =>
      createClient({
        domain: () => "any.auth0.com",
        authorizationParameters: { scope: "profile email" }
      })
    ).toThrow(MESSAGE);
  });

  // Differs from main: ES-5 (see above).
  it("is required for the scope of the default audience in a map, with a domain function", () => {
    expect(() =>
      createClient({
        domain: () => "any.auth0.com",
        authorizationParameters: {
          audience: "api",
          scope: { api: "profile" }
        }
      })
    ).toThrow(MESSAGE);
  });

  it("is required for the scope of the default audience in a map, with a fixed domain", () => {
    expect(() =>
      createClient({
        authorizationParameters: {
          audience: "api",
          scope: { api: "profile" }
        }
      })
    ).toThrow(MESSAGE);
  });

  it("is not required when the map has no scope for the default audience", () => {
    expect(() =>
      createClient({
        domain: () => "any.auth0.com",
        authorizationParameters: {
          audience: "api",
          scope: { other: "profile" }
        }
      })
    ).not.toThrow();
  });
});

describe("discovery", () => {
  it("does not mix up a domain whose discovery document names another issuer", async () => {
    tenant.metadata = { issuer: "https://evil.example.com/" };
    const client = createClient({ domain: () => tenant.domain });

    const res = await new Browser(client).get("/auth/login");

    expect(res.status).toBe(500);
    expect(await res.text()).toBe(
      "An error occurred while trying to initiate the login request."
    );
  });

  // Differs from main: TP-MCD-1 `main` shares the one discovery request of a domain between
  // requests that arrive together (its DiscoveryCache keeps the promise in flight). With a domain
  // function the branch makes one request each (3 for 3), with one fixed domain it makes one.
  it("asks for the discovery document of a new domain once per request when requests arrive together (TP-MCD-1)", async () => {
    const client = createClient({ domain: () => tenant.domain });

    await Promise.all([
      new Browser(client).get("/auth/login"),
      new Browser(client).get("/auth/login"),
      new Browser(client).get("/auth/login")
    ]);

    expect(discoveryRequests(tenant)).toHaveLength(3);
  });

  it("asks once for a fixed domain when requests arrive together", async () => {
    const client = createClient({ domain: tenant.domain });

    await Promise.all([
      new Browser(client).get("/auth/login"),
      new Browser(client).get("/auth/login"),
      new Browser(client).get("/auth/login")
    ]);

    expect(discoveryRequests(tenant)).toHaveLength(1);
  });

  it("does not keep a failed discovery: the next request asks again", async () => {
    tenant.server.use(
      http.get(
        `https://${tenant.domain}/.well-known/openid-configuration`,
        () => new HttpResponse(null, { status: 500 }),
        { once: true }
      )
    );
    const client = createClient({ domain: () => tenant.domain });

    const failed = await new Browser(client).get("/auth/login");
    const retried = await new Browser(client).get("/auth/login");

    expect(failed.status).toBe(500);
    expect(retried.status).toBe(307);
    expect(discoveryRequests(tenant)).toHaveLength(2);
  });

  it("serves a second domain when the first one has no discovery document", async () => {
    const down = tenant.domain;
    const up = tenant.newDomain();
    tenant.server.use(
      http.get(
        `https://${down}/.well-known/openid-configuration`,
        () => new HttpResponse(null, { status: 503 })
      )
    );
    let current = down;
    const client = createClient({ domain: () => current });

    const first = await new Browser(client).get("/auth/login");
    current = up;
    const second = await new Browser(client).get("/auth/login");

    expect(first.status).toBe(500);
    expect(locationOf(second).origin).toBe(`https://${up}`);
  });

  describe("the discoveryCache options", () => {
    // The engine keeps one cache for the process per pair of options, so each test uses options
    // of its own (a ttl no other test uses) to start with an empty cache.
    const options = (extra: { ttl?: number; maxEntries?: number }) => ({
      ttl: 3600 + Math.floor(Math.random() * 1_000_000),
      ...extra
    });

    // Differs from main, not recorded: TP-MCD-2 `main`'s AuthClient keeps the metadata of its
    // domain for good once it has it (`auth-client.ts` lines 3028 and 3065), so on `main` the ttl
    // never causes a new request for a domain whose client exists; the branch honours it.
    it("forgets a document after the ttl", async () => {
      const { ttl } = options({});
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const client = createClient({
          domain: () => tenant.domain,
          discoveryCache: { ttl }
        });
        await new Browser(client).get("/auth/login");

        vi.setSystemTime(Date.now() + (ttl - 5) * 1000);
        await new Browser(client).get("/auth/login");
        expect(discoveryRequests(tenant)).toHaveLength(1);

        vi.setSystemTime(Date.now() + 10 * 1000);
        await new Browser(client).get("/auth/login");
        expect(discoveryRequests(tenant)).toHaveLength(2);
      } finally {
        vi.useRealTimers();
      }
    });

    // Differs from main, not recorded: TP-MCD-2 (see the ttl test): on `main` an evicted domain
    // is not asked for again while its client lives.
    it("keeps at most maxEntries documents, and forgets the least recently used", async () => {
      const [a, b, c] = [tenant.domain, tenant.newDomain(), tenant.newDomain()];
      let current = a;
      const client = createClient({
        domain: () => current,
        discoveryCache: options({ maxEntries: 2 })
      });
      const visit = async (domain: string) => {
        current = domain;
        await new Browser(client).get("/auth/login");
      };

      await visit(a);
      await visit(b);
      await visit(a); // a is the most recent now
      await visit(c); // b goes
      tenant.requests.length = 0;
      await visit(a);
      await visit(c);
      expect(discoveryRequests(tenant)).toEqual([]);
      await visit(b);

      expect(discoveryRequests(tenant)).toEqual([
        `${b}/.well-known/openid-configuration`
      ]);
    });

    // Differs from main: ES-14 `main` kept one cache per client; the engine shares one for the
    // process, per pair of options.
    it("is shared by clients with the same options", async () => {
      const discoveryCache = options({ maxEntries: 50 });
      const first = createClient({ domain: tenant.domain, discoveryCache });
      const second = createClient({ domain: tenant.domain, discoveryCache });

      await new Browser(first).get("/auth/login");
      await new Browser(second).get("/auth/login");

      expect(discoveryRequests(tenant)).toHaveLength(1);
    });

    it("is not shared by clients with other options", async () => {
      const first = createClient({
        domain: tenant.domain,
        discoveryCache: options({ maxEntries: 50 })
      });
      const second = createClient({
        domain: tenant.domain,
        discoveryCache: options({ maxEntries: 51 })
      });

      await new Browser(first).get("/auth/login");
      await new Browser(second).get("/auth/login");

      expect(discoveryRequests(tenant)).toHaveLength(2);
    });
  });
});

describe("a session saved before several domains were used (no stored domain)", () => {
  // The session is a cookie in the format `main` wrote: no `internal.mcd`.
  const legacy = async (
    client: Auth0Client,
    session: SessionData = v4Session()
  ) => {
    const browser = new Browser(client);
    browser.cookies.set(
      "__session",
      (await encryptV4(session as never, FLOW.secret)).toString()
    );
    return browser;
  };
  const withIdToken = async (issuer: string, idToken?: string) =>
    v4Session({
      tokenSet: {
        accessToken: "at",
        refreshToken: "rt",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        idToken: idToken ?? (await tenant.idToken({}, { issuer }))
      }
    });

  it("is labelled with the domain of the iss of its ID token, not the domain of the request, and is checked from the next save on", async () => {
    const a = tenant.domain;
    const b = tenant.newDomain();
    const current = { value: b };
    const client = createClient({ domain: () => current.value });
    const browser = await legacy(client, await withIdToken(issuerOf(a)));

    // The first read has no stored domain to compare with: it is accepted for any domain.
    const first = (await sessionOf(client, browser))!;
    expect(first.internal.mcd).toEqual({ domain: a, issuer: issuerOf(a) });
    // The next request that saves it writes that label with it.
    await browser.get("/dashboard");

    const error = await rejection(() => sessionOf(client, browser));
    expect(error.code).toBe("session_domain_mismatch");
    expect(error.message).toContain(a);
    expect((await browser.get("/auth/profile")).status).toBe(401);
    current.value = a;
    expect((await sessionOf(client, browser))!.user.sub).toBe("auth0|v4_user");
    expect((await browser.get("/auth/profile")).status).toBe(200);
  });

  it("does not mind how the iss is written", async () => {
    const a = tenant.domain;
    const client = createClient({ domain: () => a });
    const browser = await legacy(
      client,
      await withIdToken(`https://${a.toUpperCase()}/`)
    );

    expect((await sessionOf(client, browser))!.user.sub).toBe("auth0|v4_user");
  });

  it("takes the domain of the request when it has no ID token", async () => {
    const client = createClient({ domain: () => tenant.domain });
    const browser = await legacy(client);

    expect((await sessionOf(client, browser))!.user.sub).toBe("auth0|v4_user");
  });

  it("takes the domain of the request when the ID token is not a token", async () => {
    const client = createClient({ domain: () => tenant.domain });
    const browser = await legacy(
      client,
      await withIdToken("", "not-a-valid-jwt")
    );

    expect((await sessionOf(client, browser))!.user.sub).toBe("auth0|v4_user");
  });

  it("is not changed by a read: the cookie stays as it was", async () => {
    const client = createClient({ domain: () => tenant.domain });
    const browser = await legacy(client);
    const stored = browser.cookieHeader;

    await sessionOf(client, browser);
    await browser.get("/auth/profile");

    expect(browser.cookieHeader).toBe(stored);
  });

  it("is served as it is by a client with one fixed domain, whatever the iss of its ID token", async () => {
    const client = createClient({ domain: tenant.newDomain() });
    const browser = await legacy(
      client,
      await withIdToken(issuerOf(tenant.domain))
    );

    expect((await sessionOf(client, browser))!.user.sub).toBe("auth0|v4_user");
  });
});

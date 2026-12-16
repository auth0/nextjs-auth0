import { HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";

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
  answerRefreshGrants,
  dpopClaims,
  nonceChallenge,
  onApi,
  recordApi
} from "../test/proxy-helpers.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

// The harness keeps the token response a test sets; start each test from its own.
const defaultTokenResponse = tenant.tokenResponse;
beforeEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
});

const MESSAGES = {
  noSession: "The user does not have an active session.",
  refreshFailed:
    "The access token has expired and there was an error while trying to refresh it."
};

const meAudience = () => `https://${tenant.domain}/me/`;
const myOrgAudience = () => `https://${tenant.domain}/my-org/`;

/** A browser with a login session, on a client with the given options. */
async function loggedIn(options: Parameters<typeof createClient>[0] = {}) {
  const browser = new Browser(createClient(options));
  await login(browser);
  return browser;
}

/** The session cookies a response sets (the ones with a value). */
const sessionCookiesSet = (res: Response) =>
  Object.entries(setCookies(res)).filter(
    ([name, cookie]) => name.startsWith("__session") && cookie.value
  );

/** What the tenant saw at its own host, without the discovery and key requests. */
const apiRequests = () =>
  tenant.requests.filter((r) => r.includes("/me/") || r.includes("/my-org/"));

describe("routing and the session", () => {
  // Main: 1.1 (passthrough when no proxy handler matches).
  it("lets a path that is not /me/ or /my-org/ through", async () => {
    const browser = await loggedIn();

    const res = await browser.get("/non-existent-proxy/users");

    expect(res.status).toBe(200);
    expect(apiRequests()).toEqual([]);
  });

  // Main: 3.1. The APIs have no endpoint at exactly /me or /my-org.
  it.each(["/me", "/my-org"])(
    "does not proxy the bare prefix %s",
    async (path) => {
      const browser = await loggedIn();

      const res = await browser.get(path);

      expect(res.status).toBe(200);
      expect(apiRequests()).toEqual([]);
    }
  );

  it.each(["/measure/x", "/me-too/x", "/my-organization/x", "/my-orgs/x"])(
    "does not proxy %s, a path that only starts like a prefix",
    async (path) => {
      const browser = await loggedIn();

      const res = await browser.get(path);

      expect(res.status).toBe(200);
      expect(apiRequests()).toEqual([]);
      expect(tenant.tokenCalls).toHaveLength(1);
    }
  );

  // Main: 1.2, "should return 401 when no session".
  it.each([
    ["/me/v1/factors", "My Account"],
    ["/my-org/details", "My Organization"]
  ])(
    "answers 401 with a text body for %s with no session (%s)",
    async (path) => {
      const browser = new Browser(createClient());

      const res = await browser.get(path, { scope: "foo:bar" });

      expect(res.status).toBe(401);
      expect(await res.text()).toBe(MESSAGES.noSession);
      expect(apiRequests()).toEqual([]);
      expect(tenant.tokenCalls).toHaveLength(0);
    }
  );

  it("answers 401 to a preflight with no session, before forwarding it", async () => {
    const browser = new Browser(createClient());

    const res = await browser.fetch("/me/v1/factors", {
      method: "OPTIONS",
      headers: {
        origin: "https://frontend.example.com",
        "access-control-request-method": "POST"
      }
    });

    expect(res.status).toBe(401);
    expect(apiRequests()).toEqual([]);
  });

  it("answers 401 for a session cookie that cannot be read", async () => {
    const browser = new Browser(createClient());
    browser.cookies.set("__session", "not-a-valid-session");

    const res = await browser.get("/me/v1/factors");

    expect(res.status).toBe(401);
    expect(apiRequests()).toEqual([]);
  });

  // Main: 1.3.
  it("proxies the request when there is a session", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/users", () =>
      HttpResponse.json({ success: true, users: ["user1"] })
    );

    const res = await browser.get("/me/v1/users");

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ success: true, users: ["user1"] });
  });
});

describe("HTTP methods", () => {
  // Main: 2.1 to 2.5, and the same cases of auth-client.proxy.
  it("proxies GET", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/items", () =>
      HttpResponse.json({ method: "GET", items: [] })
    );

    const res = await browser.get("/me/v1/items");

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ method: "GET", items: [] });
    expect(seen).toHaveLength(1);
  });

  it.each(["post", "put", "patch"] as const)(
    "proxies %s with a JSON body, the body arrives unchanged",
    async (method) => {
      const browser = await loggedIn();
      const seen = recordApi(tenant, method, "/me/v1/items/1", () =>
        HttpResponse.json({ method })
      );
      const body = { name: "New Item", value: 42, nested: { key: "value" } };

      const res = await browser.fetch("/me/v1/items/1", {
        method: method.toUpperCase(),
        body
      });

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ method });
      expect(seen).toHaveLength(1);
      expect(seen[0].method).toBe(method.toUpperCase());
      expect(JSON.parse(seen[0].body)).toEqual(body);
      expect(seen[0].headers.get("content-type")).toBe("application/json");
    }
  );

  it("proxies DELETE and the 204 comes back with no body", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "delete",
      "/me/v1/items/1",
      () => new HttpResponse(null, { status: 204 })
    );

    const res = await browser.fetch("/me/v1/items/1", { method: "DELETE" });

    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
  });

  // Main (auth-client.proxy): "proxy 204 responses without content".
  it("proxies a POST answered 204 with its headers", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "post",
      "/me/v1/foo-bar/12",
      () =>
        new HttpResponse(null, {
          status: 204,
          headers: { "X-RateLimit-Limit": "5" }
        })
    );

    const res = await browser.post("/me/v1/foo-bar/12", { hello: "world" });

    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
    expect(res.headers.get("x-ratelimit-limit")).toBe("5");
  });

  // Main: 2.6.
  it("proxies HEAD with the headers of the answer", async () => {
    const browser = await loggedIn();
    const seen = recordApi(
      tenant,
      "head",
      "/me/v1/items",
      () => new HttpResponse(null, { headers: { "x-total-count": "42" } })
    );

    const res = await browser.fetch("/me/v1/items", { method: "HEAD" });

    expect(res.status).toBe(200);
    expect(res.headers.get("x-total-count")).toBe("42");
    expect(seen[0].method).toBe("HEAD");
  });

  // Main: 2.8. Without `access-control-request-method` it is not a preflight, so it gets a token.
  it("proxies an OPTIONS that is not a preflight, with the token", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(
      tenant,
      "options",
      "/me/v1/items",
      () => new HttpResponse(null, { headers: { allow: "GET, POST, OPTIONS" } })
    );

    const res = await browser.fetch("/me/v1/items", { method: "OPTIONS" });

    expect(res.status).toBe(200);
    expect(res.headers.get("allow")).toContain("GET");
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("proxies to My Organization with every method", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const get = recordApi(tenant, "get", "/my-org/details");
    const patch = recordApi(tenant, "patch", "/my-org/details", () =>
      HttpResponse.json({ patched: true })
    );
    const del = recordApi(
      tenant,
      "delete",
      "/my-org/identity-providers/idp_1",
      () => new HttpResponse(null, { status: 204 })
    );

    const a = await browser.get("/my-org/details");
    const b = await browser.fetch("/my-org/details", {
      method: "PATCH",
      body: { display_name: "x" }
    });
    const c = await browser.fetch("/my-org/identity-providers/idp_1", {
      method: "DELETE"
    });

    expect([a.status, b.status, c.status]).toEqual([200, 200, 204]);
    expect(get).toHaveLength(1);
    expect(JSON.parse(patch[0].body)).toEqual({ display_name: "x" });
    expect(del).toHaveLength(1);
  });
});

describe("the target URL", () => {
  // Main: 3.2.
  it("sends /me/<path> to /me/v1/<path>", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/users");

    await browser.get("/me/users");

    expect(seen).toHaveLength(1);
    expect(seen[0].url.pathname).toBe("/me/v1/users");
  });

  it("does not repeat /v1 when the path already has it", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/authentication-methods");

    await browser.get("/me/v1/authentication-methods");

    expect(seen[0].url.pathname).toBe("/me/v1/authentication-methods");
  });

  // Main: 3.3.
  it("keeps a path of many levels", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/api/v1/users/123/profile");

    const res = await browser.get("/me/api/v1/users/123/profile");

    expect(res.status).toBe(200);
    expect(seen[0].url.pathname).toBe("/me/v1/api/v1/users/123/profile");
  });

  // Main: 3.4.
  it("keeps the query string, repeated keys included", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/search");

    await browser.get("/me/v1/search?q=test&limit=10&offset=0&tag=a&tag=b");

    const params = seen[0].url.searchParams;
    expect(params.get("q")).toBe("test");
    expect(params.get("limit")).toBe("10");
    expect(params.get("offset")).toBe("0");
    expect(params.getAll("tag")).toEqual(["a", "b"]);
  });

  // Main: 3.5.
  it("keeps encoded characters in the path", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/items/test%20item%2Bspecial");

    const res = await browser.get("/me/v1/items/test%20item%2Bspecial");

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].url.pathname).toBe("/me/v1/items/test%20item%2Bspecial");
  });

  // Main: 3.6 only checked the status. The URL is built by `src/utils/proxy.ts`, which is
  // unchanged from main: it joins the path segments, so a trailing slash is not kept.
  it("answers a path with a trailing slash, sending it without the slash", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/users");

    const res = await browser.get("/me/v1/users/");

    expect(res.status).toBe(200);
    expect(seen[0].url.pathname).toBe("/me/v1/users");
  });

  it("sends /my-org/<path> to /my-org/<path> on the tenant", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/my-org/identity-providers");

    const res = await browser.get("/my-org/identity-providers?page=2");

    expect(res.status).toBe(200);
    expect(seen[0].url.origin).toBe(`https://${tenant.domain}`);
    expect(seen[0].url.pathname).toBe("/my-org/identity-providers");
    expect(seen[0].url.searchParams.get("page")).toBe("2");
  });
});

describe("the token that is sent", () => {
  // Main: 6.1 and "should proxy GET request to my account".
  it("gets a token for the My Account audience and sends it as a Bearer token", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors", { scope: "read:me:factors" });

    expect(grants).toHaveLength(1);
    expect(grants[0].audience).toBe(meAudience());
    expect(grants[0].refreshToken).toBe("refresh-token-1");
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("gets a token for the My Organization audience for /my-org/", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/my-org/details");

    await browser.get("/my-org/details", { scope: "read:my_org:details" });

    expect(grants).toHaveLength(1);
    expect(grants[0].audience).toBe(myOrgAudience());
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("asks for the default scope merged with the `scope` header", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors", { scope: "read:me:factors" });

    expect(grants[0].scope).toBe(
      "openid profile email offline_access read:me:factors"
    );
  });

  // Main (auth-client.proxy): the audience's configured scope "foo" plus the header "foo:bar".
  it("merges the scope configured for the audience with the `scope` header", async () => {
    const client = createClient({
      authorizationParameters: {
        audience: "test-api",
        scope: { [`https://${tenant.domain}/me/`]: "foo" }
      }
    });
    const browser = new Browser(client);
    await login(browser);
    const grants = answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/foo-bar/12");

    await browser.get("/me/v1/foo-bar/12?foo=bar", { scope: "foo:bar" });

    expect(grants).toHaveLength(1);
    expect(grants[0].audience).toBe(meAudience());
    expect(grants[0].scope).toBe("foo foo:bar");
  });

  it("sends no scope to Auth0 when the request has no `scope` header", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors");

    expect(grants).toHaveLength(1);
    expect(grants[0].scope).toBeNull();
  });

  it("does not forward the `scope` header, or any other header outside the allow list, to the API", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors", { scope: "read:me:factors" });

    expect(seen[0].headers.has("scope")).toBe(false);
  });

  it("does not send the login access token to the API", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors");

    expect(seen[0].headers.get("authorization")).not.toContain(
      "access-token-1"
    );
  });

  // Main (auth-client.proxy): "should read from the cache".
  it("uses the token it stored, without a new request to Auth0", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    await browser.get("/me/v1/factors", { scope: "read:me:factors" });
    const second = await browser.get("/me/v1/factors", {
      scope: "read:me:factors"
    });

    expect(grants).toHaveLength(1);
    expect(seen.map((s) => s.headers.get("authorization"))).toEqual([
      "Bearer at-1",
      "Bearer at-1"
    ]);
    // Nothing to save the second time.
    expect(sessionCookiesSet(second)).toHaveLength(0);
    expect(second.headers.get("cache-control")).toBeNull();
  });

  it("keeps one token for each audience and scope", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/factors");
    recordApi(tenant, "get", "/my-org/details");

    await browser.get("/me/v1/factors", { scope: "read:me:factors" });
    await browser.get("/me/v1/factors", { scope: "read:me:factors" });
    await browser.get("/me/v1/factors", { scope: "read:me:emails" });
    await browser.get("/my-org/details", { scope: "read:my_org:details" });
    await browser.get("/me/v1/factors", { scope: "read:me:factors" });

    expect(grants.map((g) => [g.audience, g.scope])).toEqual([
      [meAudience(), "openid profile email offline_access read:me:factors"],
      [meAudience(), "openid profile email offline_access read:me:emails"],
      [
        myOrgAudience(),
        "openid profile email offline_access read:my_org:details"
      ]
    ]);
  });
});

describe("refreshing during a proxied call", () => {
  // Main: 8.1, 8.2.
  it("saves the refreshed session and marks the answer as not cacheable", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(200);
    expect(sessionCookiesSet(res).length).toBeGreaterThan(0);
    expect(res.headers.get("cache-control")).toContain("no-store");
  });

  it("refreshes again when the stored token has expired, with the refresh token it was given", async () => {
    const browser = await loggedIn({ tokenRefreshBuffer: 7200 });
    const grants = answerRefreshGrants(tenant, {
      rotate: true,
      expiresIn: 3600
    });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });
    await browser.get("/me/v1/data", { scope: "read:data" });
    await browser.get("/me/v1/data", { scope: "read:data" });

    // Every stored token is inside the buffer, so each call refreshes, with the rotated token.
    expect(grants.map((g) => g.refreshToken)).toEqual([
      "refresh-token-1",
      "rt-1",
      "rt-2"
    ]);
    expect(seen.map((s) => s.headers.get("authorization"))).toEqual([
      "Bearer at-1",
      "Bearer at-2",
      "Bearer at-3"
    ]);
  });

  // Main: 8.3. The second refresh must be saved as well as the first.
  it("saves the session on every refresh, not only the first", async () => {
    const browser = await loggedIn({ tokenRefreshBuffer: 7200 });
    answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/data");

    const first = await browser.get("/me/v1/data", { scope: "read:data" });
    const second = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(sessionCookiesSet(first).length).toBeGreaterThan(0);
    expect(sessionCookiesSet(second).length).toBeGreaterThan(0);
    expect(sessionCookiesSet(second)[0][1].value).not.toBe(
      sessionCookiesSet(first)[0][1].value
    );
  });

  // Plan: FP-1 / FP-4 (D4). The refreshed session is written before the call.
  // Differs from main: FP-4 the refreshed session cookie is also set when the API call fails.
  it("keeps the refreshed session when the API call then fails", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant, { rotate: true });
    onApi(tenant, "get", "/me/v1/data", () => HttpResponse.error());

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(500);
    expect(sessionCookiesSet(res).length).toBeGreaterThan(0);
  });

  it("does not refresh again for a request whose API call is retried", async () => {
    const browser = await loggedIn({
      useDPoP: true,
      dpopKeyPair: await generateDpopKeyPair(),
      dpopOptions: { retry: { delay: 5, jitter: false } }
    });
    const grants = answerRefreshGrants(tenant, { tokenType: "DPoP" });
    recordApi(tenant, "get", "/me/v1/data", (_seen, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ ok: true })
    );

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(200);
    expect(grants).toHaveLength(1);
  });
});

describe("request headers", () => {
  // Main: 4.1, 4.1b, 4.2, 4.5.
  it("forwards the headers on the allow list", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", {
      accept: "application/json",
      "accept-language": "en-US",
      "content-language": "en",
      "cache-control": "no-cache",
      "if-none-match": '"abc"',
      "if-match": '"def"',
      "if-modified-since": "Wed, 21 Oct 2015 07:28:00 GMT",
      "x-request-id": "req-123",
      "x-correlation-id": "corr-456",
      traceparent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
      tracestate: "a=b",
      "x-forwarded-for": "203.0.113.7",
      "x-forwarded-proto": "https",
      "x-real-ip": "203.0.113.7",
      "auth0-client": "eyJuYW1lIjoiYSJ9",
      origin: "https://frontend.example.com",
      "user-agent": "Test-Agent/1.0"
    });

    const h = seen[0].headers;
    expect(h.get("accept")).toBe("application/json");
    expect(h.get("accept-language")).toBe("en-US");
    expect(h.get("content-language")).toBe("en");
    expect(h.get("cache-control")).toBe("no-cache");
    expect(h.get("if-none-match")).toBe('"abc"');
    expect(h.get("if-match")).toBe('"def"');
    expect(h.get("if-modified-since")).toBe("Wed, 21 Oct 2015 07:28:00 GMT");
    expect(h.get("x-request-id")).toBe("req-123");
    expect(h.get("x-correlation-id")).toBe("corr-456");
    expect(h.get("traceparent")).toBe(
      "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    );
    expect(h.get("tracestate")).toBe("a=b");
    expect(h.get("x-forwarded-for")).toBe("203.0.113.7");
    expect(h.get("x-forwarded-proto")).toBe("https");
    expect(h.get("x-real-ip")).toBe("203.0.113.7");
    expect(h.get("auth0-client")).toBe("eyJuYW1lIjoiYSJ9");
    expect(h.get("origin")).toBe("https://frontend.example.com");
    expect(h.get("user-agent")).toBe("Test-Agent/1.0");
  });

  it("does not forward a header that is not on the allow list", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", {
      "x-custom-header": "should-not-be-forwarded",
      "some-custom-header-name": "also-not-forwarded",
      "x-api-key": "secret",
      referer: "https://app.example.com/page",
      "x-request-id": "req-123"
    });

    const h = seen[0].headers;
    expect(h.get("x-custom-header")).toBeNull();
    expect(h.get("some-custom-header-name")).toBeNull();
    expect(h.get("x-api-key")).toBeNull();
    expect(h.get("referer")).toBeNull();
    expect(h.get("x-request-id")).toBe("req-123");
  });

  // Main: 4.3.
  it("strips the cookie and replaces the Authorization header with the token", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", {
      authorization: "Bearer should-be-replaced"
    });

    expect(seen[0].headers.get("cookie")).toBeNull();
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("does not forward hop-by-hop headers", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", {
      connection: "keep-alive",
      "keep-alive": "timeout=5",
      te: "trailers",
      upgrade: "websocket",
      "proxy-authorization": "Basic Zm9vOmJhcg=="
    });

    const h = seen[0].headers;
    expect(h.get("keep-alive")).toBeNull();
    expect(h.get("te")).toBeNull();
    expect(h.get("upgrade")).toBeNull();
    expect(h.get("proxy-authorization")).toBeNull();
  });

  // Main: 4.4.
  it("sets Host to the tenant host", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data");

    expect(seen[0].headers.get("host")).toBe(tenant.domain);
  });
});

describe("response headers", () => {
  // Main: 4.6.
  it("forwards the headers of the API answer", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/data", () =>
      HttpResponse.json(
        { success: true },
        {
          status: 201,
          headers: {
            "x-custom-response": "response-value",
            "x-rate-limit": "100",
            etag: '"v1"',
            "cache-control": "max-age=60"
          }
        }
      )
    );

    const res = await browser.get("/me/v1/data");

    expect(res.status).toBe(201);
    expect(res.headers.get("x-custom-response")).toBe("response-value");
    expect(res.headers.get("x-rate-limit")).toBe("100");
    expect(res.headers.get("etag")).toBe('"v1"');
    expect(res.headers.get("content-type")).toBe("application/json");
  });

  // Main: 4.7.
  it("forwards the CORS headers of the API answer", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/data", () =>
      HttpResponse.json(
        { success: true },
        {
          headers: {
            "access-control-allow-origin": "*",
            "access-control-allow-methods": "GET, POST",
            "access-control-allow-headers": "Content-Type"
          }
        }
      )
    );

    const res = await browser.get("/me/v1/data");

    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(res.headers.get("access-control-allow-methods")).toBe("GET, POST");
    expect(res.headers.get("access-control-allow-headers")).toBe(
      "Content-Type"
    );
  });

  it("drops the hop-by-hop headers of the API answer", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/data", () =>
      HttpResponse.json(
        { success: true },
        {
          headers: {
            "keep-alive": "timeout=5",
            "proxy-authenticate": "Basic",
            "x-kept": "yes"
          }
        }
      )
    );

    const res = await browser.get("/me/v1/data");

    expect(res.headers.get("x-kept")).toBe("yes");
    expect(res.headers.get("keep-alive")).toBeNull();
    expect(res.headers.get("proxy-authenticate")).toBeNull();
  });

  it("passes the status text of the API answer", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "get",
      "/me/v1/data",
      () =>
        new HttpResponse("{}", { status: 202, statusText: "Accepted Later" })
    );

    const res = await browser.get("/me/v1/data");

    expect(res.status).toBe(202);
    expect(res.statusText).toBe("Accepted Later");
  });
});

describe("request and response bodies", () => {
  // Main: 5.1 to 5.4.
  it("forwards a form body", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "post", "/me/v1/data");

    await browser.fetch("/me/v1/data", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: "testuser", password: "testpass" })
    });

    expect(seen[0].body).toBe("username=testuser&password=testpass");
    expect(seen[0].headers.get("content-type")).toContain(
      "application/x-www-form-urlencoded"
    );
  });

  it("forwards a plain text body", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "post", "/me/v1/data");
    const text = "This is plain text content\nWith multiple lines";

    await browser.fetch("/me/v1/data", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: text
    });

    expect(seen[0].body).toBe(text);
  });

  it("forwards a request with no body as one with no body", async () => {
    const browser = await loggedIn();
    let bodyWasNull: boolean | undefined;
    onApi(tenant, "post", "/me/v1/data", ({ request }) => {
      bodyWasNull = request.body === null;
      return HttpResponse.json({});
    });

    const res = await browser.fetch("/me/v1/data", { method: "POST" });

    expect(res.status).toBe(200);
    expect(bodyWasNull).toBe(true);
  });

  // Main: 5.5.
  it("forwards a JSON body of about 100 KB", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "post", "/me/v1/data");
    const body = {
      items: Array.from({ length: 1000 }, (_, i) => ({
        id: i,
        name: `item_${i}`,
        data: "A".repeat(100)
      }))
    };

    await browser.fetch("/me/v1/data", { method: "POST", body });

    expect(JSON.parse(seen[0].body)).toEqual(body);
  });

  // Plan: a body over 1 MB. Only the answer is size limited, the request is not.
  it("forwards a request body over 1 MB", async () => {
    const browser = await loggedIn();
    const seen = recordApi(tenant, "post", "/me/v1/data");
    const big = "x".repeat(1_200_000);

    const res = await browser.fetch("/me/v1/data", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: big
    });

    expect(res.status).toBe(200);
    expect(seen[0].body).toHaveLength(big.length);
  });

  it("returns a JSON answer of about 100 KB whole", async () => {
    const browser = await loggedIn();
    const payload = {
      items: Array.from({ length: 1000 }, (_, i) => ({
        id: i,
        description: "A".repeat(100)
      }))
    };
    recordApi(tenant, "get", "/me/v1/data", () => HttpResponse.json(payload));

    const res = await browser.get("/me/v1/data");

    expect(await res.json()).toEqual(payload);
  });

  it("starts answering before the API has sent all of its body", async () => {
    const browser = await loggedIn();
    let release!: () => void;
    const released = new Promise<void>((resolve) => (release = resolve));
    const encoder = new TextEncoder();
    recordApi(
      tenant,
      "get",
      "/me/v1/stream",
      () =>
        new HttpResponse(
          new ReadableStream({
            async start(controller) {
              controller.enqueue(encoder.encode("first;"));
              await released;
              controller.enqueue(encoder.encode("second"));
              controller.close();
            }
          }),
          { headers: { "content-type": "text/plain" } }
        )
    );

    const res = await browser.get("/me/v1/stream");

    const reader = res.body!.getReader();
    const first = await reader.read();
    expect(new TextDecoder().decode(first.value)).toBe("first;");
    release();
    let rest = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      rest += new TextDecoder().decode(value);
    }
    expect(rest).toBe("second");
  });

  it("stops the body of an API answer over 1 MB (the size limit of main's proxy fetch)", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "get",
      "/me/v1/huge",
      () =>
        new HttpResponse("y".repeat(1_100_000), {
          headers: { "content-type": "text/plain" }
        })
    );

    const res = await browser.get("/me/v1/huge");

    await expect(res.text()).rejects.toThrow();
  });
});

describe("answers of the API", () => {
  // Main: 9.1, 9.2.
  it("returns an error status of the API with its body", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/error", () =>
      HttpResponse.json(
        { error: "internal_error", message: "Something went wrong" },
        { status: 500 }
      )
    );

    const res = await browser.get("/me/v1/error");

    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({
      error: "internal_error",
      message: "Something went wrong"
    });
  });

  // Main (auth-client.proxy): one case for each status.
  it.each([
    [400, "bad_request", "Bad request"],
    [401, "unauthorized", "Not authorized"],
    [403, "insufficient_scope", "You do not have the sufficient scope"],
    [404, "not_found", "Not Found"],
    [409, "conflict", "There is a conflict"],
    [429, "rate_limit_exceeded", "Rate limit exceeded"],
    [500, "internal_server_error", "Internal Server Error"]
  ])(
    "passes a %i from the API through with its headers and body",
    async (status, error, error_description) => {
      const browser = await loggedIn();
      recordApi(tenant, "get", "/me/v1/foo-bar/12", () =>
        HttpResponse.json(
          { error, error_description },
          { status, headers: { "X-RateLimit-Limit": "5" } }
        )
      );

      const res = await browser.get("/me/v1/foo-bar/12?foo=bar", {
        scope: "foo:bar"
      });

      expect(res.status).toBe(status);
      expect(res.headers.get("x-ratelimit-limit")).toBe("5");
      expect(await res.json()).toEqual({ error, error_description });
    }
  );

  it.each([
    [400, "bad_request"],
    [403, "insufficient_scope"],
    [404, "not_found"]
  ])("passes a %i of My Organization through", async (status, error) => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/my-org/details", () =>
      HttpResponse.json({ error }, { status })
    );

    const res = await browser.get("/my-org/details");

    expect(res.status).toBe(status);
    expect(await res.json()).toEqual({ error });
  });

  // Main: "should return 500, not 401, when the upstream request fails after a successful token retrieval".
  it("answers 500, not 401, when the API cannot be reached", async () => {
    const browser = await loggedIn();
    recordApi(tenant, "get", "/me/v1/foo-bar/12", () => HttpResponse.error());

    const res = await browser.get("/me/v1/foo-bar/12");

    expect(res.status).toBe(500);
  });

  // Known on main too (3.4.3 P2): the 401 with a challenge is not passed through.
  it("answers 500 for a 401 of the API that carries a WWW-Authenticate challenge", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "get",
      "/my-org/details",
      () =>
        new HttpResponse(JSON.stringify({ error: "invalid_token" }), {
          status: 401,
          headers: {
            "www-authenticate": 'Bearer error="invalid_token"',
            "content-type": "application/json"
          }
        })
    );

    const res = await browser.get("/my-org/details");

    expect(res.status).toBe(500);
  });
});

describe("token errors", () => {
  // Main: 9.3.
  it("answers 401 when the token is missing and there is no refresh token", async () => {
    const login1 = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => {
      const { refresh_token: _dropped, ...rest } = (await login1(
        call
      )) as Record<string, unknown>;
      return rest;
    };
    const browser = await loggedIn();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(await res.text()).toContain("refresh token was not provided");
    expect(seen).toHaveLength(0);
  });

  // Main: 9.5 and "should return 401 when oauth/token returns an error".
  it("answers 401 with the OAuth error as JSON when the refresh is refused (invalid_grant)", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        {
          error: "invalid_grant",
          error_description: "Unknown or invalid refresh token."
        },
        { status: 403 }
      );
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({
      error: "invalid_grant",
      error_description: "Unknown or invalid refresh token."
    });
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(seen).toHaveLength(0);
  });

  it("answers 401 with the OAuth error as JSON for any other error of the token endpoint", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        {
          error: "test_error",
          error_description: "An error from within the unit test."
        },
        { status: 401 }
      );
    recordApi(tenant, "get", "/my-org/details");

    const res = await browser.get("/my-org/details", { scope: "foo:bar" });

    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({
      error: "test_error",
      error_description: "An error from within the unit test."
    });
  });

  it("answers 401 with unmet_authentication_requirements as JSON, so a client can tell it from an invalid_grant", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        {
          error: "unmet_authentication_requirements",
          error_description: "The authentication requirements are not met."
        },
        { status: 403 }
      );
    recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({
      error: "unmet_authentication_requirements",
      error_description: "The authentication requirements are not met."
    });
  });

  it("keeps the plain-text 401 when the refresh fails with no OAuth error (network failure)", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () => HttpResponse.error();
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).not.toContain("application/json");
    expect(await res.text()).toBe(MESSAGES.refreshFailed);
    expect(seen).toHaveLength(0);
  });

  it("keeps the plain-text 401 when the refresh fails with a 5xx that is not JSON", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () =>
      new HttpResponse("<html>Bad Gateway</html>", {
        status: 502,
        headers: { "content-type": "text/html" }
      });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).not.toContain("application/json");
    expect(await res.text()).toBe(MESSAGES.refreshFailed);
    expect(seen).toHaveLength(0);
  });

  // Main: 9.4.
  it("answers 403 with the MFA body when the refresh needs MFA, and does not call the API", async () => {
    const browser = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        {
          error: "mfa_required",
          error_description: "Multi-factor authentication is required.",
          mfa_token: "raw-mfa-token",
          mfa_requirements: { challenge: [{ type: "otp" }] }
        },
        { status: 403 }
      );
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body).toEqual({
      error: "mfa_required",
      error_description: "Multi-factor authentication is required.",
      mfa_token: expect.any(String),
      mfa_requirements: { challenge: [{ type: "otp" }] }
    });
    expect(body.mfa_token).not.toBe("raw-mfa-token");
    expect(sessionCookiesSet(res).length).toBeGreaterThan(0);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(seen).toHaveLength(0);
  });

  // Main (auth-client.proxy) mocked the SESSION_EXPIRED error of the token lookup. It cannot be
  // reached from outside, so this uses the session ceiling (`session_expiry` of the login ID
  // token), which ends the session the same way for the proxy: no session, 401.
  it("answers 401 when the session ceiling has passed", async () => {
    tenant.idTokenClaims = {
      session_expiry: Math.floor(Date.now() / 1000) + 2
    };
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/data");
    await new Promise((resolve) => setTimeout(resolve, 2200));

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(401);
    expect(await res.text()).toBe(MESSAGES.noSession);
  });

  it("fails when beforeSessionSaved throws on the refresh, with its message", async () => {
    let failing = false;
    const browser = await loggedIn({
      beforeSessionSaved: async (session) => {
        if (failing) {
          throw new Error("hook boom");
        }
        return session;
      }
    });
    failing = true;
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(500);
    expect(await res.text()).toBe("hook boom");
    // Differs from main: FP-5 the hook runs at the refresh, so the API is not called. On main it
    // runs after the call, which has been made.
    expect(seen).toHaveLength(0);
  });
});

describe("CORS preflight", () => {
  // Main: 2.7, 11.1.
  it("forwards a preflight without a token and returns the CORS headers of the API", async () => {
    const browser = await loggedIn();
    const seen = recordApi(
      tenant,
      "options",
      "/me/v1/items",
      () =>
        new HttpResponse(null, {
          status: 204,
          headers: {
            "access-control-allow-origin": "https://example.com",
            "access-control-allow-methods": "GET, POST, PUT",
            "access-control-allow-headers": "Content-Type, Authorization"
          }
        })
    );

    const res = await browser.fetch("/me/v1/items", {
      method: "OPTIONS",
      headers: {
        origin: "https://example.com",
        "access-control-request-method": "POST",
        "access-control-request-headers": "content-type"
      }
    });

    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe(
      "https://example.com"
    );
    expect(res.headers.get("access-control-allow-methods")).toBe(
      "GET, POST, PUT"
    );
    expect(seen).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBeNull();
    expect(seen[0].headers.get("dpop")).toBeNull();
    expect(seen[0].headers.get("origin")).toBe("https://example.com");
    expect(seen[0].headers.get("access-control-request-method")).toBe("POST");
    expect(seen[0].headers.get("access-control-request-headers")).toBe(
      "content-type"
    );
    expect(seen[0].headers.get("host")).toBe(tenant.domain);
    // No token was asked for.
    expect(tenant.tokenCalls).toHaveLength(1);
  });

  it("forwards a preflight to My Organization too", async () => {
    const browser = await loggedIn();
    const seen = recordApi(
      tenant,
      "options",
      "/my-org/details",
      () => new HttpResponse(null, { status: 204 })
    );

    const res = await browser.fetch("/my-org/details", {
      method: "OPTIONS",
      headers: {
        origin: "https://example.com",
        "access-control-request-method": "GET"
      }
    });

    expect(res.status).toBe(204);
    expect(seen[0].headers.get("authorization")).toBeNull();
  });

  it("passes the status of an API that refuses the preflight", async () => {
    const browser = await loggedIn();
    recordApi(
      tenant,
      "options",
      "/me/v1/items",
      () => new HttpResponse(null, { status: 403 })
    );

    const res = await browser.fetch("/me/v1/items", {
      method: "OPTIONS",
      headers: {
        origin: "https://example.com",
        "access-control-request-method": "POST"
      }
    });

    expect(res.status).toBe(403);
  });

  it("answers 500 when the API cannot be reached for a preflight", async () => {
    const browser = await loggedIn();
    onApi(tenant, "options", "/me/v1/items", () => HttpResponse.error());

    const res = await browser.fetch("/me/v1/items", {
      method: "OPTIONS",
      headers: {
        origin: "https://example.com",
        "access-control-request-method": "POST"
      }
    });

    expect(res.status).toBe(500);
  });
});

describe("DPoP", () => {
  const dpopClient = async (retryDelay = 5) =>
    createClient({
      useDPoP: true,
      dpopKeyPair: await generateDpopKeyPair(),
      dpopOptions: { retry: { delay: retryDelay, jitter: false } }
    });

  // Main: 7.1 and 7.5.
  it("sends the DPoP scheme and a proof for a DPoP-bound token", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });

    expect(seen[0].headers.get("authorization")).toBe("DPoP at-1");
    expect(seen[0].headers.get("dpop")).toMatch(
      /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/
    );
  });

  // Main: 7.2, 7.3, 7.4.
  it("binds the proof to the method, the URL and the token", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "post", "/me/v1/users/123");

    await browser.fetch("/me/v1/users/123", {
      method: "POST",
      body: { test: "data" },
      headers: { scope: "read:data" }
    });

    const claims = dpopClaims(seen[0].headers.get("dpop"));
    expect(claims.htm).toBe("POST");
    expect(claims.htu).toBe(`https://${tenant.domain}/me/v1/users/123`);
    expect(claims.jti).toBeTruthy();
    expect(typeof claims.iat).toBe("number");
    expect(claims.ath).toBeTruthy();
  });

  it("sends a new proof (a new jti) for every request", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });
    await browser.get("/me/v1/data", { scope: "read:data" });

    const [a, b] = seen.map((s) => dpopClaims(s.headers.get("dpop")).jti);
    expect(a).toBeTruthy();
    expect(a).not.toBe(b);
  });

  it("sends a Bearer token with no proof when the token is not DPoP-bound", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "Bearer" });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });

    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
    expect(seen[0].headers.get("dpop")).toBeNull();
  });

  it("does not send a proof to the API when DPoP is off", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });

    expect(seen[0].headers.get("dpop")).toBeNull();
  });

  // Main: 7.6, 7.7.
  it("retries once with the nonce the API sent, in the proof", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data", (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ success: true })
    );

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(2);
    expect(dpopClaims(seen[0].headers.get("dpop")).nonce).toBeUndefined();
    expect(dpopClaims(seen[1].headers.get("dpop")).nonce).toBe(
      "server_nonce_123"
    );
  });

  it("sends the body again on the retry", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "post", "/me/v1/data", (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ created: true })
    );

    const res = await browser.fetch("/me/v1/data", {
      method: "POST",
      body: { test: "data" },
      headers: { scope: "read:data" }
    });

    expect(res.status).toBe(200);
    expect(seen.map((s) => s.body)).toEqual([
      '{"test":"data"}',
      '{"test":"data"}'
    ]);
  });

  it("gives up after one retry when the API keeps asking for a nonce", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data", () =>
      nonceChallenge()
    );

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(seen).toHaveLength(2);
    expect(res.status).toBe(500);
  });

  // Main: 7.8.
  it("refreshes once and sends the same token on both attempts of a nonce retry", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    const grants = answerRefreshGrants(tenant, {
      tokenType: "DPoP",
      accessToken: (g) => `at-new-${g.n}`
    });
    const seen = recordApi(tenant, "get", "/me/v1/data", (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ success: true })
    );

    const res = await browser.get("/me/v1/data", { scope: "read:data" });

    expect(res.status).toBe(200);
    expect(grants).toHaveLength(1);
    expect(seen.map((s) => s.headers.get("authorization"))).toEqual([
      "DPoP at-new-1",
      "DPoP at-new-1"
    ]);
    expect(sessionCookiesSet(res).length).toBeGreaterThan(0);
  });

  it("keeps the nonce for the next request to the same audience", async () => {
    const browser = new Browser(await dpopClient());
    await login(browser);
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordApi(tenant, "get", "/me/v1/data", (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ success: true })
    );

    await browser.get("/me/v1/data", { scope: "read:data" });
    await browser.get("/me/v1/data", { scope: "read:data" });

    expect(seen).toHaveLength(3);
    expect(dpopClaims(seen[2].headers.get("dpop")).nonce).toBe(
      "server_nonce_123"
    );
  });

  // Main: 10.4. A request that waits to retry must keep its own token.
  it("keeps a nonce retry on the session it started with while another user's request runs", async () => {
    const client = await dpopClient(200);
    const alice = new Browser(client);
    const bob = new Browser(client);
    tenant.idTokenClaims = { sub: "auth0|alice", sid: "sid_a" };
    await login(alice);
    tenant.idTokenClaims = { sub: "auth0|bob", sid: "sid_b" };
    await login(bob);
    answerRefreshGrants(tenant, {
      tokenType: "DPoP",
      accessToken: (g) => `token-${g.n}`
    });
    let notifyChallenge!: () => void;
    const challenged = new Promise<void>(
      (resolve) => (notifyChallenge = resolve)
    );
    const upstream = recordApi(tenant, "get", "/me/v1/data", (_s, n) => {
      if (n === 1) {
        notifyChallenge();
        return nonceChallenge();
      }
      return HttpResponse.json({ success: true });
    });

    const first = alice.get("/me/v1/data", { scope: "read:data" });
    await challenged;
    await new Promise((resolve) => setTimeout(resolve, 10));
    const second = bob.get("/me/v1/data", { scope: "read:data" });
    const [a, b] = await Promise.all([first, second]);

    expect([a.status, b.status]).toEqual([200, 200]);
    const used = upstream.map((s) => [
      s.headers.get("authorization"),
      dpopClaims(s.headers.get("dpop")).nonce
    ]);
    // Alice's first attempt, then Bob (who already has the nonce), then Alice's retry with her own token.
    expect(used[0]).toEqual(["DPoP token-1", undefined]);
    expect(used[1]).toEqual(["DPoP token-2", "server_nonce_123"]);
    expect(used[2]).toEqual(["DPoP token-1", "server_nonce_123"]);
  });
});

describe("concurrent requests", () => {
  // Main: 10.1.
  it("serves requests in parallel from one stored token", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/data", (_s, n) =>
      HttpResponse.json({ count: n })
    );
    await browser.get("/me/v1/data", { scope: "read:data" });
    const grantsBefore = tenant.tokenCalls.length;

    const responses = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        browser.get(`/me/v1/data?id=${i}`, { scope: "read:data" })
      )
    );

    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(seen).toHaveLength(6);
    expect(tenant.tokenCalls).toHaveLength(grantsBefore);
  });

  // Main: 10.2.
  it("serves requests in parallel that all need a refresh", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/data");

    const responses = await Promise.all(
      Array.from({ length: 3 }, () =>
        browser.get("/me/v1/data", { scope: "read:data" })
      )
    );

    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(seen).toHaveLength(3);
    const refreshes = tenant.tokenCalls.filter(
      (c) => c.body.get("grant_type") === "refresh_token"
    );
    expect(refreshes.length).toBeGreaterThan(0);
    expect(refreshes.length).toBeLessThanOrEqual(3);
  });

  // Main: 10.3.
  it("serves /me/ and /my-org/ requests in parallel, each with its own token", async () => {
    const browser = await loggedIn();
    answerRefreshGrants(tenant, {
      accessToken: (g) =>
        g.audience === meAudience() ? "me-token" : "org-token"
    });
    const me = recordApi(tenant, "get", "/me/v1/data");
    const org = recordApi(tenant, "get", "/my-org/data");

    const responses = await Promise.all([
      browser.get("/me/v1/data", { scope: "read:data" }),
      browser.get("/my-org/data", { scope: "read:data" }),
      browser.get("/me/v1/data", { scope: "read:data" })
    ]);

    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(me.map((s) => s.headers.get("authorization"))).toEqual([
      "Bearer me-token",
      "Bearer me-token"
    ]);
    expect(org.map((s) => s.headers.get("authorization"))).toEqual([
      "Bearer org-token"
    ]);
  });
});

describe("under a basePath", () => {
  it("proxies a request whose path carries the app's basePath", async () => {
    const browser = new Browser(createClient(), FLOW.appBaseUrl, "/app");
    await login(browser);
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    const res = await browser.get("/me/v1/factors");

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].url.pathname).toBe("/me/v1/factors");
  });
});

describe("resolver mode (a domain function)", () => {
  /** A client whose domain is named by the `x-tenant` header, and a login on one of the domains. */
  async function onDomains() {
    const first = tenant.domain;
    const second = tenant.newDomain();
    const client = createClient({
      domain: ({ headers }) => headers.get("x-tenant") ?? first
    });
    const browser = new Browser(client);
    const loginOn = async (domain: string) => {
      const start = await browser.get("/auth/login", { "x-tenant": domain });
      const state = locationOf(start).searchParams.get("state")!;
      await browser.get(`/auth/callback?code=c&state=${state}`, {
        "x-tenant": domain
      });
    };
    return { first, second, client, browser, loginOn };
  }

  it("proxies to the tenant the request names, with a token for that tenant's audience", async () => {
    const { first, browser, loginOn } = await onDomains();
    await loginOn(first);
    const grants = answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    const res = await browser.get("/me/v1/factors", { "x-tenant": first });

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(grants[0].audience).toBe(`https://${first}/me/`);
  });

  it("answers 401 with the domain mismatch message for a session of another domain", async () => {
    const { first, second, browser, loginOn } = await onDomains();
    await loginOn(first);
    answerRefreshGrants(tenant);
    const seen = recordApi(tenant, "get", "/me/v1/factors");

    const res = await browser.get("/me/v1/factors", { "x-tenant": second });

    expect(res.status).toBe(401);
    expect(await res.text()).toBe(
      `Session was created for domain '${first}' but the current request is for domain '${second}'. This may indicate a cross-domain session reuse attempt.`
    );
    expect(seen).toHaveLength(0);
  });
});

describe("a session of another configuration", () => {
  it("answers 401 for a session cookie made with another secret", async () => {
    const other = new Browser(createClient({ secret: "b".repeat(64) }));
    await login(other);
    const browser = new Browser(createClient());
    for (const [name, value] of other.cookies) {
      browser.cookies.set(name, value);
    }

    const res = await browser.get("/me/v1/factors");

    expect(res.status).toBe(401);
    expect(res.headers.get("location")).toBeNull();
  });

  it("uses the app's own client id for the refresh", async () => {
    const browser = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordApi(tenant, "get", "/me/v1/data");

    await browser.get("/me/v1/data", { scope: "read:data" });

    expect(grants).toHaveLength(1);
    expect(tenant.tokenCalls.at(-1)!.body.get("client_id")).toBe(FLOW.clientId);
  });
});

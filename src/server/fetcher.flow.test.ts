import { IncomingMessage } from "http";
import { Socket } from "net";
import { delay, http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  Browser,
  createClient,
  isolateEnvironment,
  locationOf,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  answerRefreshGrants,
  dpopClaims,
  nonceChallenge,
  recordUrl
} from "../test/proxy-helpers.js";
import { generateDpopKeyPair } from "./index.js";

// The App Router forms of the SDK read and write `cookies()`. It is backed by `jar.cookies`,
// which a test points at the browser's cookies.
const jar = vi.hoisted(() => ({
  cookies: new Map<string, string>(),
  readonly: false
}));

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn(async () => ({
    getAll: () => [...jar.cookies].map(([name, value]) => ({ name, value })),
    get: (name: string) =>
      jar.cookies.has(name)
        ? { name, value: jar.cookies.get(name) }
        : undefined,
    has: (name: string) => jar.cookies.has(name),
    set: (
      nameOrCookie: string | { name: string; value: string },
      value?: string,
      options: { maxAge?: number; expires?: Date | number } = {}
    ) => {
      if (jar.readonly) {
        throw new Error(
          "Cookies can only be modified in a Server Action or Route Handler."
        );
      }
      const cookie =
        typeof nameOrCookie === "string"
          ? { name: nameOrCookie, value: value ?? "", ...options }
          : (nameOrCookie as {
              name: string;
              value: string;
              maxAge?: number;
              expires?: Date | number;
            });
      const gone =
        !cookie.value ||
        cookie.maxAge === 0 ||
        (cookie.expires !== undefined &&
          new Date(cookie.expires).getTime() <= Date.now());
      if (gone) {
        jar.cookies.delete(cookie.name);
      } else {
        jar.cookies.set(cookie.name, cookie.value);
      }
    },
    delete: (name: string) => jar.cookies.delete(name)
  }))
}));

const tenant = setupFlowServer();
isolateEnvironment();

const defaultTokenResponse = tenant.tokenResponse;
beforeEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
  jar.cookies = new Map();
  jar.readonly = false;
});

const API = "https://api.example.com";

async function loggedIn(options: Parameters<typeof createClient>[0] = {}) {
  const client = createClient(options);
  const browser = new Browser(client);
  await login(browser);
  // `cookies()` now holds the browser's session, and writes go to the browser.
  jar.cookies = browser.cookies;
  return { client, browser };
}

const refreshes = () =>
  tenant.tokenCalls.filter((c) => c.body.get("grant_type") === "refresh_token");

/** The code of an error, as the SDK says to check it (`error.code`). */
async function codeOf(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (e: any) {
    return e.code;
  }
  return undefined;
}

describe("the three forms of fetchWithAuth", () => {
  // Main: fetcher.test "parameter disambiguation".
  it("fetchWithAuth(url): a GET with the session's access token", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].method).toBe("GET");
    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
    // The access token of the login is the stored one: nothing to refresh.
    expect(refreshes()).toHaveLength(0);
  });

  it("fetchWithAuth(url, requestInit): the method, headers and body of the init", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "put", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "x-trace": "t1" },
      body: JSON.stringify({ a: 1 })
    });

    expect(seen[0].method).toBe("PUT");
    expect(seen[0].headers.get("content-type")).toBe("application/json");
    expect(seen[0].headers.get("x-trace")).toBe("t1");
    expect(JSON.parse(seen[0].body)).toEqual({ a: 1 });
    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });

  it("fetchWithAuth(url, tokenOptions): a GET, the options pick the token", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, {
      refresh: true,
      scope: "read:data"
    });

    expect(seen[0].method).toBe("GET");
    expect(grants).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("fetchWithAuth(url, requestInit, tokenOptions): both are used", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "patch", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(
      `${API}/data`,
      { method: "PATCH", body: "x" },
      { audience: API, scope: "write:data" }
    );

    expect(seen[0].method).toBe("PATCH");
    expect(seen[0].body).toBe("x");
    expect(grants).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("treats an init that has no token option keys as a RequestInit", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "delete", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { method: "DELETE" });

    expect(seen[0].method).toBe("DELETE");
    expect(refreshes()).toHaveLength(0);
  });

  it("accepts a URL object", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(new URL(`${API}/data`));

    expect(seen).toHaveLength(1);
  });

  // Main: "should handle Request objects as input". The URL of the Request is used and the
  // fetcher's default method, GET: the Request's own method and body are not used.
  it("takes only the URL of a Request object", async () => {
    const { client, browser } = await loggedIn();
    const get = recordUrl(tenant, "get", `${API}/data`);
    const post = recordUrl(tenant, "post", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(
      new Request(`${API}/data`, { method: "POST", body: "test data" })
    );

    expect(get).toHaveLength(1);
    expect(post).toHaveLength(0);
  });
});

describe("base URL", () => {
  // Main: "should handle relative URLs".
  it.each([
    [API, "/users", "/users"],
    [`${API}/`, "/users", "/users"],
    [API, "users", "/users"],
    [`${API}/v1`, "/users", "/v1/users"],
    [`${API}/v1/`, "/users", "/v1/users"],
    [`${API}/v1/`, "users/1?x=1", "/v1/users/1"],
    [`${API}//`, "//users", "/users"]
  ])("joins %s and %s", async (baseUrl, path, expectedPath) => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}${expectedPath}`);
    const fetcher = await client.createFetcher(browser.request("/"), {
      baseUrl
    });

    await fetcher.fetchWithAuth(path);

    expect(seen).toHaveLength(1);
    expect(seen[0].url.pathname).toBe(expectedPath);
    if (path.includes("?")) {
      expect(seen[0].url.searchParams.get("x")).toBe("1");
    }
  });

  it("does not use the base URL for an absolute URL", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", "https://other.example.com/a");
    const fetcher = await client.createFetcher(browser.request("/"), {
      baseUrl: API
    });

    await fetcher.fetchWithAuth("https://other.example.com/a");

    expect(seen).toHaveLength(1);
  });

  it("does not use the base URL for a URL object", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", "https://other.example.com/a");
    const fetcher = await client.createFetcher(browser.request("/"), {
      baseUrl: API
    });

    await fetcher.fetchWithAuth(new URL("https://other.example.com/a"));

    expect(seen).toHaveLength(1);
  });

  // Main: "should throw error for relative URL without baseUrl".
  it("rejects a relative URL when there is no base URL", async () => {
    const { client, browser } = await loggedIn();
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await expect(fetcher.fetchWithAuth("/relative-path")).rejects.toThrow(
      "Failed to parse URL from /relative-path"
    );
  });
});

describe("the token that is sent", () => {
  it("uses the access token of the login when no audience is asked for", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`);

    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });

  // Main: fetcher.msw (a token for each audience), the plan's "audience option" check.
  it("gets a token for the audience and scope asked for, merged with the default scope", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, {
      audience: API,
      scope: "read:data"
    });

    expect(grants).toHaveLength(1);
    expect(grants[0].audience).toBe(API);
    expect(grants[0].scope).toBe(
      "openid profile email offline_access read:data"
    );
    expect(grants[0].refreshToken).toBe("refresh-token-1");
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("sends no scope to Auth0 when only an audience is asked for", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(grants).toHaveLength(1);
    expect(grants[0].scope).toBeNull();
  });

  // Differs from main: FP-1 main does not save the refreshed tokens, so its second fetcher
  // refreshes for the first audience again.
  it("keeps a token for each audience, and uses the stored one the next time", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant, {
      accessToken: (g) => `token-for-${g.audience}`
    });
    const a = recordUrl(tenant, "get", `${API}/a`);
    const b = recordUrl(tenant, "get", "https://other.example.com/b");

    const first = await client.createFetcher(browser.request("/"), {});
    await first.fetchWithAuth(`${API}/a`, { audience: API });
    await first.fetchWithAuth("https://other.example.com/b", {
      audience: "https://other.example.com"
    });
    const second = await client.createFetcher(browser.request("/"), {});
    await second.fetchWithAuth(`${API}/a`, { audience: API });

    expect(grants.map((g) => g.audience)).toEqual([
      API,
      "https://other.example.com"
    ]);
    expect(a.map((s) => s.headers.get("authorization"))).toEqual([
      `Bearer token-for-${API}`,
      `Bearer token-for-${API}`
    ]);
    expect(b[0].headers.get("authorization")).toBe(
      "Bearer token-for-https://other.example.com"
    );
  });

  it("refreshes when `refresh: true`, even when the stored token is valid", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { refresh: true });

    expect(grants).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("asks for the token on each call, so a later call can use another audience", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`);
    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(grants).toHaveLength(1);
  });

  // Main ignores a getAccessToken passed to createFetcher (plan D6): the internal one is used.
  it("ignores a getAccessToken passed to createFetcher", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const getAccessToken = vi.fn().mockResolvedValue("custom-token");
    const fetcher = await client.createFetcher(browser.request("/"), {
      getAccessToken
    });

    await fetcher.fetchWithAuth(`${API}/data`);

    expect(getAccessToken).not.toHaveBeenCalled();
    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });
});

describe("refreshing and saving", () => {
  it("refreshes an expired token and sends the new one", async () => {
    const { client, browser } = await loggedIn({
      tokenRefreshBuffer: 10_000_000
    });
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`);

    expect(grants).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  // Differs from main: FP-1 main does not save the refreshed token, the branch saves it where
  // cookies can be written (here `cookies()`).
  it("saves the refreshed token, so the next fetcher does not refresh again", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant);
    recordUrl(tenant, "get", `${API}/data`);

    const first = await client.createFetcher(browser.request("/"), {});
    await first.fetchWithAuth(`${API}/data`, { audience: API });
    const second = await client.createFetcher(browser.request("/"), {});
    await second.fetchWithAuth(`${API}/data`, { audience: API });

    expect(grants).toHaveLength(1);
  });

  // Differs from main: FP-1 main drops the rotated refresh token, the next refresh sends the old one.
  it("keeps a rotated refresh token for the next refresh", async () => {
    const { client, browser } = await loggedIn();
    const grants = answerRefreshGrants(tenant, { rotate: true });
    recordUrl(tenant, "get", `${API}/data`);

    const fetcher = await client.createFetcher(browser.request("/"), {});
    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });
    const next = await client.createFetcher(browser.request("/"), {});
    await next.fetchWithAuth(`${API}/data`, { audience: API, refresh: true });

    expect(grants.map((g) => g.refreshToken)).toEqual([
      "refresh-token-1",
      "rt-1"
    ]);
  });

  // Main's fetcher never wrote cookies. The branch writes where it can, and in a Server
  // Component (`cookies()` refuses the write) it still returns the call's answer.
  it("still calls the API when cookies() refuses the write, as in a Server Component", async () => {
    const { client } = await loggedIn();
    jar.readonly = true;
    const grants = answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(undefined, {});

    const res = await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(res.status).toBe(200);
    expect(grants).toHaveLength(1);
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("refuses with the error code of a failed refresh", async () => {
    const { client, browser } = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        { error: "invalid_grant", error_description: "Unknown refresh token." },
        { status: 403 }
      );
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const code = await codeOf(
      fetcher.fetchWithAuth(`${API}/data`, { audience: API })
    );

    expect(code).toBe("failed_to_refresh_token");
    expect(seen).toHaveLength(0);
  });

  it("refuses with `missing_refresh_token` when the token is not stored and there is no refresh token", async () => {
    const login = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => {
      const { refresh_token: _dropped, ...rest } = (await login(
        call
      )) as Record<string, unknown>;
      return rest;
    };
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const code = await codeOf(
      fetcher.fetchWithAuth(`${API}/data`, { audience: API })
    );

    expect(code).toBe("missing_refresh_token");
    expect(seen).toHaveLength(0);
  });

  it("throws MfaRequiredError when the refresh needs MFA", async () => {
    const { client, browser } = await loggedIn();
    tenant.tokenResponse = () =>
      HttpResponse.json(
        {
          error: "mfa_required",
          error_description: "Multifactor authentication required",
          mfa_token: "raw-mfa-token"
        },
        { status: 403 }
      );
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const code = await codeOf(
      fetcher.fetchWithAuth(`${API}/data`, { audience: API })
    );

    expect(code).toBe("mfa_required");
    expect(seen).toHaveLength(0);
  });

  it("throws what beforeSessionSaved throws when the refresh runs the hook", async () => {
    let failing = false;
    const { client, browser } = await loggedIn({
      beforeSessionSaved: async (session) => {
        if (failing) {
          throw new Error("hook boom");
        }
        return session;
      }
    });
    failing = true;
    answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    // Differs from main: FP-8 main never runs the hook in the fetcher and the call succeeds.
    await expect(
      fetcher.fetchWithAuth(`${API}/data`, { audience: API })
    ).rejects.toThrow("hook boom");
    expect(seen).toHaveLength(0);
  });
});

describe("creating a fetcher", () => {
  it("throws `missing_session` when there is no session", async () => {
    const client = createClient();
    const browser = new Browser(client);
    jar.cookies = browser.cookies;

    expect(await codeOf(client.createFetcher(browser.request("/"), {}))).toBe(
      "missing_session"
    );
    expect(await codeOf(client.createFetcher(undefined, {}))).toBe(
      "missing_session"
    );
  });

  it("throws `missing_session` for a session cookie that cannot be read", async () => {
    const client = createClient();
    const browser = new Browser(client);
    browser.cookies.set("__session", "not-a-session");
    jar.cookies = browser.cookies;

    expect(await codeOf(client.createFetcher(browser.request("/"), {}))).toBe(
      "missing_session"
    );
  });

  it("works from a NextRequest, a plain Request, no request, and a Pages Router request", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const pagesReq = Object.assign(new IncomingMessage(new Socket()), {
      headers: { cookie: browser.cookieHeader },
      cookies: Object.fromEntries(browser.cookies)
    });
    const plain = new Request(`${tenant.issuer}page`, {
      headers: { cookie: browser.cookieHeader }
    });

    const forms = [browser.request("/"), plain, undefined, pagesReq as never];
    for (const req of forms) {
      const fetcher = await client.createFetcher(req, {});
      const res = await fetcher.fetchWithAuth(`${API}/data`);
      expect(res.status).toBe(200);
    }

    expect(seen).toHaveLength(4);
    expect(
      seen.every(
        (s) => s.headers.get("authorization") === "Bearer access-token-1"
      )
    ).toBe(true);
  });

  // Differs from main: FP-3 main checks discovery when the fetcher is created and throws
  // `discovery_error` if it is down. The fetcher does not use the metadata, so the branch does
  // not check, and a stored token still works.
  it("creates a fetcher and serves a stored token while discovery is down", async () => {
    const { browser } = await loggedIn();
    const down = tenant.newDomain();
    tenant.server.use(
      http.get(
        `https://${down}/.well-known/openid-configuration`,
        () => new HttpResponse(null, { status: 500 })
      )
    );
    const client = createClient({ domain: down });
    const seen = recordUrl(tenant, "get", `${API}/data`);

    const fetcher = await client.createFetcher(browser.request("/"), {});
    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(res.status).toBe(200);
    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });

  it("reads the session from the request it is given, not from cookies()", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const request = browser.request("/");
    jar.cookies = new Map();

    const fetcher = await client.createFetcher(request, {});
    await fetcher.fetchWithAuth(`${API}/data`);

    expect(seen).toHaveLength(1);
  });
});

describe("resolver mode (a domain function)", () => {
  async function onDomains() {
    const first = tenant.domain;
    const second = tenant.newDomain();
    const client = createClient({
      domain: ({ headers }) => headers.get("x-tenant") ?? first
    });
    const browser = new Browser(client);
    const start = await browser.get("/auth/login", { "x-tenant": first });
    const state = locationOf(start).searchParams.get("state")!;
    await browser.get(`/auth/callback?code=c&state=${state}`, {
      "x-tenant": first
    });
    jar.cookies = browser.cookies;
    return { first, second, client, browser };
  }

  it("serves the session of the domain the request names", async () => {
    const { first, client, browser } = await onDomains();
    const seen = recordUrl(tenant, "get", `${API}/data`);

    const fetcher = await client.createFetcher(
      browser.request("/", { headers: { "x-tenant": first } }),
      {}
    );
    await fetcher.fetchWithAuth(`${API}/data`);

    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });

  it("refuses a session of another domain", async () => {
    const { second, client, browser } = await onDomains();

    const error = await client
      .createFetcher(
        browser.request("/", { headers: { "x-tenant": second } }),
        {}
      )
      .catch((e) => e);

    expect(error).toBeInstanceOf(Error);
    expect(error.message).toContain("Session was created for domain");
  });
});

describe("the answer of the API", () => {
  it("returns the response whatever its status, a 500 and a 404 included", async () => {
    const { client, browser } = await loggedIn();
    recordUrl(tenant, "get", `${API}/boom`, () =>
      HttpResponse.json({ error: "internal" }, { status: 500 })
    );
    recordUrl(
      tenant,
      "get",
      `${API}/missing`,
      () => new HttpResponse(null, { status: 404 })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const boom = await fetcher.fetchWithAuth(`${API}/boom`);
    const missing = await fetcher.fetchWithAuth(`${API}/missing`);

    expect(boom.status).toBe(500);
    expect(await boom.json()).toEqual({ error: "internal" });
    expect(missing.status).toBe(404);
  });

  it("returns a 403 from the API without a challenge", async () => {
    const { client, browser } = await loggedIn();
    recordUrl(tenant, "get", `${API}/data`, () =>
      HttpResponse.json({ error: "insufficient_scope" }, { status: 403 })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(res.status).toBe(403);
  });

  // The same on main (plan, tenant run 2026-11-13): a 401 with a challenge is thrown.
  it("throws OAUTH_WWW_AUTHENTICATE_CHALLENGE for a 401 with a WWW-Authenticate challenge", async () => {
    const { client, browser } = await loggedIn();
    recordUrl(
      tenant,
      "get",
      `${API}/data`,
      () =>
        new HttpResponse(JSON.stringify({ error: "invalid_token" }), {
          status: 401,
          headers: {
            "www-authenticate": 'Bearer error="invalid_token"',
            "content-type": "application/json"
          }
        })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    expect(await codeOf(fetcher.fetchWithAuth(`${API}/data`))).toBe(
      "OAUTH_WWW_AUTHENTICATE_CHALLENGE"
    );
  });

  it("rejects when the API cannot be reached", async () => {
    const { client, browser } = await loggedIn();
    recordUrl(tenant, "get", `${API}/data`, () => HttpResponse.error());
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await expect(fetcher.fetchWithAuth(`${API}/data`)).rejects.toThrow();
  });

  it("streams a large body of the API answer", async () => {
    const { client, browser } = await loggedIn();
    const text = "z".repeat(300_000);
    recordUrl(tenant, "get", `${API}/data`, () => new HttpResponse(text));
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(await res.text()).toBe(text);
  });
});

describe("the fetch implementation", () => {
  // Main: fetcher.msw passes a mock fetch and reads the headers it received.
  it("calls the fetch given to createFetcher, with the token in the headers", async () => {
    const { client, browser } = await loggedIn();
    const calls: Array<{ url: string; headers: Headers }> = [];
    const fetcher = await client.createFetcher(browser.request("/"), {
      fetch: async (url: any, init: any) => {
        calls.push({ url: String(url), headers: new Headers(init?.headers) });
        return new Response("from custom fetch");
      }
    });

    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(await res.text()).toBe("from custom fetch");
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`${API}/data`);
    expect(calls[0].headers.get("authorization")).toBe("Bearer access-token-1");
    // Entries look like `METHOD url`: none went to the API's host.
    const apiHost = new URL(API).hostname;
    expect(
      tenant.requests.filter(
        (r) => new URL(r.slice(r.indexOf(" ") + 1)).hostname === apiHost
      )
    ).toEqual([]);
  });

  it("gives up on an API that is slower than httpTimeout", async () => {
    const { client, browser } = await loggedIn({ httpTimeout: 100 });
    recordUrl(tenant, "get", `${API}/data`, async () => {
      await delay(1000);
      return HttpResponse.json({});
    });
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await expect(fetcher.fetchWithAuth(`${API}/data`)).rejects.toThrow();
  });
});

describe("DPoP", () => {
  const dpopClient = async (options: Record<string, unknown> = {}) =>
    loggedIn({
      useDPoP: true,
      dpopKeyPair: await generateDpopKeyPair(),
      dpopOptions: { retry: { delay: 5, jitter: false } },
      ...options
    });

  // Main: fetcher.msw "should use DPoP when enabled".
  it("sends the DPoP scheme and a proof for a DPoP-bound token", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, {
      audience: API,
      scope: "read:data"
    });

    expect(seen[0].headers.get("authorization")).toBe("DPoP at-1");
    const claims = dpopClaims(seen[0].headers.get("dpop"));
    expect(claims.htm).toBe("GET");
    expect(claims.htu).toBe(`${API}/data`);
    expect(claims.ath).toBeTruthy();
    expect(claims.jti).toBeTruthy();
  });

  // Main: "should not use DPoP when enabled but token is not bound".
  it("sends a Bearer token and no proof when the token is not bound", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "Bearer" });
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
    expect(seen[0].headers.get("dpop")).toBeNull();
  });

  // Main: "should be able to mix dpop and bearer".
  it("mixes DPoP and Bearer tokens in one fetcher", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, {
      tokenType: "Bearer"
    });
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => {
      const res = (await base(call)) as Record<string, unknown>;
      return call.body.get("audience") === "https://api-dpop.example.com"
        ? { ...res, token_type: "DPoP" }
        : res;
    };
    const bearer = recordUrl(tenant, "get", `${API}/data`);
    const dpop = recordUrl(tenant, "get", "https://api-dpop.example.com/data");
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });
    await fetcher.fetchWithAuth("https://api-dpop.example.com/data", {
      audience: "https://api-dpop.example.com"
    });

    expect(bearer[0].headers.get("authorization")).toMatch(/^Bearer /);
    expect(bearer[0].headers.get("dpop")).toBeNull();
    expect(dpop[0].headers.get("authorization")).toMatch(/^DPoP /);
    expect(dpop[0].headers.get("dpop")).toBeTruthy();
  });

  it("sends a Bearer token when DPoP is turned off for this fetcher", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {
      useDPoP: false
    });

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(seen[0].headers.get("dpop")).toBeNull();
    expect(seen[0].headers.get("authorization")).toBe("Bearer at-1");
  });

  it("does not send a proof when DPoP is not enabled on the client", async () => {
    const { client, browser } = await loggedIn();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {
      useDPoP: true
    });

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(seen[0].headers.get("dpop")).toBeNull();
  });

  it("throws `dpop_configuration_error` when DPoP is on and there is no key pair", async () => {
    const { browser } = await loggedIn();
    const client = createClient({ useDPoP: true });

    expect(await codeOf(client.createFetcher(browser.request("/"), {}))).toBe(
      "dpop_configuration_error"
    );
  });

  // Main: fetcher.test "DPoP nonce error retry".
  it("retries once with the nonce the API sent", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "post", `${API}/data`, (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ ok: true })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(
      `${API}/data`,
      { method: "POST", body: '{"a":1}' },
      { audience: API }
    );

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(2);
    expect(dpopClaims(seen[0].headers.get("dpop")).nonce).toBeUndefined();
    expect(dpopClaims(seen[1].headers.get("dpop")).nonce).toBe(
      "server_nonce_123"
    );
    expect(seen.map((s) => s.body)).toEqual(['{"a":1}', '{"a":1}']);
    // Differs from main: FP-1 the refreshed token is saved, so the retry uses it. Main does not
    // save it, so the retry refreshes a second time.
    expect(refreshes()).toHaveLength(1);
  });

  it("waits the configured delay before the retry", async () => {
    const { client, browser } = await dpopClient({
      dpopOptions: { retry: { delay: 300, jitter: false } }
    });
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    recordUrl(tenant, "get", `${API}/data`, (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ ok: true })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const started = Date.now();
    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(Date.now() - started).toBeGreaterThanOrEqual(280);
  });

  it("does not retry twice when the API asks for a nonce again", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`, () =>
      nonceChallenge()
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await expect(
      fetcher.fetchWithAuth(`${API}/data`, { audience: API })
    ).rejects.toThrow(/DPoP nonce error persisted after retry/);
    expect(seen).toHaveLength(2);
  });

  it("keeps the nonce for the next call of the same fetcher", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`, (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.json({ ok: true })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });
    await fetcher.fetchWithAuth(`${API}/data`, { audience: API });

    expect(seen).toHaveLength(3);
    expect(dpopClaims(seen[2].headers.get("dpop")).nonce).toBe(
      "server_nonce_123"
    );
  });

  it("handles a use_dpop_nonce challenge the same way when DPoP is off: one retry, then an error", async () => {
    const { client, browser } = await loggedIn();
    answerRefreshGrants(tenant);
    const seen = recordUrl(tenant, "get", `${API}/data`, () =>
      nonceChallenge()
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const error = await fetcher
      .fetchWithAuth(`${API}/data`, { audience: API })
      .catch((e) => e);

    expect(error.message).toMatch(/DPoP nonce error persisted after retry/);
    expect(error.code).toBe("OAUTH_WWW_AUTHENTICATE_CHALLENGE");
    expect(seen).toHaveLength(2);
  });
});

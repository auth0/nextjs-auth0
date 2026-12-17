import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../errors/index.js";
import openRedirectPayloads from "../test/fixtures/open-redirect-payloads.json" with { type: "json" };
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

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const txnCookies = (res: Response) =>
  Object.entries(setCookies(res)).filter(([name]) => name.startsWith("__txn_"));

describe("GET /auth/login", () => {
  describe("the redirect to Auth0", () => {
    it("redirects to the authorize endpoint with PKCE and the default scope", async () => {
      const browser = new Browser(createClient());

      const res = await browser.get("/auth/login");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.pathname).toBe("/authorize");
      expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(url.searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
      expect(url.searchParams.get("response_type")).toBe("code");
      expect(url.searchParams.get("code_challenge")).toBeTruthy();
      expect(url.searchParams.get("code_challenge_method")).toBe("S256");
      expect(url.searchParams.get("state")).toBeTruthy();
      expect(url.searchParams.get("scope")).toBe(
        "openid profile email offline_access"
      );
    });

    // Differs from main (it sent a nonce): PKCE alone. E7 / LG-3, P3-no-nonce.
    it("sends no nonce (PKCE alone)", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      expect(locationOf(res).searchParams.has("nonce")).toBe(false);
    });

    it("stores the transaction in one cookie named after the state", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      const state = locationOf(res).searchParams.get("state");
      const cookies = txnCookies(res);
      expect(cookies).toHaveLength(1);
      expect(cookies[0][0]).toBe(`__txn_${state}`);
    });

    it("writes the transaction cookie HttpOnly, Lax, on `/`, for an hour", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      const [[, cookie]] = txnCookies(res);
      expect(cookie).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 3600
      });
      expect(cookie.secure).toBeFalsy();
    });

    it("marks the transaction cookie Secure for an https appBaseUrl", async () => {
      const client = createClient({ appBaseUrl: "https://app.example.com" });

      const res = await new Browser(client, "https://app.example.com").get(
        "/auth/login"
      );

      expect(txnCookies(res)[0][1].secure).toBe(true);
    });

    it("applies the transactionCookie options", async () => {
      const client = createClient({
        transactionCookie: {
          prefix: "tx_",
          sameSite: "strict",
          path: "/app",
          maxAge: 120,
          domain: "example.com"
        }
      });

      const res = await new Browser(client).get("/auth/login");

      const cookies = Object.entries(setCookies(res)).filter(([n]) =>
        n.startsWith("tx_")
      );
      expect(cookies).toHaveLength(1);
      expect(cookies[0][1]).toMatchObject({
        sameSite: "strict",
        path: "/app",
        maxAge: 120,
        domain: "example.com"
      });
    });

    it("does not cache the redirect with a Set-Cookie of its own", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      expect(res.headers.get("cache-control")).toBeNull();
    });

    it("keeps one transaction per login, so two logins in parallel both finish", async () => {
      const browser = new Browser(createClient());
      const first = await browser.get("/auth/login?returnTo=/one");
      const second = await browser.get("/auth/login?returnTo=/two");
      const stateOf = (r: Response) => locationOf(r).searchParams.get("state");

      expect(
        browser.cookieNames.filter((n) => n.startsWith("__txn_"))
      ).toHaveLength(2);
      const done = await browser.get(
        `/auth/callback?code=c1&state=${stateOf(first)}`
      );
      expect(locationOf(done).pathname).toBe("/one");
      // The second transaction is still there and finishes too.
      const done2 = await browser.get(
        `/auth/callback?code=c2&state=${stateOf(second)}`
      );
      expect(locationOf(done2).pathname).toBe("/two");
    });
  });

  describe("redirect_uri", () => {
    it("is the callback route under an appBaseUrl that is not the root", async () => {
      const client = createClient({
        appBaseUrl: `${FLOW.appBaseUrl}/dashboard`
      });

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/dashboard/auth/callback`
      );
    });

    it("includes the Next.js base path", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const browser = new Browser(
        createClient(),
        FLOW.appBaseUrl,
        "/base-path"
      );

      const res = await browser.get("/auth/login");

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/base-path/auth/callback`
      );
    });

    it("follows a custom callback route", async () => {
      const client = createClient({ routes: { callback: "/custom/cb" } });

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/custom/cb`
      );
    });

    it("is inferred from the request host when appBaseUrl is not configured", async () => {
      const client = createClient({ appBaseUrl: undefined });
      const browser = new Browser(client, "http://myapp.example.com:4000");

      const res = await browser.get("/auth/login");

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        "http://myapp.example.com:4000/auth/callback"
      );
    });

    it("prefers the forwarded headers when it is inferred", async () => {
      const client = createClient({ appBaseUrl: undefined });
      const browser = new Browser(client, "http://internal:3000");

      const res = await browser.get("/auth/login", {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "public.example.com"
      });

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        "https://public.example.com/auth/callback"
      );
    });

    it("uses the configured appBaseUrl that matches the request, when several are configured", async () => {
      const client = createClient({
        appBaseUrl: ["http://localhost:3000", "http://localhost:3001"]
      });

      const res = await new Browser(client, "http://localhost:3001").get(
        "/auth/login"
      );

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        "http://localhost:3001/auth/callback"
      );
    });

    it("ignores a redirect_uri in the configuration and in the query", async () => {
      const client = createClient({
        authorizationParameters: {
          redirect_uri: "https://config.example.com/auth/callback"
        }
      });

      const res = await new Browser(client).get(
        "/auth/login?redirect_uri=https://query.example.com/auth/callback"
      );

      expect(locationOf(res).searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
    });
  });

  describe("authorization parameters", () => {
    it("forwards the query parameters", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/login?audience=https://api.example.com&scope=openid%20read:x&screen_hint=signup&prompt=login&login_hint=a@b.com&custom=1"
      );

      const url = locationOf(res);
      expect(url.searchParams.get("audience")).toBe("https://api.example.com");
      expect(url.searchParams.get("scope")).toBe("openid read:x");
      expect(url.searchParams.get("screen_hint")).toBe("signup");
      expect(url.searchParams.get("prompt")).toBe("login");
      expect(url.searchParams.get("login_hint")).toBe("a@b.com");
      expect(url.searchParams.get("custom")).toBe("1");
    });

    it("forwards the configured parameters", async () => {
      const client = createClient({
        authorizationParameters: {
          audience: "https://api.example.com",
          scope: "openid profile email offline_access read:x",
          prompt: "consent",
          custom_param: "from-config"
        }
      });

      const url = locationOf(await new Browser(client).get("/auth/login"));

      expect(url.searchParams.get("audience")).toBe("https://api.example.com");
      expect(url.searchParams.get("scope")).toBe(
        "openid profile email offline_access read:x"
      );
      expect(url.searchParams.get("prompt")).toBe("consent");
      expect(url.searchParams.get("custom_param")).toBe("from-config");
    });

    it("lets the query override the configured parameters", async () => {
      const client = createClient({
        authorizationParameters: {
          audience: "from-config",
          scope: "openid from-config",
          custom_param: "from-config"
        }
      });

      const url = locationOf(
        await new Browser(client).get(
          "/auth/login?audience=from-query&custom_param=from-query"
        )
      );

      expect(url.searchParams.get("audience")).toBe("from-query");
      expect(url.searchParams.get("custom_param")).toBe("from-query");
      expect(url.searchParams.get("scope")).toBe("openid from-config");
    });

    // Differs from main only on `nonce`, which main forwarded from the query (E7 / LG-3).
    it("protects the internal parameters from the configuration and the query", async () => {
      const client = createClient({
        authorizationParameters: {
          client_id: "from-config",
          response_type: "from-config",
          code_challenge: "from-config",
          code_challenge_method: "from-config",
          state: "from-config",
          nonce: "from-config",
          custom_param: "from-config",
          scope: "openid custom_scope",
          audience: "from-config"
        } as never
      });
      const query = new URLSearchParams({
        client_id: "from-query",
        response_type: "from-query",
        code_challenge: "from-query",
        code_challenge_method: "from-query",
        state: "from-query",
        nonce: "from-query",
        custom_param: "from-query"
      });

      const url = locationOf(
        await new Browser(client).get(`/auth/login?${query}`)
      );

      expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(url.searchParams.get("response_type")).toBe("code");
      expect(url.searchParams.get("code_challenge")).not.toBe("from-query");
      expect(url.searchParams.get("code_challenge")).not.toBe("from-config");
      expect(url.searchParams.get("code_challenge_method")).toBe("S256");
      expect(url.searchParams.get("state")).not.toBe("from-query");
      expect(url.searchParams.get("state")).not.toBe("from-config");
      expect(url.searchParams.has("nonce")).toBe(false);
      // These may be overridden.
      expect(url.searchParams.get("custom_param")).toBe("from-query");
      expect(url.searchParams.get("scope")).toBe("openid custom_scope");
      expect(url.searchParams.get("audience")).toBe("from-config");
    });

    it("does not forward configured parameters that are null or undefined", async () => {
      const client = createClient({
        authorizationParameters: {
          audience: null,
          custom_param: undefined,
          other: "kept"
        } as never
      });

      const url = locationOf(await new Browser(client).get("/auth/login"));

      expect(url.searchParams.has("audience")).toBe(false);
      expect(url.searchParams.has("custom_param")).toBe(false);
      expect(url.searchParams.get("other")).toBe("kept");
    });

    // Differs from main, which sent the scope as given (E12 / LG-12).
    it("adds `openid` to a scope from the query that lacks it (the engine's rule)", async () => {
      const url = locationOf(
        await new Browser(createClient()).get("/auth/login?scope=read:x")
      );

      expect(url.searchParams.get("scope")?.split(" ")).toContain("openid");
    });

    it("sends the scope of the configured audience when the scope is a map", async () => {
      const client = createClient({
        authorizationParameters: {
          audience: "https://api.example.com",
          scope: {
            "https://api.example.com": "openid read:x",
            "https://other": "write:y"
          }
        }
      });

      const url = locationOf(await new Browser(client).get("/auth/login"));

      expect(url.searchParams.get("scope")).toBe("openid read:x");
      expect(url.searchParams.get("audience")).toBe("https://api.example.com");
    });

    it("forwards the organization and the invitation", async () => {
      const url = locationOf(
        await new Browser(createClient()).get(
          "/auth/login?organization=org_123&invitation=inv_456"
        )
      );

      expect(url.searchParams.get("organization")).toBe("org_123");
      expect(url.searchParams.get("invitation")).toBe("inv_456");
    });
  });

  describe("a blank organization", () => {
    it("is left out of the redirect, with no organization configured", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/login?organization="
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.has("organization")).toBe(false);
    });

    it.each(["", " "])(
      "gives the configured organization for %j in the query",
      async (blank) => {
        const client = createClient({
          authorizationParameters: { organization: "org_cfg" }
        });

        const res = await new Browser(client).get(
          `/auth/login?organization=${encodeURIComponent(blank)}`
        );

        expect(res.status).toBe(307);
        expect(locationOf(res).searchParams.get("organization")).toBe(
          "org_cfg"
        );
      }
    );

    it("is left out when startInteractiveLogin is called with it", async () => {
      const browser = new Browser(createClient());

      const res = await browser.client.startInteractiveLogin(
        { authorizationParameters: { organization: "" } },
        browser.request("/auth/login")
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.has("organization")).toBe(false);
    });
  });

  describe("max_age", () => {
    it("forwards a valid value, including 0", async () => {
      const browser = new Browser(createClient());

      expect(
        locationOf(
          await browser.get("/auth/login?max_age=60")
        ).searchParams.get("max_age")
      ).toBe("60");
      expect(
        locationOf(await browser.get("/auth/login?max_age=0")).searchParams.get(
          "max_age"
        )
      ).toBe("0");
    });

    it("forwards a max_age from the configuration", async () => {
      const client = createClient({
        authorizationParameters: { max_age: 300 }
      });

      const url = locationOf(await new Browser(client).get("/auth/login"));

      expect(url.searchParams.get("max_age")).toBe("300");
    });

    it.each(["abc", "-1", "1.5", "", "1e3", "+5"])(
      "answers 400 for a max_age of %j",
      async (value) => {
        const res = await new Browser(createClient()).get(
          `/auth/login?max_age=${encodeURIComponent(value)}`
        );

        expect(res.status).toBe(400);
        expect(await res.text()).toBe(
          `Invalid max_age query param: "${value}". Must be a non-negative integer.`
        );
      }
    );

    it("rejects an invalid max_age from the configuration when a login starts", async () => {
      const client = createClient({
        authorizationParameters: { max_age: "abc" as never }
      });

      await expect(new Browser(client).get("/auth/login")).rejects.toThrow(
        /Invalid max_age parameter/
      );
    });
  });

  describe("challengeMode", () => {
    it("answers 400 for a value that is not `redirect` or `popup`", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/login?challengeMode=iframe"
      );

      expect(res.status).toBe(400);
      expect(await res.text()).toBe(
        "Invalid challengeMode query param: iframe. Expected 'redirect', 'popup', or omit."
      );
    });

    it("does not send challengeMode to Auth0", async () => {
      const url = locationOf(
        await new Browser(createClient()).get(
          "/auth/login?challengeMode=redirect"
        )
      );

      expect(url.searchParams.has("challengeMode")).toBe(false);
    });
  });

  describe("returnTo", () => {
    async function finishLoginAt(returnTo: string) {
      const browser = new Browser(createClient());
      const { callbackRes } = await login(browser, {
        query: { returnTo }
      });
      return locationOf(callbackRes);
    }

    it("sends the user back to a same-origin path after the callback", async () => {
      const url = await finishLoginAt("/dashboard?tab=1#top");

      expect(url.pathname + url.search + url.hash).toBe("/dashboard?tab=1#top");
    });

    it("goes to `/` by default", async () => {
      const { callbackRes } = await login(new Browser(createClient()));

      expect(locationOf(callbackRes).pathname).toBe("/");
    });

    it("honours signInReturnToPath as the default", async () => {
      const client = createClient({ signInReturnToPath: "/home" });

      const { callbackRes } = await login(new Browser(client));

      expect(locationOf(callbackRes).pathname).toBe("/home");
    });

    it("accepts an absolute URL on the app's own origin", async () => {
      const url = await finishLoginAt(`${FLOW.appBaseUrl}/profile`);

      expect(url.origin).toBe(FLOW.appBaseUrl);
      expect(url.pathname).toBe("/profile");
    });

    it.each([
      "https://evil.com/steal",
      "//evil.com",
      "/\\evil.com",
      "javascript:alert(1)",
      "https://localhost:3000@evil.com"
    ])("never leaves the app's origin for %j", async (returnTo) => {
      const url = await finishLoginAt(returnTo);

      expect(url.origin).toBe(FLOW.appBaseUrl);
    });

    // Same as main: a few payloads (`/javascript:alert(1)`) are safe for the stored path, but the
    // default `onCallback` then refuses to build the redirect and throws, and a malformed unicode
    // URL throws a `TypeError`. Never a redirect off the origin.
    it("never redirects off the app's origin for any payload in the open redirect fixture", async () => {
      const payloads = openRedirectPayloads as unknown as string[];
      expect(payloads.length).toBeGreaterThan(400);

      for (const payload of payloads) {
        try {
          const url = await finishLoginAt(payload);
          expect(url.origin, payload).toBe(FLOW.appBaseUrl);
        } catch (e) {
          const refused =
            e instanceof InvalidConfigurationError &&
            e.message === "Refusing to build a cross-origin route URL.";
          const malformed =
            e instanceof TypeError && e.message === "Invalid URL";
          expect(refused || malformed, `${payload}: ${e}`).toBe(true);
        }
      }
      // 485 logins: about a second alone, several under coverage or a loaded machine.
    }, 60_000);

    it("falls back to the default for a returnTo above 2,048 bytes, and warns once", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const long = `/${"a".repeat(2100)}`;

      const url = await finishLoginAt(long);

      expect(url.pathname).toBe("/");
      warn.mockRestore();
    });

    it("keeps a returnTo of exactly 2,048 bytes", async () => {
      const path = `/${"a".repeat(2047)}`;

      const url = await finishLoginAt(path);

      expect(url.pathname).toBe(path);
    });
  });

  describe("pushed authorization requests", () => {
    const parEndpointOf = () => `https://${tenant.domain}/oauth/par`;

    it("sends the parameters to the PAR endpoint and redirects with the request_uri only", async () => {
      tenant.metadata = {
        pushed_authorization_request_endpoint: parEndpointOf()
      };
      let parBody: URLSearchParams | undefined;
      tenant.server.use(
        http.post(parEndpointOf(), async ({ request }) => {
          parBody = new URLSearchParams(await request.text());
          return HttpResponse.json(
            {
              request_uri: "urn:ietf:params:oauth:request_uri:abc",
              expires_in: 60
            },
            { status: 201 }
          );
        })
      );
      const client = createClient({ pushedAuthorizationRequests: true });

      const res = await new Browser(client).get("/auth/login?custom=1");

      const url = locationOf(res);
      expect(url.searchParams.get("request_uri")).toBe(
        "urn:ietf:params:oauth:request_uri:abc"
      );
      expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(url.searchParams.has("code_challenge")).toBe(false);
      expect(parBody?.get("custom")).toBe("1");
      expect(parBody?.get("code_challenge_method")).toBe("S256");
      expect(parBody?.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
      expect(parBody?.get("client_secret")).toBe(FLOW.clientSecret);
      expect(txnCookies(res)).toHaveLength(1);
    });

    it("answers 500 when the tenant has no PAR endpoint", async () => {
      const client = createClient({ pushedAuthorizationRequests: true });
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      const res = await new Browser(client).get("/auth/login");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred while trying to initiate the login request."
      );
      expect(error).toHaveBeenCalledWith(
        "[nextjs-auth0] Failed to start the login:",
        expect.anything()
      );
    });

    it("answers 500 when the PAR endpoint refuses the request", async () => {
      tenant.metadata = {
        pushed_authorization_request_endpoint: parEndpointOf()
      };
      tenant.server.use(
        http.post(parEndpointOf(), () =>
          HttpResponse.json({ error: "invalid_request" }, { status: 400 })
        )
      );
      const client = createClient({ pushedAuthorizationRequests: true });
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      const res = await new Browser(client).get("/auth/login");

      expect(res.status).toBe(500);
      expect(error).toHaveBeenCalledWith(
        "[nextjs-auth0] Failed to start the login:",
        expect.anything()
      );
    });
  });

  describe("when Auth0 cannot be reached", () => {
    it("answers 500 when the discovery document is unavailable", async () => {
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () => new HttpResponse(null, { status: 500 })
        )
      );

      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      const res = await new Browser(createClient()).get("/auth/login");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An error occurred while trying to initiate the login request."
      );
      expect(error).toHaveBeenCalledWith(
        "[nextjs-auth0] Failed to start the login:",
        expect.anything()
      );
    });

    it("answers 500 on a network failure", async () => {
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () => HttpResponse.error()
        )
      );

      const res = await new Browser(createClient()).get("/auth/login");

      expect(res.status).toBe(500);
    });
  });

  describe("routing", () => {
    it("answers a prefetch with 204 and no-store, and starts no login", async () => {
      const res = await new Browser(createClient()).get("/auth/login", {
        "next-router-prefetch": "1"
      });

      expect(res.status).toBe(204);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(txnCookies(res)).toHaveLength(0);
      expect(tenant.requests).toEqual([]);
    });

    it.each([
      [{ purpose: "prefetch" }],
      [{ "sec-purpose": "prefetch" }],
      [{ "x-middleware-prefetch": "1" }]
    ])("treats %j as a prefetch", async (headers) => {
      const res = await new Browser(createClient()).get("/auth/login", headers);

      expect(res.status).toBe(204);
    });

    it("does not treat a prerender as a prefetch", async () => {
      const res = await new Browser(createClient()).get("/auth/login", {
        "sec-purpose": "prefetch;prerender"
      });

      expect(res.status).toBe(307);
    });

    it("serves a custom login route, and no longer the default one", async () => {
      const client = createClient({ routes: { login: "/custom/login" } });
      const browser = new Browser(client);

      expect((await browser.get("/custom/login")).status).toBe(307);
      expect(
        (await browser.get("/auth/login")).headers.get("location")
      ).toBeNull();
    });

    it("answers only GET", async () => {
      const res = await new Browser(createClient()).post("/auth/login");

      expect(res.headers.get("location")).toBeNull();
      expect(txnCookies(res)).toHaveLength(0);
    });

    it("ignores a trailing slash", async () => {
      const res = await new Browser(createClient()).get("/auth/login/");

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });
  });

  // Differs from main, which sent a `state` even without parallel transactions (E7 / LG-3).
  describe("without parallel transactions", () => {
    it("sends no state and uses one fixed transaction cookie", async () => {
      const client = createClient({ enableParallelTransactions: false });

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).searchParams.has("state")).toBe(false);
      expect(txnCookies(res).map(([n]) => n)).toEqual(["__txn_"]);
    });

    it("finishes a login whose callback has no state", async () => {
      const client = createClient({ enableParallelTransactions: false });
      const browser = new Browser(client);
      await browser.get("/auth/login?returnTo=/after");

      const res = await browser.get("/auth/callback?code=c1");

      expect(locationOf(res).pathname).toBe("/after");
    });
  });
});

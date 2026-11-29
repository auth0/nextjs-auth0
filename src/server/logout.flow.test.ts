import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  TokenRevocationError,
  TokenRevocationErrorCode
} from "../errors/index.js";
import openRedirectPayloads from "../test/fixtures/open-redirect-payloads.json" with { type: "json" };
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import type { Auth0ClientOptions } from "./types/options.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const defaultTokenResponse = tenant.tokenResponse;
afterEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
});

const TXN = "__txn_";
const OIDC_NOT_SUPPORTED =
  "OIDC RP-Initiated Logout is not supported by the authorization server. Enable it or use a different logout strategy.";
const DISCOVERY_FAILED =
  "An error occurred while trying to initiate the logout request.";

/** Records the requests the tenant's revocation endpoint receives. */
function trackRevocations(
  domain: string = tenant.domain,
  respond: () => Response = () => new HttpResponse(null)
) {
  const bodies: URLSearchParams[] = [];
  tenant.server.use(
    http.post(`https://${domain}/oauth/revoke`, async ({ request }) => {
      bodies.push(new URLSearchParams(await request.text()));
      return respond();
    })
  );
  return bodies;
}

/** Makes the tenant's discovery answer 500, for a host that was not asked yet. */
function breakDiscovery(domain: string = tenant.domain) {
  tenant.server.use(
    http.get(
      `https://${domain}/.well-known/openid-configuration`,
      () => new HttpResponse(null, { status: 500 })
    )
  );
}

/**
 * Logs a user in through the flow. `tokens` changes what the tenant answers at the callback:
 * `refreshToken: null` leaves out the refresh token. `idToken` is the one the login issued.
 */
async function loggedIn(
  options: Partial<Auth0ClientOptions> = {},
  tokens: { refreshToken?: string | null } = {},
  browserArgs: { baseUrl?: string; basePath?: string } = {}
) {
  const issued = { idToken: "" };
  tenant.tokenResponse = async (call) => {
    const body = (await defaultTokenResponse(call)) as Record<string, unknown>;
    issued.idToken = body.id_token as string;
    if (tokens.refreshToken === null) {
      delete body.refresh_token;
    } else if (tokens.refreshToken !== undefined) {
      body.refresh_token = tokens.refreshToken;
    }
    return body;
  };
  const client = createClient(options);
  const browser = new Browser(
    client,
    browserArgs.baseUrl ?? FLOW.appBaseUrl,
    browserArgs.basePath ?? ""
  );
  await login(browser);
  expect(browser.cookieNames.length).toBeGreaterThan(0);
  return { client, browser, issued };
}

const sessionCookieNames = (browser: Browser) =>
  browser.cookieNames.filter((n) => n.startsWith("__session"));

/**
 * The cookies with this name prefix that a response deletes (empty value, `Max-Age=0`). `setCookies`
 * cannot be used: it drops an empty value and a zero `Max-Age`.
 */
function deletions(res: Response, prefix: string) {
  const out: [string, { path?: string; domain?: string }][] = [];
  for (const header of res.headers.getSetCookie()) {
    const [pair, ...attributes] = header.split(/;\s*/);
    const [name, value] = pair.split("=");
    if (!name.startsWith(prefix) || value !== "") continue;
    const attr = (key: string) =>
      attributes
        .find((a) => a.toLowerCase().startsWith(`${key}=`))
        ?.slice(key.length + 1);
    if (attr("max-age") !== "0") continue;
    out.push([name, { path: attr("path"), domain: attr("domain") }]);
  }
  return out;
}

const revokeRequests = () =>
  tenant.requests.filter((r) => r.includes("/oauth/revoke"));

describe("GET /auth/logout", () => {
  describe("the redirect to Auth0 (strategy auto)", () => {
    it("redirects to the OIDC logout endpoint with the client id and the app as the return URL", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.pathname).toBe("/oidc/logout");
      expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        FLOW.appBaseUrl
      );
    });

    it("sends the ID token of the session as the hint", async () => {
      const { browser, issued } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout"));

      expect(issued.idToken).toBeTruthy();
      expect(url.searchParams.get("id_token_hint")).toBe(issued.idToken);
    });

    // Differs from main: LO-1 main sent `logout_hint` (the sid) next to `id_token_hint`.
    it("sends one hint, the ID token, and not the sid as well", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.has("id_token_hint")).toBe(true);
      expect(url.searchParams.has("logout_hint")).toBe(false);
    });

    it("uses returnTo as the post logout redirect URI", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(
        await browser.get(
          `/auth/logout?returnTo=${encodeURIComponent(`${FLOW.appBaseUrl}/some-other-page`)}`
        )
      );

      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/some-other-page`
      );
    });

    it("passes a relative returnTo on as it is", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout?returnTo=/bye"));

      expect(url.searchParams.get("post_logout_redirect_uri")).toBe("/bye");
    });

    it("falls back to the app base URL for an empty returnTo", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout?returnTo="));

      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        FLOW.appBaseUrl
      );
    });

    it("uses the app base URL of the request when appBaseUrl is not configured", async () => {
      const { browser } = await loggedIn(
        { appBaseUrl: undefined },
        {},
        { baseUrl: "http://myapp.example.com:4000" }
      );

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        "http://myapp.example.com:4000"
      );
    });

    it("uses the configured appBaseUrl that matches the request, when several are configured", async () => {
      const { browser } = await loggedIn(
        { appBaseUrl: ["http://localhost:3000", "http://localhost:3001"] },
        {},
        { baseUrl: "http://localhost:3001" }
      );

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        "http://localhost:3001"
      );
    });

    it("forwards state", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(
        await browser.get("/auth/logout?state=my-opaque-state&returnTo=/x")
      );

      expect(url.searchParams.get("state")).toBe("my-opaque-state");
      expect(url.searchParams.get("post_logout_redirect_uri")).toBe("/x");
    });

    it("sends no state when there is none", async () => {
      const { browser } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.has("state")).toBe(false);
    });

    it("answers with no-cache headers", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      expect(res.headers.get("cache-control")).toContain("no-cache");
      expect(res.headers.get("cache-control")).toContain("no-store");
    });
  });

  describe("the hint", () => {
    it("sends the ID token when includeIdTokenHintInOIDCLogoutUrl is true", async () => {
      const { browser, issued } = await loggedIn({
        includeIdTokenHintInOIDCLogoutUrl: true
      });

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.get("id_token_hint")).toBe(issued.idToken);
    });

    it("sends the session id as logout_hint, and no ID token, when includeIdTokenHintInOIDCLogoutUrl is false", async () => {
      const { browser } = await loggedIn({
        includeIdTokenHintInOIDCLogoutUrl: false
      });

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.get("logout_hint")).toBe(FLOW.sid);
    });

    // Same on main: with no sid anywhere there is nothing to send but the ID token.
    it("sends only the ID token when the ID token has no sid", async () => {
      tenant.idTokenClaims = { sid: undefined };
      const { browser, issued } = await loggedIn();

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.get("id_token_hint")).toBe(issued.idToken);
      expect(url.searchParams.has("logout_hint")).toBe(false);
    });

    it("sends no hint when the ID token has no sid and the ID token is turned off", async () => {
      tenant.idTokenClaims = { sid: undefined };
      const { browser } = await loggedIn({
        includeIdTokenHintInOIDCLogoutUrl: false
      });

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
    });

    it("sends no hint when there is no session", async () => {
      const url = locationOf(
        await new Browser(createClient()).get("/auth/logout")
      );

      expect(url.pathname).toBe("/oidc/logout");
      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
        FLOW.appBaseUrl
      );
    });

    it("sends no hint when there is no session, also with the ID token turned off", async () => {
      const url = locationOf(
        await new Browser(
          createClient({ includeIdTokenHintInOIDCLogoutUrl: false })
        ).get("/auth/logout")
      );

      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
    });

    it("sends no hint for a session cookie that cannot be read, and deletes it", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__session", "not-a-valid-session");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(revokeRequests()).toEqual([]);
    });
  });

  describe("returnTo", () => {
    // `returnTo` is not checked by the SDK: Auth0 compares it with the Allowed Logout URLs. What the
    // SDK guarantees is that the response always redirects to the tenant and never to the value.
    it.each([
      "https://evil.example.com/steal",
      "//evil.example.com",
      "/\\evil.example.com",
      "javascript:alert(1)",
      "http://localhost:3000@evil.example.com"
    ])("redirects to the tenant, never to returnTo=%s", async (returnTo) => {
      const { browser } = await loggedIn();

      const res = await browser.get(
        `/auth/logout?returnTo=${encodeURIComponent(returnTo)}`
      );

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.pathname).toBe("/oidc/logout");
      expect(url.searchParams.get("post_logout_redirect_uri")).toBe(returnTo);
    });

    it("keeps every payload of the open redirect fixture inside the query of the tenant URL", async () => {
      const payloads = openRedirectPayloads as unknown as string[];
      expect(payloads.length).toBeGreaterThan(400);
      const browser = new Browser(createClient());

      for (const payload of payloads) {
        const res = await browser.get(
          `/auth/logout?returnTo=${encodeURIComponent(payload)}`
        );
        expect(res.status, payload).toBe(307);
        const url = locationOf(res);
        expect(url.origin, payload).toBe(`https://${tenant.domain}`);
        expect(url.pathname, payload).toBe("/oidc/logout");
        expect(url.searchParams.get("post_logout_redirect_uri"), payload).toBe(
          payload
        );
      }
      // 485 requests: slow under coverage or a loaded machine.
    }, 60_000);

    it("keeps the return URL of the v2 endpoint inside the tenant URL", async () => {
      const browser = new Browser(createClient({ logoutStrategy: "v2" }));

      const url = locationOf(
        await browser.get(
          `/auth/logout?returnTo=${encodeURIComponent("https://evil.example.com/x")}`
        )
      );

      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.pathname).toBe("/v2/logout");
      expect(url.searchParams.get("returnTo")).toBe(
        "https://evil.example.com/x"
      );
    });
  });

  describe("federated", () => {
    it("is off when the parameter is absent", async () => {
      const url = locationOf(
        await new Browser(createClient()).get("/auth/logout")
      );

      expect(url.searchParams.has("federated")).toBe(false);
    });

    it.each(["/auth/logout?federated", "/auth/logout?federated=true"])(
      "is on for %s, as an empty parameter",
      async (path) => {
        const url = locationOf(await new Browser(createClient()).get(path));

        expect(url.searchParams.has("federated")).toBe(true);
        expect(url.searchParams.get("federated")).toBe("");
      }
    );

    it("is on for any value but false", async () => {
      const url = locationOf(
        await new Browser(createClient()).get("/auth/logout?federated=0")
      );

      expect(url.searchParams.has("federated")).toBe(true);
    });

    it("is off for federated=false", async () => {
      const url = locationOf(
        await new Browser(createClient()).get("/auth/logout?federated=false")
      );

      expect(url.searchParams.has("federated")).toBe(false);
    });

    it("is on in the v2 URL too", async () => {
      const url = locationOf(
        await new Browser(createClient({ logoutStrategy: "v2" })).get(
          "/auth/logout?federated&returnTo=/custom"
        )
      );

      expect(url.pathname).toBe("/v2/logout");
      expect(url.searchParams.has("federated")).toBe(true);
      expect(url.searchParams.get("returnTo")).toBe("/custom");
    });
  });

  describe("logoutStrategy", () => {
    describe("v2", () => {
      it("always uses /v2/logout, with client_id and returnTo", async () => {
        const { browser } = await loggedIn({ logoutStrategy: "v2" });

        const res = await browser.get("/auth/logout");

        expect(res.status).toBe(307);
        const url = locationOf(res);
        expect(url.origin).toBe(`https://${tenant.domain}`);
        expect(url.pathname).toBe("/v2/logout");
        expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
        expect(url.searchParams.get("returnTo")).toBe(FLOW.appBaseUrl);
        expect(url.searchParams.has("post_logout_redirect_uri")).toBe(false);
      });

      it("sends no hint", async () => {
        const { browser } = await loggedIn({ logoutStrategy: "v2" });

        const url = locationOf(await browser.get("/auth/logout"));

        expect(url.searchParams.has("id_token_hint")).toBe(false);
        expect(url.searchParams.has("logout_hint")).toBe(false);
      });

      it("is not changed by includeIdTokenHintInOIDCLogoutUrl", async () => {
        const { browser } = await loggedIn({
          logoutStrategy: "v2",
          includeIdTokenHintInOIDCLogoutUrl: false
        });

        const url = locationOf(await browser.get("/auth/logout"));

        expect(url.pathname).toBe("/v2/logout");
        expect(url.searchParams.has("id_token_hint")).toBe(false);
        expect(url.searchParams.has("logout_hint")).toBe(false);
      });

      it("does not forward state", async () => {
        const url = locationOf(
          await new Browser(createClient({ logoutStrategy: "v2" })).get(
            "/auth/logout?state=my-opaque-state"
          )
        );

        expect(url.searchParams.has("state")).toBe(false);
      });

      it("keeps a wildcard returnTo as it is", async () => {
        const wildcard = "http://localhost:3000/*/about";

        const url = locationOf(
          await new Browser(createClient({ logoutStrategy: "v2" })).get(
            `/auth/logout?returnTo=${encodeURIComponent(wildcard)}`
          )
        );

        expect(url.searchParams.get("returnTo")).toBe(wildcard);
      });

      it("uses /v2/logout although the tenant has an end_session_endpoint", async () => {
        const url = locationOf(
          await new Browser(createClient({ logoutStrategy: "v2" })).get(
            "/auth/logout"
          )
        );

        expect(url.pathname).toBe("/v2/logout");
      });
    });

    describe("oidc", () => {
      it("uses the OIDC logout endpoint", async () => {
        const { browser } = await loggedIn({ logoutStrategy: "oidc" });

        const url = locationOf(await browser.get("/auth/logout"));

        expect(url.pathname).toBe("/oidc/logout");
        expect(url.searchParams.has("id_token_hint")).toBe(true);
      });

      it("forwards state", async () => {
        const url = locationOf(
          await new Browser(createClient({ logoutStrategy: "oidc" })).get(
            `/auth/logout?returnTo=${encodeURIComponent(FLOW.appBaseUrl)}&state=my-opaque-state`
          )
        );

        expect(url.searchParams.get("state")).toBe("my-opaque-state");
        expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
          FLOW.appBaseUrl
        );
      });

      it("answers 500 when the tenant has no end_session_endpoint", async () => {
        tenant.metadata = { end_session_endpoint: undefined };

        const res = await new Browser(
          createClient({ logoutStrategy: "oidc" })
        ).get("/auth/logout");

        expect(res.status).toBe(500);
        expect(await res.text()).toBe(OIDC_NOT_SUPPORTED);
      });

      it("answers 500 when the end_session_endpoint is null", async () => {
        tenant.metadata = { end_session_endpoint: null };

        const res = await new Browser(
          createClient({ logoutStrategy: "oidc" })
        ).get("/auth/logout");

        expect(res.status).toBe(500);
        expect(await res.text()).toBe(OIDC_NOT_SUPPORTED);
      });

      // Differs from main: LO-3 the engine revokes the refresh token before it finds that the logout
      // endpoint is missing; main answered 500 without revoking.
      it("revokes the refresh token before it answers 500 for a tenant with no end_session_endpoint", async () => {
        tenant.metadata = { end_session_endpoint: undefined };
        const revocations = trackRevocations();
        const { browser } = await loggedIn({ logoutStrategy: "oidc" });

        const res = await browser.get("/auth/logout");

        expect(res.status).toBe(500);
        expect(revocations).toHaveLength(1);
      });

      it("deletes the session and the transaction cookies when it answers 500", async () => {
        tenant.metadata = { end_session_endpoint: undefined };
        const { browser } = await loggedIn({ logoutStrategy: "oidc" });
        await browser.get("/auth/login");
        expect(browser.cookieNames.some((n) => n.startsWith(TXN))).toBe(true);

        const res = await browser.get("/auth/logout");

        expect(res.status).toBe(500);
        expect(sessionCookieNames(browser)).toEqual([]);
        expect(browser.cookieNames.filter((n) => n.startsWith(TXN))).toEqual(
          []
        );
      });
    });

    describe("auto", () => {
      it("uses the OIDC endpoint when the tenant has end_session_endpoint", async () => {
        const url = locationOf(
          await new Browser(createClient({ logoutStrategy: "auto" })).get(
            "/auth/logout"
          )
        );

        expect(url.pathname).toBe("/oidc/logout");
      });

      it.each([
        ["missing", undefined],
        ["null", null]
      ])(
        "falls back to /v2/logout when the end_session_endpoint is %s",
        async (_name, value) => {
          tenant.metadata = { end_session_endpoint: value };
          const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

          const res = await new Browser(createClient()).get(
            "/auth/logout?returnTo=/bye"
          );

          expect(res.status).toBe(307);
          const url = locationOf(res);
          expect(url.origin).toBe(`https://${tenant.domain}`);
          expect(url.pathname).toBe("/v2/logout");
          expect(url.searchParams.get("client_id")).toBe(FLOW.clientId);
          expect(url.searchParams.get("returnTo")).toBe("/bye");
          warn.mockRestore();
        }
      );

      it("warns that RP-initiated logout is not enabled when it falls back", async () => {
        tenant.metadata = { end_session_endpoint: undefined };
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        await new Browser(createClient()).get("/auth/logout");

        expect(warn).toHaveBeenCalledWith(
          expect.stringContaining(
            "The Auth0 client does not have RP-initiated logout enabled, the user will be redirected to the `/v2/logout` endpoint instead."
          )
        );
        warn.mockRestore();
      });

      it("does not warn when the OIDC endpoint is used", async () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        await new Browser(createClient()).get("/auth/logout");

        expect(warn).not.toHaveBeenCalled();
        warn.mockRestore();
      });

      it("keeps the federated parameter on the fallback", async () => {
        tenant.metadata = { end_session_endpoint: undefined };
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        const url = locationOf(
          await new Browser(createClient()).get("/auth/logout?federated")
        );

        expect(url.pathname).toBe("/v2/logout");
        expect(url.searchParams.has("federated")).toBe(true);
        warn.mockRestore();
      });

      it("forwards state to the OIDC endpoint", async () => {
        const url = locationOf(
          await new Browser(createClient()).get(
            "/auth/logout?state=my-opaque-state"
          )
        );

        expect(url.pathname).toBe("/oidc/logout");
        expect(url.searchParams.get("state")).toBe("my-opaque-state");
      });

      it("cleans up the session on the fallback too", async () => {
        tenant.metadata = { end_session_endpoint: undefined };
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
        const { browser } = await loggedIn();

        const res = await browser.get("/auth/logout");

        expect(locationOf(res).pathname).toBe("/v2/logout");
        expect(sessionCookieNames(browser)).toEqual([]);
        warn.mockRestore();
      });
    });

    it.each(["auto", "oidc", "v2"] as const)(
      "deletes the session cookie and sets no-cache headers with %s",
      async (logoutStrategy) => {
        const { browser } = await loggedIn({ logoutStrategy });

        const res = await browser.get("/auth/logout");

        expect(res.status).toBe(307);
        expect(deletions(res, "__session").length).toBeGreaterThan(0);
        expect(sessionCookieNames(browser)).toEqual([]);
        expect(res.headers.get("cache-control")).toContain("no-cache");
      }
    );
  });

  describe("discovery fails", () => {
    it("answers 500 with the logout text", async () => {
      breakDiscovery();

      const res = await new Browser(createClient()).get("/auth/logout");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(DISCOVERY_FAILED);
    });

    it("answers 500 with the same text for the v2 strategy", async () => {
      breakDiscovery();

      const res = await new Browser(createClient({ logoutStrategy: "v2" })).get(
        "/auth/logout"
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(DISCOVERY_FAILED);
    });

    it("deletes the session and the transaction cookies", async () => {
      const { browser } = await loggedIn();
      await browser.get("/auth/login");
      const domain = tenant.newDomain();
      // The same browser against a client for a tenant whose discovery is down.
      breakDiscovery(domain);
      const other = new Browser(createClient({ domain }), FLOW.appBaseUrl, "");
      for (const [name, value] of browser.cookies) {
        other.cookies.set(name, value);
      }

      const res = await other.get("/auth/logout");

      expect(res.status).toBe(500);
      expect(deletions(res, "__session").length).toBeGreaterThan(0);
      expect(deletions(res, TXN).length).toBeGreaterThan(0);
    });
  });

  describe("session cookies", () => {
    it("deletes the session cookie", async () => {
      const { browser } = await loggedIn();
      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);

      const res = await browser.get("/auth/logout");

      expect(deletions(res, "__session").length).toBeGreaterThan(0);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("deletes every chunk of a session that did not fit one cookie", async () => {
      tenant.idTokenClaims = {
        bio: Array.from({ length: 800 }, (_, i) =>
          (i * 7919).toString(36)
        ).join("")
      };
      const { browser } = await loggedIn();
      expect(sessionCookieNames(browser).length).toBeGreaterThan(1);

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("deletes a session cookie it holds although the session cannot be read", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__session__0", "garbage");
      browser.cookies.set("__session__1", "garbage");

      await browser.get("/auth/logout");

      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("deletes the cookie with the name, path and domain of the session cookie options", async () => {
      const { browser } = await loggedIn({
        session: {
          cookie: { name: "my_session", path: "/app", domain: "example.com" }
        }
      });
      expect(browser.cookieNames.some((n) => n.startsWith("my_session"))).toBe(
        true
      );

      const res = await browser.get("/auth/logout");

      const deleted = deletions(res, "my_session");
      expect(deleted.length).toBeGreaterThan(0);
      for (const [, cookie] of deleted) {
        expect(cookie.path).toBe("/app");
        expect(cookie.domain).toBe("example.com");
      }
      expect(
        browser.cookieNames.filter((n) => n.startsWith("my_session"))
      ).toEqual([]);
    });

    it("deletes the cookie without a domain when none is configured", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      const deleted = deletions(res, "__session");
      expect(deleted.length).toBeGreaterThan(0);
      for (const [, cookie] of deleted) {
        expect(cookie.path).toBe("/");
        expect(cookie.domain).toBeUndefined();
      }
    });

    it("leaves the cookies that are not the SDK's", async () => {
      const { browser } = await loggedIn();
      browser.cookies.set("other", "keep");

      const res = await browser.get("/auth/logout");

      expect(browser.cookieNames).toEqual(["other"]);
      expect(deletions(res, "other")).toEqual([]);
    });

    it("leaves no session behind: the next getSession is null", async () => {
      const { browser, client } = await loggedIn();
      expect(await client.getSession(browser.request("/"))).not.toBeNull();

      await browser.get("/auth/logout");

      expect(await client.getSession(browser.request("/"))).toBeNull();
    });

    it("logs out a user who is already logged out", async () => {
      const { browser } = await loggedIn();
      await browser.get("/auth/logout");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/oidc/logout");
      expect(locationOf(res).searchParams.has("id_token_hint")).toBe(false);
    });

    it("deletes the session of a user with no session cookie, as a no-op for the browser", async () => {
      const res = await new Browser(createClient()).get("/auth/logout");

      expect(res.status).toBe(307);
      expect(deletions(res, "__session").length).toBeGreaterThan(0);
    });
  });

  describe("transaction cookies", () => {
    it("deletes every transaction cookie", async () => {
      const { browser } = await loggedIn();
      await browser.get("/auth/login?returnTo=/one");
      await browser.get("/auth/login?returnTo=/two");
      expect(browser.cookieNames.filter((n) => n.startsWith(TXN))).toHaveLength(
        2
      );

      const res = await browser.get("/auth/logout");

      expect(deletions(res, TXN)).toHaveLength(2);
      expect(browser.cookieNames.filter((n) => n.startsWith(TXN))).toEqual([]);
    });

    it("deletes them when there is no session", async () => {
      const browser = new Browser(createClient());
      await browser.get("/auth/login");
      expect(browser.cookieNames.filter((n) => n.startsWith(TXN))).toHaveLength(
        1
      );

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(deletions(res, TXN)).toHaveLength(1);
      expect(browser.cookieNames).toEqual([]);
    });

    it("deletes no transaction cookie when there is none", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      expect(deletions(res, TXN)).toEqual([]);
    });

    it("deletes the cookies of the configured prefix and leaves the others", async () => {
      const client = createClient({
        transactionCookie: { prefix: "__my_txn_" }
      });
      const browser = new Browser(client);
      await browser.get("/auth/login");
      browser.cookies.set("__txn_default-prefix", "stays");

      const res = await browser.get("/auth/logout");

      expect(deletions(res, "__my_txn_")).toHaveLength(1);
      expect(browser.cookieNames).toEqual(["__txn_default-prefix"]);
    });

    it("deletes them with the path and domain of the transaction cookie options", async () => {
      const client = createClient({
        transactionCookie: { path: "/app", domain: "example.com" }
      });
      const browser = new Browser(client);
      await browser.get("/auth/login");

      const res = await browser.get("/auth/logout");

      const deleted = deletions(res, TXN);
      expect(deleted).toHaveLength(1);
      expect(deleted[0][1].path).toBe("/app");
      expect(deleted[0][1].domain).toBe("example.com");
    });
  });

  describe("a stateful session store", () => {
    function memoryStore() {
      const rows = new Map<string, unknown>();
      const deleted: string[] = [];
      return {
        rows,
        deleted,
        store: {
          get: async (id: string) => (rows.get(id) as never) ?? null,
          set: async (id: string, session: unknown) => {
            rows.set(id, session);
          },
          delete: async (id: string) => {
            deleted.push(id);
            rows.delete(id);
          }
        }
      };
    }

    it("deletes the row of the session and the cookie", async () => {
      const { rows, deleted, store } = memoryStore();
      const { browser } = await loggedIn({ sessionStore: store as never });
      expect(rows.size).toBe(1);
      const [id] = [...rows.keys()];

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(rows.size).toBe(0);
      expect(deleted).toContain(id);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("sends the ID token of the stored session as the hint", async () => {
      const { store } = memoryStore();
      const { browser, issued } = await loggedIn({
        sessionStore: store as never
      });

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.get("id_token_hint")).toBe(issued.idToken);
    });

    it("revokes the refresh token of the stored session", async () => {
      const { store } = memoryStore();
      const revocations = trackRevocations();
      const { browser } = await loggedIn({ sessionStore: store as never });

      await browser.get("/auth/logout");

      expect(revocations).toHaveLength(1);
      expect(revocations[0].get("token")).toBe("refresh-token-1");
    });

    it("redirects with no hint when the cookie points to a row that is gone", async () => {
      const { rows, store } = memoryStore();
      const { browser } = await loggedIn({ sessionStore: store as never });
      rows.clear();

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(sessionCookieNames(browser)).toEqual([]);
    });
  });

  describe("revoking the refresh token", () => {
    it("sends the refresh token to the revocation endpoint with the client credentials", async () => {
      const revocations = trackRevocations();
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(revocations).toHaveLength(1);
      expect(revocations[0].get("token")).toBe("refresh-token-1");
      expect(revocations[0].get("token_type_hint")).toBe("refresh_token");
      expect(revocations[0].get("client_id")).toBe(FLOW.clientId);
      expect(revocations[0].get("client_secret")).toBe(FLOW.clientSecret);
    });

    it("revokes the refresh token the tenant issued at login", async () => {
      const revocations = trackRevocations();
      const { browser } = await loggedIn({}, { refreshToken: "rotated-token" });

      await browser.get("/auth/logout");

      expect(revocations).toHaveLength(1);
      expect(revocations[0].get("token")).toBe("rotated-token");
    });

    it("does not call the revocation endpoint when the session has no refresh token", async () => {
      const revocations = trackRevocations();
      const { browser } = await loggedIn({}, { refreshToken: null });

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(revocations).toEqual([]);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("does not call the revocation endpoint when there is no session", async () => {
      const revocations = trackRevocations();

      const res = await new Browser(createClient()).get("/auth/logout");

      expect(res.status).toBe(307);
      expect(revocations).toEqual([]);
    });

    it("revokes with the v2 strategy too", async () => {
      const revocations = trackRevocations();
      const { browser } = await loggedIn({ logoutStrategy: "v2" });

      await browser.get("/auth/logout");

      expect(revocations).toHaveLength(1);
    });

    it.each([
      [
        "answers 500",
        () => HttpResponse.json({ error: "server_error" }, { status: 500 })
      ],
      [
        "answers 400",
        () => HttpResponse.json({ error: "invalid_request" }, { status: 400 })
      ],
      ["fails on the network", () => HttpResponse.error()]
    ])(
      "does not block the logout when the revocation %s",
      async (_name, respond) => {
        trackRevocations(tenant.domain, respond as () => Response);
        const { browser } = await loggedIn();

        const res = await browser.get("/auth/logout");

        expect(res.status).toBe(307);
        expect(locationOf(res).pathname).toBe("/oidc/logout");
        expect(sessionCookieNames(browser)).toEqual([]);
      }
    );

    // Differs from main: LO-4 main logged a `console.warn("[nextjs-auth0] Failed to revoke ...")`;
    // the engine swallows the error and nothing is logged.
    it("logs nothing when the revocation fails", async () => {
      trackRevocations(tenant.domain, () =>
        HttpResponse.json({ error: "server_error" }, { status: 500 })
      );
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      const { browser } = await loggedIn();

      await browser.get("/auth/logout");

      expect(warn).not.toHaveBeenCalled();
      expect(error).not.toHaveBeenCalled();
      warn.mockRestore();
      error.mockRestore();
    });

    it("does not revoke when the tenant does not advertise a revocation endpoint", async () => {
      tenant.metadata = { revocation_endpoint: undefined };
      const revocations = trackRevocations();
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(revocations).toEqual([]);
      expect(sessionCookieNames(browser)).toEqual([]);
    });
  });

  describe("a session past its absolute duration", () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it("counts as no session: no hint, no revocation, the cookie deleted", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const revocations = trackRevocations();
      const { browser } = await loggedIn({
        session: { absoluteDuration: 60, rolling: false }
      });
      vi.setSystemTime(Date.now() + 120_000);

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(revocations).toEqual([]);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("sends no hint with the ID token turned off either", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { browser } = await loggedIn({
        session: { absoluteDuration: 60, rolling: false },
        includeIdTokenHintInOIDCLogoutUrl: false
      });
      vi.setSystemTime(Date.now() + 120_000);

      const url = locationOf(await browser.get("/auth/logout"));

      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(url.searchParams.has("id_token_hint")).toBe(false);
    });
  });

  describe("base path and custom routes", () => {
    it("deletes the session and the transaction cookies on the base path", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const { browser } = await loggedIn({}, {}, { basePath: "/base-path" });
      await browser.get("/auth/login");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const sessionDeleted = deletions(res, "__session");
      expect(sessionDeleted.length).toBeGreaterThan(0);
      for (const [, cookie] of sessionDeleted) {
        expect(cookie.path).toBe("/base-path");
      }
      const txnDeleted = deletions(res, TXN);
      expect(txnDeleted).toHaveLength(1);
      expect(txnDeleted[0][1].path).toBe("/base-path");
      expect(browser.cookieNames).toEqual([]);
    });

    it("deletes the cookies on the explicit cookie path over the base path", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const { browser } = await loggedIn(
        { session: { cookie: { path: "/custom-path" } } },
        {},
        { basePath: "/base-path" }
      );

      const res = await browser.get("/auth/logout");

      const deleted = deletions(res, "__session");
      expect(deleted.length).toBeGreaterThan(0);
      for (const [, cookie] of deleted) {
        expect(cookie.path).toBe("/custom-path");
      }
    });

    it("deletes the cookies on the root path when there is no base path", async () => {
      const { browser } = await loggedIn();

      const res = await browser.get("/auth/logout");

      for (const [, cookie] of deletions(res, "__session")) {
        expect(cookie.path).toBe("/");
      }
    });

    it("answers at a custom logout route, and no longer at the default one", async () => {
      const { browser } = await loggedIn({
        routes: { logout: "/custom/logout" }
      });

      const custom = await browser.get("/custom/logout");

      expect(custom.status).toBe(307);
      expect(locationOf(custom).pathname).toBe("/oidc/logout");
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("leaves the session alone at the default route when the logout route is custom", async () => {
      const { browser } = await loggedIn({
        routes: { logout: "/custom/logout" }
      });

      const res = await browser.get("/auth/logout");

      expect(res.headers.get("location")).toBeNull();
      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);
    });
  });

  describe("Enterprise Connect", () => {
    const enterpriseOptions = {
      enterpriseConnect: true,
      authorizationParameters: { scope: "openid profile email" }
    } as const;

    it("is federated by default", async () => {
      const url = locationOf(
        await new Browser(createClient({ ...enterpriseOptions })).get(
          "/auth/logout"
        )
      );

      expect(url.pathname).toBe("/oidc/logout");
      expect(url.searchParams.has("federated")).toBe(true);
    });

    it("is federated with the v2 strategy too", async () => {
      const url = locationOf(
        await new Browser(
          createClient({ ...enterpriseOptions, logoutStrategy: "v2" })
        ).get("/auth/logout")
      );

      expect(url.pathname).toBe("/v2/logout");
      expect(url.searchParams.has("federated")).toBe(true);
    });

    it("keeps federated on for an explicit federated parameter", async () => {
      const url = locationOf(
        await new Browser(createClient({ ...enterpriseOptions })).get(
          "/auth/logout?federated"
        )
      );

      expect(url.searchParams.has("federated")).toBe(true);
    });

    it("lets federated=false turn it off", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      const url = locationOf(
        await new Browser(createClient({ ...enterpriseOptions })).get(
          "/auth/logout?federated=false"
        )
      );

      expect(url.searchParams.has("federated")).toBe(false);
      warn.mockRestore();
    });

    // Differs from main: LO-2 the engine warns that the enterprise IdP session stays active.
    it("warns when federated=false leaves the enterprise IdP session active", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      await new Browser(createClient({ ...enterpriseOptions })).get(
        "/auth/logout?federated=false"
      );

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "Enterprise Connect: logout() called with federated=false"
        )
      );
      warn.mockRestore();
    });

    it("deletes the session cookie the app wrote in onCallback", async () => {
      const browser = new Browser(createClient({ ...enterpriseOptions }));
      browser.cookies.set("__session", "app-owned-session");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(deletions(res, "__session").length).toBeGreaterThan(0);
      expect(browser.cookieNames).toEqual([]);
    });
  });

  describe("anonymous session cookies", () => {
    // Differs from main: LO-5 main left the `auth0_anon` cookies; the engine ends the anonymous
    // session on logout.
    it("deletes them when anonymousSession is enabled", async () => {
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: true } })
      );
      browser.cookies.set("auth0_anon", "anonymous-session");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(deletions(res, "auth0_anon").length).toBeGreaterThan(0);
      expect(browser.cookieNames).toEqual([]);
    });

    it("leaves them when anonymousSession is not enabled", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("auth0_anon", "anonymous-session");

      const res = await browser.get("/auth/logout");

      expect(deletions(res, "auth0_anon")).toEqual([]);
      expect(browser.cookieNames).toEqual(["auth0_anon"]);
    });
  });

  describe("resolver mode (multiple custom domains)", () => {
    it("uses the domain of the session for the URL and the revocation", async () => {
      const domain = tenant.domain;
      const revocations = trackRevocations(domain);
      const { browser, issued } = await loggedIn({ domain: () => domain });

      const res = await browser.get("/auth/logout");

      const url = locationOf(res);
      expect(url.origin).toBe(`https://${domain}`);
      expect(url.searchParams.get("id_token_hint")).toBe(issued.idToken);
      expect(revocations).toHaveLength(1);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    it("sends no hint, revokes nothing and keeps the session cookie of another domain", async () => {
      let domain = tenant.domain;
      const revocations = trackRevocations(domain);
      const { browser } = await loggedIn({ domain: () => domain });
      const otherDomain = tenant.newDomain();
      const otherRevocations = trackRevocations(otherDomain);
      domain = otherDomain;
      await browser.get("/auth/login");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${otherDomain}`);
      expect(url.searchParams.has("id_token_hint")).toBe(false);
      expect(url.searchParams.has("logout_hint")).toBe(false);
      expect(revocations).toEqual([]);
      expect(otherRevocations).toEqual([]);
      expect(deletions(res, "__session")).toEqual([]);
      expect(sessionCookieNames(browser).length).toBeGreaterThan(0);
    });

    it("deletes the transaction cookies although the session is another domain's", async () => {
      let domain = tenant.domain;
      const { browser } = await loggedIn({ domain: () => domain });
      domain = tenant.newDomain();
      await browser.get("/auth/login");
      expect(browser.cookieNames.some((n) => n.startsWith(TXN))).toBe(true);

      const res = await browser.get("/auth/logout");

      expect(deletions(res, TXN).length).toBeGreaterThan(0);
    });

    it("deletes the session cookie when there is no session", async () => {
      const domain = tenant.domain;
      const browser = new Browser(createClient({ domain: () => domain }));
      browser.cookies.set("__session", "garbage");

      const res = await browser.get("/auth/logout");

      expect(res.status).toBe(307);
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(locationOf(res).searchParams.has("id_token_hint")).toBe(false);
    });
  });
});

describe("revokeRefreshToken", () => {
  it("revokes the refresh token of the session at the revocation endpoint", async () => {
    const revocations = trackRevocations();
    const { browser, client } = await loggedIn();

    await client.revokeRefreshToken({ req: browser.request("/") });

    expect(revocations).toHaveLength(1);
    expect(revocations[0].get("token")).toBe("refresh-token-1");
    expect(revocations[0].get("token_type_hint")).toBe("refresh_token");
    expect(revocations[0].get("client_id")).toBe(FLOW.clientId);
    expect(revocations[0].get("client_secret")).toBe(FLOW.clientSecret);
  });

  it("keeps the session: it clears no cookie and the session is still there", async () => {
    trackRevocations();
    const { browser, client } = await loggedIn();

    await client.revokeRefreshToken({ req: browser.request("/") });

    expect(await client.getSession(browser.request("/"))).not.toBeNull();
  });

  it("throws a TokenRevocationError for a request with no session", async () => {
    const browser = new Browser(createClient());
    const client = browser.client;

    const error = await client
      .revokeRefreshToken({ req: browser.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(TokenRevocationError);
    expect(error.code).toBe(TokenRevocationErrorCode.MISSING_SESSION);
    expect(revokeRequests()).toEqual([]);
  });

  it("throws a TokenRevocationError when the session has no refresh token", async () => {
    const { browser, client } = await loggedIn({}, { refreshToken: null });

    const error = await client
      .revokeRefreshToken({ req: browser.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(TokenRevocationError);
    expect(error.code).toBe(TokenRevocationErrorCode.MISSING_REFRESH_TOKEN);
    expect(revokeRequests()).toEqual([]);
  });

  it("throws a TokenRevocationError when the refresh token is blank", async () => {
    const { browser, client } = await loggedIn({}, { refreshToken: "   " });

    const error = await client
      .revokeRefreshToken({ req: browser.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(TokenRevocationError);
    expect(error.code).toBe(TokenRevocationErrorCode.MISSING_REFRESH_TOKEN);
    expect(revokeRequests()).toEqual([]);
  });

  it("throws a TokenRevocationError with the OAuth error as the cause when the request is refused", async () => {
    trackRevocations(tenant.domain, () =>
      HttpResponse.json(
        { error: "invalid_request", error_description: "bad token" },
        { status: 400 }
      )
    );
    const { browser, client } = await loggedIn();

    const error = await client
      .revokeRefreshToken({ req: browser.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(TokenRevocationError);
    expect(error.code).toBe(TokenRevocationErrorCode.FAILED_TO_REVOKE);
    expect(error.cause?.code).toBe("invalid_request");
  });

  it("throws a TokenRevocationError when the revocation endpoint fails with 500", async () => {
    trackRevocations(tenant.domain, () =>
      HttpResponse.json({ error: "server_error" }, { status: 500 })
    );
    const { browser, client } = await loggedIn();

    const error = await client
      .revokeRefreshToken({ req: browser.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(TokenRevocationError);
    expect(error.code).toBe(TokenRevocationErrorCode.FAILED_TO_REVOKE);
  });

  it("throws the discovery error, not a TokenRevocationError, when discovery fails", async () => {
    const { browser } = await loggedIn();
    // The same session against a client of a tenant whose discovery is down.
    const domain = tenant.newDomain();
    breakDiscovery(domain);
    const client = createClient({ domain });
    const other = new Browser(client);
    for (const [name, value] of browser.cookies) {
      other.cookies.set(name, value);
    }

    const error = await client
      .revokeRefreshToken({ req: other.request("/") })
      .catch((e) => e);

    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(TokenRevocationError);
  });

  it("revokes for the session of the current domain in resolver mode", async () => {
    const domain = tenant.domain;
    const revocations = trackRevocations(domain);
    const { browser, client } = await loggedIn({ domain: () => domain });

    await client.revokeRefreshToken({ req: browser.request("/") });

    expect(revocations).toHaveLength(1);
  });
});

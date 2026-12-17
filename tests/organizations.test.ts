import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import {
  Browser,
  createClient,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../src/test/flow-harness.js";

/**
 * Organizations through the real client: `/auth/login` with an `organization` (and `invitation`),
 * and the callback that checks the organization claim of the ID token. Only HTTP is mocked.
 * Ported from `main`'s `tests/organizations.test.ts`, which drove the removed `AuthClient`.
 */

const tenant = setupFlowServer();
isolateEnvironment();

const authorizeUrlOf = async (
  path: string,
  options: Parameters<typeof createClient>[0] = {}
) => locationOf(await new Browser(createClient(options)).get(path));

describe("Organizations", () => {
  describe("organization parameter on /auth/login", () => {
    it("accepts a valid organization", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/login?organization=org_123"
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.get("organization")).toBe("org_123");
    });

    it("accepts an organization with underscores, hyphens and dots", async () => {
      const url = await authorizeUrlOf(
        "/auth/login?organization=org_test-123.dev"
      );

      expect(url.searchParams.get("organization")).toBe("org_test-123.dev");
    });

    it("passes an organization with a space on (Auth0 validates it)", async () => {
      const url = await authorizeUrlOf("/auth/login?organization=org%20space");

      expect(url.searchParams.get("organization")).toBe("org space");
      expect(url.search).toContain("organization=org+space");
    });

    it("passes an organization with special characters on (Auth0 validates it)", async () => {
      const url = await authorizeUrlOf(
        "/auth/login?organization=org%3Cscript%3E"
      );

      expect(url.searchParams.get("organization")).toBe("org<script>");
    });

    it("passes a long organization on (Auth0 validates it)", async () => {
      const longOrg = `org_${"a".repeat(300)}`;

      const url = await authorizeUrlOf(`/auth/login?organization=${longOrg}`);

      expect(url.searchParams.get("organization")).toBe(longOrg);
    });

    it("sends no organization when the login has none", async () => {
      const res = await new Browser(createClient()).get("/auth/login");

      expect(res.status).toBe(307);
      expect(locationOf(res).searchParams.has("organization")).toBe(false);
    });

    // Differs from main: `main` sent `organization=` (blank); a blank organization is left out.
    it("leaves a blank organization out of the redirect", async () => {
      const res = await new Browser(createClient()).get(
        "/auth/login?organization="
      );

      expect(res.status).toBe(307);
      expect(
        new URL(res.headers.get("location")!).searchParams.has("organization")
      ).toBe(false);
    });
  });

  describe("static configuration", () => {
    it("uses the organization of authorizationParameters", async () => {
      const url = await authorizeUrlOf("/auth/login", {
        authorizationParameters: { organization: "org_static_123" }
      });

      expect(url.searchParams.get("organization")).toBe("org_static_123");
    });

    it("lets the query override the configured organization", async () => {
      const url = await authorizeUrlOf(
        "/auth/login?organization=org_override_456",
        { authorizationParameters: { organization: "org_static_123" } }
      );

      expect(url.searchParams.getAll("organization")).toEqual([
        "org_override_456"
      ]);
    });
  });

  describe("pushed authorization requests", () => {
    const parEndpoint = () => `https://${tenant.domain}/oauth/par`;

    it("sends the organization to the PAR endpoint and not on the redirect", async () => {
      tenant.metadata = {
        pushed_authorization_request_endpoint: parEndpoint()
      };
      let parBody: URLSearchParams | undefined;
      tenant.server.use(
        http.post(parEndpoint(), async ({ request }) => {
          parBody = new URLSearchParams(await request.text());
          return HttpResponse.json(
            {
              request_uri: "urn:ietf:params:oauth:request_uri:org",
              expires_in: 60
            },
            { status: 201 }
          );
        })
      );
      const client = createClient({ pushedAuthorizationRequests: true });

      const res = await new Browser(client).get(
        "/auth/login?organization=org_123"
      );

      const url = locationOf(res);
      expect(res.status).toBe(307);
      expect(url.searchParams.has("organization")).toBe(false);
      expect(url.searchParams.get("request_uri")).toBe(
        "urn:ietf:params:oauth:request_uri:org"
      );
      expect(parBody?.get("organization")).toBe("org_123");
    });
  });

  describe("with other parameters", () => {
    it("works alongside the audience and the scope", async () => {
      const url = await authorizeUrlOf(
        "/auth/login?organization=org_123&audience=api.example.com&scope=openid%20profile"
      );

      expect(url.searchParams.get("organization")).toBe("org_123");
      expect(url.searchParams.get("audience")).toBe("api.example.com");
      expect(url.searchParams.get("scope")).toBe("openid profile");
    });

    it("works with returnTo, and the user lands there after the callback", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { authorizeUrl, callbackRes } = await login(browser, {
        query: { organization: "org_123", returnTo: "/protected" }
      });

      expect(authorizeUrl.searchParams.get("organization")).toBe("org_123");
      expect(callbackRes.status).toBe(307);
      expect(locationOf(callbackRes).pathname).toBe("/protected");
    });

    it("forwards an invitation with its organization", async () => {
      const url = await authorizeUrlOf(
        "/auth/login?organization=org_123&invitation=inv_456"
      );

      expect(url.searchParams.get("organization")).toBe("org_123");
      expect(url.searchParams.get("invitation")).toBe("inv_456");
    });
  });

  describe("the organization claim at the callback", () => {
    const sessionCookieNames = (browser: Browser) =>
      browser.cookieNames.filter((name) => name.startsWith("__session"));

    it("finishes a login whose ID token carries the organization id", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(307);
      expect(sessionCookieNames(browser)).not.toEqual([]);
    });

    it("finishes a login by organization name, ignoring case", async () => {
      tenant.idTokenClaims = { org_name: "acme" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "ACME" }
      });

      expect(callbackRes.status).toBe(307);
    });

    it("checks the organization of the static configuration", async () => {
      tenant.idTokenClaims = { org_id: "org_static" };
      const client = createClient({
        authorizationParameters: { organization: "org_static" }
      });

      const { callbackRes } = await login(new Browser(client));

      expect(callbackRes.status).toBe(307);
    });

    // Differs from main: E2 / LG-2 `main` never checked the claim; the engine refuses an ID token
    // whose `org_id` is another organization.
    it("refuses an ID token with another org_id", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
      expect(Object.keys(setCookies(callbackRes))).not.toContain("__session");
    });

    // Differs from main: E2 / LG-2 a missing claim is refused.
    it("refuses an ID token with no org_id", async () => {
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser, {
        query: { organization: "org_123" }
      });

      expect(callbackRes.status).toBe(500);
      expect(sessionCookieNames(browser)).toEqual([]);
    });

    // Differs from main: E2 / LG-2 a name that does not match org_name is refused.
    it("refuses an ID token whose org_name is another organization", async () => {
      tenant.idTokenClaims = { org_name: "other" };

      const { callbackRes } = await login(new Browser(createClient()), {
        query: { organization: "acme" }
      });

      expect(callbackRes.status).toBe(500);
    });

    // Differs from main: E2 / LG-2 the static organization is checked too.
    it("refuses an ID token with another org_id than the static organization", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const client = createClient({
        authorizationParameters: { organization: "org_static" }
      });

      const { callbackRes } = await login(new Browser(client));

      expect(callbackRes.status).toBe(500);
    });

    it("accepts an ID token with an organization when the login had none", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const browser = new Browser(createClient());

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(307);
    });
  });
});

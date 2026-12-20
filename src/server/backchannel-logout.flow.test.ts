import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import {
  BACKCHANNEL_EVENT,
  logoutBody,
  MemorySessionStore,
  signLogoutToken
} from "../test/connected-accounts-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const ROUTE = "/auth/backchannel-logout";

/** A client with a stateful session store, and a browser for it. */
function statefulClient(
  options: Parameters<typeof createClient>[0] = {},
  store = new MemorySessionStore()
) {
  const client = createClient({ sessionStore: store, ...options });
  return { client, store, browser: new Browser(client) };
}

describe("POST /auth/backchannel-logout", () => {
  describe("static domain", () => {
    it("answers 204 with no body and asks the store to delete by sid, sub and issuer", async () => {
      const { browser, store } = statefulClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(204);
      expect(res.body).toBeNull();
      expect(store.logoutTokens).toEqual([
        { sub: FLOW.sub, sid: FLOW.sid, iss: tenant.issuer }
      ]);
    });

    it("deletes the session that a login stored, so the next request has none", async () => {
      const { client, browser, store } = statefulClient();
      await login(browser);
      expect(store.sessions.size).toBe(1);
      expect(await client.getSession(browser.request("/"))).not.toBeNull();

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(204);
      expect(store.sessions.size).toBe(0);
      // The browser still holds the session id cookie; the store has nothing for it.
      expect(browser.cookieNames).toContain("__session");
      expect(await client.getSession(browser.request("/"))).toBeNull();
    });

    it("leaves the sessions of another sid alone", async () => {
      const { browser, store } = statefulClient();
      await login(browser);

      const res = await browser.post(
        ROUTE,
        logoutBody(
          await signLogoutToken(tenant, {
            claims: { sid: "another-sid", sub: undefined }
          })
        )
      );

      expect(res.status).toBe(204);
      expect(store.sessions.size).toBe(1);
    });

    it("accepts a token with a sid and no sub", async () => {
      const { browser, store } = statefulClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(
          await signLogoutToken(tenant, { claims: { sub: undefined } })
        )
      );

      expect(res.status).toBe(204);
      expect(store.logoutTokens).toEqual([
        { sid: FLOW.sid, iss: tenant.issuer }
      ]);
    });

    it("accepts a token with a sub and no sid", async () => {
      const { browser, store } = statefulClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(
          await signLogoutToken(tenant, { claims: { sid: undefined } })
        )
      );

      expect(res.status).toBe(204);
      expect(store.logoutTokens).toEqual([
        { sub: FLOW.sub, iss: tenant.issuer }
      ]);
    });

    it("answers 204 again for a token it has already seen", async () => {
      const { browser, store } = statefulClient();
      await login(browser);
      const token = await signLogoutToken(tenant);

      const first = await browser.post(ROUTE, logoutBody(token));
      const second = await browser.post(ROUTE, logoutBody(token));

      expect(first.status).toBe(204);
      expect(second.status).toBe(204);
      expect(store.logoutTokens).toHaveLength(2);
    });

    it("does not set a cookie on the response", async () => {
      const { browser } = statefulClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("uses the route configured in routes.backChannelLogout", async () => {
      const { browser, store } = statefulClient({
        routes: { backChannelLogout: "/custom/bclo" }
      });
      const body = logoutBody(await signLogoutToken(tenant));

      const res = await browser.post("/custom/bclo", body);

      expect(res.status).toBe(204);
      expect(store.logoutTokens).toHaveLength(1);
    });
  });

  describe("the session store", () => {
    it("answers 500 when the session is stateless (no store)", async () => {
      const browser = new Browser(createClient());

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe("A session data store is not configured.");
    });

    it("answers 500 when the store has no deleteByLogoutToken", async () => {
      const { browser } = statefulClient(
        {},
        new MemorySessionStore({ withLogoutDelete: false })
      );

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "Back-channel logout is not supported by the session data store."
      );
    });

    it("checks the store before reading the body", async () => {
      const browser = new Browser(createClient());

      const res = await browser.post(ROUTE, logoutBody());

      expect(res.status).toBe(500);
    });

    it("lets an error of deleteByLogoutToken reach the app", async () => {
      const { browser } = statefulClient(
        {},
        new MemorySessionStore({
          onLogoutDelete: () => {
            throw new Error("database is down");
          }
        })
      );

      await expect(
        browser.post(ROUTE, logoutBody(await signLogoutToken(tenant)))
      ).rejects.toThrow("database is down");
    });
  });

  describe("malformed logout tokens", () => {
    it("answers 400 when the body has no logout_token", async () => {
      const { browser, store } = statefulClient();

      const res = await browser.post(ROUTE, logoutBody());

      expect(res.status).toBe(400);
      expect(await res.text()).toBe(
        "Missing `logout_token` in the request body."
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("answers 400 when the logout_token is empty", async () => {
      const { browser, store } = statefulClient();

      const res = await browser.post(
        ROUTE,
        new URLSearchParams({ logout_token: "" })
      );

      expect(res.status).toBe(400);
      expect(store.logoutTokens).toEqual([]);
    });

    const malformed: Array<[string, Record<string, unknown>]> = [
      ["contains a nonce", { nonce: "nonce-value" }],
      ["has neither a sid nor a sub", { sid: null, sub: null }],
      ["has a sub that is not a string", { sub: 123 }],
      ["has a sid that is not a string", { sid: 123 }],
      ["has no events claim", { events: null }],
      ["has no backchannel-logout member in events", { events: {} }],
      [
        "has a backchannel-logout event that is not an object",
        { events: { [BACKCHANNEL_EVENT]: "some string" } }
      ]
    ];
    it.each(malformed)(
      "answers 400 and deletes nothing when the token %s",
      async (_name, claims) => {
        const { browser, store } = statefulClient();

        const res = await browser.post(
          ROUTE,
          logoutBody(await signLogoutToken(tenant, { claims }))
        );

        expect(res.status).toBe(400);
        expect(store.logoutTokens).toEqual([]);
      }
    );

    it("answers 400 with the reason for a token with a nonce", async () => {
      const { browser } = statefulClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(
          await signLogoutToken(tenant, { claims: { nonce: "nonce-value" } })
        )
      );

      expect(res.headers.get("content-type")).toBe("text/plain");
      expect(await res.text()).toMatch(/nonce/i);
    });

    it("reaches the app with the error for a logout_token that is not a JWT", async () => {
      const { browser, store } = statefulClient();

      await expect(
        browser.post(ROUTE, logoutBody("not-a-jwt"))
      ).rejects.toThrow();
      expect(store.logoutTokens).toEqual([]);
    });
  });

  describe("verification of the token", () => {
    it("answers 403 when the issuer is another domain", async () => {
      const { browser, store } = statefulClient();
      const token = await signLogoutToken(tenant, {
        issuer: `https://${tenant.newDomain()}/`
      });

      const res = await browser.post(ROUTE, logoutBody(token));

      expect(res.status).toBe(403);
      expect(await res.text()).toContain(
        "Logout token issuer does not match the configured domain"
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("skips the issuer pre-check when the issuer is not a valid domain, and the verification refuses the token", async () => {
      const { browser, store } = statefulClient();
      const token = await signLogoutToken(tenant, {
        issuer: "http://localhost/"
      });

      await expect(browser.post(ROUTE, logoutBody(token))).rejects.toThrow(
        'unexpected "iss" claim value'
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("reaches the app with the error for a token signed with another key", async () => {
      const { browser, store } = statefulClient();
      const { privateKey } = await jose.generateKeyPair("RS256");
      const token = await new jose.SignJWT({
        sub: FLOW.sub,
        sid: FLOW.sid,
        jti: "some-jti",
        events: { [BACKCHANNEL_EVENT]: {} }
      })
        .setProtectedHeader({ alg: "RS256", kid: FLOW.kid })
        .setIssuedAt()
        .setIssuer(tenant.issuer)
        .setAudience(FLOW.clientId)
        .setExpirationTime("2h")
        .sign(privateKey);

      await expect(browser.post(ROUTE, logoutBody(token))).rejects.toThrow(
        /signature/i
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("reaches the app with the error for a token issued to another client", async () => {
      const { browser, store } = statefulClient();
      const token = await signLogoutToken(tenant, {
        audience: "another-client"
      });

      await expect(browser.post(ROUTE, logoutBody(token))).rejects.toThrow(
        'unexpected "aud" claim value'
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("reaches the app with the error for an expired token", async () => {
      const { browser, store } = statefulClient();
      const token = await signLogoutToken(tenant, { expiresIn: "-1m" });

      await expect(browser.post(ROUTE, logoutBody(token))).rejects.toThrow(
        /exp/
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("answers 400 when the discovery document cannot be fetched", async () => {
      const { browser, store } = statefulClient();
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () => new HttpResponse(null, { status: 500 })
        )
      );

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(400);
      expect(store.logoutTokens).toEqual([]);
    });
  });

  describe("domain resolver (multiple custom domains)", () => {
    const resolverClient = (
      resolve: () => string | Promise<string> = () => tenant.domain,
      store = new MemorySessionStore()
    ) => statefulClient({ domain: resolve }, store);

    it("answers 204 when the issuer is the resolved domain", async () => {
      const { browser, store } = resolverClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(204);
      expect(store.logoutTokens).toEqual([
        { sub: FLOW.sub, sid: FLOW.sid, iss: tenant.issuer }
      ]);
    });

    it("passes the issuer to deleteByLogoutToken", async () => {
      const { browser, store } = resolverClient();

      await browser.post(ROUTE, logoutBody(await signLogoutToken(tenant)));

      expect(store.logoutTokens[0]).toEqual(
        expect.objectContaining({ iss: tenant.issuer })
      );
    });

    it("answers 403 when the issuer is not the resolved domain", async () => {
      const other = tenant.newDomain();
      const { browser, store } = resolverClient(() => other);

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(403);
      expect(await res.text()).toContain(
        "Logout token issuer does not match the resolved domain"
      );
      expect(store.logoutTokens).toEqual([]);
    });

    it("answers 400 when the token has no issuer that is a valid domain", async () => {
      const { browser, store } = resolverClient();
      const token = await signLogoutToken(tenant, {
        issuer: "http://192.168.1.1/"
      });

      const res = await browser.post(ROUTE, logoutBody(token));

      expect(res.status).toBe(400);
      expect(await res.text()).toContain("Missing 'iss' claim");
      expect(store.logoutTokens).toEqual([]);
    });

    it("answers 400 and does not let the error reach the app for a token signed with another key", async () => {
      const { browser, store } = resolverClient();
      const { privateKey } = await jose.generateKeyPair("RS256");
      const token = await new jose.SignJWT({
        sub: FLOW.sub,
        sid: FLOW.sid,
        jti: "some-jti",
        events: { [BACKCHANNEL_EVENT]: {} }
      })
        .setProtectedHeader({ alg: "RS256", kid: FLOW.kid })
        .setIssuedAt()
        .setIssuer(tenant.issuer)
        .setAudience(FLOW.clientId)
        .setExpirationTime("2h")
        .sign(privateKey);
      const errors = vi.spyOn(console, "error").mockImplementation(() => {});

      const res = await browser.post(ROUTE, logoutBody(token));

      expect(res.status).toBe(400);
      expect(await res.text()).toBe("Failed to process logout token.");
      expect(store.logoutTokens).toEqual([]);
      errors.mockRestore();
    });

    it("answers 400 with the reason for a token with a nonce", async () => {
      const { browser, store } = resolverClient();

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant, { claims: { nonce: "n" } }))
      );

      expect(res.status).toBe(400);
      expect(store.logoutTokens).toEqual([]);
    });

    it("answers 400 when the logout_token is missing", async () => {
      const { browser } = resolverClient();

      const res = await browser.post(ROUTE, logoutBody());

      expect(res.status).toBe(400);
      expect(await res.text()).toContain("Missing `logout_token`");
    });

    it("answers 500 when the session is stateless", async () => {
      const browser = new Browser(
        createClient({ domain: () => tenant.domain })
      );

      const res = await browser.post(
        ROUTE,
        logoutBody(await signLogoutToken(tenant))
      );

      expect(res.status).toBe(500);
    });

    it("passes the headers of the request to the resolver", async () => {
      const seen: string[] = [];
      const client = createClient({
        sessionStore: new MemorySessionStore(),
        domain: ({ headers }) => {
          seen.push(headers.get("x-tenant") ?? "");
          return tenant.domain;
        }
      });

      const res = await new Browser(client).fetch(ROUTE, {
        method: "POST",
        body: logoutBody(await signLogoutToken(tenant)),
        headers: { "x-tenant": "acme" }
      });

      expect(res.status).toBe(204);
      expect(seen).toContain("acme");
    });

    // F-3 (3.4.4 plan): the domain is resolved before the route, so its error reaches the app.
    it("lets an error of the resolver reach the app", async () => {
      const { browser, store } = resolverClient(() => {
        throw new Error("Database connection failed");
      });

      await expect(
        browser.post(ROUTE, logoutBody(await signLogoutToken(tenant)))
      ).rejects.toThrow();
      expect(store.logoutTokens).toEqual([]);
    });
  });
});

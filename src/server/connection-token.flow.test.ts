import { NextResponse } from "next/server.js";
import { describe, expect, it, vi } from "vitest";

import { AccessTokenForConnectionError } from "../errors/index.js";
import {
  MemorySessionStore,
  pagesRouterPair,
  rejection,
  startSession,
  TOKEN_EXCHANGE_GRANT,
  withBrowser
} from "../test/connected-accounts-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [], set: () => {} })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

type Setup = Awaited<ReturnType<typeof startSession>>;

const sessionOf = ({ client, browser }: Setup) =>
  client.getSession(browser.request("/"));

const tokenFor = (
  s: Setup,
  options: Parameters<Setup["client"]["getAccessTokenForConnection"]>[0]
) =>
  withBrowser(s.browser, (req, res) =>
    s.client.getAccessTokenForConnection(options, req, res)
  );

const setCookieNames = (res: Response) =>
  res.headers.getSetCookie().map((c) => c.split("=")[0]);

describe("getAccessTokenForConnection()", () => {
  describe("the exchange", () => {
    it("exchanges the refresh token of the session when no connection token is cached", async () => {
      const s = await startSession(tenant);

      const { result } = await tokenFor(s, { connection: "google-oauth2" });

      expect(result.token).toBe("connection-token-1-google-oauth2");
      expect(s.grants.exchanges).toHaveLength(1);
      const body = s.grants.exchanges[0].body;
      expect(body.get("grant_type")).toBe(TOKEN_EXCHANGE_GRANT);
      expect(body.get("connection")).toBe("google-oauth2");
      expect(body.get("subject_token")).toBe("refresh-token-1");
      expect(body.get("subject_token_type")).toBe(REFRESH_TOKEN_TYPE);
      expect(body.get("requested_token_type")).toBe(
        "http://auth0.com/oauth/token-type/federated-connection-access-token"
      );
      expect(body.get("login_hint")).toBeNull();
    });

    it("returns the expiry of the token", async () => {
      const s = await startSession(tenant, {
        grants: { connectionExpiresIn: 3600 }
      });
      const before = Math.floor(Date.now() / 1000);

      const { result } = await tokenFor(s, { connection: "google-oauth2" });

      expect(result.expiresAt).toBeGreaterThanOrEqual(before + 3600);
      expect(result.expiresAt).toBeLessThanOrEqual(before + 3600 + 5);
    });

    it("sends the login hint", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, {
        connection: "google-oauth2",
        login_hint: "000100123"
      });

      expect(s.grants.exchanges[0].body.get("login_hint")).toBe("000100123");
    });

    it("saves the token in the session with the connection and the hint, and writes the cookie", async () => {
      const s = await startSession(tenant);

      const { res } = await tokenFor(s, {
        connection: "google-oauth2",
        login_hint: "000100123"
      });

      expect(setCookieNames(res).some((n) => n.startsWith("__session"))).toBe(
        true
      );
      expect((await sessionOf(s))?.connectionTokenSets).toEqual([
        expect.objectContaining({
          connection: "google-oauth2",
          accessToken: "connection-token-1-google-oauth2-000100123",
          expiresAt: expect.any(Number),
          loginHint: "000100123"
        })
      ]);
    });

    it("returns the scope of the token when Auth0 gives one", async () => {
      const s = await startSession(tenant);
      const base = tenant.tokenResponse;
      tenant.tokenResponse = async (call) =>
        call.body.get("grant_type") === TOKEN_EXCHANGE_GRANT
          ? {
              access_token: "gh-token",
              token_type: "Bearer",
              expires_in: 3600,
              scope: "repo read:user"
            }
          : base(call);

      const { result } = await tokenFor(s, { connection: "github" });

      expect(result).toEqual({
        token: "gh-token",
        expiresAt: expect.any(Number),
        scope: "repo read:user"
      });
    });

    it("sends the refresh token type by default", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges[0].body.get("subject_token_type")).toBe(
        REFRESH_TOKEN_TYPE
      );
    });

    it("sends the refresh token when the refresh token type is asked for", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, {
        connection: "google-oauth2",
        subject_token_type: REFRESH_TOKEN_TYPE as never
      });

      const body = s.grants.exchanges[0].body;
      expect(body.get("subject_token_type")).toBe(REFRESH_TOKEN_TYPE);
      expect(body.get("subject_token")).toBe("refresh-token-1");
    });

    it("sends the access token of the session when the access token type is asked for", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, {
        connection: "google-oauth2",
        subject_token_type: ACCESS_TOKEN_TYPE as never
      });

      const body = s.grants.exchanges[0].body;
      expect(body.get("subject_token_type")).toBe(ACCESS_TOKEN_TYPE);
      expect(body.get("subject_token")).toBe("access-token-1");
      expect(body.get("grant_type")).toBe(TOKEN_EXCHANGE_GRANT);
      expect(body.get("connection")).toBe("google-oauth2");
    });

    // Differs from main: #31 (4) of the 3.4.5b plan (main needs a refresh token for every type).
    it("needs no refresh token for the access token type", async () => {
      const s = await startSession(tenant, {
        grants: { omitRefreshToken: true }
      });

      const { result } = await tokenFor(s, {
        connection: "google-oauth2",
        subject_token_type: ACCESS_TOKEN_TYPE as never
      });

      expect(result.token).toBe("connection-token-1-google-oauth2");
    });

    it("authenticates the exchange with the client credentials", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, { connection: "google-oauth2" });

      const body = s.grants.exchanges[0].body;
      expect(body.get("client_id")).toBe("test-client-id");
      expect(body.get("client_secret")).toBe("test-client-secret");
    });
  });

  describe("the cache in the session", () => {
    it("returns the cached token without another exchange", async () => {
      const s = await startSession(tenant);
      const first = await tokenFor(s, { connection: "google-oauth2" });

      const second = await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(1);
      expect(second.result.token).toBe(first.result.token);
      expect(second.result.expiresAt).toBe(first.result.expiresAt);
    });

    it("does not write the session when the cached token is served", async () => {
      const s = await startSession(tenant);
      await tokenFor(s, { connection: "google-oauth2" });

      const { res } = await tokenFor(s, { connection: "google-oauth2" });

      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("keeps a token for each connection", async () => {
      const s = await startSession(tenant);

      await tokenFor(s, { connection: "google-oauth2" });
      await tokenFor(s, { connection: "github" });

      expect(s.grants.exchanges).toHaveLength(2);
      expect(
        (await sessionOf(s))?.connectionTokenSets?.map((t) => t.connection)
      ).toEqual(["google-oauth2", "github"]);
    });

    it("exchanges again when the cached token has expired and replaces the entry", async () => {
      const s = await startSession(tenant, {
        grants: { connectionExpiresIn: 0 }
      });
      await tokenFor(s, { connection: "google-oauth2" });
      s.grants.options.connectionExpiresIn = 3600;

      const { result } = await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(2);
      expect(result.token).toBe("connection-token-2-google-oauth2");
      const sets = (await sessionOf(s))?.connectionTokenSets;
      expect(sets).toHaveLength(1);
      expect(sets?.[0].accessToken).toBe("connection-token-2-google-oauth2");
    });

    // Differs from main: CT-1 (main does not apply tokenRefreshBuffer to connection tokens).
    it("exchanges a token that expires within tokenRefreshBuffer", async () => {
      const s = await startSession(tenant, {
        client: { tokenRefreshBuffer: 120 },
        grants: { connectionExpiresIn: 60 }
      });
      await tokenFor(s, { connection: "google-oauth2" });

      await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(2);
    });

    it("keeps the cache in a stateful session store", async () => {
      const store = new MemorySessionStore();
      const s = await startSession(tenant, { client: { sessionStore: store } });
      await tokenFor(s, { connection: "google-oauth2" });

      await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(1);
      expect([...store.sessions.values()][0].connectionTokenSets).toHaveLength(
        1
      );
    });
  });

  describe("several accounts of one connection (login_hint)", () => {
    it("adds a second entry for the same connection with another login hint", async () => {
      const s = await startSession(tenant);
      await tokenFor(s, { connection: "google-oauth2", login_hint: "alice" });

      const { result } = await tokenFor(s, {
        connection: "google-oauth2",
        login_hint: "bob"
      });

      expect(result.token).toBe("connection-token-2-google-oauth2-bob");
      expect(
        (await sessionOf(s))?.connectionTokenSets?.map((t) => t.loginHint)
      ).toEqual(["alice", "bob"]);
    });

    it("reuses the entry that matches the login hint", async () => {
      const s = await startSession(tenant);
      await tokenFor(s, { connection: "google-oauth2", login_hint: "alice" });
      await tokenFor(s, { connection: "google-oauth2", login_hint: "bob" });

      const { result, res } = await tokenFor(s, {
        connection: "google-oauth2",
        login_hint: "bob"
      });

      expect(s.grants.exchanges).toHaveLength(2);
      expect(result.token).toBe("connection-token-2-google-oauth2-bob");
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("does not match hinted entries when the call has no login hint", async () => {
      const s = await startSession(tenant);
      await tokenFor(s, { connection: "google-oauth2", login_hint: "alice" });
      await tokenFor(s, { connection: "google-oauth2", login_hint: "bob" });

      const { result } = await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(3);
      expect(result.token).toBe("connection-token-3-google-oauth2");
      // Alice and Bob are kept intact; the new token is added without a hint.
      expect(
        (await sessionOf(s))?.connectionTokenSets?.map((t) => t.loginHint)
      ).toEqual(["alice", "bob", undefined]);
    });

    it("matches on the connection alone when the entry and the call have no hint", async () => {
      const s = await startSession(tenant);
      await tokenFor(s, { connection: "google-oauth2" });

      await tokenFor(s, { connection: "google-oauth2" });

      expect(s.grants.exchanges).toHaveLength(1);
    });
  });

  describe("errors", () => {
    it("throws missing_session when there is no session", async () => {
      const s = await startSession(tenant);
      s.browser.cookies.clear();

      const error = await rejection(
        tokenFor(s, { connection: "google-oauth2" })
      );

      expect(error).toBeInstanceOf(AccessTokenForConnectionError);
      expect(error.code).toBe("missing_session");
      expect(error.message).toBe("The user does not have an active session.");
      expect(s.grants.exchanges).toEqual([]);
    });

    it("throws missing_refresh_token when the session has no refresh token", async () => {
      const s = await startSession(tenant, {
        grants: { omitRefreshToken: true }
      });

      const error = await rejection(
        tokenFor(s, { connection: "google-oauth2" })
      );

      expect(error).toBeInstanceOf(AccessTokenForConnectionError);
      expect(error.code).toBe("missing_refresh_token");
      expect(s.grants.exchanges).toEqual([]);
    });

    it("throws failed_to_exchange_refresh_token with the OAuth error as cause", async () => {
      const s = await startSession(tenant, {
        grants: {
          exchangeError: {
            error: "some-error-code",
            error_description: "some-error-description"
          }
        }
      });

      const error = await rejection(
        tokenFor(s, { connection: "google-oauth2" })
      );

      expect(error).toBeInstanceOf(AccessTokenForConnectionError);
      expect(error.code).toBe("failed_to_exchange_refresh_token");
      expect(error.cause.code).toBe("some-error-code");
      expect(error.cause.message).toBe("some-error-description");
    });

    it("throws the error of the exchange when the access token type is refused", async () => {
      const s = await startSession(tenant, {
        grants: {
          exchangeError: {
            error: "invalid_request",
            error_description:
              "The request is missing a required parameter or is otherwise malformed."
          }
        }
      });

      const error = await rejection(
        tokenFor(s, {
          connection: "google-oauth2",
          subject_token_type: ACCESS_TOKEN_TYPE as never
        })
      );

      expect(error.code).toBe("failed_to_exchange_refresh_token");
    });

    it("throws the session domain mismatch for a session of another domain (resolver mode)", async () => {
      let current = tenant.domain;
      const client = createClient({ domain: () => current });
      const browser = new Browser(client);
      await login(browser);
      current = tenant.newDomain();

      const error = await rejection(
        withBrowser(browser, (req, res) =>
          client.getAccessTokenForConnection(
            { connection: "google-oauth2" },
            req,
            res
          )
        )
      );

      expect(error.code).toBe("session_domain_mismatch");
    });
  });

  describe("a failed exchange and the cached token", () => {
    it("removes the dead cached token from the session and throws", async () => {
      const s = await startSession(tenant, {
        grants: { connectionExpiresIn: 0 }
      });
      await tokenFor(s, { connection: "google-oauth2" });
      s.grants.options.exchangeError = {
        error: "invalid_grant",
        error_description: "refresh token revoked"
      };

      const error = await rejection(
        tokenFor(s, { connection: "google-oauth2" })
      );

      expect(error.code).toBe("failed_to_exchange_refresh_token");
      expect((await sessionOf(s))?.connectionTokenSets).toBeUndefined();
    });

    it("removes only the entry of the account asked for", async () => {
      const s = await startSession(tenant, {
        grants: { connectionExpiresIn: 0 }
      });
      await tokenFor(s, { connection: "google-oauth2", login_hint: "alice" });
      await tokenFor(s, { connection: "google-oauth2", login_hint: "bob" });
      s.grants.options.exchangeError = {
        error: "invalid_grant",
        error_description: "refresh token revoked"
      };

      await rejection(
        tokenFor(s, { connection: "google-oauth2", login_hint: "bob" })
      );

      expect(
        (await sessionOf(s))?.connectionTokenSets?.map((t) => t.loginHint)
      ).toEqual(["alice"]);
    });

    // Differs from main: #31 (4), only in the setup (the entry is made with the access token type,
    // which main refuses without a refresh token).
    it("leaves the session alone for an error that is not a failed exchange", async () => {
      const s = await startSession(tenant, {
        grants: { omitRefreshToken: true, connectionExpiresIn: 0 }
      });
      // An entry made with the access token, which needs no refresh token; it is expired at once.
      await tokenFor(s, {
        connection: "google-oauth2",
        subject_token_type: ACCESS_TOKEN_TYPE as never
      });

      const error = await rejection(
        tokenFor(s, { connection: "google-oauth2" })
      );

      expect(error.code).toBe("missing_refresh_token");
      expect((await sessionOf(s))?.connectionTokenSets).toHaveLength(1);
    });
  });

  describe("the forms of the call", () => {
    it("works inside a route handler through the cookies of the request (no req, no res)", async () => {
      const s = await startSession(tenant);
      const { cookies } = await import("next/headers.js");
      const entries = [...s.browser.cookies].map(([name, value]) => ({
        name,
        value
      }));
      vi.mocked(cookies).mockResolvedValueOnce({
        getAll: () => entries,
        get: (name: string) => entries.find((c) => c.name === name),
        has: (name: string) => entries.some((c) => c.name === name),
        set: () => {}
      } as never);

      const result = await s.client.getAccessTokenForConnection({
        connection: "google-oauth2"
      });

      expect(result.token).toBe("connection-token-1-google-oauth2");
    });

    it("works with a plain Request and a NextResponse", async () => {
      const s = await startSession(tenant);
      const request = new Request("http://localhost:3000/api/test", {
        headers: { cookie: s.browser.cookieHeader }
      });
      const res = NextResponse.next();

      const result = await s.client.getAccessTokenForConnection(
        { connection: "github" },
        request as never,
        res
      );

      expect(result.token).toBe("connection-token-1-github");
      expect(setCookieNames(res).some((n) => n.startsWith("__session"))).toBe(
        true
      );
    });

    // Fails on main too (TP-CA-1): a plain `Response` is taken for a Pages Router response, and
    // `toHeadersFromIncomingMessage` appends the methods of the `Headers` of the plain `Request`.
    it.fails("works with a plain Request and a plain Response", async () => {
      const s = await startSession(tenant);
      const request = new Request("http://localhost:3000/api/test", {
        headers: { cookie: s.browser.cookieHeader }
      });

      const result = await s.client.getAccessTokenForConnection(
        { connection: "github" },
        request as never,
        new Response() as never
      );

      expect(result.token).toBe("connection-token-1-github");
    });

    it("writes the session to the response of the Pages Router", async () => {
      const s = await startSession(tenant);
      const pages = pagesRouterPair(s.browser);

      const result = await s.client.getAccessTokenForConnection(
        { connection: "github" },
        pages.req,
        pages.res
      );
      pages.apply();

      expect(result.token).toBe("connection-token-1-github");
      expect(pages.setCookies().some((c) => c.startsWith("__session"))).toBe(
        true
      );
      const again = await tokenFor(s, { connection: "github" });
      expect(again.result.token).toBe("connection-token-1-github");
      expect(s.grants.exchanges).toHaveLength(1);
    });

    it("writes the session to the NextResponse it is given", async () => {
      const s = await startSession(tenant);
      const res = NextResponse.next();

      await s.client.getAccessTokenForConnection(
        { connection: "github" },
        s.browser.request("/api/test"),
        res
      );

      expect(setCookieNames(res).some((n) => n.startsWith("__session"))).toBe(
        true
      );
    });
  });
});

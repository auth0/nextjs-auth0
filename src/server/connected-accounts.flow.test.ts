import { createHash } from "node:crypto";
import { NextResponse } from "next/server.js";
import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import {
  ConnectAccountError,
  ConnectedAccountsError,
  MyAccountApiError
} from "../errors/index.js";
import {
  CONNECT_AUTH_SESSION,
  CONNECT_TICKET,
  pagesRouterPair,
  rejection,
  startSession,
  withBrowser
} from "../test/connected-accounts-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  locationOf,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";

const jar = vi.hoisted(() => ({ set: vi.fn() }));
vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [], set: jar.set })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const ME_AUDIENCE = () => `https://${tenant.domain}/me/`;

type Setup = Awaited<ReturnType<typeof startSession>>;

/** The default hook of `main`: redirect to the `returnTo` of the transaction. */
const redirectingOnCallback = () =>
  vi.fn(
    async (_error: unknown, ctx: { returnTo?: string; appBaseUrl: string }) =>
      NextResponse.redirect(new URL(ctx.returnTo ?? "/", ctx.appBaseUrl))
  );

/** Starts a connect flow through the route; returns the response and the `state` of the transaction. */
async function startConnect(
  { browser, myAccount }: Setup,
  query = "connection=google-oauth2&returnTo=/some-url"
) {
  const res = await browser.get(`/auth/connect?${query}`);
  const body = myAccount.calls.at(-1)?.body;
  return { res, body, state: body?.state as string };
}

/** Whether the response deletes the cookie (an empty value with `Max-Age=0`). */
const deletesCookie = (res: Response, name: string) =>
  res.headers
    .getSetCookie()
    .some((c) => c.startsWith(`${name}=;`) && /Max-Age=0/i.test(c));

const sessionOf = ({ client, browser }: Setup) =>
  client.getSession(browser.request("/"));

describe("GET /auth/connect", () => {
  describe("starting the flow", () => {
    it("creates the connected account request, stores the transaction and redirects to the provider", async () => {
      const setup = await startSession(tenant);

      const { res, body, state } = await startConnect(
        setup,
        "connection=google-oauth2&returnTo=/some-url&audience=urn:some-audience&scopes=openid&scopes=profile&scopes=email&scopes=offline_access&scopes=read:messages"
      );

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.pathname).toBe("/connect");
      expect(url.searchParams.get("ticket")).toBe(CONNECT_TICKET);
      expect(body).toEqual(
        expect.objectContaining({
          connection: "google-oauth2",
          redirect_uri: "http://localhost:3000/auth/callback",
          state: expect.any(String),
          code_challenge: expect.any(String),
          code_challenge_method: "S256",
          scopes: [
            "openid",
            "profile",
            "email",
            "offline_access",
            "read:messages"
          ],
          authorization_params: { audience: "urn:some-audience" }
        })
      );
      expect(setCookies(res)).toHaveProperty(`__txn_${state}`);
    });

    it("sends the My Account token as a Bearer token to the connect endpoint", async () => {
      const setup = await startSession(tenant);

      await startConnect(setup);

      expect(setup.myAccount.calls).toHaveLength(1);
      expect(setup.myAccount.calls[0].method).toBe("POST");
      expect(setup.myAccount.calls[0].url.pathname).toBe(
        "/me/v1/connected-accounts/connect"
      );
      expect(setup.myAccount.calls[0].headers.get("authorization")).toBe(
        "Bearer my-account-token-1"
      );
    });

    it("refreshes a My Account token with the create scope, and keeps it in the session", async () => {
      const setup = await startSession(tenant);

      await startConnect(setup);

      expect(setup.grants.myAccountRefreshes).toHaveLength(1);
      const refresh = setup.grants.myAccountRefreshes[0].body;
      expect(refresh.get("audience")).toBe(ME_AUDIENCE());
      expect(refresh.get("scope")).toContain("create:me:connected_accounts");
      const session = await sessionOf(setup);
      const stored = session?.accessTokens?.find(
        (t) => t.audience === ME_AUDIENCE()
      );
      expect(stored?.accessToken).toBe("my-account-token-1");
      expect(stored?.scope).toContain("create:me:connected_accounts");
    });

    it("writes the refreshed session on the redirect and marks it uncacheable", async () => {
      const setup = await startSession(tenant);

      const { res } = await startConnect(setup);

      expect(setCookies(res)).toHaveProperty("__session");
      expect(res.headers.get("cache-control")).toContain("no-cache");
    });

    it("does not refresh again when the session holds a My Account token", async () => {
      const setup = await startSession(tenant);
      await startConnect(setup);

      const { res } = await startConnect(setup);

      expect(setup.grants.myAccountRefreshes).toHaveLength(1);
      expect(res.status).toBe(307);
      expect(
        res.headers.getSetCookie().some((c) => c.startsWith("__session"))
      ).toBe(false);
    });

    it("sends every parameter but connection, returnTo and scopes as authorization parameters", async () => {
      const setup = await startSession(tenant);

      const { body } = await startConnect(
        setup,
        "connection=github&returnTo=/x&scopes=repo&prompt=consent&access_type=offline"
      );

      expect(body?.authorization_params).toEqual({
        prompt: "consent",
        access_type: "offline"
      });
    });

    it("sends the scopes only when at least one is requested", async () => {
      const setup = await startSession(tenant);

      const { res, body } = await startConnect(
        setup,
        "connection=google-oauth2&returnTo=/some-url&audience=urn:some-audience"
      );

      expect(res.status).toBe(307);
      expect(body).not.toHaveProperty("scopes");
    });

    it("answers on the route set in routes.connectAccount", async () => {
      const setup = await startSession(tenant, {
        client: { routes: { connectAccount: "/custom/connect" } }
      });

      const res = await setup.browser.get("/custom/connect?connection=github");

      expect(res.status).toBe(307);
      expect(setup.myAccount.calls).toHaveLength(1);
    });

    it("is not routed when enableConnectAccountEndpoint is off", async () => {
      const setup = await startSession(tenant, {
        client: { enableConnectAccountEndpoint: false }
      });

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.headers.get("x-middleware-next")).toBe("1");
      expect(setup.myAccount.calls).toEqual([]);
    });
  });

  describe("returnTo", () => {
    async function returnToAfterConnect(returnTo: string | undefined) {
      const setup = await startSession(tenant, {
        client: { onCallback: redirectingOnCallback() as never }
      });
      const query = new URLSearchParams({ connection: "google-oauth2" });
      if (returnTo !== undefined) query.set("returnTo", returnTo);
      const { state } = await startConnect(setup, query.toString());
      const done = await setup.browser.get(
        `/auth/callback?connect_code=cc&state=${state}`
      );
      return locationOf(done);
    }

    it("is kept for a path of the app", async () => {
      expect((await returnToAfterConnect("/some-url")).pathname).toBe(
        "/some-url"
      );
    });

    it("is replaced by / for a URL of another origin", async () => {
      const location = await returnToAfterConnect(
        "https://google.com/some-url"
      );

      expect(location.origin).toBe("http://localhost:3000");
      expect(location.pathname).toBe("/");
    });

    it("defaults to / when absent", async () => {
      expect((await returnToAfterConnect(undefined)).pathname).toBe("/");
    });
  });

  describe("refusals", () => {
    it("answers 401 when there is no session", async () => {
      const setup = await startSession(tenant);
      setup.browser.cookies.clear();

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.status).toBe(401);
      expect(await res.text()).toBe(
        "The user does not have an active session."
      );
      expect(setup.myAccount.calls).toEqual([]);
    });

    it("answers 400 when the connection is missing", async () => {
      const setup = await startSession(tenant);

      const res = await setup.browser.get("/auth/connect");

      expect(res.status).toBe(400);
      expect(await res.text()).toBe("A connection is required.");
    });

    it("checks the connection before the session", async () => {
      const setup = await startSession(tenant);
      setup.browser.cookies.clear();

      const res = await setup.browser.get("/auth/connect");

      expect(res.status).toBe(400);
    });

    it("answers 401 when the My Account token cannot be obtained", async () => {
      const setup = await startSession(tenant);
      tenant.server.use(
        http.post(
          `https://${tenant.domain}/oauth/token`,
          () =>
            HttpResponse.json(
              { error: "access_denied", error_description: "no" },
              { status: 403 }
            ),
          { once: true }
        )
      );

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.status).toBe(401);
      expect(await res.text()).toBe(
        "Failed to retrieve a connected account access token."
      );
      expect(setup.myAccount.calls).toEqual([]);
    });

    it("answers 403 with the MFA body when the My Account token needs MFA", async () => {
      const setup = await startSession(tenant);
      tenant.server.use(
        http.post(
          `https://${tenant.domain}/oauth/token`,
          () =>
            HttpResponse.json(
              {
                error: "mfa_required",
                error_description: "Multifactor authentication required",
                mfa_token: "mfa-token-1"
              },
              { status: 403 }
            ),
          { once: true }
        )
      );

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual(
        expect.objectContaining({ error: "mfa_required" })
      );
    });

    it("forwards the status of the My Account API when the ticket cannot be created", async () => {
      const setup = await startSession(tenant);
      setup.myAccount.connectResponse = () =>
        HttpResponse.json(
          {
            title: "Validation Error",
            type: "https://auth0.com/api-errors/A0E-400-0003",
            detail: "Invalid request payload input",
            validation_errors: [
              {
                pointer: "",
                detail: "data must have required property 'connection'"
              }
            ]
          },
          { status: 400 }
        );

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.status).toBe(400);
      expect(await res.text()).toBe(
        "The request to initiate the connect account flow failed with status 400."
      );
    });

    it("answers 500 when the ticket request fails without a JSON body of an API error", async () => {
      const setup = await startSession(tenant);
      tenant.server.use(
        http.post(
          `https://${tenant.domain}/me/v1/connected-accounts/connect`,
          () => HttpResponse.error()
        )
      );

      const res = await setup.browser.get("/auth/connect?connection=github");

      expect(res.status).toBe(500);
      expect(await res.text()).toBe(
        "An unexpected error occurred while trying to initiate the connect account flow."
      );
    });
  });
});

describe("the callback of a connect flow", () => {
  async function connected(options: Parameters<typeof startSession>[1] = {}) {
    const onCallback = redirectingOnCallback();
    const setup = await startSession(tenant, {
      ...options,
      client: { onCallback: onCallback as never, ...options.client }
    });
    const { body, state } = await startConnect(setup);
    onCallback.mockClear();
    return { ...setup, onCallback, body, state };
  }

  it("completes the account, calls onCallback with it and redirects to the returnTo", async () => {
    const s = await connected();

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/some-url");
    expect(s.onCallback).toHaveBeenCalledTimes(1);
    const [error, context, session] = s.onCallback.mock.calls[0] as unknown as [
      unknown,
      Record<string, unknown>,
      Record<string, any>
    ];
    expect(error).toBeNull();
    expect(context).toEqual(
      expect.objectContaining({
        responseType: "connect_code",
        returnTo: "/some-url",
        connectedAccount: {
          id: "cac_abc123",
          connection: "google-oauth2",
          accessType: "offline",
          scopes: ["openid", "profile", "email"],
          createdAt: "2025-01-01T00:00:00.000Z",
          expiresAt: "2026-01-01T00:00:00.000Z"
        }
      })
    );
    expect(session.user.sub).toBe("auth0|user_1");
    expect(session.tokenSet.accessToken).toBe("access-token-1");
  });

  it("completes with the auth session, code and the verifier of the challenge sent at the start", async () => {
    const s = await connected();

    await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    const complete = s.myAccount.calls.at(-1)!;
    expect(complete.url.pathname).toBe("/me/v1/connected-accounts/complete");
    expect(complete.body).toEqual({
      auth_session: CONNECT_AUTH_SESSION,
      connect_code: "connect-code",
      redirect_uri: "http://localhost:3000/auth/callback",
      code_verifier: expect.any(String)
    });
    const challenge = createHash("sha256")
      .update(complete.body!.code_verifier)
      .digest("base64url");
    expect(challenge).toBe(s.body!.code_challenge);
  });

  it("uses the My Account token the session already holds", async () => {
    const s = await connected();

    await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(s.grants.myAccountRefreshes).toHaveLength(1);
    expect(s.myAccount.calls.at(-1)!.headers.get("authorization")).toBe(
      "Bearer my-account-token-1"
    );
  });

  it("deletes the transaction cookie", async () => {
    const s = await connected();

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(deletesCookie(res, `__txn_${s.state}`)).toBe(true);
    expect(s.browser.cookieNames).not.toContain(`__txn_${s.state}`);
  });

  it("calls onCallback with missing_session when the user has no session", async () => {
    const s = await connected();
    for (const name of s.browser.cookieNames) {
      if (name.startsWith("__session")) s.browser.cookies.delete(name);
    }

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(res.status).toBe(307);
    expect(s.onCallback).toHaveBeenCalledWith(
      expect.any(Error),
      {
        responseType: "connect_code",
        returnTo: "/some-url",
        challengeMode: "redirect",
        appBaseUrl: "http://localhost:3000",
        anonymousSessionLinked: false
      },
      null
    );
    expect((s.onCallback.mock.calls[0][0] as any).code).toBe("missing_session");
    expect(s.myAccount.calls).toHaveLength(1);
  });

  it("calls onCallback with the error and deletes the transaction when the token cannot be fetched", async () => {
    const s = await connected({ grants: { expiresIn: 0 } });
    tenant.server.use(
      http.post(`https://${tenant.domain}/oauth/token`, () =>
        HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Unknown or invalid refresh token."
          },
          { status: 403 }
        )
      )
    );

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/some-url");
    expect(deletesCookie(res, `__txn_${s.state}`)).toBe(true);
    const [error, context, session] = s.onCallback.mock.calls[0] as unknown as [
      any,
      Record<string, unknown>,
      unknown
    ];
    expect(error).toBeInstanceOf(Error);
    expect(typeof error.code).toBe("string");
    expect(context).toEqual({
      responseType: "connect_code",
      returnTo: "/some-url",
      challengeMode: "redirect",
      appBaseUrl: "http://localhost:3000",
      anonymousSessionLinked: false
    });
    expect(session).toBeNull();
    expect(
      s.myAccount.calls.filter((c) => c.url.pathname.endsWith("/complete"))
    ).toEqual([]);
  });

  it("calls onCallback with failed_to_complete and the API error when the complete call fails", async () => {
    const s = await connected();
    s.myAccount.completeResponse = () =>
      HttpResponse.json(
        {
          title: "Not Found",
          type: "https://auth0.com/api-errors/A0E-404-0001",
          detail: "Invalid or expired session"
        },
        { status: 404 }
      );

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/some-url");
    expect(deletesCookie(res, `__txn_${s.state}`)).toBe(true);
    const [error, context, session] = s.onCallback.mock.calls[0] as unknown as [
      ConnectAccountError,
      Record<string, unknown>,
      unknown
    ];
    expect(error.code).toBe("failed_to_complete");
    expect(error.message).toBe(
      "The request to complete the connect account flow failed with status 404."
    );
    expect(error.cause).toBeInstanceOf(MyAccountApiError);
    expect(error.cause?.status).toBe(404);
    expect(error.cause?.detail).toBe("Invalid or expired session");
    expect(context).toEqual({
      responseType: "connect_code",
      returnTo: "/some-url",
      challengeMode: "redirect",
      appBaseUrl: "http://localhost:3000",
      anonymousSessionLinked: false
    });
    expect(session).toBeNull();
  });

  it("calls onCallback with failed_to_complete and no cause when the error body is not JSON", async () => {
    const s = await connected();
    s.myAccount.completeResponse = () =>
      new HttpResponse("<html>Bad Gateway</html>", {
        status: 502,
        headers: { "content-type": "text/html" }
      });

    await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    const error = s.onCallback.mock
      .calls[0][0] as unknown as ConnectAccountError;
    expect(error.code).toBe("failed_to_complete");
    expect(error.message).toBe(
      "The request to complete the connect account flow failed with status 502."
    );
    expect(error.cause).toBeUndefined();
  });

  // Differs from main: CT-2 (a My Account refresh in the callback is saved on the response; `main`
  // saves nothing there, so the session keeps the refresh token of the connect request).
  it("uses a new refresh token that the My Account refresh returned", async () => {
    const s = await connected({
      grants: { rotateRefreshToken: true, expiresIn: 0 }
    });
    // The token of the start is already expired: the callback refreshes again and rotates.
    await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(s.grants.myAccountRefreshes).toHaveLength(2);
    expect(s.grants.myAccountRefreshes[1].body.get("refresh_token")).toBe(
      "refresh-token-rotated-1"
    );
    expect((await sessionOf(s))?.tokenSet.refreshToken).toBe(
      "refresh-token-rotated-2"
    );
  });
});

describe("connectAccount()", () => {
  it("throws missing_session when there is no session", async () => {
    const client = createClient({ enableConnectAccountEndpoint: true });
    const browser = new Browser(client);

    const error = await rejection(
      client.connectAccount(
        { connection: "google-oauth2" },
        browser.request("/api")
      )
    );

    expect(error).toBeInstanceOf(ConnectAccountError);
    expect(error.code).toBe("missing_session");
  });

  it("mints a create-scoped My Account token and returns the redirect with the transaction", async () => {
    const s = await startSession(tenant);

    const res = await s.client.connectAccount(
      { connection: "google-oauth2", returnTo: "/back" },
      s.browser.request("/api/connect")
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).searchParams.get("ticket")).toBe(CONNECT_TICKET);
    expect(s.grants.myAccountRefreshes[0].body.get("scope")).toContain(
      "create:me:connected_accounts"
    );
    const state = s.myAccount.calls[0].body!.state;
    expect(setCookies(res)).toHaveProperty(`__txn_${state}`);
  });

  it("puts the rotated refresh token on the redirect response", async () => {
    const s = await startSession(tenant, {
      grants: { rotateRefreshToken: true }
    });

    const res = await s.client.connectAccount(
      { connection: "google-oauth2" },
      s.browser.request("/api/connect")
    );
    s.browser.apply(res);

    expect((await sessionOf(s))?.tokenSet.refreshToken).toBe(
      "refresh-token-rotated-1"
    );
  });

  it("does not write the session again when the My Account token was cached", async () => {
    const s = await startSession(tenant);
    const first = await s.client.connectAccount(
      { connection: "google-oauth2" },
      s.browser.request("/api/connect")
    );
    s.browser.apply(first);

    const second = await s.client.connectAccount(
      { connection: "google-oauth2" },
      s.browser.request("/api/connect")
    );

    expect(s.grants.myAccountRefreshes).toHaveLength(1);
    expect(
      second.headers.getSetCookie().filter((c) => c.startsWith("__session"))
    ).toEqual([]);
  });

  it("throws failed_to_initiate with the API error as cause", async () => {
    const s = await startSession(tenant);
    s.myAccount.connectResponse = () =>
      HttpResponse.json(
        { type: "t", title: "Validation Error", detail: "bad" },
        { status: 400 }
      );

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error).toBeInstanceOf(ConnectAccountError);
    expect(error.code).toBe("failed_to_initiate");
    expect(error.message).toBe(
      "The request to initiate the connect account flow failed with status 400."
    );
    expect(error.cause).toBeInstanceOf(MyAccountApiError);
    expect(error.cause.status).toBe(400);
  });

  it("throws failed_to_initiate without a cause when the error body is not JSON", async () => {
    const s = await startSession(tenant);
    s.myAccount.connectResponse = () =>
      new HttpResponse("<html>Bad Gateway</html>", {
        status: 502,
        headers: { "content-type": "text/html" }
      }) as never;

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error.code).toBe("failed_to_initiate");
    expect(error.message).toBe(
      "The request to initiate the connect account flow failed with status 502."
    );
    expect(error.cause).toBeUndefined();
  });

  it("persists a rotated refresh token to the ambient cookies before it throws", async () => {
    jar.set.mockClear();
    const s = await startSession(tenant, {
      grants: { rotateRefreshToken: true }
    });
    s.myAccount.connectResponse = () =>
      HttpResponse.json({ title: "Nope" }, { status: 500 });

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error.code).toBe("failed_to_initiate");
    // `set(cookie)` or `set(name, value, options)`: both are a write of the session cookie.
    const written = jar.set.mock.calls.map(([first]) =>
      typeof first === "string" ? first : first.name
    );
    expect(written.some((name) => name.startsWith("__session"))).toBe(true);
  });
});

describe("getConnectedAccounts()", () => {
  const account = (id: string, connection: string, extra = {}) => ({
    id,
    connection,
    access_type: "offline",
    scopes: ["email"],
    created_at: "2024-01-01T00:00:00.000Z",
    expires_at: "2024-02-01T00:00:00.000Z",
    ...extra
  });

  it("returns the accounts mapped to the SDK shape, with the organization", async () => {
    const s = await startSession(tenant);
    s.myAccount.accounts = [
      account("cac_1", "google-oauth2", { org_id: "org_123" })
    ];

    const { result } = await withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

    expect(result).toEqual([
      {
        id: "cac_1",
        connection: "google-oauth2",
        accessType: "offline",
        scopes: ["email"],
        createdAt: "2024-01-01T00:00:00.000Z",
        expiresAt: "2024-02-01T00:00:00.000Z",
        orgId: "org_123"
      }
    ]);
  });

  it("maps orgId as undefined for an account without an organization", async () => {
    const s = await startSession(tenant);
    s.myAccount.accounts = [{ id: "cac_1", connection: "google-oauth2" }];

    const { result } = await withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

    expect(result[0].orgId).toBeUndefined();
  });

  it("requests a My Account token with the read scope", async () => {
    const s = await startSession(tenant);

    await withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

    const refresh = s.grants.myAccountRefreshes[0].body;
    expect(refresh.get("audience")).toBe(ME_AUDIENCE());
    expect(refresh.get("scope")).toContain("read:me:connected_accounts");
    expect(s.myAccount.calls[0].headers.get("authorization")).toBe(
      "Bearer my-account-token-1"
    );
    expect(s.myAccount.calls[0].url.pathname).toBe(
      "/me/v1/connected-accounts/accounts"
    );
  });

  it("follows the pagination through the next token", async () => {
    const s = await startSession(tenant);
    s.myAccount.pages = [
      {
        accounts: [{ id: "cac_1", connection: "google-oauth2" }],
        next: "page-2"
      },
      { accounts: [{ id: "cac_2", connection: "github" }] }
    ];

    const { result } = await withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

    expect(result.map((a) => a.id)).toEqual(["cac_1", "cac_2"]);
    expect(
      s.myAccount.calls.map((c) => c.url.searchParams.get("next"))
    ).toEqual([null, "page-2"]);
  });

  it("fails with failed_to_list when the server repeats the same next token", async () => {
    const s = await startSession(tenant);
    s.myAccount.pages = [
      {
        accounts: [{ id: "cac_1", connection: "google-oauth2" }],
        next: "same-token"
      }
    ];

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      )
    );

    expect(error).toBeInstanceOf(ConnectedAccountsError);
    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(
      "Connected-account pagination did not terminate safely."
    );
    // The first page, the page for "same-token", then the repeat is detected.
    expect(s.myAccount.calls).toHaveLength(2);
  });

  it("throws failed_to_list with the API error when the list is refused", async () => {
    const s = await startSession(tenant);
    s.myAccount.listResponse = () =>
      HttpResponse.json(
        {
          type: "https://auth0.com/errors",
          title: "Forbidden",
          detail: "insufficient scope"
        },
        { status: 403 }
      );

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      )
    );

    expect(error).toBeInstanceOf(ConnectedAccountsError);
    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(
      "The request to list the connected accounts failed with status 403."
    );
    expect(error.cause.status).toBe(403);
  });

  it("throws failed_to_list with a generic message when the request fails", async () => {
    const s = await startSession(tenant);
    tenant.server.use(
      http.get(
        `https://${tenant.domain}/me/v1/connected-accounts/accounts`,
        () => HttpResponse.error()
      )
    );

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      )
    );

    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(
      "An unexpected error occurred while trying to list the connected accounts."
    );
  });

  it("throws missing_session when there is no session", async () => {
    const s = await startSession(tenant);
    s.browser.cookies.clear();

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      )
    );

    expect(error).toBeInstanceOf(ConnectedAccountsError);
    expect(error.code).toBe("missing_session");
    expect(s.myAccount.calls).toEqual([]);
  });

  it("reads the session of a Pages Router request and writes it to its response", async () => {
    const s = await startSession(tenant);
    s.myAccount.accounts = [{ id: "cac_1", connection: "google-oauth2" }];
    const pages = pagesRouterPair(s.browser);

    const accounts = await s.client.getConnectedAccounts(pages.req, pages.res);
    pages.apply();

    expect(accounts.map((a) => a.id)).toEqual(["cac_1"]);
    // The My Account token the call fetched is in the cookies it wrote.
    expect(pages.setCookies().some((c) => c.startsWith("__session"))).toBe(
      true
    );
    expect(
      (await sessionOf(s))?.accessTokens?.some(
        (t) => t.audience === ME_AUDIENCE()
      )
    ).toBe(true);
  });

  describe("reconciling the cached connection tokens", () => {
    async function withCachedTokens() {
      const s = await startSession(tenant);
      for (const connection of ["google-oauth2", "github"]) {
        await withBrowser(s.browser, (req, res) =>
          s.client.getAccessTokenForConnection({ connection }, req, res)
        );
      }
      return s;
    }

    it("removes the tokens of connections no longer listed and keeps the others", async () => {
      const s = await withCachedTokens();
      s.myAccount.accounts = [{ id: "cac_2", connection: "github" }];

      await withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      );

      const session = await sessionOf(s);
      expect(session?.connectionTokenSets?.map((t) => t.connection)).toEqual([
        "github"
      ]);
    });

    it("leaves out connectionTokenSets when every connection is gone", async () => {
      const s = await withCachedTokens();
      s.myAccount.accounts = [];

      await withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      );

      expect((await sessionOf(s))?.connectionTokenSets).toBeUndefined();
    });

    it("does not write the session when nothing is stale", async () => {
      const s = await withCachedTokens();
      s.myAccount.accounts = [
        { id: "cac_1", connection: "google-oauth2" },
        { id: "cac_2", connection: "github" }
      ];
      // The first call may refresh the My Account token; the second finds it cached.
      await withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      );

      const { res } = await withBrowser(s.browser, (req, res) =>
        s.client.getConnectedAccounts(req, res)
      );

      expect(res.headers.getSetCookie()).toEqual([]);
    });
  });
});

describe("disconnectAccount()", () => {
  async function withCachedGoogle(
    options: Parameters<typeof startSession>[1] = {}
  ) {
    const s = await startSession(tenant, options);
    s.myAccount.accounts = [
      { id: "cac_1", connection: "google-oauth2" },
      { id: "cac_2", connection: "github" },
      { id: "cac_3", connection: "google-oauth2" }
    ];
    await withBrowser(s.browser, (req, res) =>
      s.client.getAccessTokenForConnection(
        { connection: "google-oauth2" },
        req,
        res
      )
    );
    return s;
  }
  const disconnect = (s: Setup, connection = "google-oauth2") =>
    withBrowser(s.browser, (req, res) =>
      s.client.disconnectAccount({ connection }, req, res)
    );

  it("deletes every account of the connection and no other", async () => {
    const s = await withCachedGoogle();

    await disconnect(s);

    expect(s.myAccount.deleted).toEqual(["cac_1", "cac_3"]);
  });

  it("requests a My Account token with the read and delete scopes", async () => {
    const s = await withCachedGoogle();

    await disconnect(s);

    const scope = s.grants.myAccountRefreshes.at(-1)!.body.get("scope")!;
    expect(scope).toContain("read:me:connected_accounts");
    expect(scope).toContain("delete:me:connected_accounts");
  });

  it("removes the cached connection token from the session", async () => {
    const s = await withCachedGoogle();
    expect((await sessionOf(s))?.connectionTokenSets).toHaveLength(1);

    await disconnect(s);

    expect((await sessionOf(s))?.connectionTokenSets).toBeUndefined();
  });

  it("keeps the cached tokens of other connections", async () => {
    const s = await withCachedGoogle();
    await withBrowser(s.browser, (req, res) =>
      s.client.getAccessTokenForConnection({ connection: "github" }, req, res)
    );

    await disconnect(s);

    expect(
      (await sessionOf(s))?.connectionTokenSets?.map((t) => t.connection)
    ).toEqual(["github"]);
  });

  it("does nothing when no account matches the connection", async () => {
    const s = await withCachedGoogle();

    await disconnect(s, "facebook");

    expect(s.myAccount.deleted).toEqual([]);
    expect((await sessionOf(s))?.connectionTokenSets).toHaveLength(1);
  });

  it("throws missing_session when there is no session", async () => {
    const s = await startSession(tenant);
    s.browser.cookies.clear();

    const error = await rejection(disconnect(s));

    expect(error).toBeInstanceOf(ConnectedAccountsError);
    expect(error.code).toBe("missing_session");
  });

  it("throws failed_to_list and deletes nothing when the list fails", async () => {
    const s = await withCachedGoogle();
    s.myAccount.listResponse = () =>
      HttpResponse.json({ title: "Nope", detail: "no" }, { status: 401 });

    const error = await rejection(disconnect(s));

    expect(error.code).toBe("failed_to_list");
    expect(s.myAccount.deleted).toEqual([]);
  });

  it("throws failed_to_delete with the API error when a delete fails", async () => {
    const s = await withCachedGoogle();
    s.myAccount.deleteResponse = () =>
      HttpResponse.json(
        { title: "Too many", detail: "rate limited" },
        { status: 429 }
      );

    const error = await rejection(disconnect(s));

    expect(error).toBeInstanceOf(ConnectedAccountsError);
    expect(error.code).toBe("failed_to_delete");
    expect(error.message).toBe(
      "The request to delete the connected account failed with status 429."
    );
    expect(error.cause.status).toBe(429);
  });

  it("removes the cached tokens even when a delete failed", async () => {
    const s = await withCachedGoogle();
    s.myAccount.deleteResponse = () =>
      HttpResponse.json({ title: "Too many" }, { status: 429 });

    await rejection(disconnect(s));

    expect((await sessionOf(s))?.connectionTokenSets).toBeUndefined();
  });

  it("throws failed_to_delete when the first delete worked and the second failed", async () => {
    const s = await withCachedGoogle();
    s.myAccount.deleteResponse = (id) =>
      id === "cac_3"
        ? HttpResponse.json(
            { title: "Too many", detail: "rate limited" },
            { status: 429 }
          )
        : (undefined as never);

    const error = await rejection(disconnect(s));

    expect(error.code).toBe("failed_to_delete");
    expect(error.cause.status).toBe(429);
    expect(s.myAccount.deleted).toEqual(["cac_1"]);
  });

  it("throws failed_to_delete with a generic message when the delete request fails", async () => {
    const s = await withCachedGoogle();
    tenant.server.use(
      http.delete(
        `https://${tenant.domain}/me/v1/connected-accounts/accounts/:id`,
        () => HttpResponse.error()
      )
    );

    const error = await rejection(disconnect(s));

    expect(error.code).toBe("failed_to_delete");
    expect(error.message).toBe(
      "An unexpected error occurred while trying to delete the connected account."
    );
  });

  it("removes the cached tokens from the Pages Router response", async () => {
    const s = await withCachedGoogle();
    const pages = pagesRouterPair(s.browser);

    await s.client.disconnectAccount(
      { connection: "google-oauth2" },
      pages.req,
      pages.res
    );
    pages.apply();

    expect(s.myAccount.deleted).toEqual(["cac_1", "cac_3"]);
    expect((await sessionOf(s))?.connectionTokenSets).toBeUndefined();
  });

  it("keeps a rotated refresh token while it removes the cached tokens", async () => {
    const s = await withCachedGoogle({ grants: { rotateRefreshToken: true } });

    await disconnect(s);

    const session = await sessionOf(s);
    expect(session?.tokenSet.refreshToken).toBe("refresh-token-rotated-1");
    expect(session?.connectionTokenSets).toBeUndefined();
  });
});

describe("session cookie chunks after the cached tokens shrink", () => {
  // The branch spreads the session over `__session__<n>`; main kept the connection tokens in
  // `__FC_<n>` cookies (CH-5). Either way the cookies that carry the session start like this.
  const chunkNames = (browser: Browser) =>
    browser.cookieNames.filter((name) => /^(__session|__FC)/.test(name));

  async function withBigTokens() {
    const s = await startSession(tenant, {
      grants: { connectionTokenPadding: 3000 }
    });
    s.myAccount.accounts = ["google-oauth2", "github", "slack"].map(
      (connection, i) => ({ id: `cac_${i}`, connection })
    );
    for (const connection of ["google-oauth2", "github", "slack"]) {
      await withBrowser(s.browser, (req, res) =>
        s.client.getAccessTokenForConnection({ connection }, req, res)
      );
    }
    return s;
  }

  it("deletes the chunk cookies that a disconnect leaves unused", async () => {
    const s = await withBigTokens();
    const before = chunkNames(s.browser);
    expect(before.length).toBeGreaterThan(2);

    const { res } = await withBrowser(s.browser, (req, res) =>
      s.client.disconnectAccount({ connection: "slack" }, req, res)
    );

    const after = chunkNames(s.browser);
    expect(after.length).toBeLessThan(before.length);
    // The cookies that are no longer needed were deleted on the response.
    for (const name of before.filter((n) => !after.includes(n))) {
      expect(deletesCookie(res, name)).toBe(true);
    }
    expect(
      (await sessionOf(s))?.connectionTokenSets?.map((t) => t.connection)
    ).toEqual(["google-oauth2", "github"]);
  });

  it("deletes the chunk cookies that the reconciliation of the list leaves unused", async () => {
    const s = await withBigTokens();
    const before = chunkNames(s.browser);
    s.myAccount.accounts = [{ id: "cac_0", connection: "google-oauth2" }];

    const { res } = await withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

    const after = chunkNames(s.browser);
    expect(after.length).toBeLessThan(before.length);
    for (const name of before.filter((n) => !after.includes(n))) {
      expect(deletesCookie(res, name)).toBe(true);
    }
    expect(
      (await sessionOf(s))?.connectionTokenSets?.map((t) => t.connection)
    ).toEqual(["google-oauth2"]);
  });

  it("keeps the session whole when the disconnect removes nothing", async () => {
    const s = await withBigTokens();

    await withBrowser(s.browser, (req, res) =>
      s.client.disconnectAccount({ connection: "facebook" }, req, res)
    );

    expect((await sessionOf(s))?.connectionTokenSets).toHaveLength(3);
  });
});

describe("My Account API calls with DPoP", () => {
  async function dpopSetup(useDPoP: boolean) {
    const dpopKeyPair = await jose.generateKeyPair("ES256", {
      extractable: true
    });
    return startSession(tenant, {
      client: { useDPoP, ...(useDPoP && { dpopKeyPair }) },
      grants: { tokenType: useDPoP ? "DPoP" : "Bearer" }
    });
  }

  it("sends a DPoP proof and the DPoP scheme when DPoP is enabled", async () => {
    const s = await dpopSetup(true);

    const res = await s.browser.get("/auth/connect?connection=google-oauth2");

    expect(res.status).toBe(307);
    const call = s.myAccount.calls[0];
    expect(call.headers.get("authorization")).toBe("DPoP my-account-token-1");
    expect(call.headers.get("dpop")).toBeTruthy();
  });

  it("sends a Bearer token and no proof when DPoP is off", async () => {
    const s = await dpopSetup(false);

    await s.browser.get("/auth/connect?connection=google-oauth2");

    const call = s.myAccount.calls[0];
    expect(call.headers.get("authorization")).toBe("Bearer my-account-token-1");
    expect(call.headers.get("dpop")).toBeNull();
  });

  it("sends a DPoP proof on the complete call too", async () => {
    const s = await dpopSetup(true);
    const { state } = await startConnect(s);

    await s.browser.get(`/auth/callback?connect_code=cc&state=${state}`);

    const complete = s.myAccount.calls.at(-1)!;
    expect(complete.url.pathname).toBe("/me/v1/connected-accounts/complete");
    expect(complete.headers.get("authorization")).toMatch(/^DPoP /);
    expect(complete.headers.get("dpop")).toBeTruthy();
  });
});

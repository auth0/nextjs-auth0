import { NextResponse } from "next/server.js";
import { HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ConnectAccountError } from "../errors/index.js";
import {
  CONNECT_TICKET,
  rejection,
  startSession,
  withBrowser
} from "../test/connected-accounts-helpers.js";
import {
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
afterEach(() => {
  jar.set.mockReset();
  vi.restoreAllMocks();
});

const DPOP_MESSAGE = "DPoP is enabled but no keypair is configured.";
const WARNING =
  "Failed to persist the updated token set. `getAccessToken()` was likely called from a Server Component which cannot set cookies.";

/** The token endpoint refuses every refresh for the My Account API. */
function refuseMyAccountRefresh() {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) =>
    call.body.get("grant_type") === "refresh_token" &&
    call.body.get("audience")?.endsWith("/me/")
      ? HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Unknown refresh token."
          },
          { status: 403 }
        )
      : base(call);
}

/** A client in resolver mode: the `x-tenant` header names the domain, the default is the tenant's. */
function resolverSession() {
  return startSession(tenant, {
    client: {
      domain: ({ headers }: { headers: Headers }) =>
        headers.get("x-tenant") ?? tenant.domain
    } as never
  });
}

describe("connectAccount()", () => {
  it("throws the error of a failed My Account token refresh, and calls nothing at the My Account API", async () => {
    const s = await startSession(tenant);
    refuseMyAccountRefresh();

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error.code).toBe("failed_to_refresh_token");
    expect(s.myAccount.calls).toEqual([]);
  });

  it("throws the session domain error when the session is for another domain", async () => {
    const s = await resolverSession();
    const other = tenant.newDomain();

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect", { headers: { "x-tenant": other } })
      )
    );

    expect(error.name).toBe("SessionDomainMismatchError");
    expect(error.code).toBe("session_domain_mismatch");
    expect(error.message).toContain(`'${tenant.domain}'`);
    expect(error.message).toContain(`'${other}'`);
    expect(s.myAccount.calls).toEqual([]);
  });

  it("throws failed_to_initiate with the DPoP message when DPoP is on and there is no key pair", async () => {
    const s = await startSession(tenant, { client: { useDPoP: true } });

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error).toBeInstanceOf(ConnectAccountError);
    expect(error.code).toBe("failed_to_initiate");
    expect(error.message).toBe(DPOP_MESSAGE);
    expect(s.myAccount.calls).toEqual([]);
  });

  it("writes nothing to the ambient cookies when the flow cannot start and the token was cached", async () => {
    const s = await startSession(tenant);
    const first = await s.client.connectAccount(
      { connection: "google-oauth2" },
      s.browser.request("/api/connect")
    );
    s.browser.apply(first);
    s.myAccount.connectResponse = () =>
      HttpResponse.json({ title: "Nope" }, { status: 500 });
    jar.set.mockClear();

    const error = await rejection(
      s.client.connectAccount(
        { connection: "google-oauth2" },
        s.browser.request("/api/connect")
      )
    );

    expect(error.code).toBe("failed_to_initiate");
    // The first call refreshed the My Account token, the second used the cached one.
    expect(s.grants.myAccountRefreshes).toHaveLength(1);
    expect(jar.set).not.toHaveBeenCalled();
  });

  describe("when cookies() refuses the write of a refreshed session", () => {
    async function failingStart() {
      jar.set.mockImplementation(() => {
        throw new Error("Cookies can only be modified in a Server Action.");
      });
      const s = await startSession(tenant, {
        grants: { rotateRefreshToken: true }
      });
      s.myAccount.connectResponse = () =>
        HttpResponse.json({ title: "Nope" }, { status: 500 });
      return s;
    }

    it("still throws the error of the flow, and warns in development", async () => {
      vi.stubEnv("NODE_ENV", "development");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const s = await failingStart();

      const error = await rejection(
        s.client.connectAccount(
          { connection: "google-oauth2" },
          s.browser.request("/api/connect")
        )
      );

      expect(error.code).toBe("failed_to_initiate");
      expect(jar.set).toHaveBeenCalled();
      expect(warn).toHaveBeenCalledWith(WARNING);
    });

    it("still throws the error of the flow, and does not warn outside development", async () => {
      vi.stubEnv("NODE_ENV", "production");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const s = await failingStart();

      const error = await rejection(
        s.client.connectAccount(
          { connection: "google-oauth2" },
          s.browser.request("/api/connect")
        )
      );

      expect(error.code).toBe("failed_to_initiate");
      expect(jar.set).toHaveBeenCalled();
      expect(warn).not.toHaveBeenCalled();
    });
  });
});

describe("the transaction cookie of a connect flow without parallel transactions", () => {
  it("is the fixed __txn_ cookie, not one named after the state", async () => {
    const s = await startSession(tenant, {
      client: { enableParallelTransactions: false }
    });

    const res = await s.client.connectAccount(
      { connection: "google-oauth2" },
      s.browser.request("/api/connect")
    );

    expect(Object.keys(setCookies(res))).toContain("__txn_");
    const state = s.myAccount.calls[0].body!.state as string;
    expect(Object.keys(setCookies(res))).not.toContain(`__txn_${state}`);
  });
});

describe("getConnectedAccounts()", () => {
  const list = (s: Awaited<ReturnType<typeof startSession>>) =>
    withBrowser(s.browser, (req, res) =>
      s.client.getConnectedAccounts(req, res)
    );

  it("returns no accounts when the answer has no accounts field", async () => {
    const s = await startSession(tenant);
    s.myAccount.listResponse = () => HttpResponse.json({});

    const { result } = await list(s);

    expect(result).toEqual([]);
    expect(s.myAccount.calls).toHaveLength(1);
  });

  it("throws failed_to_list without a cause when the error body is not JSON", async () => {
    const s = await startSession(tenant);
    s.myAccount.listResponse = () =>
      new HttpResponse("<html>Bad Gateway</html>", { status: 502 }) as never;

    const error = await rejection(list(s));

    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(
      "The request to list the connected accounts failed with status 502."
    );
    expect(error.cause).toBeUndefined();
  });

  it("throws the session domain error when the session is for another domain", async () => {
    const s = await resolverSession();
    const other = tenant.newDomain();

    const error = await rejection(
      withBrowser(s.browser, (_req, res) =>
        s.client.getConnectedAccounts(
          s.browser.request("/api/accounts", {
            headers: { "x-tenant": other }
          }),
          res
        )
      )
    );

    expect(error.name).toBe("SessionDomainMismatchError");
    expect(s.myAccount.calls).toEqual([]);
  });

  it("throws failed_to_list with the DPoP message when DPoP is on and there is no key pair", async () => {
    const s = await startSession(tenant, { client: { useDPoP: true } });

    const error = await rejection(list(s));

    expect(error.name).toBe("ConnectedAccountsError");
    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(DPOP_MESSAGE);
    expect(s.myAccount.calls).toEqual([]);
  });
});

describe("disconnectAccount()", () => {
  it("throws the session domain error when the session is for another domain", async () => {
    const s = await resolverSession();
    const other = tenant.newDomain();

    const error = await rejection(
      withBrowser(s.browser, (_req, res) =>
        s.client.disconnectAccount(
          { connection: "google-oauth2" },
          s.browser.request("/api/disconnect", {
            headers: { "x-tenant": other }
          }),
          res
        )
      )
    );

    expect(error.name).toBe("SessionDomainMismatchError");
    expect(s.myAccount.calls).toEqual([]);
  });

  it("throws failed_to_delete without a cause when the error body is not JSON", async () => {
    const s = await startSession(tenant);
    s.myAccount.accounts = [{ id: "cac_1", connection: "google-oauth2" }];
    s.myAccount.deleteResponse = () =>
      new HttpResponse("<html>Bad Gateway</html>", { status: 502 });

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.disconnectAccount({ connection: "google-oauth2" }, req, res)
      )
    );

    expect(error.name).toBe("ConnectedAccountsError");
    expect(error.code).toBe("failed_to_delete");
    expect(error.message).toBe(
      "The request to delete the connected account failed with status 502."
    );
    expect(error.cause).toBeUndefined();
  });

  it("throws failed_to_list with the DPoP message when DPoP is on and there is no key pair", async () => {
    const s = await startSession(tenant, { client: { useDPoP: true } });

    const error = await rejection(
      withBrowser(s.browser, (req, res) =>
        s.client.disconnectAccount({ connection: "google-oauth2" }, req, res)
      )
    );

    expect(error.code).toBe("failed_to_list");
    expect(error.message).toBe(DPOP_MESSAGE);
    expect(s.myAccount.deleted).toEqual([]);
  });
});

describe("the callback of a connect flow when the answer of the My Account API is unusable", () => {
  async function connected() {
    const onCallback = vi.fn(
      async (_error: unknown, ctx: { returnTo?: string; appBaseUrl: string }) =>
        NextResponse.redirect(new URL(ctx.returnTo ?? "/", ctx.appBaseUrl))
    );
    const s = await startSession(tenant, {
      client: { onCallback: onCallback as never }
    });
    const res = await s.browser.get(
      "/auth/connect?connection=google-oauth2&returnTo=/some-url"
    );
    expect(locationOf(res).searchParams.get("ticket")).toBe(CONNECT_TICKET);
    const state = s.myAccount.calls.at(-1)!.body!.state as string;
    onCallback.mockClear();
    return { ...s, onCallback, state };
  }

  it("calls onCallback with failed_to_complete and a generic message when the answer is not JSON", async () => {
    const s = await connected();
    s.myAccount.completeResponse = () =>
      new HttpResponse("this is not json", { status: 200 }) as never;

    const res = await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/some-url");
    const [error, , session] = s.onCallback.mock.calls[0] as unknown as [
      ConnectAccountError,
      unknown,
      unknown
    ];
    expect(error.code).toBe("failed_to_complete");
    expect(error.message).toBe(
      "An unexpected error occurred while trying to complete the connect account flow."
    );
    expect(error.cause).toBeUndefined();
    expect(session).toBeNull();
  });

  it("calls onCallback with failed_to_complete when the request cannot reach the My Account API", async () => {
    const s = await connected();
    s.myAccount.completeResponse = () => HttpResponse.error();

    await s.browser.get(
      `/auth/callback?connect_code=connect-code&state=${s.state}`
    );

    const [error] = s.onCallback.mock.calls[0] as unknown as [
      ConnectAccountError
    ];
    expect(error.code).toBe("failed_to_complete");
    expect(error.message).toBe(
      "An unexpected error occurred while trying to complete the connect account flow."
    );
  });
});

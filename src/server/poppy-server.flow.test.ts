import { NextResponse } from "next/server.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { PoppyError } from "../errors/index.js";
import {
  anonymousCookieNames,
  createAnonymous,
  mockAnonymousEndpoints
} from "../test/anonymous-helpers.js";
import { onCallbackSpy, sessionOf } from "../test/callback-helpers.js";
import {
  Browser,
  createClient,
  deletedCookies,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import type { PoppyConfig } from "../types/poppy.js";
import type { Auth0ClientOptions } from "./types/options.js";

// Black-box: requests go through auth0.middleware, MSW stands in for Auth0. The engine decides
// what a login is (guest, signed-in agent, person); these tests pin what the SDK does with it:
// cookies, hooks, responses, routes and the `auth0.poppy` methods.

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  vi.restoreAllMocks();
});

const GUEST_COOKIE = "__a0_poppy";

function poppyConfig(): PoppyConfig {
  return {
    protocol_version: "1.0",
    organization: { name: "Fernway", domain: "localhost:3000" },
    auth: { issuer: tenant.issuer },
    web: {
      browser_session_endpoint: `${tenant.issuer}poppy/${FLOW.clientId}/browser-session`
    }
  };
}

// The act Auth0's browser join puts in the web app's tokens: the agent's client metadata URL plus
// the two Poppy IDs.
const agentClientId = "https://muse.example/agent.json";
const agentAct = (overrides: Record<string, unknown> = {}) => ({
  sub: agentClientId,
  sub_profile: "ai_agent",
  client_id: agentClientId,
  iss: tenant.issuer,
  poppy_sid: "s_8Hq2",
  poppy_user_id: "u_Q7c1",
  ...overrides
});

const guestClaims = (overrides: Record<string, unknown> = {}) => ({
  sub: "anon_poppy@guest1",
  sub_profile: "user urn:auth0:anonymous_user",
  act: agentAct(),
  ...overrides
});

const signedInClaims = (overrides: Record<string, unknown> = {}) => ({
  sub: "auth0|customer",
  act: agentAct(),
  ...overrides
});

function newBrowser(options: Partial<Auth0ClientOptions> = {}) {
  const auth0 = createClient({ poppy: { config: poppyConfig() }, ...options });
  return { auth0, browser: new Browser(auth0) };
}

/** Logs in with the claims the tenant puts on the ID token. */
function loginAs(
  browser: Browser,
  claims: Record<string, unknown>,
  options: Parameters<typeof login>[1] = {}
) {
  tenant.idTokenClaims = claims;
  return login(browser, options);
}

const contextOf = (auth0: ReturnType<typeof createClient>, browser: Browser) =>
  auth0.poppy.getContext(browser.request("/"));

describe("Poppy: agent guest", () => {
  it("is a guest, never a user: the guest cookie is set and there is no session", async () => {
    const { auth0, browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, guestClaims());

    expect(callbackRes.status).toBe(307);
    expect(locationOf(callbackRes).pathname).toBe("/");
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      true
    );
    expect(browser.cookieNames.some((n) => n.startsWith("__session"))).toBe(
      false
    );
    expect(browser.cookieNames.some((n) => n.startsWith("__txn_"))).toBe(false);
    expect(await sessionOf(browser)).toBeNull();
    expect(await contextOf(auth0, browser)).toEqual({
      kind: "agent",
      state: "guest",
      sub: "anon_poppy@guest1",
      sub_profile: "user urn:auth0:anonymous_user",
      act: expect.objectContaining({
        sub: agentClientId,
        poppy_sid: "s_8Hq2",
        poppy_user_id: "u_Q7c1"
      }),
      scopes: []
    });
  });

  it("sets the guest cookie HttpOnly, lax and ending with the guest", async () => {
    const { browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, guestClaims());

    const cookie = setCookies(callbackRes)[`${GUEST_COOKIE}.0`];
    expect(cookie).toMatchObject({
      httpOnly: true,
      sameSite: "lax",
      path: "/"
    });
    // The deadline is the ID token's exp (one hour), under the two hour cap.
    expect(cookie.maxAge).toBeGreaterThan(0);
    expect(cookie.maxAge).toBeLessThanOrEqual(3600);
  });

  it("names the cookie with the __Host- prefix when the app is served over https", async () => {
    const auth0 = createClient({
      appBaseUrl: "https://localhost:3000",
      poppy: { config: poppyConfig() }
    });
    const browser = new Browser(auth0, "https://localhost:3000");

    await loginAs(browser, guestClaims());

    expect(browser.cookieNames).toContain("__Host-a0_poppy.0");
    expect(browser.cookieNames.some((n) => n.startsWith("__a0_poppy"))).toBe(
      false
    );
  });

  it("skips the app's onCallback and beforeSessionSaved hooks", async () => {
    const onCallback = onCallbackSpy();
    const beforeSessionSaved = vi.fn(async (session) => session);
    const { browser } = newBrowser({ onCallback, beforeSessionSaved });

    const { callbackRes } = await loginAs(browser, guestClaims());

    expect(onCallback).not.toHaveBeenCalled();
    expect(beforeSessionSaved).not.toHaveBeenCalled();
    // The browser goes to returnTo, as the default onCallback sends it.
    expect(locationOf(callbackRes).pathname).toBe("/");
  });

  it("sends the browser to the returnTo of the login", async () => {
    const { browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, guestClaims(), {
      query: { returnTo: "/cart" }
    });

    expect(locationOf(callbackRes).pathname).toBe("/cart");
  });

  it("passes a PoppyError to onCallback for a login that looks like a guest but is not one, and keeps the reason out of the response", async () => {
    const onCallback = vi.fn(async (error) =>
      error
        ? new NextResponse(error.message, { status: 403 })
        : NextResponse.next()
    );
    const { browser } = newBrowser({ onCallback });
    vi.spyOn(console, "error").mockImplementation(() => {});

    const { callbackRes } = await loginAs(
      browser,
      // The guest sub, but no anonymous sub_profile.
      guestClaims({ sub_profile: undefined })
    );

    const error = onCallback.mock.calls[0][0] as PoppyError;
    expect(error).toBeInstanceOf(PoppyError);
    expect(error.code).toBe("invalid_poppy_guest");
    expect(error.reason).toContain("sub_profile");
    expect(error.message).not.toContain("sub_profile");
    expect(await callbackRes.text()).not.toContain("sub_profile");
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
  });

  it("getAnonymousSession() returns the guest, with anonymous sessions off or on", async () => {
    for (const anonymousSession of [undefined, { enabled: true }]) {
      const { auth0, browser } = newBrowser(
        anonymousSession ? { anonymousSession } : {}
      );
      expect(await auth0.getAnonymousSession(browser.request("/"))).toBeNull();

      await loginAs(browser, guestClaims());

      expect(await auth0.getAnonymousSession(browser.request("/"))).toEqual({
        id: guestClaims().sub,
        accessToken: "access-token-1",
        expiresAt: expect.any(Number)
      });
      expect(await auth0.poppy.getContext(browser.request("/"))).toMatchObject({
        kind: "agent",
        state: "guest"
      });
    }
  });

  it("getAnonymousSession() is null once the guest's access token has expired, though the guest remains", async () => {
    const { auth0, browser } = newBrowser({
      anonymousSession: { enabled: true }
    });
    const defaultResponse = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => ({
      ...(await defaultResponse(call)),
      expires_in: 60
    });
    await loginAs(browser, guestClaims());
    const { accessToken, expiresAt } = (await auth0.getAnonymousSession(
      browser.request("/")
    ))!;
    expect(accessToken).toBeTruthy();

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime((expiresAt + 5) * 1000);
    try {
      expect(await auth0.getAnonymousSession(browser.request("/"))).toBeNull();
      expect(await auth0.poppy.getContext(browser.request("/"))).toMatchObject({
        kind: "agent",
        state: "guest"
      });
      await expect(
        auth0.createAnonymousSession(browser.request("/"), new NextResponse())
      ).rejects.toMatchObject({ code: "poppy_guest_active" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("createAnonymousSession() refuses to replace a guest, with poppy_guest_active", async () => {
    const { auth0, browser } = newBrowser({
      anonymousSession: { enabled: true }
    });
    await loginAs(browser, guestClaims());

    await expect(
      auth0.createAnonymousSession(browser.request("/"), new NextResponse())
    ).rejects.toMatchObject({
      name: "AnonymousSessionError",
      code: "poppy_guest_active"
    });
  });

  it("GET /auth/anonymous-session returns the guest when anonymous sessions are on", async () => {
    const { browser } = newBrowser({ anonymousSession: { enabled: true } });
    await loginAs(browser, guestClaims());

    const res = await browser.get("/auth/anonymous-session");

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      id: guestClaims().sub,
      accessToken: "access-token-1",
      expiresAt: expect.any(Number)
    });
  });

  describe("with clearAnonymousSessionOnLogin set to false", () => {
    const clearOff = {
      anonymousSession: {
        enabled: true,
        clearAnonymousSessionOnLogin: false
      }
    };

    it("shows the guest over a person's anonymous session, and a signed-in join ends the guest", async () => {
      const tenantAnon = mockAnonymousEndpoints(tenant);
      const { auth0, browser } = newBrowser(clearOff);
      const { session: person } = await createAnonymous(browser);

      await loginAs(browser, guestClaims());

      expect(anonymousCookieNames(browser).length).toBeGreaterThan(0);
      expect(
        await auth0.getAnonymousSession(browser.request("/"))
      ).toMatchObject({ id: guestClaims().sub });

      await loginAs(browser, signedInClaims());

      expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
        false
      );
      expect(await contextOf(auth0, browser)).toMatchObject({
        kind: "agent",
        state: "signed_in"
      });
      // The person's own anonymous session is left alone, as the option says.
      expect(
        await auth0.getAnonymousSession(browser.request("/"))
      ).toMatchObject({ id: person.id });
      expect(tenantAnon.callsOf("create")).toHaveLength(1);
    });
  });

  it("ends a person's session in this browser, so the agent never acts as them", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, {});
    expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);

    const { callbackRes } = await loginAs(browser, guestClaims());

    expect(
      deletedCookies(callbackRes).some((n) => n.startsWith("__session"))
    ).toBe(true);
    expect(await sessionOf(browser)).toBeNull();
    expect((await contextOf(auth0, browser)).kind).toBe("agent");
  });

  it("revokes the refresh token of the session it ends", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, {});
    tenant.requests.length = 0;

    await loginAs(browser, guestClaims());

    expect(
      tenant.requests.filter(
        (r) => r.startsWith("POST ") && r.endsWith("/oauth/revoke")
      )
    ).toHaveLength(1);
  });

  it("refuses a person's login while the guest is in the browser", async () => {
    const onCallback = onCallbackSpy();
    const { auth0, browser } = newBrowser({ onCallback });
    await loginAs(browser, guestClaims());

    await loginAs(browser, {});

    const error = onCallback.mock.calls[0][0] as unknown as PoppyError;
    expect(error.code).toBe("poppy_sign_in_required");
    expect((await contextOf(auth0, browser)).kind).toBe("agent");
    expect(await sessionOf(browser)).toBeNull();
  });

  it("refuses the same guest coming back, which would otherwise loop", async () => {
    const onCallback = onCallbackSpy();
    const { browser } = newBrowser({ onCallback });
    await loginAs(browser, guestClaims());

    await loginAs(browser, guestClaims());

    expect((onCallback.mock.calls[0][0] as unknown as PoppyError).code).toBe(
      "poppy_sign_in_required"
    );
  });

  it("lets a new guest join replace the guest (a new Poppy Session)", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, guestClaims());

    const { callbackRes } = await loginAs(
      browser,
      guestClaims({ act: agentAct({ poppy_sid: "s_other" }) })
    );

    expect(callbackRes.status).toBe(307);
    const context = await contextOf(auth0, browser);
    expect(context.kind === "agent" && context.act.poppy_sid).toBe("s_other");
  });

  it("lets a signed-in agent join replace the guest", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, guestClaims());

    const { callbackRes } = await loginAs(browser, signedInClaims());

    expect(callbackRes.status).toBe(307);
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
    expect(await contextOf(auth0, browser)).toMatchObject({
      kind: "agent",
      state: "signed_in"
    });
  });

  it("gives a signed-in agent's session internal.poppy, and a person's none", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, {});
    expect((await sessionOf(browser))?.internal).not.toHaveProperty("poppy");

    await loginAs(browser, signedInClaims());

    const session = await sessionOf(browser);
    expect(session?.internal.poppy).toMatchObject({
      sub: "auth0|customer",
      act: expect.objectContaining({
        poppy_sid: "s_8Hq2",
        poppy_user_id: "u_Q7c1"
      }),
      sessionExpiresAt: expect.any(Number)
    });
  });

  it("keeps the Poppy Session and user id from guest to signed in", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, guestClaims());
    const guest = await contextOf(auth0, browser);

    await loginAs(browser, signedInClaims());
    const signedIn = await contextOf(auth0, browser);

    if (guest.kind !== "agent" || signedIn.kind !== "agent") {
      throw new Error("expected an agent");
    }
    expect([signedIn.act.poppy_sid, signedIn.act.poppy_user_id]).toEqual([
      guest.act.poppy_sid,
      guest.act.poppy_user_id
    ]);
  });

  it("gives the context without the engine's key", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, guestClaims());

    expect(await contextOf(auth0, browser)).not.toHaveProperty("key");

    await loginAs(browser, signedInClaims());

    expect(await contextOf(auth0, browser)).not.toHaveProperty("key");
  });
});

describe("Poppy: signed-in agent", () => {
  it("does not merge a person's popup login into a signed-in agent's session", async () => {
    let n = 0;
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => {
      n += 1;
      return {
        ...((await base(call)) as Record<string, unknown>),
        access_token: `access-token-${n}`
      };
    };
    const { auth0, browser } = newBrowser();
    await loginAs(browser, signedInClaims());
    const agentToken = (await sessionOf(browser))!.tokenSet.accessToken;

    // The same customer approves in a popup: the claims carry no `act`.
    tenant.idTokenClaims = { sub: "auth0|customer" };
    await login(browser, { query: { challengeMode: "popup" } });

    const session = (await sessionOf(browser))!;
    expect(session.user).not.toHaveProperty("act");
    expect(session.internal).not.toHaveProperty("poppy");
    expect(session.accessTokens).toBeUndefined();
    expect(session.tokenSet.accessToken).not.toBe(agentToken);
    expect(await contextOf(auth0, browser)).toEqual({ kind: "human" });
  });

  it("merges a person's popup login into a session whose act is not a Poppy agent's", async () => {
    let n = 0;
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => {
      n += 1;
      return {
        ...((await base(call)) as Record<string, unknown>),
        access_token: `access-token-${n}`
      };
    };
    const beforeSessionSaved = vi.fn(async (...args: unknown[]) => args[0]);
    const { browser } = newBrowser({
      beforeSessionSaved: beforeSessionSaved as never
    });
    // A token exchange actor, with no `poppy_sid`: not an agent, as for the engine.
    const act = { sub: "https://exchange.example/actor" };
    await loginAs(browser, { sub: "auth0|customer", act });
    expect((await sessionOf(browser))!.user.act).toEqual(act);
    beforeSessionSaved.mockClear();

    tenant.idTokenClaims = { sub: "auth0|customer" };
    await login(browser, {
      query: { challengeMode: "popup", audience: "https://api.example.com" }
    });

    const session = (await sessionOf(browser))!;
    expect(session.tokenSet.accessToken).toBe("access-token-1");
    expect(session.accessTokens).toEqual([
      expect.objectContaining({ accessToken: "access-token-2" })
    ]);
    expect(beforeSessionSaved.mock.calls[0][2]).toBeDefined();
  });

  it("saves the customer's session and reports a signed-in agent with its scopes", async () => {
    const { auth0, browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, signedInClaims());

    expect(callbackRes.status).toBe(307);
    const session = await sessionOf(browser);
    expect(session?.user.sub).toBe("auth0|customer");
    expect(await contextOf(auth0, browser)).toMatchObject({
      kind: "agent",
      state: "signed_in",
      sub: "auth0|customer",
      act: expect.objectContaining({ poppy_sid: "s_8Hq2" }),
      scopes: ["openid", "profile", "email", "offline_access"]
    });
  });

  it("skips the app's onCallback and beforeSessionSaved hooks", async () => {
    const onCallback = onCallbackSpy();
    const beforeSessionSaved = vi.fn(async (session) => session);
    const { browser } = newBrowser({ onCallback, beforeSessionSaved });

    await loginAs(browser, signedInClaims());

    expect(onCallback).not.toHaveBeenCalled();
    expect(beforeSessionSaved).not.toHaveBeenCalled();
  });

  it("caps the session at the join's deadline, not the rolling session lifetime", async () => {
    const { browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, signedInClaims());

    const cookie = Object.values(setCookies(callbackRes)).find(
      (c) => c.name.startsWith("__session") && c.value
    );
    // The ID token lasts one hour; a normal session lasts a day.
    expect(cookie?.maxAge).toBeLessThanOrEqual(3600);
  });

  it("starts a new session from the login, keeping nothing of an earlier one", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, {});

    await loginAs(browser, signedInClaims());

    const session = await sessionOf(browser);
    expect(session?.user.sub).toBe("auth0|customer");
    // No refresh token: nothing may extend the session past its deadline.
    expect(session?.tokenSet.refreshToken).toBeUndefined();
  });

  it("keeps the claims of the ID token in session.user as Auth0 sent them: no hook and no claim filter run", async () => {
    const { browser } = newBrowser();

    await loginAs(browser, signedInClaims());

    const user = (await sessionOf(browser))?.user;
    expect(user?.act).toEqual(expect.objectContaining({ poppy_sid: "s_8Hq2" }));
    // `sid` is not one of the default claims, which the filter would have dropped.
    expect(user?.sid).toBe(FLOW.sid);
  });

  it("refuses a login whose act holds a Poppy Session that is not well formed", async () => {
    const onCallback = onCallbackSpy();
    const { browser } = newBrowser({ onCallback });
    vi.spyOn(console, "error").mockImplementation(() => {});

    await loginAs(
      browser,
      signedInClaims({ act: agentAct({ poppy_sid: "not valid!" }) })
    );

    const error = onCallback.mock.calls[0][0] as unknown as PoppyError;
    expect(error.code).toBe("invalid_poppy_agent");
    expect(await sessionOf(browser)).toBeNull();
  });
});

describe("Poppy: people", () => {
  it("reports a person for an ordinary login", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, {});

    expect(await contextOf(auth0, browser)).toEqual({ kind: "human" });
  });

  it("reports a person for an impersonation actor (no Poppy IDs in act)", async () => {
    const { auth0, browser } = newBrowser();

    await loginAs(browser, { act: { sub: "support-agent" } });

    expect(await contextOf(auth0, browser)).toEqual({ kind: "human" });
  });

  it("reports a person with no session at all", async () => {
    const { auth0, browser } = newBrowser();

    expect(await contextOf(auth0, browser)).toEqual({ kind: "human" });
  });

  it("stores a person's login through the hooks, as without poppy", async () => {
    const onCallback = onCallbackSpy("/after");
    const { browser } = newBrowser({ onCallback });

    const { callbackRes } = await loginAs(browser, {});

    expect(onCallback).toHaveBeenCalledTimes(1);
    expect(locationOf(callbackRes).pathname).toBe("/after");
  });
});

describe("Poppy: without the poppy option", () => {
  it("treats an agent login exactly as before: an ordinary user session through the hooks", async () => {
    const onCallback = onCallbackSpy();
    const auth0 = createClient({ onCallback });
    const browser = new Browser(auth0);

    await loginAs(browser, signedInClaims());

    expect(onCallback).toHaveBeenCalledTimes(1);
    expect((await sessionOf(browser))?.user.sub).toBe("auth0|customer");
    expect(await auth0.poppy.getContext(browser.request("/"))).toEqual({
      kind: "human"
    });
  });

  it("stores a guest-shaped login as an ordinary user session, as before", async () => {
    const auth0 = createClient();
    const browser = new Browser(auth0);

    await loginAs(browser, guestClaims());

    expect((await sessionOf(browser))?.user.sub).toBe("anon_poppy@guest1");
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
  });
});

describe("Poppy: context route", () => {
  it("returns a person", async () => {
    const { browser } = newBrowser();

    const res = await browser.get("/auth/poppy-context");

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ kind: "human" });
    expect(res.headers.get("cache-control")).toContain("no-store");
  });

  it("returns a guest, the same as the server", async () => {
    const { auth0, browser } = newBrowser();
    await loginAs(browser, guestClaims());

    const res = await browser.get("/auth/poppy-context");

    expect(await res.json()).toEqual(await contextOf(auth0, browser));
  });

  it("returns a signed-in agent with its scopes, and no tokens", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, signedInClaims());

    const body = await (await browser.get("/auth/poppy-context")).json();

    expect(body).toMatchObject({
      kind: "agent",
      state: "signed_in",
      scopes: ["openid", "profile", "email", "offline_access"]
    });
    expect(JSON.stringify(body)).not.toContain("access-token-1");
  });

  it("answers 404 without the poppy option", async () => {
    const browser = new Browser(createClient());

    const res = await browser.get("/auth/poppy-context");

    expect(res.status).toBe(404);
  });

  it("can be mounted on a custom path", async () => {
    const { browser } = newBrowser({ routes: { poppyContext: "/api/poppy" } });

    const custom = await browser.get("/api/poppy");
    const standard = await browser.get("/auth/poppy-context");

    expect(await custom.json()).toEqual({ kind: "human" });
    expect(standard.headers.get("x-middleware-next")).toBe("1");
  });
});

describe("Poppy: third-party-initiated login", () => {
  const issuerParam = () => tenant.issuer;

  it("lands on target_link_uri and forwards neither parameter to /authorize", async () => {
    const { browser } = newBrowser();
    const query = {
      iss: issuerParam(),
      target_link_uri: `${FLOW.appBaseUrl}/cart`,
      screen_hint: "signup"
    };

    const { authorizeUrl, callbackRes } = await loginAs(
      browser,
      guestClaims(),
      { query }
    );

    expect(authorizeUrl.searchParams.has("iss")).toBe(false);
    expect(authorizeUrl.searchParams.has("target_link_uri")).toBe(false);
    expect(authorizeUrl.searchParams.get("screen_hint")).toBe("signup");
    expect(locationOf(callbackRes).pathname).toBe("/cart");
  });

  it("ignores a cross-origin target_link_uri", async () => {
    const { browser } = newBrowser();

    const { callbackRes } = await loginAs(browser, guestClaims(), {
      query: {
        iss: issuerParam(),
        target_link_uri: "https://evil.example/steal"
      }
    });

    expect(locationOf(callbackRes).origin).toBe(FLOW.appBaseUrl);
    expect(locationOf(callbackRes).pathname).toBe("/");
  });

  it("refuses a login whose iss is not the configured issuer", async () => {
    const { browser } = newBrowser();

    const res = await browser.get(
      "/auth/login?iss=https://other.example/&target_link_uri=/cart"
    );

    expect(res.status).toBe(400);
    expect(await res.text()).toContain("iss");
    expect(browser.cookieNames).toEqual([]);
  });

  it("without the poppy option, still forwards both parameters as before", async () => {
    const browser = new Browser(createClient());

    const res = await browser.get(
      `/auth/login?iss=${encodeURIComponent(issuerParam())}&target_link_uri=${encodeURIComponent("/cart")}`
    );

    const authorizeUrl = locationOf(res);
    expect(authorizeUrl.searchParams.get("iss")).toBe(issuerParam());
    expect(authorizeUrl.searchParams.get("target_link_uri")).toBe("/cart");
  });
});

describe("Poppy: logout", () => {
  it("logs a guest out through /v2/logout and deletes the guest cookie", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, guestClaims());

    const res = await browser.get("/auth/logout");

    expect(locationOf(res).pathname).toBe("/v2/logout");
    expect(deletedCookies(res).some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      true
    );
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
  });

  it("keeps the configured strategy for a signed-in agent and for a person", async () => {
    for (const claims of [signedInClaims(), {}]) {
      const { browser } = newBrowser();
      await loginAs(browser, claims);

      const res = await browser.get("/auth/logout");

      expect(locationOf(res).pathname).toBe("/oidc/logout");
    }
  });

  it("uses /v2/logout with no session and no guest cookie, since Auth0 may still hold a guest", async () => {
    const { browser } = newBrowser();

    const res = await browser.get("/auth/logout");

    expect(locationOf(res).pathname).toBe("/v2/logout");
  });

  it("changes nothing without the poppy option", async () => {
    const browser = new Browser(createClient());

    const res = await browser.get("/auth/logout");

    expect(locationOf(res).pathname).toBe("/oidc/logout");
  });
});

describe("Poppy: other logins over a guest", () => {
  const VERIFY = "/auth/passwordless/verify";

  it("refuses a passwordless login with a 403 and the Poppy error code", async () => {
    const { browser } = newBrowser();
    await loginAs(browser, guestClaims());
    tenant.idTokenClaims = {};

    const res = await browser.post(VERIFY, {
      connection: "email",
      email: "user@example.com",
      verificationCode: "123456"
    });

    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: "poppy_sign_in_required",
      error_description: expect.any(String)
    });
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(await sessionOf(browser)).toBeNull();
  });

  it("refuses a guest login that does not come through the redirect callback", async () => {
    const { browser } = newBrowser();
    tenant.idTokenClaims = guestClaims();

    const res = await browser.post(VERIFY, {
      connection: "email",
      email: "user@example.com",
      verificationCode: "123456"
    });

    expect(res.status).toBe(403);
    expect((await res.json()).error).toBe("poppy_guest_not_supported");
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
  });

  it("records a signed-in agent through a passwordless login", async () => {
    const { auth0, browser } = newBrowser();
    tenant.idTokenClaims = signedInClaims();

    const res = await browser.post(VERIFY, {
      connection: "email",
      email: "user@example.com",
      verificationCode: "123456"
    });

    expect(res.status).toBe(200);
    expect(await contextOf(auth0, browser)).toMatchObject({
      kind: "agent",
      state: "signed_in"
    });
  });
});

describe("Poppy: popup login", () => {
  it("refuses a guest login in a popup, through onCallback", async () => {
    const onCallback = onCallbackSpy();
    const { auth0, browser } = newBrowser({ onCallback });

    const { callbackRes } = await loginAs(browser, guestClaims(), {
      query: { challengeMode: "popup" }
    });

    const error = onCallback.mock.calls[0][0] as unknown as PoppyError;
    expect(error.code).toBe("poppy_guest_not_supported");
    expect(await callbackRes.text()).toContain("poppy_guest_not_supported");
    expect(browser.cookieNames.some((n) => n.startsWith(GUEST_COOKIE))).toBe(
      false
    );
    expect((await contextOf(auth0, browser)).kind).toBe("human");
  });

  it("answers a signed-in agent's popup login with the page for the opener window", async () => {
    const onCallback = onCallbackSpy();
    const { auth0, browser } = newBrowser({ onCallback });

    const { callbackRes } = await loginAs(browser, signedInClaims(), {
      query: { challengeMode: "popup" }
    });

    expect(callbackRes.status).toBe(200);
    expect(await callbackRes.text()).toContain("auth0|customer");
    expect(onCallback).not.toHaveBeenCalled();
    expect(await contextOf(auth0, browser)).toMatchObject({
      kind: "agent",
      state: "signed_in"
    });
  });
});

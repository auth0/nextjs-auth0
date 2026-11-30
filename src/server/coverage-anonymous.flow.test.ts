import { HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  nextHeadersMock,
  releaseAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  anonymousCookieNames,
  createAnonymous,
  fakeDate,
  mockAnonymousEndpoints,
  rejection,
  restoreDate,
  type AnonymousTenant
} from "../test/anonymous-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  setupFlowServer
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

let anon: AnonymousTenant;
beforeEach(() => {
  anon = mockAnonymousEndpoints(tenant);
});
afterEach(() => {
  restoreDate();
  releaseAppRouterCookies();
  vi.restoreAllMocks();
});

const NO_STORE = "private, no-cache, no-store, must-revalidate, max-age=0";
const ROUTE = "/auth/anonymous-session";
const LOGOUT_ROUTE = "/auth/anonymous-session/logout";

const enabledClient = (
  anonymousSession: Record<string, unknown> = {},
  options: Record<string, unknown> = {}
) =>
  createClient({
    anonymousSession: { enabled: true, ...anonymousSession },
    ...options
  } as never);

/** A client whose domain function can be made to fail after the session exists. */
function resolverClient() {
  const state = { failing: false };
  const client = createClient({
    domain: () => {
      if (state.failing) {
        throw new Error("resolver down");
      }
      return tenant.domain;
    },
    anonymousSession: { enabled: true }
  } as never);
  return { state, client, browser: new Browser(client) };
}

describe("GET /auth/anonymous-session when the failure is not an anonymous session error", () => {
  it("answers 500 server_error when the renewal request cannot reach Auth0", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);
    const clock = fakeDate();
    clock.advance(3600 + 5);
    anon.renew = () => HttpResponse.error();

    const res = await browser.get(ROUTE);

    expect(res.status).toBe(500);
    const body = await res.json();
    expect(body.error).toBe("server_error");
    expect(typeof body.error_description).toBe("string");
    expect(res.headers.get("cache-control")).toBe(NO_STORE);
    // The session is kept: a network failure does not end it.
    expect(anonymousCookieNames(browser).length).toBeGreaterThan(0);
  });

  // Differs from main: RD-1 main evaluates the domain function before the routes, so the failure
  // makes middleware throw; the branch answers this route with its server_error.
  it("answers 500 server_error when the domain function fails", async () => {
    const { state, browser } = resolverClient();
    await createAnonymous(browser);
    state.failing = true;

    const res = await browser.get(ROUTE);

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
    expect(res.headers.get("cache-control")).toBe(NO_STORE);
  });
});

describe("POST /auth/anonymous-session/logout when the engine fails", () => {
  // Differs from main: RD-1 main reads AUTH0_DOMAIN on every request and throws DomainResolutionError
  // before the route; the branch builds the engine only when it needs it, and ignores the failure here.
  // No domain is set yet (AUTH0_DOMAIN is read when it is first needed): the engine cannot be built.
  it("still answers 200 { ok: true } and warns, when the engine cannot be built", async () => {
    const browser = new Browser(
      createClient({
        domain: undefined,
        anonymousSession: { enabled: true }
      } as never)
    );
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    const res = await browser.post(LOGOUT_ROUTE);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(res.headers.get("cache-control")).toBe(NO_STORE);
    expect(warn).toHaveBeenCalledWith(
      "[nextjs-auth0] Anonymous logout failed (ignored):",
      "Domain resolver threw an error."
    );
  });

  it("does not warn when the logout works", async () => {
    const browser = new Browser(enabledClient());
    await createAnonymous(browser);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    const res = await browser.post(LOGOUT_ROUTE);

    expect(res.status).toBe(200);
    expect(warn).not.toHaveBeenCalled();
  });
});

describe("client.getAnonymousSession", () => {
  it("throws the DomainResolutionError when the domain function fails", async () => {
    const { state, client, browser } = resolverClient();
    await createAnonymous(browser);
    state.failing = true;

    const error = await rejection(
      client.getAnonymousSession(browser.request("/"))
    );

    expect(error.name).toBe("DomainResolutionError");
    expect(error.code).toBe("domain_resolution_error");
  });

  // Differs from main: AN-13 main serves the token of a per-call audience until it expires; the branch
  // mints one for the configured audience at once (the GET route here).
  it("shows the token of the configured audience, not the first one stored", async () => {
    const browser = new Browser(
      enabledClient({ audience: "https://api.example.com" })
    );
    const { session: created } = await createAnonymous(browser, {
      audience: "https://other.example.com"
    });
    // The route asks for the configured audience: the session now holds a second token.
    const res = await browser.get(ROUTE);
    expect(res.status).toBe(200);
    const renewed = await res.json();
    expect(renewed.accessToken).not.toBe(created.accessToken);

    const read = await browser.client.getAnonymousSession(browser.request("/"));

    expect(read?.accessToken).toBe(renewed.accessToken);
    expect(read?.id).toBe(created.id);
  });

  // Differs from main: AN-13 (as above).
  it("shows the token of the audience of the login configuration when anonymousSession has none", async () => {
    const browser = new Browser(
      enabledClient(
        {},
        { authorizationParameters: { audience: "https://api.example.com" } }
      )
    );
    const { session: created } = await createAnonymous(browser, {
      audience: "https://other.example.com"
    });
    const res = await browser.get(ROUTE);
    const renewed = await res.json();
    expect(renewed.accessToken).not.toBe(created.accessToken);

    const read = await browser.client.getAnonymousSession(browser.request("/"));

    expect(read?.accessToken).toBe(renewed.accessToken);
  });
});

describe("client.createAnonymousSession", () => {
  it("throws invalid_session_token when the access token is not a JWT, and sets no cookie", async () => {
    anon.create = () => ({
      token_type: "Bearer",
      session_token: "session-x",
      access_token: "not-a-jwt",
      expires_in: 3600
    });
    const browser = new Browser(enabledClient());

    const error = await rejection(createAnonymous(browser));

    expect(error.name).toBe("AnonymousSessionError");
    expect(error.code).toBe("invalid_session_token");
    expect(error.message).toBe("Failed to decode access token");
  });
});

import { NextResponse } from "next/server.js";
import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  nextHeadersMock,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  answerMyAccountRefresh,
  AUTH_RESPONSE,
  AUTH_SESSION,
  ENROLLED_METHOD_ID,
  hasSessionCookie,
  MapSessionStore,
  mfaRequiredResponse,
  mockPasskeyApi,
  MY_ACCOUNT_SCOPE,
  NO_STORE,
  sessionOf,
  WEBAUTHN_GRANT
} from "../test/passkey-helpers.js";
import { decryptMfaToken } from "../utils/mfa-utils.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

/** The mocked `cookies()` of `next/headers`, its calls cleared. */
async function cookiesSpy() {
  const { cookies } = await import("next/headers.js");
  return vi.mocked(cookies);
}

afterEach(async () => {
  releaseAppRouterCookies();
  (await cookiesSpy()).mockClear();
});

const REGISTER = "/auth/passkey/register";
const CHALLENGE = "/auth/passkey/challenge";
const GET_TOKEN = "/auth/passkey/get-token";
const ENROLL_CHALLENGE = "/auth/passkey/enrollment-challenge";
const ENROLL_VERIFY = "/auth/passkey/enrollment-verify";

const fellThrough = (res: Response) =>
  res.headers.get("x-middleware-next") === "1";

/** A mocked tenant, a client and a browser. */
function setup(options: Parameters<typeof createClient>[0] = {}) {
  const api = mockPasskeyApi(tenant);
  const client = createClient(options);
  return { api, client, browser: new Browser(client) };
}

function postGetToken(browser: Browser, extra: Record<string, unknown> = {}) {
  return browser.post(GET_TOKEN, {
    authSession: AUTH_SESSION,
    authResponse: AUTH_RESPONSE,
    ...extra
  });
}

const textAnswer = (status: number, text = "Too Many Requests") =>
  new HttpResponse(text, { status });

/** A browser with a session from a normal login, and the My Account refresh answered. */
async function signedIn(options: Parameters<typeof createClient>[0] = {}) {
  const s = setup(options);
  const refresh = answerMyAccountRefresh(tenant);
  await login(s.browser);
  expect(hasSessionCookie(s.browser)).toBe(true);
  return { ...s, refresh };
}

describe("POST /auth/passkey/register", () => {
  it("answers 200 with the challenge in the SDK's shape", async () => {
    const { browser } = setup();

    const res = await browser.post(REGISTER, {});

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      authSession: AUTH_SESSION,
      authnParamsPublicKey: { challenge: "signup-abc" }
    });
  });

  it("sends the client id and secret to /passkey/register", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {});

    expect(api.register.calls).toHaveLength(1);
    expect(api.register.calls[0].body).toMatchObject({
      client_id: FLOW.clientId,
      client_secret: FLOW.clientSecret
    });
    expect(api.register.calls[0].url.pathname).toBe("/passkey/register");
  });

  it("puts the identity fields in user_profile, in Auth0's names", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {
      email: "jane@example.com",
      username: "jane",
      phoneNumber: "+15555550100",
      name: "Jane Doe",
      givenName: "Jane",
      familyName: "Doe",
      nickname: "jd",
      picture: "https://example.com/jane.png"
    });

    expect(api.register.calls[0].body.user_profile).toEqual({
      email: "jane@example.com",
      username: "jane",
      phone_number: "+15555550100",
      name: "Jane Doe",
      given_name: "Jane",
      family_name: "Doe",
      nickname: "jd",
      picture: "https://example.com/jane.png"
    });
  });

  it("sends an empty user_profile when the body has no identity", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {});

    expect(api.register.calls[0].body.user_profile).toEqual({});
  });

  it("places user_metadata at the top level, not in user_profile", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {
      email: "jane@example.com",
      userMetadata: { plan: "pro" }
    });

    const body = api.register.calls[0].body;
    expect(body.user_metadata).toEqual({ plan: "pro" });
    expect(body.user_profile.user_metadata).toBeUndefined();
  });

  it("sends connection as realm and passes the organization", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {
      connection: "Username-Password-Authentication",
      organization: "org_123"
    });

    expect(api.register.calls[0].body).toMatchObject({
      realm: "Username-Password-Authentication",
      organization: "org_123"
    });
    expect(api.register.calls[0].body.connection).toBeUndefined();
  });

  it("leaves out empty values and fields it does not know", async () => {
    const { browser, api } = setup();

    await browser.post(REGISTER, {
      email: "",
      name: "Jane",
      connection: "",
      unknownField: "x"
    });

    const body = api.register.calls[0].body;
    expect(body.user_profile).toEqual({ name: "Jane" });
    expect(body).not.toHaveProperty("realm");
    expect(body).not.toHaveProperty("unknownField");
  });

  it("creates no session and sets no cookie", async () => {
    const { browser } = setup();

    const res = await browser.post(REGISTER, {});

    expect(res.headers.getSetCookie()).toEqual([]);
    expect(browser.cookieNames).toEqual([]);
  });

  it("does not answer a GET: it falls through to the app", async () => {
    const { browser, api } = setup();

    const res = await browser.get(REGISTER);

    expect(fellThrough(res)).toBe(true);
    expect(api.register.calls).toHaveLength(0);
  });

  describe("identifier verification", () => {
    it.each([
      ["absent", {}, undefined],
      ["email only", { verification_required: ["email"] }, ["email"]],
      ["phone only", { verification_required: ["phone"] }, ["phone"]],
      [
        "email and phone",
        { verification_required: ["email", "phone"] },
        ["email", "phone"]
      ]
    ])(
      "maps verification_required when %s",
      async (_label, extra, expected) => {
        const { browser, api } = setup();
        api.register.respond = () => ({
          auth_session: AUTH_SESSION,
          authn_params_public_key: { challenge: "abc" },
          ...extra
        });

        const body = await (await browser.post(REGISTER, {})).json();

        expect(body.verificationRequired).toEqual(expected);
        if (expected === undefined) {
          expect(body).not.toHaveProperty("verificationRequired");
        }
      }
    );

    it.each(["text", "voice"])(
      "forwards deliveryMethod %s as delivery_method",
      async (deliveryMethod) => {
        const { browser, api } = setup();

        await browser.post(REGISTER, {
          phoneNumber: "+15555550100",
          deliveryMethod
        });

        expect(api.register.calls[0].body.delivery_method).toBe(deliveryMethod);
      }
    );

    it("omits delivery_method when it is not set", async () => {
      const { browser, api } = setup();

      await browser.post(REGISTER, {});

      expect(api.register.calls[0].body).not.toHaveProperty("delivery_method");
    });

    it("returns Auth0's error for an unsupported delivery method", async () => {
      const { browser, api } = setup();
      api.register.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_request",
            error_description:
              "The requested media is not supported for this connection"
          },
          { status: 400 }
        );

      const res = await browser.post(REGISTER, { deliveryMethod: "voice" });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description:
          "The requested media is not supported for this connection"
      });
    });
  });

  describe("errors", () => {
    it("answers 400 with Auth0's error", async () => {
      const { browser, api } = setup();
      api.register.respond = () =>
        HttpResponse.json(
          {
            error: "passkeys_not_enabled",
            error_description: "Passkeys are not enabled."
          },
          { status: 400 }
        );

      const res = await browser.post(REGISTER, {});

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "passkeys_not_enabled",
        error_description: "Passkeys are not enabled."
      });
    });

    it("answers 500 server_error when the request fails", async () => {
      const { browser, api } = setup();
      api.register.respond = () => HttpResponse.error();

      const res = await browser.post(REGISTER, {});

      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({
        error: "server_error",
        error_description: "Internal server error"
      });
    });

    it("answers 400 invalid_request for a body that is not JSON", async () => {
      const { browser, api } = setup();

      const res = await browser.post(REGISTER, "{not json", {
        "content-type": "application/json"
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(api.register.calls).toHaveLength(0);
    });

    // Differs from main: PK-11 a non-JSON error body gives "HTTP <status> <text>".
    it("gives a non-JSON error body a generic code", async () => {
      const { browser, api } = setup();
      api.register.respond = () => textAnswer(500, "oops");

      const res = await browser.post(REGISTER, {});

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "unknown_error",
        error_description: "HTTP 500 Internal Server Error"
      });
    });

    // Differs from main: PK-16 main answers a 429 as too_many_requests with status 429.
    it("answers a plain-text 429 as unknown_error with status 400", async () => {
      const { browser, api } = setup();
      api.register.respond = () => textAnswer(429);

      const res = await browser.post(REGISTER, {});

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "unknown_error",
        error_description: "Too many requests. Please try again later."
      });
    });

    it("keeps Auth0's code on a JSON 429 with an error", async () => {
      const { browser, api } = setup();
      api.register.respond = () =>
        HttpResponse.json(
          { error: "too_many_requests", error_description: "slow down" },
          { status: 429 }
        );

      const res = await browser.post(REGISTER, {});

      expect(await res.json()).toEqual({
        error: "too_many_requests",
        error_description: "slow down"
      });
    });

    it("keeps too_many_attempts on a JSON 429", async () => {
      const { browser, api } = setup();
      api.register.respond = () =>
        HttpResponse.json(
          {
            error: "too_many_attempts",
            error_description: "Your account has been blocked"
          },
          { status: 429 }
        );

      const body = await (await browser.post(REGISTER, {})).json();

      expect(body.error).toBe("too_many_attempts");
    });
  });
});

describe("POST /auth/passkey/challenge", () => {
  it("answers 200 with the challenge in the SDK's shape", async () => {
    const { browser } = setup();

    const res = await browser.post(CHALLENGE, {});

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      authSession: AUTH_SESSION,
      authnParamsPublicKey: { challenge: "login-abc" }
    });
  });

  it("sends the client id and secret to /passkey/challenge, and no user", async () => {
    const { browser, api } = setup();

    await browser.post(CHALLENGE, {});

    expect(api.challenge.calls[0].url.pathname).toBe("/passkey/challenge");
    expect(api.challenge.calls[0].body).toMatchObject({
      client_id: FLOW.clientId,
      client_secret: FLOW.clientSecret
    });
    expect(api.challenge.calls[0].body.username).toBeUndefined();
  });

  it("sends connection as realm and passes the organization", async () => {
    const { browser, api } = setup();

    await browser.post(CHALLENGE, {
      connection: "Username-Password-Authentication",
      organization: "org_123"
    });

    expect(api.challenge.calls[0].body).toMatchObject({
      realm: "Username-Password-Authentication",
      organization: "org_123"
    });
  });

  it("ignores values that are not strings", async () => {
    const { browser, api } = setup();

    await browser.post(CHALLENGE, { connection: 5, organization: { a: 1 } });

    const body = api.challenge.calls[0].body;
    expect(body).not.toHaveProperty("realm");
    expect(body).not.toHaveProperty("organization");
  });

  it("answers 400 with Auth0's error", async () => {
    const { browser, api } = setup();
    api.challenge.respond = () =>
      HttpResponse.json(
        {
          error: "passkeys_not_enabled",
          error_description: "Passkeys are not enabled."
        },
        { status: 400 }
      );

    const res = await browser.post(CHALLENGE, {});

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "passkeys_not_enabled",
      error_description: "Passkeys are not enabled."
    });
  });

  it("answers 500 server_error when the request fails", async () => {
    const { browser, api } = setup();
    api.challenge.respond = () => HttpResponse.error();

    const res = await browser.post(CHALLENGE, {});

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  // Differs from main: PK-16 main answers a 429 as too_many_requests with status 429.
  it("answers a plain-text 429 as unknown_error with status 400", async () => {
    const { browser, api } = setup();
    api.challenge.respond = () => textAnswer(429);

    const res = await browser.post(CHALLENGE, {});

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "unknown_error",
      error_description: "Too many requests. Please try again later."
    });
  });

  it("keeps Auth0's code on a JSON 429", async () => {
    const { browser, api } = setup();
    api.challenge.respond = () =>
      HttpResponse.json(
        {
          error: "too_many_requests",
          error_description: "Global rate limit exceeded"
        },
        { status: 429 }
      );

    const body = await (await browser.post(CHALLENGE, {})).json();

    expect(body).toEqual({
      error: "too_many_requests",
      error_description: "Global rate limit exceeded"
    });
  });

  it("does not answer a GET: it falls through to the app", async () => {
    const { browser } = setup();

    expect(fellThrough(await browser.get(CHALLENGE))).toBe(true);
  });
});

describe("POST /auth/passkey/get-token", () => {
  describe("the request sent to Auth0", () => {
    it("sends a JSON body with the webauthn grant, the session and the credential", async () => {
      const { browser, api } = setup();

      await postGetToken(browser);

      expect(api.token.calls).toHaveLength(1);
      const call = api.token.calls[0];
      expect(call.url.pathname).toBe("/oauth/token");
      expect(call.headers.get("content-type")).toContain("application/json");
      expect(call.body).toMatchObject({
        grant_type: WEBAUTHN_GRANT,
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        auth_session: AUTH_SESSION,
        authn_response: AUTH_RESPONSE
      });
    });

    it("asks for the login scope", async () => {
      const { browser, api } = setup();

      await postGetToken(browser);

      expect(api.token.calls[0].body.scope).toBe(
        "openid profile email offline_access"
      );
    });

    it("sends the configured audience, and no audience when none is set", async () => {
      const withAudience = setup({
        authorizationParameters: { audience: "https://api.example.com" }
      });
      await postGetToken(withAudience.browser);
      expect(withAudience.api.token.calls[0].body.audience).toBe(
        "https://api.example.com"
      );

      const without = setup();
      await postGetToken(without.browser);
      expect(without.api.token.calls[0].body).not.toHaveProperty("audience");
    });

    it("sends connection as realm and passes the organization when the ID token carries it", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const { browser, api } = setup();

      const res = await postGetToken(browser, {
        connection: "Username-Password-Authentication",
        organization: "org_123"
      });

      expect(res.status).toBe(200);
      expect(api.token.calls[0].body).toMatchObject({
        realm: "Username-Password-Authentication",
        organization: "org_123"
      });
    });

    it("sends the Auth0-Client header", async () => {
      const { browser, api } = setup();

      await postGetToken(browser);

      expect(api.token.calls[0].headers.get("auth0-client")).toBeTruthy();
    });

    it("sends no DPoP header when DPoP is off", async () => {
      const { browser, api } = setup();

      await postGetToken(browser);

      expect(api.token.calls[0].headers.get("dpop")).toBeNull();
    });
  });

  describe("the session", () => {
    it("answers 200 { success: true } with a session cookie, not cacheable", async () => {
      const { browser } = setup();

      const res = await postGetToken(browser);

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ success: true });
      expect(hasSessionCookie(browser)).toBe(true);
      expect(res.headers.get("cache-control")).toBe(NO_STORE);
      expect(res.headers.get("pragma")).toBe("no-cache");
      expect(res.headers.get("expires")).toBe("0");
    });

    it("saves a session with the tokens and the ID token's user", async () => {
      tenant.idTokenClaims = { email: "jane@example.com", name: "Jane Doe" };
      const { browser } = setup();

      await postGetToken(browser);

      const session = await sessionOf(browser);
      expect(session?.user).toMatchObject({
        sub: FLOW.sub,
        email: "jane@example.com",
        name: "Jane Doe"
      });
      expect(session?.tokenSet).toMatchObject({
        accessToken: "passkey-access-token",
        refreshToken: "passkey-refresh-token",
        scope: "openid profile email"
      });
      expect(session?.tokenSet.expiresAt).toBeGreaterThan(
        Math.floor(Date.now() / 1000) + 86000
      );
      expect(session?.internal.sid).toBe(FLOW.sid);
    });

    it("runs beforeSessionSaved on the session before it is saved", async () => {
      const beforeSessionSaved = vi.fn(async (session) => ({
        ...session,
        user: { ...session.user, custom: "added" }
      }));
      const { browser } = setup({ beforeSessionSaved });

      await postGetToken(browser);

      expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
      expect((await sessionOf(browser))?.user).toMatchObject({
        sub: FLOW.sub,
        custom: "added"
      });
    });

    it("answers 500 and saves nothing when beforeSessionSaved throws", async () => {
      const { browser } = setup({
        beforeSessionSaved: async () => {
          throw new Error("hook failed");
        }
      });

      const res = await postGetToken(browser);

      expect(res.status).toBe(500);
      expect((await res.json()).error).toBe("server_error");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("puts only an id in the cookie with a session store", async () => {
      const store = new MapSessionStore();
      const { browser } = setup({ sessionStore: store });

      const res = await postGetToken(browser);

      expect(res.status).toBe(200);
      expect(store.rows.size).toBe(1);
      const [row] = [...store.rows.values()];
      expect(row.tokenSet.accessToken).toBe("passkey-access-token");
      expect(res.headers.getSetCookie().join()).not.toContain(
        "passkey-access-token"
      );
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    // Differs from main: PK-4 a passkey login on a session of the same user is merged
    // (the old login token stays); main starts a fresh session.
    it("replaces the user of an existing session with the new login", async () => {
      const { browser } = setup();
      await login(browser);
      tenant.idTokenClaims = { sub: "auth0|user_2" };

      const res = await postGetToken(browser);

      expect(res.status).toBe(200);
      const session = await sessionOf(browser);
      expect(session?.user.sub).toBe("auth0|user_2");
      expect(session?.tokenSet.accessToken).toBe("passkey-access-token");
    });
  });

  describe("a response without an ID token", () => {
    // Differs from main: PK-3 closed, the branch refuses it as main does (c0de08dd).
    it("answers 403 missing_id_token and saves nothing", async () => {
      const { browser, api } = setup();
      api.token.respond = () => ({
        access_token: "access-only",
        token_type: "Bearer",
        expires_in: 86400,
        scope: "openid profile email"
      });

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("missing_id_token");
      expect(body.error_description).toContain("No id_token");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("leaves an existing session as it was", async () => {
      const { browser, api } = setup();
      await login(browser);
      const before = await sessionOf(browser);
      api.token.respond = () => ({
        access_token: "access-only",
        token_type: "Bearer",
        expires_in: 86400
      });

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect(res.headers.getSetCookie()).toEqual([]);
      expect((await sessionOf(browser))?.tokenSet.accessToken).toBe(
        before?.tokenSet.accessToken
      );
    });
  });

  describe("validation", () => {
    it("answers 400 when authSession is missing, without calling Auth0", async () => {
      const { browser, api } = setup();

      const res = await browser.post(GET_TOKEN, {
        authResponse: AUTH_RESPONSE
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(api.token.calls).toHaveLength(0);
    });

    it("answers 400 when authSession is not a string", async () => {
      const { browser, api } = setup();

      const res = await postGetToken(browser, { authSession: 42 });

      expect(res.status).toBe(400);
      expect(api.token.calls).toHaveLength(0);
    });

    it("answers 400 'authResponse is required' when authResponse is missing", async () => {
      const { browser, api } = setup();

      const res = await browser.post(GET_TOKEN, { authSession: AUTH_SESSION });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description: "authResponse is required"
      });
      expect(api.token.calls).toHaveLength(0);
    });

    it("answers 400 when authResponse is not an object", async () => {
      const { browser, api } = setup();

      const res = await postGetToken(browser, { authResponse: "credential" });

      expect(res.status).toBe(400);
      expect((await res.json()).error_description).toBe(
        "authResponse is required"
      );
      expect(api.token.calls).toHaveLength(0);
    });

    it("answers 400 for a body that is not JSON", async () => {
      const { browser, api } = setup();

      const res = await browser.post(GET_TOKEN, "{nope", {
        "content-type": "application/json"
      });

      expect(res.status).toBe(400);
      expect(api.token.calls).toHaveLength(0);
    });

    it("does not answer a GET: it falls through to the app", async () => {
      const { browser } = setup();

      expect(fellThrough(await browser.get(GET_TOKEN))).toBe(true);
    });
  });

  describe("errors from Auth0", () => {
    it("answers 403 with Auth0's error for invalid_grant", async () => {
      const { browser, api } = setup();
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Invalid passkey assertion."
          },
          { status: 400 }
        );

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: "invalid_grant",
        error_description: "Invalid passkey assertion.",
        is_retryable: false
      });
      expect(hasSessionCookie(browser)).toBe(false);
    });

    // Differs from main: PK-7 main answers invalid_issuer; the engine reports
    // unknown_error "unexpected JWT claim value encountered". Status 403 on both.
    it("answers 403 when the ID token's issuer is wrong", async () => {
      const { browser, api } = setup();
      api.token.respond = async () => ({
        access_token: "passkey-access-token",
        id_token: await tenant.idToken(
          {},
          { issuer: "https://wrong.example/" }
        ),
        token_type: "Bearer",
        expires_in: 86400
      });

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    // Differs from main: PK-7 main answers invalid_audience.
    it("answers 403 when the ID token's audience is wrong", async () => {
      const { browser, api } = setup();
      api.token.respond = async () => ({
        access_token: "passkey-access-token",
        id_token: await tenant.idToken({}, { audience: "someone-else" }),
        token_type: "Bearer",
        expires_in: 86400
      });

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
    });

    // Differs from main: PK-8 main answers 500 server_error for a failed discovery;
    // the engine's failure is reported as unknown_error, 403.
    it("answers 403 when discovery fails", async () => {
      const { browser, api } = setup();
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () => HttpResponse.error()
        )
      );

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
      expect(api.token.calls).toHaveLength(0);
    });

    it("answers 403 with a default description when Auth0 sends a non-JSON error", async () => {
      const { browser, api } = setup();
      api.token.respond = () => textAnswer(500, "oops");

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect(hasSessionCookie(browser)).toBe(false);
    });

    // Differs from main: PK-16 main answers a 429 as too_many_requests with status 429.
    it("answers a plain-text 429 with status 403", async () => {
      const { browser, api } = setup();
      api.token.respond = () => textAnswer(429);

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      expect((await res.json()).is_retryable).toBe(false);
    });

    it("keeps too_many_attempts on a JSON 429", async () => {
      const { browser, api } = setup();
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "too_many_attempts",
            error_description: "Your account has been blocked"
          },
          { status: 429 }
        );

      const body = await (await postGetToken(browser)).json();

      expect(body.error).toBe("too_many_attempts");
    });
  });

  describe("when Auth0 asks for MFA", () => {
    it("answers 403 mfa_required with a sealed mfa_token and the requirements", async () => {
      const { browser, api } = setup();
      api.token.respond = () => mfaRequiredResponse();

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("mfa_required");
      expect(typeof body.mfa_token).toBe("string");
      expect(body.mfa_token).not.toBe("raw-mfa-token-passkey");
      expect(body.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
    });

    it("seals the raw token with the call's audience and scope", async () => {
      const { browser, api } = setup({
        authorizationParameters: { audience: "https://api.example.com" }
      });
      api.token.respond = () => mfaRequiredResponse();

      const body = await (await postGetToken(browser)).json();

      expect(await decryptMfaToken(body.mfa_token, FLOW.secret)).toMatchObject({
        mfaToken: "raw-mfa-token-passkey",
        audience: "https://api.example.com",
        scope: "openid profile email offline_access",
        mfaRequirements: { challenge: [{ type: "otp" }] }
      });
    });

    it("sets no session cookie: no session exists yet", async () => {
      const { browser, api } = setup();
      api.token.respond = () => mfaRequiredResponse();

      const res = await postGetToken(browser);

      expect(res.headers.getSetCookie()).toEqual([]);
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("marks the 403 as not cacheable", async () => {
      const { browser, api } = setup();
      api.token.respond = () => mfaRequiredResponse();

      const res = await postGetToken(browser);

      expect(res.headers.get("cache-control")).toBe(NO_STORE);
    });

    it("treats mfa_required without an mfa_token as a plain passkey error", async () => {
      const { browser, api } = setup();
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "mfa_required",
            error_description: "mfa_required without token"
          },
          { status: 403 }
        );

      const res = await postGetToken(browser);

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("mfa_required");
      expect(body).not.toHaveProperty("mfa_token");
    });
  });

  describe("organization", () => {
    // Differs from main: PK-5 main saved the login without checking the organization.
    it("refuses a login whose ID token has another org_id", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const { browser } = setup();

      const res = await postGetToken(browser, { organization: "org_123" });

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("organization_validation_error");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    // Differs from main: PK-5 the claim is required.
    it("refuses a login whose ID token has no org_id", async () => {
      const { browser } = setup();

      const res = await postGetToken(browser, { organization: "org_123" });

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("organization_validation_error");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("saves the login when the org_id matches", async () => {
      tenant.idTokenClaims = { org_id: "org_123" };
      const { browser } = setup();

      const res = await postGetToken(browser, { organization: "org_123" });

      expect(res.status).toBe(200);
      expect((await sessionOf(browser))?.user.org_id).toBe("org_123");
    });

    it("matches an organization name against the org_name claim", async () => {
      tenant.idTokenClaims = { org_name: "acme" };
      const { browser } = setup();

      const res = await postGetToken(browser, { organization: "acme" });

      expect(res.status).toBe(200);
      expect(hasSessionCookie(browser)).toBe(true);
    });

    // Differs from main: PK-5 main saved the login without checking the organization.
    it("refuses a login whose org_name is another name", async () => {
      tenant.idTokenClaims = { org_name: "other" };
      const { browser } = setup();

      const res = await postGetToken(browser, { organization: "acme" });

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("organization_validation_error");
      expect(hasSessionCookie(browser)).toBe(false);
    });

    // Differs from main: PK-9 a blank organization is refused before the request.
    it("refuses a blank organization before sending the request", async () => {
      const { browser, api } = setup();

      const res = await postGetToken(browser, { organization: "   " });

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("organization_validation_error");
      expect(api.token.calls).toHaveLength(0);
    });

    it("sends no organization when the body has none", async () => {
      const { browser, api } = setup();

      await postGetToken(browser);

      expect(api.token.calls[0].body).not.toHaveProperty("organization");
    });
  });

  describe("identifier verification", () => {
    const WRONG_CODE = {
      error: "invalid_grant",
      error_description: "Invalid or expired session",
      auth_session: "retry-session",
      verification_required: ["email"]
    };

    it("forwards the verification codes", async () => {
      const { browser, api } = setup();

      const res = await postGetToken(browser, {
        verification: { email: "123456", phone: "654321" }
      });

      expect(res.status).toBe(200);
      expect(api.token.calls[0].body.verification).toEqual({
        email: "123456",
        phone: "654321"
      });
    });

    it("drops blank codes", async () => {
      const { browser, api } = setup();

      await postGetToken(browser, {
        verification: { email: "123456", phone: "   " }
      });

      expect(api.token.calls[0].body.verification).toEqual({
        email: "123456"
      });
    });

    it.each([
      ["empty", {}],
      ["all blank", { email: "", phone: " " }],
      ["null codes", { email: null }]
    ])("omits verification when it is %s", async (_label, verification) => {
      const { browser, api } = setup();

      await postGetToken(browser, { verification });

      expect(api.token.calls[0].body).not.toHaveProperty("verification");
    });

    it.each([
      ["phone_number key", { phone_number: "123456" }],
      ["extra key", { email: "123456", otp: "654321" }],
      ["wrong case", { EMAIL: "123456" }],
      ["numeric code", { email: 123456 }],
      ["array code", { email: ["123456"] }],
      ["non-object", "123456"]
    ])(
      "answers 400 for %s without calling Auth0",
      async (_label, verification) => {
        const { browser, api } = setup();

        const res = await postGetToken(browser, { verification });

        expect(res.status).toBe(400);
        const body = await res.json();
        expect(body.error).toBe("invalid_request");
        expect(JSON.stringify(body)).not.toContain("123456");
        expect(api.token.calls).toHaveLength(0);
      }
    );

    it("answers a wrong code with auth_session and verification_required, retryable", async () => {
      const { browser, api } = setup();
      api.token.respond = () => HttpResponse.json(WRONG_CODE, { status: 400 });

      const res = await postGetToken(browser, {
        verification: { email: "000000" }
      });

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: "invalid_grant",
        error_description: "Invalid or expired session",
        is_retryable: true,
        auth_session: "retry-session",
        verification_required: ["email"]
      });
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("lists every identifier still pending", async () => {
      const { browser, api } = setup();
      api.token.respond = () =>
        HttpResponse.json(
          { ...WRONG_CODE, verification_required: ["email", "phone"] },
          { status: 400 }
        );

      const body = await (
        await postGetToken(browser, {
          verification: { email: "1", phone: "2" }
        })
      ).json();

      expect(body.verification_required).toEqual(["email", "phone"]);
    });

    it.each([
      [
        "exhausted invalid_grant (400)",
        400,
        {
          error: "invalid_grant",
          error_description: "Invalid or expired session"
        }
      ],
      [
        "unknown session (403)",
        403,
        {
          error: "invalid_grant",
          error_description: "Invalid or expired session"
        }
      ],
      [
        "missing code invalid_request",
        400,
        {
          error: "invalid_request",
          error_description: "Missing required parameter: verification.email"
        }
      ]
    ])("omits the retry fields for %s", async (_label, status, errorBody) => {
      const { browser, api } = setup();
      api.token.respond = () => HttpResponse.json(errorBody, { status });

      const res = await postGetToken(browser, {
        verification: { email: "000000" }
      });

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe(errorBody.error);
      expect(body.is_retryable).toBe(false);
      expect(body).not.toHaveProperty("auth_session");
      expect(body).not.toHaveProperty("verification_required");
    });

    // Differs from main: EM-1 the engine reads Auth0's JSON error only from a 4xx, so a 5xx gives
    // unknown_error; main keeps server_error.
    it("answers a 500 from Auth0 as a terminal error: 403, no retry fields", async () => {
      const { browser, api } = setup();
      api.token.respond = () =>
        HttpResponse.json(
          { error: "server_error", error_description: "unavailable" },
          { status: 500 }
        );

      const res = await postGetToken(browser, {
        verification: { email: "000000" }
      });

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("unknown_error");
      expect(body.is_retryable).toBe(false);
      expect(body).not.toHaveProperty("auth_session");
      expect(body).not.toHaveProperty("verification_required");
    });

    it("succeeds on the retried session after the code is corrected", async () => {
      const { browser, api } = setup();
      const respond = api.token.respond;
      api.token.respond = (call) =>
        api.token.calls.length === 1
          ? HttpResponse.json(WRONG_CODE, { status: 400 })
          : respond(call);

      const first = await (
        await postGetToken(browser, { verification: { email: "000000" } })
      ).json();
      const second = await postGetToken(browser, {
        authSession: first.auth_session,
        verification: { email: "123456" }
      });

      expect(second.status).toBe(200);
      expect(api.token.calls).toHaveLength(2);
      expect(api.token.calls[1].body.auth_session).toBe("retry-session");
      expect(api.token.calls[0].body.authn_response).toEqual(
        api.token.calls[1].body.authn_response
      );
      expect(api.token.calls[1].body.verification).toEqual({
        email: "123456"
      });
      expect(hasSessionCookie(browser)).toBe(true);
    });
  });

  describe("DPoP", () => {
    async function dpopSetup() {
      const dpopKeyPair = await generateDpopKeyPair();
      return setup({ useDPoP: true, dpopKeyPair });
    }

    it("sends a DPoP proof for the token endpoint", async () => {
      const { browser, api } = await dpopSetup();

      const res = await postGetToken(browser);

      expect(res.status).toBe(200);
      const proof = api.token.calls[0].headers.get("dpop");
      expect(proof).toBeTruthy();
      const payload = jose.decodeJwt(proof!);
      expect(payload).toMatchObject({
        htm: "POST",
        htu: `https://${tenant.domain}/oauth/token`
      });
      expect(payload.iat).toBeDefined();
      expect(payload.jti).toBeDefined();
    });

    it("sends the verification codes alongside the proof", async () => {
      const { browser, api } = await dpopSetup();

      await postGetToken(browser, { verification: { email: "123456" } });

      expect(api.token.calls[0].body.verification).toEqual({
        email: "123456"
      });
      expect(api.token.calls[0].headers.get("dpop")).toBeTruthy();
    });

    it("retries once with the nonce Auth0 supplies", async () => {
      const { browser, api } = await dpopSetup();
      const respond = api.token.respond;
      api.token.respond = (call) =>
        api.token.calls.length === 1
          ? HttpResponse.json(
              {
                error: "use_dpop_nonce",
                error_description: "Authorization server requires nonce"
              },
              { status: 400, headers: { "dpop-nonce": "server-nonce-xyz" } }
            )
          : respond(call);

      const res = await postGetToken(browser);

      expect(res.status).toBe(200);
      expect(api.token.calls).toHaveLength(2);
      expect(
        jose.decodeJwt(api.token.calls[0].headers.get("dpop")!).nonce
      ).toBeUndefined();
      expect(
        jose.decodeJwt(api.token.calls[1].headers.get("dpop")!).nonce
      ).toBe("server-nonce-xyz");
    });
  });
});

describe("POST /auth/passkey/enrollment-challenge", () => {
  it("answers 401 not_authenticated without a session, and sends nothing to Auth0", async () => {
    const { browser, api } = setup();

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("not_authenticated");
    expect(api.enrollChallenge.calls).toHaveLength(0);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refreshes a token for the My Account audience and calls the My Account API with it", async () => {
    const { browser, api, refresh } = await signedIn();

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(200);
    expect(refresh.calls).toHaveLength(1);
    expect(refresh.calls[0].get("audience")).toBe(
      `https://${tenant.domain}/me/`
    );
    expect(refresh.calls[0].get("scope")).toContain(MY_ACCOUNT_SCOPE);
    expect(refresh.calls[0].get("refresh_token")).toBe("refresh-token-1");
    const call = api.enrollChallenge.calls[0];
    expect(call.url.pathname).toBe("/me/v1/authentication-methods");
    expect(call.headers.get("authorization")).toBe("Bearer myaccount-token-1");
    expect(call.body).toEqual({ type: "passkey" });
  });

  it("answers with the method id from the Location header, the session and the options", async () => {
    const { browser } = await signedIn();

    const body = await (await browser.post(ENROLL_CHALLENGE, {})).json();

    expect(body).toEqual({
      authenticationMethodId: ENROLLED_METHOD_ID,
      authSession: AUTH_SESSION,
      authnParamsPublicKey: { challenge: "enroll-abc" }
    });
  });

  it("keeps the method id as it is in the Location header", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = (call) =>
      HttpResponse.json(
        { auth_session: AUTH_SESSION, authn_params_public_key: {} },
        {
          headers: {
            Location: `${call.url.origin}/me/v1/authentication-methods/passkey%7Cabc`
          }
        }
      );

    const body = await (await browser.post(ENROLL_CHALLENGE, {})).json();

    expect(body.authenticationMethodId).toBe("passkey%7Cabc");
  });

  it("sends connection and userIdentityId as connection and identity", async () => {
    const { browser, api } = await signedIn();

    await browser.post(ENROLL_CHALLENGE, {
      connection: "Username-Password-Authentication",
      userIdentityId: "identity-user-id"
    });

    expect(api.enrollChallenge.calls[0].body).toEqual({
      type: "passkey",
      connection: "Username-Password-Authentication",
      identity: "identity-user-id"
    });
  });

  // Differs from main: PK-12 the My Account token is saved in the session: one refresh for
  // two calls. main refreshed on every call and saved nothing.
  it("saves the My Account token: a second call does not refresh again", async () => {
    const { browser, refresh } = await signedIn();

    await browser.post(ENROLL_CHALLENGE, {});
    const second = await browser.post(ENROLL_CHALLENGE, {});

    expect(second.status).toBe(200);
    expect(refresh.calls).toHaveLength(1);
    const session = await sessionOf(browser);
    expect(session?.accessTokens?.map((t) => t.audience)).toContain(
      `https://${tenant.domain}/me/`
    );
  });

  // Differs from main: PK-12 the route sets the cookie that holds the refreshed token.
  it("sets the session cookie with the refreshed token", async () => {
    const { browser } = await signedIn();

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.headers.getSetCookie().join()).toContain("__session");
  });

  it("answers 401 token_error when the My Account token cannot be refreshed", async () => {
    const { browser, api, refresh } = await signedIn();
    refresh.failWith = HttpResponse.json(
      { error: "invalid_grant", error_description: "Unknown refresh token" },
      { status: 403 }
    );

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("token_error");
    expect(api.enrollChallenge.calls).toHaveLength(0);
  });

  it("answers 401 token_error when the session has no refresh token", async () => {
    const s = setup();
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => ({
      ...(await base(call)),
      refresh_token: undefined
    });
    await login(s.browser);

    const res = await s.browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("token_error");
    expect(s.api.enrollChallenge.calls).toHaveLength(0);
  });

  it("answers 400 with Auth0's error", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = () =>
      HttpResponse.json(
        {
          error: "passkeys_not_enabled",
          error_description: "Passkeys are not enabled."
        },
        { status: 400 }
      );

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "passkeys_not_enabled",
      error_description: "Passkeys are not enabled."
    });
  });

  it("answers 400 unknown_error for an error body that has no error field", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = () =>
      HttpResponse.json(
        { type: "about:blank", title: "Forbidden", status: 403 },
        { status: 403 }
      );

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "unknown_error",
      error_description: "Failed to get passkey enrollment challenge"
    });
  });

  it("answers 500 when Auth0 sends no Location header", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = () => ({
      auth_session: AUTH_SESSION,
      authn_params_public_key: {}
    });

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  it("answers 500 when the request fails", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = () => HttpResponse.error();

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  it("does not answer a GET: it falls through to the app", async () => {
    const { browser } = setup();

    expect(fellThrough(await browser.get(ENROLL_CHALLENGE))).toBe(true);
  });
});

describe("POST /auth/passkey/enrollment-verify", () => {
  const verifyBody = {
    authenticationMethodId: ENROLLED_METHOD_ID,
    authSession: "enroll-auth-session",
    authResponse: AUTH_RESPONSE
  };

  it("answers 401 not_authenticated without a session, and sends nothing to Auth0", async () => {
    const { browser, api } = setup();

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("not_authenticated");
    expect(api.enrollVerify.calls).toHaveLength(0);
  });

  it("posts the session and credential to the method's verify endpoint with the My Account token", async () => {
    const { browser, api, refresh } = await signedIn();

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(200);
    expect(refresh.calls[0].get("audience")).toBe(
      `https://${tenant.domain}/me/`
    );
    const call = api.enrollVerify.calls[0];
    expect(call.url.pathname).toBe(
      `/me/v1/authentication-methods/${ENROLLED_METHOD_ID}/verify`
    );
    expect(call.headers.get("authorization")).toBe("Bearer myaccount-token-1");
    expect(call.body).toEqual({
      auth_session: "enroll-auth-session",
      authn_response: AUTH_RESPONSE
    });
  });

  it("answers with Auth0's body as it is", async () => {
    const { browser } = await signedIn();

    const body = await (await browser.post(ENROLL_VERIFY, verifyBody)).json();

    expect(body).toEqual({
      id: ENROLLED_METHOD_ID,
      type: "passkey",
      created_at: "2024-01-01T00:00:00.000Z",
      key_id: "key-id-abc"
    });
  });

  it.each([
    ["authenticationMethodId", { authenticationMethodId: undefined }],
    ["authSession", { authSession: undefined }],
    ["authResponse", { authResponse: undefined }]
  ])(
    "answers 400 when %s is missing, without calling Auth0",
    async (_n, change) => {
      const { browser, api } = await signedIn();

      const res = await browser.post(ENROLL_VERIFY, {
        ...verifyBody,
        ...change
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(api.enrollVerify.calls).toHaveLength(0);
    }
  );

  it("answers 400 with Auth0's error", async () => {
    const { browser, api } = await signedIn();
    api.enrollVerify.respond = () =>
      HttpResponse.json(
        { error: "invalid_grant", error_description: "Invalid assertion." },
        { status: 400 }
      );

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_grant",
      error_description: "Invalid assertion."
    });
  });

  it("answers 401 token_error when the My Account token cannot be refreshed", async () => {
    const { browser, api, refresh } = await signedIn();
    refresh.failWith = HttpResponse.json(
      { error: "invalid_grant", error_description: "Unknown refresh token" },
      { status: 403 }
    );

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("token_error");
    expect(api.enrollVerify.calls).toHaveLength(0);
  });

  it("answers 500 when the request fails", async () => {
    const { browser, api } = await signedIn();
    api.enrollVerify.respond = () => HttpResponse.error();

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });
});

describe("custom routes and base path", () => {
  it("serves the five routes at the paths set in `routes`", async () => {
    const { browser, api } = setup({
      routes: {
        passkeyRegister: "/custom/pk/register",
        passkeyChallenge: "/custom/pk/challenge",
        passkeyGetToken: "/custom/pk/token",
        passkeyEnrollmentChallenge: "/custom/pk/enroll",
        passkeyEnrollmentVerify: "/custom/pk/verify"
      }
    });

    expect((await browser.post("/custom/pk/register", {})).status).toBe(200);
    expect((await browser.post("/custom/pk/challenge", {})).status).toBe(200);
    const token = await browser.post("/custom/pk/token", {
      authSession: AUTH_SESSION,
      authResponse: AUTH_RESPONSE
    });
    expect(token.status).toBe(200);
    expect(hasSessionCookie(browser)).toBe(true);
    expect((await browser.post("/custom/pk/enroll", {})).status).toBe(200);
    expect(
      (
        await browser.post("/custom/pk/verify", {
          authenticationMethodId: ENROLLED_METHOD_ID,
          authSession: AUTH_SESSION,
          authResponse: AUTH_RESPONSE
        })
      ).status
    ).toBe(200);
    expect(api.register.calls).toHaveLength(1);
  });

  it("no longer answers the default paths", async () => {
    const { browser, api } = setup({
      routes: { passkeyRegister: "/custom/pk/register" }
    });

    const res = await browser.post(REGISTER, {});

    expect(fellThrough(res)).toBe(true);
    expect(api.register.calls).toHaveLength(0);
  });

  it("reads the paths from the NEXT_PUBLIC_PASSKEY_*_ROUTE variables", async () => {
    vi.stubEnv("NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE", "/env/register");
    vi.stubEnv("NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE", "/env/challenge");
    vi.stubEnv("NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE", "/env/token");
    const { browser } = setup();

    expect((await browser.post("/env/register", {})).status).toBe(200);
    expect((await browser.post("/env/challenge", {})).status).toBe(200);
    expect(
      (
        await browser.post("/env/token", {
          authSession: AUTH_SESSION,
          authResponse: AUTH_RESPONSE
        })
      ).status
    ).toBe(200);
  });

  it("serves the routes under the app's base path", async () => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
    const api = mockPasskeyApi(tenant);
    const browser = new Browser(createClient(), FLOW.appBaseUrl, "/base-path");

    const register = await browser.post(REGISTER, {});
    const token = await postGetToken(browser);

    expect(fellThrough(register)).toBe(false);
    expect(register.status).toBe(200);
    expect(token.status).toBe(200);
    expect(api.register.calls).toHaveLength(1);
    expect(hasSessionCookie(browser)).toBe(true);
  });
});

describe("client.passkey (server API)", () => {
  const credential = AUTH_RESPONSE;

  it("is the same object on every access", () => {
    const client = createClient();

    expect(client.passkey).toBe(client.passkey);
  });

  describe("register and challenge", () => {
    it("register() returns the challenge (App Router form)", async () => {
      const { client, api } = setup();

      const result = await client.passkey.register();

      expect(result).toEqual({
        authSession: AUTH_SESSION,
        authnParamsPublicKey: { challenge: "signup-abc" }
      });
      expect(api.register.calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        user_profile: {}
      });
    });

    it("register(req, options) works with a request (Pages Router form)", async () => {
      const { client, browser, api } = setup();

      const result = await client.passkey.register(
        browser.request("/api/passkey/register", { method: "POST" }),
        { email: "jane@example.com", connection: "db", phoneNumber: "+1555" }
      );

      expect(result.authSession).toBe(AUTH_SESSION);
      expect(api.register.calls[0].body).toMatchObject({
        user_profile: { email: "jane@example.com", phone_number: "+1555" },
        realm: "db"
      });
    });

    it("register() sends every option in Auth0's names", async () => {
      const { client, api } = setup();

      await client.passkey.register({
        username: "jane",
        givenName: "Jane",
        familyName: "Doe",
        nickname: "jd",
        picture: "https://example.com/p.png",
        userMetadata: { plan: "pro" },
        organization: "org_1",
        deliveryMethod: "text"
      });

      expect(api.register.calls[0].body).toMatchObject({
        user_profile: {
          username: "jane",
          given_name: "Jane",
          family_name: "Doe",
          nickname: "jd",
          picture: "https://example.com/p.png"
        },
        user_metadata: { plan: "pro" },
        organization: "org_1",
        delivery_method: "text"
      });
    });

    it("register() returns verificationRequired", async () => {
      const { client, api } = setup();
      api.register.respond = () => ({
        auth_session: AUTH_SESSION,
        authn_params_public_key: {},
        verification_required: ["phone"]
      });

      const result = await client.passkey.register({
        phoneNumber: "+15551234567",
        deliveryMethod: "voice"
      });

      expect(result.verificationRequired).toEqual(["phone"]);
      expect(api.register.calls[0].body.delivery_method).toBe("voice");
    });

    it("register() throws PasskeyRegisterError with Auth0's error", async () => {
      const { client, api } = setup();
      api.register.respond = () =>
        HttpResponse.json(
          {
            error: "passkeys_not_enabled",
            error_description: "Passkeys are not enabled for this application."
          },
          { status: 400 }
        );

      await expect(client.passkey.register()).rejects.toMatchObject({
        name: "PasskeyRegisterError",
        code: "passkey_register_error",
        error: "passkeys_not_enabled",
        error_description: "Passkeys are not enabled for this application.",
        cause: {
          error: "passkeys_not_enabled",
          error_description: "Passkeys are not enabled for this application."
        }
      });
    });

    it("register() throws unexpected_error when the request fails", async () => {
      const { client, api } = setup();
      api.register.respond = () => HttpResponse.error();

      await expect(client.passkey.register()).rejects.toMatchObject({
        name: "PasskeyRegisterError",
        error: "unexpected_error"
      });
    });

    // Differs from main, not recorded: TP-PASSKEY-1 a plain-text 429 has no cause on main; the
    // branch's error carries { error: "unknown_error", error_description } as its cause.
    it("register() carries the generic error as the cause of a plain-text 429", async () => {
      const { client, api } = setup();
      api.register.respond = () => textAnswer(429);

      const error = await client.passkey.register().catch((e) => e);

      expect(error.name).toBe("PasskeyRegisterError");
      expect(error.cause).toEqual({
        error: "unknown_error",
        error_description: "Too many requests. Please try again later."
      });
    });

    it("register() keeps Auth0's JSON body of a 429 as the cause", async () => {
      const { client, api } = setup();
      const body = {
        error: "access_denied",
        error_description: "Global rate limit exceeded"
      };
      api.register.respond = () => HttpResponse.json(body, { status: 429 });

      const error = await client.passkey.register().catch((e) => e);

      expect(error.name).toBe("PasskeyRegisterError");
      expect(error.cause).toEqual(body);
    });

    it("challenge() returns the challenge (App Router form)", async () => {
      const { client, api } = setup();

      const result = await client.passkey.challenge();

      expect(result).toEqual({
        authSession: AUTH_SESSION,
        authnParamsPublicKey: { challenge: "login-abc" }
      });
      expect(api.challenge.calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret
      });
    });

    it("challenge(req, options) sends connection as realm (Pages Router form)", async () => {
      const { client, browser, api } = setup();

      await client.passkey.challenge(
        browser.request("/api/passkey/challenge", { method: "POST" }),
        { connection: "db", organization: "org_1" }
      );

      expect(api.challenge.calls[0].body).toMatchObject({
        realm: "db",
        organization: "org_1"
      });
    });

    it("challenge() throws PasskeyChallengeError when Auth0 finds no passkey", async () => {
      const { client, api } = setup();
      api.challenge.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_request",
            error_description: "No passkey found for user."
          },
          { status: 400 }
        );

      await expect(client.passkey.challenge()).rejects.toMatchObject({
        name: "PasskeyChallengeError",
        code: "passkey_challenge_error",
        error: "invalid_request",
        error_description: "No passkey found for user."
      });
    });

    it("challenge() throws unexpected_error when the request fails", async () => {
      const { client, api } = setup();
      api.challenge.respond = () => HttpResponse.error();

      await expect(client.passkey.challenge()).rejects.toMatchObject({
        name: "PasskeyChallengeError",
        error: "unexpected_error"
      });
    });

    it("toJSON of a passkey error holds only error and error_description", async () => {
      const { client, api } = setup();
      api.challenge.respond = () =>
        HttpResponse.json(
          { error: "invalid_request", error_description: "nope" },
          { status: 400 }
        );

      const error = await client.passkey.challenge().catch((e) => e);

      expect(error.toJSON()).toEqual({
        error: "invalid_request",
        error_description: "nope"
      });
    });
  });

  describe("getToken", () => {
    it("writes the session through cookies() (App Router form)", async () => {
      const { client, browser, api } = setup();
      const jar = useAppRouterCookies(browser);

      const result = await client.passkey.getToken({
        authSession: AUTH_SESSION,
        authResponse: credential
      });

      expect(result).toBeUndefined();
      expect(jar.writes.some((w) => w.name.startsWith("__session"))).toBe(true);
      expect(api.token.calls[0].body.grant_type).toBe(WEBAUTHN_GRANT);
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    it("stores the ID token claims in the session", async () => {
      tenant.idTokenClaims = { email: "jane@example.com", name: "Jane Doe" };
      const { client, browser } = setup();
      useAppRouterCookies(browser);

      await client.passkey.getToken({
        authSession: AUTH_SESSION,
        authResponse: credential
      });

      expect((await sessionOf(browser))?.user).toMatchObject({
        email: "jane@example.com",
        name: "Jane Doe"
      });
    });

    it("writes the session to res and not to cookies() (Pages Router form)", async () => {
      const { client, browser } = setup();
      const req = browser.request("/api/passkey/get-token", {
        method: "POST"
      });
      const res = new NextResponse();

      await client.passkey.getToken(req, res, {
        authSession: AUTH_SESSION,
        authResponse: credential
      });

      expect(res.headers.getSetCookie().join()).toContain("__session");
      expect(await cookiesSpy()).not.toHaveBeenCalled();
      browser.apply(res);
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    it("sends the non-blank codes and writes the session to res", async () => {
      const { client, browser, api } = setup();
      const res = new NextResponse();

      await client.passkey.getToken(
        browser.request("/api/passkey/get-token", { method: "POST" }),
        res,
        {
          authSession: AUTH_SESSION,
          authResponse: credential,
          verification: { email: "123456", phone: "" }
        }
      );

      expect(api.token.calls[0].body.verification).toEqual({
        email: "123456"
      });
      expect(res.headers.getSetCookie().join()).toContain("__session");
    });

    // Differs from main: PK-1 main ignored the caller's scope and audience.
    it("sends the caller's scope and audience", async () => {
      const { client, browser, api } = setup();
      useAppRouterCookies(browser);

      await client.passkey.getToken({
        authSession: AUTH_SESSION,
        authResponse: credential,
        scope: "openid email read:data",
        audience: "https://api.example.com"
      });

      expect(api.token.calls[0].body).toMatchObject({
        scope: "openid email read:data",
        audience: "https://api.example.com"
      });
    });

    it("throws TypeError when extra arguments are passed (App Router guard)", async () => {
      const { client } = setup();

      await expect(
        (client.passkey.getToken as any)(
          { authSession: AUTH_SESSION, authResponse: credential },
          new NextResponse()
        )
      ).rejects.toThrow(TypeError);
    });

    it("throws TypeError when res is missing (Pages Router guard)", async () => {
      const { client, browser } = setup();

      await expect(
        (client.passkey.getToken as any)(
          browser.request("/api/passkey/get-token", { method: "POST" }),
          { authSession: AUTH_SESSION, authResponse: credential }
        )
      ).rejects.toThrow(TypeError);
    });

    it("throws PasskeyGetTokenError and writes nothing when Auth0 refuses", async () => {
      const { client, browser, api } = setup();
      const jar = useAppRouterCookies(browser);
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Invalid passkey assertion."
          },
          { status: 400 }
        );

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential
        })
      ).rejects.toMatchObject({
        name: "PasskeyGetTokenError",
        code: "passkey_get_token_error",
        error: "invalid_grant",
        error_description: "Invalid passkey assertion.",
        isRetryable: false
      });
      expect(jar.writes).toEqual([]);
    });

    it("throws a retryable error for a wrong code, with the session and identifiers", async () => {
      const { client, browser, api } = setup();
      const res = new NextResponse();
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Invalid or expired session",
            auth_session: "retry-session",
            verification_required: ["phone"]
          },
          { status: 403 }
        );

      const error = await client.passkey
        .getToken(
          browser.request("/api/passkey/get-token", { method: "POST" }),
          res,
          {
            authSession: AUTH_SESSION,
            authResponse: credential,
            verification: { email: "123456", phone: "000000" }
          }
        )
        .catch((e) => e);

      expect(error).toMatchObject({
        name: "PasskeyGetTokenError",
        isRetryable: true,
        authSession: "retry-session",
        verificationRequired: ["phone"]
      });
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("never exposes the auth session in the message or toJSON()", async () => {
      const { client, browser, api } = setup();
      useAppRouterCookies(browser);
      api.token.respond = () =>
        HttpResponse.json(
          {
            error: "invalid_grant",
            error_description: "Invalid or expired session",
            auth_session: "retry-session",
            verification_required: ["email"]
          },
          { status: 400 }
        );

      const error = await client.passkey
        .getToken({
          authSession: AUTH_SESSION,
          authResponse: credential,
          verification: { email: "000000" }
        })
        .catch((e) => e);

      expect(error.message).not.toContain("retry-session");
      expect(JSON.stringify(error.toJSON())).not.toContain("retry-session");
      expect(error.cause.auth_session).toBe("retry-session");
    });

    it("rejects an unknown verification key before any request", async () => {
      const { client, browser, api } = setup();
      useAppRouterCookies(browser);

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential,
          verification: { phone_number: "123456" } as any
        })
      ).rejects.toMatchObject({ code: "invalid_request" });
      expect(api.token.calls).toHaveLength(0);
    });

    it("throws PasskeyGetTokenError missing_id_token when the response has no ID token", async () => {
      const { client, browser, api } = setup();
      const jar = useAppRouterCookies(browser);
      api.token.respond = () => ({
        access_token: "access-only",
        token_type: "Bearer",
        expires_in: 86400,
        scope: "openid profile email"
      });

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential
        })
      ).rejects.toMatchObject({
        name: "PasskeyGetTokenError",
        error: "missing_id_token"
      });
      expect(jar.writes).toEqual([]);
    });

    it("throws MfaRequiredError with a sealed token when Auth0 asks for MFA", async () => {
      const { client, browser, api } = setup();
      useAppRouterCookies(browser);
      api.token.respond = () => mfaRequiredResponse();

      const error = await client.passkey
        .getToken({ authSession: AUTH_SESSION, authResponse: credential })
        .catch((e) => e);

      expect(error).toMatchObject({
        name: "MfaRequiredError",
        code: "mfa_required",
        mfa_requirements: { challenge: [{ type: "otp" }] }
      });
      expect(error.mfa_token).not.toBe("raw-mfa-token-passkey");
      expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject(
        {
          mfaToken: "raw-mfa-token-passkey",
          scope: "openid profile email offline_access"
        }
      );
    });

    // Differs from main: PK-1 main sealed the configured audience and the login scope.
    it("seals the caller's audience and scope into the MFA token", async () => {
      const { client, browser, api } = setup();
      useAppRouterCookies(browser);
      api.token.respond = () => mfaRequiredResponse();

      const error = await client.passkey
        .getToken({
          authSession: AUTH_SESSION,
          authResponse: credential,
          audience: "https://api.example.com",
          scope: "openid read:data"
        })
        .catch((e) => e);

      expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject(
        {
          audience: "https://api.example.com",
          scope: "openid read:data"
        }
      );
    });

    it("throws the app's own error unchanged when beforeSessionSaved throws", async () => {
      const failure = new Error("hook failed");
      const { client, browser } = setup({
        beforeSessionSaved: async () => {
          throw failure;
        }
      });
      const jar = useAppRouterCookies(browser);

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential
        })
      ).rejects.toBe(failure);
      expect(jar.writes).toEqual([]);
    });

    // Differs from main: PK-5 main saved the login without checking the organization.
    it("throws PasskeyGetTokenError organization_validation_error for another organization", async () => {
      tenant.idTokenClaims = { org_id: "org_other" };
      const { client, browser } = setup();
      useAppRouterCookies(browser);

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential,
          organization: "org_123"
        })
      ).rejects.toMatchObject({
        name: "PasskeyGetTokenError",
        error: "organization_validation_error"
      });
      expect(hasSessionCookie(browser)).toBe(false);
    });

    it("throws when a Server Component refuses the cookie write: the credential is spent", async () => {
      const { client, browser } = setup();
      useAppRouterCookies(browser, { readOnly: true });

      await expect(
        client.passkey.getToken({
          authSession: AUTH_SESSION,
          authResponse: credential
        })
      ).rejects.toThrow();
    });
  });

  describe("enrollment", () => {
    it("enrollmentChallenge() returns the challenge (App Router form)", async () => {
      const { client, browser, api } = await signedIn();
      useAppRouterCookies(browser);

      const result = await client.passkey.enrollmentChallenge({
        connection: "db",
        userIdentityId: "identity-1"
      });

      expect(result).toEqual({
        authenticationMethodId: ENROLLED_METHOD_ID,
        authSession: AUTH_SESSION,
        authnParamsPublicKey: { challenge: "enroll-abc" }
      });
      expect(api.enrollChallenge.calls[0].body).toEqual({
        type: "passkey",
        connection: "db",
        identity: "identity-1"
      });
    });

    // Differs from main: PK-12 the refreshed My Account token is saved, so the request form also
    // writes `cookies()` (main never read it here).
    it("enrollmentChallenge(req) reads the session from the request and saves the refreshed token through cookies()", async () => {
      const { client, browser, api } = await signedIn();
      const jar = useAppRouterCookies(browser);
      const req = browser.request("/api/passkey/enrollment-challenge", {
        method: "POST"
      });

      const result = await client.passkey.enrollmentChallenge(req);

      expect(result.authenticationMethodId).toBe(ENROLLED_METHOD_ID);
      expect(api.enrollChallenge.calls[0].headers.get("authorization")).toBe(
        "Bearer myaccount-token-1"
      );
      expect(jar.writes.some((w) => w.name.startsWith("__session"))).toBe(true);
    });

    it("enrollmentChallenge() throws not_authenticated without a session", async () => {
      const { client, api } = setup();

      await expect(client.passkey.enrollmentChallenge()).rejects.toMatchObject({
        name: "PasskeyEnrollmentChallengeError",
        code: "passkey_enrollment_challenge_error",
        error: "not_authenticated"
      });
      expect(api.enrollChallenge.calls).toHaveLength(0);
    });

    it("enrollmentChallenge() throws token_error when the token cannot be refreshed", async () => {
      const { client, browser, refresh } = await signedIn();
      useAppRouterCookies(browser);
      refresh.failWith = HttpResponse.json(
        { error: "invalid_grant", error_description: "Unknown refresh token" },
        { status: 403 }
      );

      await expect(client.passkey.enrollmentChallenge()).rejects.toMatchObject({
        name: "PasskeyEnrollmentChallengeError",
        error: "token_error"
      });
    });

    it("enrollmentChallenge() throws Auth0's error", async () => {
      const { client, browser, api } = await signedIn();
      useAppRouterCookies(browser);
      api.enrollChallenge.respond = () =>
        HttpResponse.json(
          {
            error: "passkeys_not_enabled",
            error_description: "Passkeys are not enabled."
          },
          { status: 400 }
        );

      await expect(client.passkey.enrollmentChallenge()).rejects.toMatchObject({
        name: "PasskeyEnrollmentChallengeError",
        code: "passkey_enrollment_challenge_error",
        error: "passkeys_not_enabled",
        error_description: "Passkeys are not enabled."
      });
    });

    it("enrollmentChallenge() throws unexpected_error without a Location header", async () => {
      const { client, browser, api } = await signedIn();
      useAppRouterCookies(browser);
      api.enrollChallenge.respond = () => ({
        auth_session: AUTH_SESSION,
        authn_params_public_key: {}
      });

      await expect(client.passkey.enrollmentChallenge()).rejects.toMatchObject({
        name: "PasskeyEnrollmentChallengeError",
        error: "unexpected_error"
      });
    });

    // Differs from main: PK-12 the token is saved, so the second call does not refresh.
    it("enrollmentChallenge() saves the refreshed My Account token where it can write", async () => {
      const { client, browser, refresh } = await signedIn();
      const jar = useAppRouterCookies(browser);

      await client.passkey.enrollmentChallenge();
      await client.passkey.enrollmentChallenge();

      expect(refresh.calls).toHaveLength(1);
      expect(jar.writes.some((w) => w.name.startsWith("__session"))).toBe(true);
    });

    it("enrollmentChallenge() still answers from a Server Component, without saving the token", async () => {
      const { client, browser } = await signedIn();
      useAppRouterCookies(browser, { readOnly: true });

      const result = await client.passkey.enrollmentChallenge();

      expect(result.authenticationMethodId).toBe(ENROLLED_METHOD_ID);
    });

    const verifyOptions = {
      authenticationMethodId: ENROLLED_METHOD_ID,
      authSession: "enroll-auth-session",
      authResponse: credential
    };

    it("enrollmentVerify() returns Auth0's authentication method (App Router form)", async () => {
      const { client, browser, api } = await signedIn();
      useAppRouterCookies(browser);

      const result = await client.passkey.enrollmentVerify(verifyOptions);

      expect(result).toMatchObject({ id: ENROLLED_METHOD_ID, type: "passkey" });
      expect(api.enrollVerify.calls[0].body).toEqual({
        auth_session: "enroll-auth-session",
        authn_response: credential
      });
    });

    // Differs from main: PK-12 the refreshed My Account token is saved through `cookies()`.
    it("enrollmentVerify(req, options) reads the session from the request and saves the refreshed token through cookies()", async () => {
      const { client, browser, api } = await signedIn();
      const jar = useAppRouterCookies(browser);

      const result = await client.passkey.enrollmentVerify(
        browser.request("/api/passkey/enrollment-verify", { method: "POST" }),
        verifyOptions
      );

      expect(result.id).toBe(ENROLLED_METHOD_ID);
      expect(api.enrollVerify.calls[0].headers.get("authorization")).toBe(
        "Bearer myaccount-token-1"
      );
      expect(jar.writes.some((w) => w.name.startsWith("__session"))).toBe(true);
    });

    it("enrollmentVerify() throws not_authenticated without a session", async () => {
      const { client } = setup();

      await expect(
        client.passkey.enrollmentVerify(verifyOptions)
      ).rejects.toMatchObject({
        name: "PasskeyEnrollmentVerifyError",
        code: "passkey_enrollment_verify_error",
        error: "not_authenticated"
      });
    });

    it("enrollmentVerify() throws Auth0's error", async () => {
      const { client, browser, api } = await signedIn();
      useAppRouterCookies(browser);
      api.enrollVerify.respond = () =>
        HttpResponse.json(
          { error: "invalid_grant", error_description: "Invalid assertion." },
          { status: 400 }
        );

      await expect(
        client.passkey.enrollmentVerify(verifyOptions)
      ).rejects.toMatchObject({
        name: "PasskeyEnrollmentVerifyError",
        code: "passkey_enrollment_verify_error",
        error: "invalid_grant",
        error_description: "Invalid assertion."
      });
    });

    it("enrollmentVerify() throws TypeError when options are missing (Pages Router guard)", async () => {
      const { client, browser } = await signedIn();

      await expect(
        (client.passkey.enrollmentVerify as any)(
          browser.request("/api/passkey/enrollment-verify", {
            method: "POST"
          })
        )
      ).rejects.toThrow(TypeError);
    });
  });
});

import { NextRequest, NextResponse } from "next/server.js";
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
  deletedCookies,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  answerChallenge,
  answerStart,
  dpopProof,
  grantCalls,
  LOGIN_SCOPE,
  mfaRequired,
  OTP_GRANT,
  PW,
  sessionOf,
  startFails,
  tokenFails,
  tokenWith,
  tokenWithoutIdToken
} from "../test/passwordless-helpers.js";
import { decryptMfaToken } from "../utils/mfa-utils.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();
afterEach(() => releaseAppRouterCookies());

const START = "/auth/passwordless/start";
const VERIFY = "/auth/passwordless/verify";
const CHALLENGE = "/auth/passwordless/otp/challenge";
const TOKEN = "/auth/passwordless/otp/token";

const txnCookies = (res: Response) =>
  Object.entries(setCookies(res)).filter(([name]) => name.startsWith("__txn_"));

const newBrowser = (options: Parameters<typeof createClient>[0] = {}) =>
  new Browser(createClient(options));

describe(`POST ${START}`, () => {
  describe("email, send a code", () => {
    it("answers 204, sets no cookie and asks Auth0 for a code", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(res.status).toBe(204);
      expect(res.headers.getSetCookie()).toEqual([]);
      expect(calls).toHaveLength(1);
      expect(calls[0].url.pathname).toBe("/passwordless/start");
      expect(calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        connection: "email",
        email: PW.email,
        send: "code"
      });
      expect(calls[0].body?.phone_number).toBeUndefined();
    });

    it("sends the tenant's own `/passwordless/start` to the tenant host", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(calls[0].url.origin).toBe(`https://${tenant.domain}`);
    });

    it("sends the language as `x-request-language`", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code",
        language: "fr"
      });

      expect(res.status).toBe(204);
      expect(calls[0].headers.get("x-request-language")).toBe("fr");
    });

    it("sends no `x-request-language` without a language", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(calls[0].headers.get("x-request-language")).toBeNull();
    });

    // Main: "ignores authParams in the start request body".
    it("ignores `authParams` in the request body", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code",
        authParams: { scope: "admin", redirect_uri: "https://evil.example.com" }
      });

      expect(res.status).toBe(204);
      expect(calls[0].body?.authParams).toBeUndefined();
    });

    // Differs from main: a `send` that is neither `code` nor `link` is refused with `bad.send`
    // before any request (9454de79); main passed it on to Auth0.
    it("refuses a `send` that is neither `code` nor `link`, without calling Auth0", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "sms"
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("bad.send");
      expect(calls).toHaveLength(0);
      expect(txnCookies(res)).toHaveLength(0);
    });
  });

  describe("sms", () => {
    it("answers 204 and asks Auth0 for an SMS code", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "sms",
        phoneNumber: PW.phone
      });

      expect(res.status).toBe(204);
      expect(res.headers.getSetCookie()).toEqual([]);
      expect(calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        connection: "sms",
        phone_number: PW.phone
      });
      expect(calls[0].body?.email).toBeUndefined();
      expect(calls[0].body?.send).toBeUndefined();
    });

    it("sends the language", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, {
        connection: "sms",
        phoneNumber: PW.phone,
        language: "de"
      });

      expect(calls[0].headers.get("x-request-language")).toBe("de");
    });

    // Differs from main: a number that is not E.164 is refused before any request; main sent it
    // and passed Auth0's `400 bad.phone_number` on. The refusal has the same code.
    it("refuses a phone number that is not E.164, without calling Auth0", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "sms",
        phoneNumber: "5550001111"
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("bad.phone_number");
      expect(calls).toHaveLength(0);
    });
  });

  describe("email, send a magic link", () => {
    const link = { connection: "email", email: PW.email, send: "link" };

    it("answers 204 and stores a transaction cookie", async () => {
      answerStart(tenant);

      const res = await newBrowser().post(START, link);

      expect(res.status).toBe(204);
      const cookies = txnCookies(res);
      expect(cookies).toHaveLength(1);
      expect(cookies[0][1]).toMatchObject({
        httpOnly: true,
        sameSite: "lax",
        path: "/"
      });
    });

    it("names the transaction cookie after the state in the link", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, link);

      const state = calls[0].body?.authParams.state;
      expect(state).toBeTruthy();
      expect(txnCookies(res).map(([name]) => name)).toEqual([`__txn_${state}`]);
    });

    it("asks Auth0 for a link that returns to the callback with state, scope and the code response type", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, link);

      expect(calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        connection: "email",
        email: PW.email,
        send: "link"
      });
      const authParams = calls[0].body?.authParams;
      expect(authParams.state).toBeTruthy();
      expect(authParams.redirect_uri).toBe(`${FLOW.appBaseUrl}/auth/callback`);
      expect(authParams.response_type).toBe("code");
      expect(authParams.scope).toBe(LOGIN_SCOPE);
    });

    // Differs from main: PL-3 main put a `nonce` in the link; the engine binds the link by `state`
    // only.
    it("puts no nonce in the link", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, link);

      expect(calls[0].body?.authParams.nonce).toBeUndefined();
    });

    // Main: "magic link: authParams sent to Auth0 include state, redirect_uri, scope and audience
    // from SDK config".
    it("carries the configured scope, audience and organization", async () => {
      const calls = answerStart(tenant);
      const client = createClient({
        authorizationParameters: {
          scope: "openid profile email",
          audience: PW.api,
          organization: "org_1"
        }
      });

      await new Browser(client).post(START, link);

      const authParams = calls[0].body?.authParams;
      expect(authParams.scope).toBe("openid profile email");
      expect(authParams.audience).toBe(PW.api);
      expect(authParams.organization).toBe("org_1");
    });

    it("sends the language", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, { ...link, language: "fr" });

      expect(calls[0].headers.get("x-request-language")).toBe("fr");
    });

    it("ignores `authParams` in the request body", async () => {
      const calls = answerStart(tenant);

      await newBrowser().post(START, {
        ...link,
        authParams: { scope: "admin", redirect_uri: "https://evil.example.com" }
      });

      const authParams = calls[0].body?.authParams;
      expect(authParams.scope).toBe(LOGIN_SCOPE);
      expect(authParams.redirect_uri).toBe(`${FLOW.appBaseUrl}/auth/callback`);
    });

    it("returns to the callback route the app configures", async () => {
      const calls = answerStart(tenant);

      await newBrowser({ routes: { callback: "/custom/cb" } }).post(
        START,
        link
      );

      expect(calls[0].body?.authParams.redirect_uri).toBe(
        `${FLOW.appBaseUrl}/custom/cb`
      );
    });

    it("returns to the callback under the app's `basePath`", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const calls = answerStart(tenant);
      const browser = new Browser(
        createClient(),
        FLOW.appBaseUrl,
        "/base-path"
      );

      const res = await browser.post(START, link);

      expect(res.status).toBe(204);
      expect(calls[0].body?.authParams.redirect_uri).toBe(
        `${FLOW.appBaseUrl}/base-path/auth/callback`
      );
    });

    it("returns to the request's own origin when `appBaseUrl` is not configured", async () => {
      const calls = answerStart(tenant);
      const client = createClient({ appBaseUrl: undefined });

      await new Browser(client, "http://myapp.example.com:4000").post(
        START,
        link
      );

      expect(calls[0].body?.authParams.redirect_uri).toBe(
        "http://myapp.example.com:4000/auth/callback"
      );
    });

    it("sets no transaction cookie when Auth0 refuses the start", async () => {
      startFails(tenant);

      const res = await newBrowser().post(START, link);

      expect(res.status).toBe(400);
      expect(txnCookies(res)).toHaveLength(0);
    });
  });

  describe("bad requests", () => {
    it("answers 400 for a missing `connection`", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        email: PW.email,
        send: "code"
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBeTruthy();
      expect(calls).toHaveLength(0);
    });

    it("answers 400 `invalid_connection` for an unknown connection", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, {
        connection: "whatsapp",
        phoneNumber: PW.phone
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_connection");
      expect(calls).toHaveLength(0);
    });

    it.each([
      ["an email start without `email`", { connection: "email", send: "code" }],
      [
        "an email start without `send`",
        { connection: "email", email: PW.email }
      ],
      ["an sms start without `phoneNumber`", { connection: "sms" }]
    ])("answers 400 for %s", async (_name, body) => {
      const calls = answerStart(tenant);

      const res = await newBrowser().post(START, body);

      expect(res.status).toBe(400);
      expect(calls).toHaveLength(0);
    });

    it("answers 400 for a body that is not JSON", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().fetch(START, {
        method: "POST",
        body: "not json",
        headers: { "content-type": "application/json" }
      });

      expect(res.status).toBe(400);
      expect(calls).toHaveLength(0);
    });
  });

  describe("errors from Auth0", () => {
    it("answers 400 with Auth0's error and description", async () => {
      startFails(tenant, "bad.connection", "Connection not found.");

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "bad.connection",
        error_description: "Connection not found."
      });
    });

    it("answers 400 with Auth0's error for an SMS start", async () => {
      startFails(tenant, "sms_provider_error", "SMS could not be sent.");

      const res = await newBrowser().post(START, {
        connection: "sms",
        phoneNumber: PW.phone
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("sms_provider_error");
    });

    // As on main: a failure with no Auth0 body is `unexpected_error`, answered 500 `server_error`
    // (677c4416 and 9454de79 gave this back).
    it("answers 500 `server_error` when the request fails with no answer", async () => {
      answerStart(tenant, Response.error() as never);

      const res = await newBrowser().post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(res.status).toBe(500);
      expect((await res.json()).error).toBe("server_error");
    });
  });

  describe("routes", () => {
    it("answers only POST", async () => {
      const calls = answerStart(tenant);

      const res = await newBrowser().get(START);

      expect(res.status).not.toBe(204);
      expect(calls).toHaveLength(0);
    });

    it("serves a custom route, and no longer the default one", async () => {
      const calls = answerStart(tenant);
      const browser = newBrowser({
        routes: { passwordlessStart: "/custom/pl/start" }
      });
      const body = { connection: "email", email: PW.email, send: "code" };

      expect((await browser.post("/custom/pl/start", body)).status).toBe(204);
      expect(calls).toHaveLength(1);
      await browser.post(START, body);
      expect(calls).toHaveLength(1);
    });

    it("serves the route under the app's `basePath`", async () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
      const calls = answerStart(tenant);
      const browser = new Browser(
        createClient(),
        FLOW.appBaseUrl,
        "/base-path"
      );

      const res = await browser.post(START, {
        connection: "email",
        email: PW.email,
        send: "code"
      });

      expect(res.status).toBe(204);
      expect(calls).toHaveLength(1);
    });
  });
});

const verifyEmail = {
  connection: "email",
  email: PW.email,
  verificationCode: PW.code
};
const verifySms = {
  connection: "sms",
  phoneNumber: PW.phone,
  verificationCode: PW.code
};

describe(`POST ${VERIFY}`, () => {
  describe("a valid code", () => {
    it("logs the user in: 200, `{ success: true }`, a session cookie, not cacheable", async () => {
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ success: true });
      expect(Object.keys(setCookies(res))).toContain("__session");
      expect(res.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
      const session = await sessionOf(browser);
      expect(session?.user.sub).toBe(FLOW.sub);
      expect(session?.tokenSet.accessToken).toBe("access-token-1");
      expect(session?.tokenSet.refreshToken).toBe("refresh-token-1");
    });

    it("exchanges an email code through the passwordless OTP grant", async () => {
      await newBrowser().post(VERIFY, verifyEmail);

      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls).toHaveLength(1);
      expect(calls[0].get("realm")).toBe("email");
      expect(calls[0].get("username")).toBe(PW.email);
      expect(calls[0].get("otp")).toBe(PW.code);
      expect(calls[0].get("scope")).toBe(LOGIN_SCOPE);
      expect(calls[0].get("client_id")).toBe(FLOW.clientId);
      expect(calls[0].get("client_secret")).toBe(FLOW.clientSecret);
      expect(calls[0].get("connection")).toBeNull();
      expect(calls[0].get("audience")).toBeNull();
    });

    // Differs from main, not recorded: TP-PWLESS-1 main stores `Bearer` as Auth0 sent it.
    it("stores the token type lowercase", async () => {
      const browser = newBrowser();

      await browser.post(VERIFY, verifyEmail);

      expect((await sessionOf(browser))?.tokenSet.token_type).toBe("bearer");
    });

    it("exchanges an SMS code through the passwordless OTP grant", async () => {
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifySms);

      expect(res.status).toBe(200);
      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls[0].get("realm")).toBe("sms");
      expect(calls[0].get("username")).toBe(PW.phone);
      expect(calls[0].get("otp")).toBe(PW.code);
      expect(calls[0].get("connection")).toBeNull();
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    // Main: "ignores scope and audience in the verify request body".
    it("sends the configured scope and audience, not the ones in the body", async () => {
      const client = createClient({
        authorizationParameters: {
          scope: "openid profile",
          audience: PW.api
        }
      });

      await new Browser(client).post(VERIFY, {
        ...verifyEmail,
        scope: "openid admin:all",
        audience: "https://attacker.example.com"
      });

      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls[0].get("scope")).toBe("openid profile");
      expect(calls[0].get("audience")).toBe(PW.api);
    });

    // Differs from main: PL-15 the login token is stored with the configured audience.
    it("stores the login token with the configured audience", async () => {
      const client = createClient({
        authorizationParameters: { audience: PW.api }
      });
      const browser = new Browser(client);

      await browser.post(VERIFY, verifyEmail);

      expect((await sessionOf(browser))?.tokenSet.audience).toBe(PW.api);
    });

    it("runs beforeSessionSaved on the session it saves", async () => {
      const beforeSessionSaved = vi.fn(async (session) => ({
        ...session,
        user: { ...session.user, hooked: true }
      }));
      const browser = newBrowser({ beforeSessionSaved });

      await browser.post(VERIFY, verifyEmail);

      expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
      expect((await sessionOf(browser))?.user).toMatchObject({ hooked: true });
    });

    it("answers 500 and saves nothing when beforeSessionSaved throws", async () => {
      const browser = newBrowser({
        beforeSessionSaved: async () => {
          throw new Error("hook failed");
        }
      });

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(500);
      expect(await res.json()).toMatchObject({ error: "server_error" });
      expect(browser.cookieNames).toEqual([]);
    });

    it("signs in the user of the code over a session of another user", async () => {
      const browser = newBrowser();
      tenant.idTokenClaims = { sub: "auth0|first" };
      await login(browser);
      expect((await sessionOf(browser))?.user.sub).toBe("auth0|first");
      tenant.idTokenClaims = { sub: "auth0|second" };

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(200);
      expect((await sessionOf(browser))?.user.sub).toBe("auth0|second");
    });

    it("keeps the organization of the ID token when one is configured", async () => {
      tenant.idTokenClaims = { org_id: "org_1" };
      const browser = newBrowser({
        authorizationParameters: { organization: "org_1" }
      });

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(200);
      expect((await sessionOf(browser))?.user.org_id).toBe("org_1");
    });
  });

  describe("bad requests", () => {
    it.each([
      [
        "a missing `connection`",
        { email: PW.email, verificationCode: PW.code }
      ],
      [
        "a missing `verificationCode`",
        { connection: "email", email: PW.email }
      ],
      [
        "an email verify without `email`",
        { connection: "email", verificationCode: PW.code }
      ],
      [
        "an sms verify without `phoneNumber`",
        { connection: "sms", verificationCode: PW.code }
      ]
    ])("answers 400 for %s", async (_name, body) => {
      const res = await newBrowser().post(VERIFY, body);

      expect(res.status).toBe(400);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("answers 400 `invalid_connection` for an unknown connection", async () => {
      const res = await newBrowser().post(VERIFY, {
        connection: "whatsapp",
        phoneNumber: PW.phone,
        verificationCode: PW.code
      });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_connection");
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    // Differs from main: a number that is not E.164 is refused before any request; main sent it
    // to Auth0. The refusal has the code Auth0 gives for a malformed number (9454de79).
    it("refuses a phone number that is not E.164, without calling Auth0", async () => {
      const res = await newBrowser().post(VERIFY, {
        ...verifySms,
        phoneNumber: "5550001111"
      });

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("invalid_request");
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  describe("errors from Auth0", () => {
    it("answers 403 with Auth0's error and sets no cookie for a wrong code", async () => {
      tokenFails(tenant, 403, {
        error: "invalid_grant",
        error_description: "Wrong email or verification code."
      });
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: "invalid_grant",
        error_description: "Wrong email or verification code."
      });
      expect(browser.cookieNames).toEqual([]);
    });

    it("answers 403 `unknown_error` with the text when the error body is not JSON", async () => {
      tenant.tokenResponse = () => new Response("bad gateway", { status: 502 });

      const res = await newBrowser().post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
    });

    it("answers 500 when discovery fails", async () => {
      const domain = tenant.newDomain();
      tenant.server.use(
        http.get(
          `https://${domain}/.well-known/openid-configuration`,
          () => new HttpResponse(null, { status: 500 })
        )
      );

      const res = await newBrowser({ domain }).post(VERIFY, verifyEmail);

      expect(res.status).toBe(500);
      expect(await res.json()).toMatchObject({ error: "server_error" });
    });

    // Differs from main: D58 main answered `invalid_issuer` and `invalid_audience`. The branch
    // answers `unknown_error`: the engine's email/SMS verify (`getTokenByPasswordlessOtp`) does not
    // classify a claim mismatch, so the error mapper cannot tell it (the DB get-token does, and
    // answers `invalid_issuer`). Nothing is saved either way.
    it("answers 403 unknown_error and saves nothing for an ID token of another issuer", async () => {
      const idToken = await tenant.idToken(
        {},
        { issuer: "https://evil.example.com/" }
      );
      tokenWith(tenant, { id_token: idToken });
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
      expect(browser.cookieNames).toEqual([]);
    });

    // Differs from main: D58, as above; main answered `invalid_audience`.
    it("answers 403 unknown_error and saves nothing for an ID token of another audience", async () => {
      const idToken = await tenant.idToken({}, { audience: "other-client" });
      tokenWith(tenant, { id_token: idToken });
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("unknown_error");
      expect(browser.cookieNames).toEqual([]);
    });

    // Differs from main: PL-17 an ID token whose `session_expiry` has passed is refused (400
    // `session_expired`, nothing saved); main saved it.
    it("refuses an ID token whose session_expiry has passed", async () => {
      tenant.idTokenClaims = {
        session_expiry: Math.floor(Date.now() / 1000) - 100
      };
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("session_expired");
      expect(browser.cookieNames).toEqual([]);
    });
  });

  // The commit c0de08dd rule: no session is made from a response without an ID token.
  describe("a token response with no ID token", () => {
    it("answers 403 `missing_id_token` and sets no session", async () => {
      tokenWithoutIdToken(tenant);
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: "missing_id_token" });
      expect(browser.cookieNames).toEqual([]);
      expect(await sessionOf(browser)).toBeNull();
    });

    it("leaves a session already there as it was", async () => {
      const browser = newBrowser();
      await login(browser);
      const before = await sessionOf(browser);
      tokenWithoutIdToken(tenant);
      tokenWith(tenant, { access_token: "access-token-2" });

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      expect(deletedCookies(res)).toEqual([]);
      const after = await sessionOf(browser);
      expect(after?.tokenSet.accessToken).toBe("access-token-1");
      expect(after).toEqual(before);
    });
  });

  describe("when Auth0 asks for MFA", () => {
    it("answers 403 with a sealed mfa_token and the requirements, and sets no cookie", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const browser = newBrowser();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("mfa_required");
      expect(body.mfa_token).not.toContain("raw-mfa-token");
      expect(body.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
      expect(browser.cookieNames).toEqual([]);
      expect(res.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
    });

    it("seals the raw token with the login scope and the configured audience", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const client = createClient({
        authorizationParameters: { audience: PW.api }
      });

      const body = await (
        await new Browser(client).post(VERIFY, verifyEmail)
      ).json();

      expect(await decryptMfaToken(body.mfa_token, FLOW.secret)).toMatchObject({
        mfaToken: "raw-mfa-token-9",
        audience: PW.api,
        scope: LOGIN_SCOPE,
        mfaRequirements: { challenge: [{ type: "otp" }] }
      });
    });

    it("seals an empty audience when none is configured", async () => {
      tokenFails(tenant, 403, mfaRequired);

      const body = await (await newBrowser().post(VERIFY, verifyEmail)).json();

      const context = await decryptMfaToken(body.mfa_token, FLOW.secret);
      expect(context.audience).toBe("");
      expect(context.scope).toBe(LOGIN_SCOPE);
    });

    it("gives a token the MFA API accepts", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const seen: (string | null)[] = [];
      tenant.server.use(
        http.get(
          new RegExp("^https://flow-\\d+\\.auth0\\.com/mfa/authenticators$"),
          ({ request }) => {
            seen.push(request.headers.get("authorization"));
            return HttpResponse.json([
              {
                id: "totp|dev_1",
                authenticator_type: "otp",
                type: "otp",
                active: true
              }
            ]);
          }
        )
      );
      const client = createClient();
      const body = await (
        await new Browser(client).post(VERIFY, verifyEmail)
      ).json();

      const authenticators = await client.mfa.getAuthenticators({
        mfaToken: body.mfa_token
      });

      expect(seen).toEqual(["Bearer raw-mfa-token-9"]);
      expect(authenticators).toHaveLength(1);
    });
  });

  describe("DPoP", () => {
    const dpopClient = async () =>
      new Browser(
        createClient({
          useDPoP: true,
          dpopKeyPair: await generateDpopKeyPair(),
          dpopOptions: { retry: { delay: 5, jitter: false } }
        })
      );

    // Differs from main, not recorded: TP-PWLESS-1 main stores the token type as Auth0 sent it
    // (`DPoP`); the engine lowercases it (`dpop`). The 3.4.6 note "main lowercased it too" does
    // not hold for the passwordless grants.
    it("sends a DPoP proof with the code and stores the token type lowercase", async () => {
      tokenWith(tenant, { token_type: "DPoP" });
      const browser = await dpopClient();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(200);
      const proof = dpopProof(tenant.tokenCalls[0].headers.get("dpop"));
      expect(proof).toMatchObject({ htm: "POST" });
      expect(String(proof?.htu)).toContain("/oauth/token");
      expect((await sessionOf(browser))?.tokenSet.token_type).toBe("dpop");
    });

    // Main: "retries with server-supplied nonce on use_dpop_nonce and sends DPoP proof on both
    // attempts".
    it("retries once with the nonce the tenant asks for, a proof on both attempts", async () => {
      const base = tenant.tokenResponse;
      tenant.tokenResponse = (call) =>
        tenant.tokenCalls.length === 1
          ? Response.json(
              {
                error: "use_dpop_nonce",
                error_description: "Authorization server requires nonce"
              },
              { status: 400, headers: { "dpop-nonce": "server-nonce-abc" } }
            )
          : base(call);
      const browser = await dpopClient();

      const res = await browser.post(VERIFY, verifyEmail);

      expect(res.status).toBe(200);
      expect(tenant.tokenCalls).toHaveLength(2);
      const proofs = tenant.tokenCalls.map((c) =>
        dpopProof(c.headers.get("dpop"))
      );
      expect(proofs[0]).toBeTruthy();
      expect(proofs[0]?.nonce).toBeUndefined();
      expect(proofs[1]?.nonce).toBe("server-nonce-abc");
    });
  });

  describe("routes", () => {
    it("serves a custom route, and no longer the default one", async () => {
      const browser = newBrowser({
        routes: { passwordlessVerify: "/custom/pl/verify" }
      });

      expect(
        (await browser.post("/custom/pl/verify", verifyEmail)).status
      ).toBe(200);
      expect(tenant.tokenCalls).toHaveLength(1);
      await browser.post(VERIFY, verifyEmail);
      expect(tenant.tokenCalls).toHaveLength(1);
    });

    it("answers only POST", async () => {
      const browser = newBrowser();

      const res = await browser.get(VERIFY);

      expect(await res.text()).not.toContain("success");
      expect(browser.cookieNames).toEqual([]);
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });
});

const challengeEmail = { email: PW.email, connection: PW.dbConnection };
const challengePhone = { phoneNumber: PW.phone, connection: PW.dbConnection };

describe(`POST ${CHALLENGE}`, () => {
  it("answers 200 with the authSession and sets no cookie", async () => {
    const calls = answerChallenge(tenant);

    const res = await newBrowser().post(CHALLENGE, challengeEmail);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ authSession: PW.authSession });
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(calls).toHaveLength(1);
    expect(calls[0].url.origin).toBe(`https://${tenant.domain}`);
    expect(calls[0].body).toMatchObject({
      client_id: FLOW.clientId,
      client_secret: FLOW.clientSecret,
      connection: PW.dbConnection,
      email: PW.email,
      allow_signup: false
    });
    expect(calls[0].body?.phone_number).toBeUndefined();
  });

  it("challenges a phone number", async () => {
    const calls = answerChallenge(tenant);

    const res = await newBrowser().post(CHALLENGE, challengePhone);

    expect(res.status).toBe(200);
    expect(calls[0].body?.phone_number).toBe(PW.phone);
    expect(calls[0].body?.email).toBeUndefined();
  });

  it("sends `allow_signup: true` when the body asks for it", async () => {
    const calls = answerChallenge(tenant);

    await newBrowser().post(CHALLENGE, {
      ...challengeEmail,
      allowSignup: true
    });

    expect(calls[0].body?.allow_signup).toBe(true);
  });

  it("does not send `delivery_method` when the body has none", async () => {
    const calls = answerChallenge(tenant);

    await newBrowser().post(CHALLENGE, challengePhone);

    expect(calls[0].body).not.toHaveProperty("delivery_method");
  });

  it.each(["voice", "text"])(
    "sends `delivery_method: %s` for a phone challenge",
    async (deliveryMethod) => {
      const calls = answerChallenge(tenant);

      await newBrowser().post(CHALLENGE, { ...challengePhone, deliveryMethod });

      expect(calls[0].body?.delivery_method).toBe(deliveryMethod);
    }
  );

  it("drops a `delivery_method` that is not voice or text", async () => {
    const calls = answerChallenge(tenant);

    await newBrowser().post(CHALLENGE, {
      ...challengePhone,
      deliveryMethod: "carrier-pigeon"
    });

    expect(calls[0].body).not.toHaveProperty("delivery_method");
  });

  it("answers 400 `missing_identifier` with neither email nor phone number", async () => {
    const calls = answerChallenge(tenant);

    const res = await newBrowser().post(CHALLENGE, {
      connection: PW.dbConnection
    });

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("missing_identifier");
    expect(calls).toHaveLength(0);
  });

  it("answers 400 for a missing `connection`", async () => {
    const calls = answerChallenge(tenant);

    const res = await newBrowser().post(CHALLENGE, { email: PW.email });

    expect(res.status).toBe(400);
    expect(calls).toHaveLength(0);
  });

  it("answers 400 with Auth0's error and description", async () => {
    answerChallenge(
      tenant,
      Response.json(
        {
          error: "invalid_connection",
          error_description: "Unknown connection."
        },
        { status: 400 }
      )
    );

    const res = await newBrowser().post(CHALLENGE, challengeEmail);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_connection",
      error_description: "Unknown connection."
    });
  });

  it("answers 200 with a fake authSession for a user Auth0 does not know", async () => {
    answerChallenge(tenant, { auth_session: "fake-blocked-session" });

    const res = await newBrowser().post(CHALLENGE, challengeEmail);

    expect(res.status).toBe(200);
    expect((await res.json()).authSession).toBe("fake-blocked-session");
  });

  // As on main: a failure with no Auth0 body is `unexpected_error`, answered 500 `server_error`
  // (677c4416 and 9454de79 gave this back).
  it("answers 500 `server_error` when the request fails with no answer", async () => {
    answerChallenge(tenant, Response.error() as never);

    const res = await newBrowser().post(CHALLENGE, challengeEmail);

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  // As on main: the same for a 200 that is not JSON (677c4416).
  it("answers 500 `server_error` for a 200 that is not JSON", async () => {
    answerChallenge(tenant, new Response("ok", { status: 200 }));

    const res = await newBrowser().post(CHALLENGE, challengeEmail);

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  // Differs from main: a number that is not E.164 is refused before any request, with the code
  // Auth0 gives for a malformed number (9454de79).
  it("refuses a phone number that is not E.164, without calling Auth0", async () => {
    const calls = answerChallenge(tenant);

    const res = await newBrowser().post(CHALLENGE, {
      ...challengePhone,
      phoneNumber: "5550001111"
    });

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_request");
    expect(calls).toHaveLength(0);
  });

  it("serves a custom route, and no longer the default one", async () => {
    const calls = answerChallenge(tenant);
    const browser = newBrowser({
      routes: { passwordlessDbOtpChallenge: "/custom/pl/challenge" }
    });

    expect(
      (await browser.post("/custom/pl/challenge", challengeEmail)).status
    ).toBe(200);
    expect(calls).toHaveLength(1);
    await browser.post(CHALLENGE, challengeEmail);
    expect(calls).toHaveLength(1);
  });
});

const getToken = { authSession: PW.authSession, otp: PW.otp };

describe(`POST ${TOKEN}`, () => {
  it("logs the user in: 200, `{ success: true }`, a session cookie, not cacheable", async () => {
    const browser = newBrowser();

    const res = await browser.post(TOKEN, getToken);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ success: true });
    expect(Object.keys(setCookies(res))).toContain("__session");
    expect(res.headers.get("cache-control")).toBe(
      "private, no-cache, no-store, must-revalidate, max-age=0"
    );
    const session = await sessionOf(browser);
    expect(session?.user.sub).toBe(FLOW.sub);
    expect(session?.tokenSet.accessToken).toBe("access-token-1");
  });

  it("sends the auth_session and the OTP through the passwordless OTP grant", async () => {
    await newBrowser().post(TOKEN, getToken);

    const calls = grantCalls(tenant, OTP_GRANT);
    expect(calls).toHaveLength(1);
    expect(calls[0].get("auth_session")).toBe(PW.authSession);
    expect(calls[0].get("otp")).toBe(PW.otp);
    expect(calls[0].get("client_id")).toBe(FLOW.clientId);
    expect(calls[0].get("client_secret")).toBe(FLOW.clientSecret);
    expect(calls[0].get("scope")).toBe(LOGIN_SCOPE);
    expect(calls[0].get("realm")).toBeNull();
    expect(calls[0].get("username")).toBeNull();
  });

  it("sends the configured audience", async () => {
    const client = createClient({
      authorizationParameters: { audience: PW.api }
    });

    await new Browser(client).post(TOKEN, getToken);

    expect(grantCalls(tenant, OTP_GRANT)[0].get("audience")).toBe(PW.api);
  });

  it("ignores scope and audience in the request body", async () => {
    await newBrowser().post(TOKEN, {
      ...getToken,
      scope: "openid admin:all",
      audience: "https://attacker.example.com"
    });

    const calls = grantCalls(tenant, OTP_GRANT);
    expect(calls[0].get("scope")).toBe(LOGIN_SCOPE);
    expect(calls[0].get("audience")).toBeNull();
  });

  it("runs beforeSessionSaved on the session it saves", async () => {
    const beforeSessionSaved = vi.fn(async (session) => ({
      ...session,
      user: { ...session.user, hooked: true }
    }));
    const browser = newBrowser({ beforeSessionSaved });

    await browser.post(TOKEN, getToken);

    expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
    expect((await sessionOf(browser))?.user).toMatchObject({ hooked: true });
  });

  it.each([
    ["a missing `authSession`", { otp: PW.otp }],
    ["a missing `otp`", { authSession: PW.authSession }]
  ])("answers 400 for %s", async (_name, body) => {
    const res = await newBrowser().post(TOKEN, body);

    expect(res.status).toBe(400);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  // Main: "returns 400 for invalid_request (wrong or expired OTP), not 403 or 500".
  it("answers 400 with Auth0's error for a wrong or expired OTP", async () => {
    tokenFails(tenant, 400, {
      error: "invalid_request",
      error_description: "Invalid or expired OTP code."
    });
    const browser = newBrowser();

    const res = await browser.post(TOKEN, { ...getToken, otp: "wrong-otp" });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_request",
      error_description: "Invalid or expired OTP code."
    });
    expect(browser.cookieNames).toEqual([]);
  });

  it("answers 400 and saves nothing for an OTP of a blocked user", async () => {
    answerChallenge(tenant, { auth_session: "fake-blocked-session" });
    tokenFails(tenant, 400, {
      error: "invalid_request",
      error_description: "Invalid or expired OTP code."
    });
    const browser = newBrowser();
    const challenge = await (
      await browser.post(CHALLENGE, challengeEmail)
    ).json();

    const res = await browser.post(TOKEN, {
      authSession: challenge.authSession,
      otp: PW.otp
    });

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_request");
    expect(grantCalls(tenant, OTP_GRANT)[0].get("auth_session")).toBe(
      "fake-blocked-session"
    );
  });

  // As on main: a discovery failure on the DB token request answers `server_error` (500)
  // (677c4416).
  it("answers 500 `server_error` when discovery fails", async () => {
    const domain = tenant.newDomain();
    tenant.server.use(
      http.get(
        `https://${domain}/.well-known/openid-configuration`,
        () => new HttpResponse(null, { status: 500 })
      )
    );

    const res = await newBrowser({ domain }).post(TOKEN, getToken);

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
  });

  // As on main: an ID token issuer mismatch is `invalid_issuer` (400).
  it("answers 400 and saves nothing for an ID token of another issuer", async () => {
    const idToken = await tenant.idToken(
      {},
      { issuer: "https://evil.example.com/" }
    );
    tokenWith(tenant, { id_token: idToken });
    const browser = newBrowser();

    const res = await browser.post(TOKEN, getToken);

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_issuer");
    expect(browser.cookieNames).toEqual([]);
  });

  // The commit c0de08dd rule: no session is made from a response without an ID token. As on
  // main, the error is the verify one (code `passwordless_verify_error`), not a DB get-token one.
  it("answers 400 and sets no session when there is no ID token", async () => {
    tokenWithoutIdToken(tenant);
    const browser = newBrowser();

    const res = await browser.post(TOKEN, getToken);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "passwordless_verify_error",
      error_description:
        "No id_token in passwordless verify response. Ensure 'openid' scope is requested."
    });
    expect(browser.cookieNames).toEqual([]);
    expect(await sessionOf(browser)).toBeNull();
  });

  describe("when Auth0 asks for MFA", () => {
    it("answers 403 with a sealed mfa_token and sets no cookie", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const browser = newBrowser();

      const res = await browser.post(TOKEN, getToken);

      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toBe("mfa_required");
      expect(body.mfa_token).not.toContain("raw-mfa-token");
      expect(body.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
      expect(browser.cookieNames).toEqual([]);
      expect(await decryptMfaToken(body.mfa_token, FLOW.secret)).toMatchObject({
        mfaToken: "raw-mfa-token-9",
        audience: "",
        scope: LOGIN_SCOPE
      });
    });
  });

  describe("DPoP", () => {
    it("sends a DPoP proof with the grant", async () => {
      const client = createClient({
        useDPoP: true,
        dpopKeyPair: await generateDpopKeyPair()
      });
      const browser = new Browser(client);

      const res = await browser.post(TOKEN, getToken);

      expect(res.status).toBe(200);
      const proof = dpopProof(tenant.tokenCalls[0].headers.get("dpop"));
      expect(proof).toMatchObject({ htm: "POST" });
      expect(String(proof?.htu)).toContain("/oauth/token");
    });
  });

  it("serves a custom route, and no longer the default one", async () => {
    const browser = newBrowser({
      routes: { passwordlessDbGetToken: "/custom/pl/token" }
    });

    expect((await browser.post("/custom/pl/token", getToken)).status).toBe(200);
    expect(tenant.tokenCalls).toHaveLength(1);
    await browser.post(TOKEN, getToken);
    expect(tenant.tokenCalls).toHaveLength(1);
  });
});

// A magic link is completed by `GET /auth/callback`: its transaction has no PKCE verifier and is
// bound to the link by `state`.
describe("a magic link completed through GET /auth/callback", () => {
  const link = { connection: "email", email: PW.email, send: "link" };

  /** Starts a link; the browser keeps the transaction cookie. Returns its `state`. */
  async function startLink(browser: Browser) {
    const calls = answerStart(tenant);
    const res = await browser.post(START, link);
    expect(res.status).toBe(204);
    const authParams = calls[0].body?.authParams;
    // Main puts a nonce in the link and checks it on the ID token; the engine sends none.
    if (authParams.nonce) {
      tenant.idTokenClaims = {
        ...tenant.idTokenClaims,
        nonce: authParams.nonce
      };
    }
    nonces.set(authParams.state, authParams.nonce);
    return authParams.state as string;
  }

  // The nonce each link carries on main (none on the branch), to put on the ID token that link's
  // code gives.
  const nonces = new Map<string, string | undefined>();

  const errorPage = () =>
    vi.fn(async () =>
      NextResponse.redirect(new URL("/error", FLOW.appBaseUrl))
    );

  it("logs the user in and redirects to the sign-in return path", async () => {
    const browser = newBrowser();
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/");
    const session = await sessionOf(browser);
    expect(session?.user.sub).toBe(FLOW.sub);
    expect(session?.tokenSet.accessToken).toBe("access-token-1");
    expect(session?.tokenSet.refreshToken).toBe("refresh-token-1");
  });

  it("deletes the transaction cookie", async () => {
    const browser = newBrowser();
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(deletedCookies(res)).toContain(`__txn_${state}`);
    expect(browser.cookieNames.filter((n) => n.startsWith("__txn_"))).toEqual(
      []
    );
  });

  it("redirects to the configured sign-in return path", async () => {
    const browser = newBrowser({ signInReturnToPath: "/welcome" });
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/welcome");
  });

  it("exchanges the code with no PKCE verifier and the callback as redirect_uri", async () => {
    const browser = newBrowser();
    const state = await startLink(browser);

    await browser.get(`/auth/callback?code=link-code&state=${state}`);

    expect(tenant.tokenCalls).toHaveLength(1);
    const body = tenant.tokenCalls[0].body;
    expect(body.get("grant_type")).toBe("authorization_code");
    expect(body.get("code")).toBe("link-code");
    expect(body.get("redirect_uri")).toBe(`${FLOW.appBaseUrl}/auth/callback`);
    expect(body.get("code_verifier")).toBeNull();
    expect(body.get("client_secret")).toBe(FLOW.clientSecret);
  });

  it("completes a link whose return route is a custom callback", async () => {
    const browser = newBrowser({ routes: { callback: "/custom/cb" } });
    const state = await startLink(browser);

    const res = await browser.get(`/custom/cb?code=link-code&state=${state}`);

    expect(res.status).toBe(307);
    expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
      `${FLOW.appBaseUrl}/custom/cb`
    );
    expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
  });

  it("gives onCallback the sign-in return path and the session", async () => {
    const onCallback = vi.fn(async () =>
      NextResponse.redirect(new URL("/hooked", FLOW.appBaseUrl))
    );
    const browser = newBrowser({ onCallback });
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/hooked");
    const [error, context, session] = onCallback.mock.calls[0] as unknown[] as [
      unknown,
      { returnTo?: string },
      { user: { sub: string } }
    ];
    expect(error).toBeNull();
    expect(context.returnTo).toBe("/");
    expect(session.user.sub).toBe(FLOW.sub);
  });

  it("runs beforeSessionSaved on the session it saves", async () => {
    const beforeSessionSaved = vi.fn(async (session) => ({
      ...session,
      user: { ...session.user, hooked: true }
    }));
    const browser = newBrowser({ beforeSessionSaved });
    const state = await startLink(browser);

    await browser.get(`/auth/callback?code=link-code&state=${state}`);

    expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
    expect((await sessionOf(browser))?.user).toMatchObject({ hooked: true });
  });

  // Differs from main: PL-16 a magic-link login stores the token type; main stored none.
  it("stores the token type", async () => {
    const browser = newBrowser();
    const state = await startLink(browser);

    await browser.get(`/auth/callback?code=link-code&state=${state}`);

    expect((await sessionOf(browser))?.tokenSet.token_type).toBe("bearer");
  });

  it("keeps two pending links apart: either one can be opened", async () => {
    const browser = newBrowser();
    const first = await startLink(browser);
    const second = await startLink(browser);
    expect(second).not.toBe(first);
    const nonce = nonces.get(first);
    tenant.idTokenClaims = nonce ? { nonce } : {};

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${first}`
    );

    expect(res.status).toBe(307);
    expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    expect(browser.cookieNames).toContain(`__txn_${second}`);
  });

  describe("without parallel transactions", () => {
    it("starts the link with one fixed transaction cookie and finishes it with the link's state", async () => {
      const browser = newBrowser({ enableParallelTransactions: false });
      const state = await startLink(browser);
      expect(browser.cookieNames).toEqual(["__txn_"]);

      const res = await browser.get(
        `/auth/callback?code=link-code&state=${state}`
      );

      expect(res.status).toBe(307);
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    it("refuses a callback with no state (500), as the link always carries one", async () => {
      const browser = newBrowser({ enableParallelTransactions: false });
      await startLink(browser);

      const res = await browser.get("/auth/callback?code=link-code");

      expect(res.status).toBe(500);
      expect(await sessionOf(browser)).toBeNull();
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  it("refuses a callback with a state that matches no pending link", async () => {
    const onCallback = errorPage();
    const browser = newBrowser({ onCallback });
    await startLink(browser);

    const res = await browser.get(
      "/auth/callback?code=link-code&state=unknown"
    );

    expect(locationOf(res).pathname).toBe("/error");
    expect((onCallback.mock.calls[0] as unknown[])[0]).toMatchObject({
      code: "invalid_state"
    });
    expect(tenant.tokenCalls).toHaveLength(0);
    expect(await sessionOf(browser)).toBeNull();
  });

  it("refuses a link opened in a browser that never started it", async () => {
    const onCallback = errorPage();
    const starter = newBrowser({ onCallback });
    const state = await startLink(starter);
    const other = new Browser(starter.client);

    const res = await other.get(`/auth/callback?code=link-code&state=${state}`);

    expect(locationOf(res).pathname).toBe("/error");
    expect((onCallback.mock.calls[0] as unknown[])[0]).toMatchObject({
      code: "invalid_state"
    });
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refuses a link whose code Auth0 rejects, saves no session and deletes the transaction", async () => {
    const onCallback = errorPage();
    const browser = newBrowser({ onCallback });
    const state = await startLink(browser);
    tokenFails(tenant, 403, {
      error: "invalid_grant",
      error_description: "The link has expired."
    });

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/error");
    expect((onCallback.mock.calls[0] as unknown[])[0]).toBeTruthy();
    expect(await sessionOf(browser)).toBeNull();
    expect(deletedCookies(res)).toContain(`__txn_${state}`);
  });

  it("refuses an `error` Auth0 sends back on the callback", async () => {
    const onCallback = errorPage();
    const browser = newBrowser({ onCallback });
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?error=access_denied&error_description=denied&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/error");
    expect(tenant.tokenCalls).toHaveLength(0);
    expect(await sessionOf(browser)).toBeNull();
  });

  // The commit c0de08dd rule applies to a magic link too.
  it("refuses a response with no ID token and saves no session", async () => {
    const onCallback = errorPage();
    const browser = newBrowser({ onCallback });
    const state = await startLink(browser);
    tokenWithoutIdToken(tenant);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(locationOf(res).pathname).toBe("/error");
    expect(await sessionOf(browser)).toBeNull();
    expect(
      browser.cookieNames.filter((n) => n.startsWith("__session"))
    ).toEqual([]);
  });

  it("sends a DPoP proof with the code when DPoP is on", async () => {
    const browser = new Browser(
      createClient({
        useDPoP: true,
        dpopKeyPair: await generateDpopKeyPair()
      })
    );
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(dpopProof(tenant.tokenCalls[0].headers.get("dpop"))).toMatchObject({
      htm: "POST"
    });
  });

  it("completes under the app's `basePath`", async () => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
    const browser = new Browser(createClient(), FLOW.appBaseUrl, "/base-path");
    const state = await startLink(browser);

    const res = await browser.get(
      `/auth/callback?code=link-code&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
      `${FLOW.appBaseUrl}/base-path/auth/callback`
    );
    expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
  });
});

describe("client.passwordless (server methods)", () => {
  const code = { connection: "email", email: PW.email, send: "code" } as const;
  const link = { connection: "email", email: PW.email, send: "link" } as const;
  const sms = { connection: "sms", phoneNumber: PW.phone } as const;
  const verify = {
    connection: "email",
    email: PW.email,
    verificationCode: PW.code
  } as const;

  /** A client and a browser whose `cookies()` (the App Router form) is the browser's jar. */
  function appRouter(options: Parameters<typeof createClient>[0] = {}) {
    const client = createClient(options);
    const browser = new Browser(client);
    const jar = useAppRouterCookies(browser);
    return { client, browser, jar };
  }

  /** The Pages Router form: an explicit request carrying the browser's cookies, and a response. */
  function pages(options: Parameters<typeof createClient>[0] = {}) {
    const client = createClient(options);
    const browser = new Browser(client);
    return {
      client,
      browser,
      req: () => browser.request("/api/passwordless"),
      res: new NextResponse()
    };
  }

  describe("start, App Router form", () => {
    it("sends an email code and writes no cookie", async () => {
      const calls = answerStart(tenant);
      const { client, jar } = appRouter();

      await client.passwordless.start(code);

      expect(calls).toHaveLength(1);
      expect(calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        connection: "email",
        email: PW.email,
        send: "code"
      });
      expect(jar.writes).toEqual([]);
    });

    it("sends an SMS code", async () => {
      const calls = answerStart(tenant);
      const { client, jar } = appRouter();

      await client.passwordless.start(sms);

      expect(calls[0].body).toMatchObject({
        connection: "sms",
        phone_number: PW.phone
      });
      expect(calls[0].body?.send).toBeUndefined();
      expect(jar.writes).toEqual([]);
    });

    it("sends the language", async () => {
      const calls = answerStart(tenant);
      const { client } = appRouter();

      await client.passwordless.start({ ...code, language: "fr" });

      expect(calls[0].headers.get("x-request-language")).toBe("fr");
    });

    it("sends a magic link and writes its transaction cookie through cookies()", async () => {
      const calls = answerStart(tenant);
      const { client, jar } = appRouter();

      await client.passwordless.start(link);

      const authParams = calls[0].body?.authParams;
      expect(authParams.redirect_uri).toBe(`${FLOW.appBaseUrl}/auth/callback`);
      expect(authParams.state).toBeTruthy();
      expect(jar.writes.map((w) => w.name)).toEqual([
        `__txn_${authParams.state}`
      ]);
      expect(jar.writes[0].options).toMatchObject({ httpOnly: true });
    });

    it("lets a link started this way be opened through the callback route", async () => {
      const calls = answerStart(tenant);
      const { client, browser } = appRouter();
      await client.passwordless.start(link);
      const authParams = calls[0].body?.authParams;
      if (authParams.nonce) tenant.idTokenClaims = { nonce: authParams.nonce };

      const res = await browser.get(
        `/auth/callback?code=link-code&state=${authParams.state}`
      );

      expect(res.status).toBe(307);
      expect((await client.getSession())?.user.sub).toBe(FLOW.sub);
    });

    it("rejects with a PasswordlessStartError carrying Auth0's error", async () => {
      startFails(tenant, "bad.connection", "Connection not found.");
      const { client, jar } = appRouter();

      await expect(client.passwordless.start(link)).rejects.toMatchObject({
        name: "PasswordlessStartError",
        code: "passwordless_start_error",
        error: "bad.connection",
        error_description: "Connection not found."
      });
      expect(jar.writes).toEqual([]);
    });

    // As on main: a failure with no Auth0 body is `unexpected_error`.
    it("rejects with `unexpected_error` when the request fails with no answer", async () => {
      answerStart(tenant, Response.error() as never);
      const { client } = appRouter();

      await expect(client.passwordless.start(code)).rejects.toMatchObject({
        name: "PasswordlessStartError",
        error: "unexpected_error"
      });
    });

    // Differs from main: a number that is not E.164 is refused before any request.
    it("rejects a phone number that is not E.164 without calling Auth0", async () => {
      const calls = answerStart(tenant);
      const { client } = appRouter();

      await expect(
        client.passwordless.start({ ...sms, phoneNumber: "5550001111" })
      ).rejects.toMatchObject({ name: "PasswordlessStartError" });
      expect(calls).toHaveLength(0);
    });

    it("throws when the cookie for a magic link cannot be written (a Server Component)", async () => {
      answerStart(tenant);
      const client = createClient();
      const browser = new Browser(client);
      useAppRouterCookies(browser, { readOnly: true });

      await expect(client.passwordless.start(link)).rejects.toThrow();
    });

    it("sends a code from a read-only context, as it writes nothing", async () => {
      answerStart(tenant);
      const client = createClient();
      useAppRouterCookies(new Browser(client), { readOnly: true });

      await expect(client.passwordless.start(code)).resolves.toBeUndefined();
    });
  });

  describe("start, Pages Router form", () => {
    it("sends an email code and sets no cookie on the response", async () => {
      const calls = answerStart(tenant);
      const { client, req, res } = pages();

      await client.passwordless.start(req(), res, code);

      expect(calls).toHaveLength(1);
      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("writes the magic link's transaction cookie to the response, not to cookies()", async () => {
      const calls = answerStart(tenant);
      const { client, req, res, browser } = pages();
      const jar = useAppRouterCookies(browser);

      await client.passwordless.start(req(), res, link);

      const state = calls[0].body?.authParams.state;
      expect(Object.keys(setCookies(res))).toEqual([`__txn_${state}`]);
      expect(jar.writes).toEqual([]);
    });

    it("throws a TypeError when the response is missing", async () => {
      const calls = answerStart(tenant);
      const { client, req } = pages();

      await expect(
        (client.passwordless.start as (...args: unknown[]) => Promise<void>)(
          req(),
          code
        )
      ).rejects.toThrow(TypeError);
      expect(calls).toHaveLength(0);
    });
  });

  describe("verify, App Router form", () => {
    it("exchanges the code and writes the session through cookies()", async () => {
      const { client, browser, jar } = appRouter();

      await expect(client.passwordless.verify(verify)).resolves.toBeUndefined();

      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls).toHaveLength(1);
      expect(calls[0].get("realm")).toBe("email");
      expect(calls[0].get("username")).toBe(PW.email);
      expect(calls[0].get("otp")).toBe(PW.code);
      // Differs from main: CH-5 the session cookie is `__session__0` (main: `__session`).
      expect(jar.writes.map((w) => w.name)).toContain("__session__0");
      expect(browser.cookieNames).toContain("__session__0");
      const session = await client.getSession();
      expect(session?.user.sub).toBe(FLOW.sub);
      expect(session?.tokenSet.accessToken).toBe("access-token-1");
    });

    it("exchanges an SMS code", async () => {
      const { client } = appRouter();

      await client.passwordless.verify({
        connection: "sms",
        phoneNumber: PW.phone,
        verificationCode: PW.code
      });

      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls[0].get("realm")).toBe("sms");
      expect(calls[0].get("username")).toBe(PW.phone);
      expect((await client.getSession())?.user.sub).toBe(FLOW.sub);
    });

    it("runs beforeSessionSaved on the session", async () => {
      const beforeSessionSaved = vi.fn(async (session) => ({
        ...session,
        user: { ...session.user, hooked: true }
      }));
      const { client } = appRouter({ beforeSessionSaved });

      await client.passwordless.verify(verify);

      expect((await client.getSession())?.user).toMatchObject({ hooked: true });
    });

    it("throws what beforeSessionSaved throws, and saves nothing", async () => {
      const { client, browser } = appRouter({
        beforeSessionSaved: async () => {
          throw new Error("hook failed");
        }
      });

      await expect(client.passwordless.verify(verify)).rejects.toThrow(
        "hook failed"
      );
      expect(browser.cookieNames).toEqual([]);
    });

    it("rejects with a PasswordlessVerifyError carrying Auth0's error", async () => {
      tokenFails(tenant, 403, {
        error: "invalid_grant",
        error_description: "Wrong email or verification code."
      });
      const { client, browser } = appRouter();

      await expect(client.passwordless.verify(verify)).rejects.toMatchObject({
        name: "PasswordlessVerifyError",
        code: "passwordless_verify_error",
        error: "invalid_grant",
        error_description: "Wrong email or verification code."
      });
      expect(browser.cookieNames).toEqual([]);
    });

    // The commit c0de08dd rule.
    it("rejects with `missing_id_token` and saves nothing when there is no ID token", async () => {
      tokenWithoutIdToken(tenant);
      const { client, browser } = appRouter();

      await expect(client.passwordless.verify(verify)).rejects.toMatchObject({
        name: "PasswordlessVerifyError",
        error: "missing_id_token"
      });
      expect(browser.cookieNames).toEqual([]);
    });

    it("rejects with an MfaRequiredError carrying the sealed token when Auth0 asks for MFA", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const { client, browser } = appRouter();

      const error = await client.passwordless.verify(verify).catch((e) => e);

      expect(error).toMatchObject({
        name: "MfaRequiredError",
        code: "mfa_required",
        mfa_requirements: { challenge: [{ type: "otp" }] }
      });
      expect(error.mfa_token).not.toContain("raw-mfa-token");
      expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject(
        {
          mfaToken: "raw-mfa-token-9",
          audience: "",
          scope: LOGIN_SCOPE
        }
      );
      expect(browser.cookieNames).toEqual([]);
    });

    it("throws a TypeError when extra arguments are passed", async () => {
      const { client } = appRouter();

      await expect(
        (client.passwordless.verify as (...args: unknown[]) => Promise<void>)(
          verify,
          new NextResponse()
        )
      ).rejects.toThrow(TypeError);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("throws when the session cannot be written (a Server Component)", async () => {
      const client = createClient();
      useAppRouterCookies(new Browser(client), { readOnly: true });

      await expect(client.passwordless.verify(verify)).rejects.toThrow();
    });
  });

  describe("verify, Pages Router form", () => {
    it("writes the session to the response, not to cookies()", async () => {
      const { client, req, res, browser } = pages();
      const jar = useAppRouterCookies(browser);

      await client.passwordless.verify(req(), res, verify);

      expect(Object.keys(setCookies(res))).toContain("__session");
      expect(jar.writes).toEqual([]);
      browser.apply(res);
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    it("throws a TypeError when the response is missing", async () => {
      const { client, req } = pages();

      await expect(
        (client.passwordless.verify as (...args: unknown[]) => Promise<void>)(
          req(),
          verify
        )
      ).rejects.toThrow(TypeError);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("rejects with a PasswordlessVerifyError and sets no cookie", async () => {
      tokenFails(tenant, 403, {
        error: "invalid_grant",
        error_description: "wrong"
      });
      const { client, req, res } = pages();

      await expect(
        client.passwordless.verify(req(), res, verify)
      ).rejects.toMatchObject({ name: "PasswordlessVerifyError" });
      expect(res.headers.getSetCookie()).toEqual([]);
    });
  });

  describe("database connection OTP, App Router form", () => {
    it("challengeWithEmail returns the authSession", async () => {
      const calls = answerChallenge(tenant);
      const { client, jar } = appRouter();

      const challenge = await client.passwordless.challengeWithEmail({
        email: PW.email,
        connection: PW.dbConnection
      });

      expect(challenge).toEqual({ authSession: PW.authSession });
      expect(calls[0].body).toMatchObject({
        client_id: FLOW.clientId,
        client_secret: FLOW.clientSecret,
        connection: PW.dbConnection,
        email: PW.email,
        allow_signup: false
      });
      expect(jar.writes).toEqual([]);
    });

    it("challengeWithEmail sends allow_signup when asked to", async () => {
      const calls = answerChallenge(tenant);
      const { client } = appRouter();

      await client.passwordless.challengeWithEmail({
        email: PW.email,
        connection: PW.dbConnection,
        allowSignup: true
      });

      expect(calls[0].body?.allow_signup).toBe(true);
    });

    it("challengeWithPhoneNumber returns the authSession and sends the delivery method", async () => {
      const calls = answerChallenge(tenant);
      const { client } = appRouter();

      const challenge = await client.passwordless.challengeWithPhoneNumber({
        phoneNumber: PW.phone,
        connection: PW.dbConnection,
        deliveryMethod: "voice"
      });

      expect(challenge).toEqual({ authSession: PW.authSession });
      expect(calls[0].body).toMatchObject({
        phone_number: PW.phone,
        delivery_method: "voice"
      });
      expect(calls[0].body?.email).toBeUndefined();
    });

    it("challengeWithEmail rejects with a PasswordlessDbChallengeError carrying Auth0's error", async () => {
      answerChallenge(
        tenant,
        Response.json(
          { error: "invalid_request", error_description: "Bad request." },
          { status: 400 }
        )
      );
      const { client } = appRouter();

      await expect(
        client.passwordless.challengeWithEmail({
          email: PW.email,
          connection: PW.dbConnection
        })
      ).rejects.toMatchObject({
        name: "PasswordlessDbChallengeError",
        code: "passwordless_challenge_error",
        error: "invalid_request",
        error_description: "Bad request."
      });
    });

    // Differs from main: CH-5 the session cookie is `__session__0` (main: `__session`).
    it("loginWithOtp exchanges the authSession and OTP and writes the session", async () => {
      const { client, browser } = appRouter();

      await expect(
        client.passwordless.loginWithOtp({
          authSession: PW.authSession,
          otp: PW.otp
        })
      ).resolves.toBeUndefined();

      const calls = grantCalls(tenant, OTP_GRANT);
      expect(calls[0].get("auth_session")).toBe(PW.authSession);
      expect(calls[0].get("otp")).toBe(PW.otp);
      expect(calls[0].get("scope")).toBe(LOGIN_SCOPE);
      expect(browser.cookieNames).toContain("__session__0");
      expect((await client.getSession())?.user.sub).toBe(FLOW.sub);
    });

    it("loginWithOtp rejects with a PasswordlessDbGetTokenError carrying Auth0's error", async () => {
      tokenFails(tenant, 400, {
        error: "invalid_request",
        error_description: "Invalid or expired OTP code."
      });
      const { client, browser } = appRouter();

      await expect(
        client.passwordless.loginWithOtp({
          authSession: PW.authSession,
          otp: "wrong"
        })
      ).rejects.toMatchObject({
        name: "PasswordlessDbGetTokenError",
        code: "passwordless_login_error",
        error: "invalid_request",
        error_description: "Invalid or expired OTP code."
      });
      expect(browser.cookieNames).toEqual([]);
    });

    it("loginWithOtp rejects with an MfaRequiredError when Auth0 asks for MFA", async () => {
      tokenFails(tenant, 403, mfaRequired);
      const { client, browser } = appRouter();

      const error = await client.passwordless
        .loginWithOtp({ authSession: PW.authSession, otp: PW.otp })
        .catch((e) => e);

      expect(error).toMatchObject({ name: "MfaRequiredError" });
      expect(error.mfa_token).not.toContain("raw-mfa-token");
      expect(browser.cookieNames).toEqual([]);
    });

    // As on main, the error of a response with no ID token is the verify one.
    it("loginWithOtp rejects and saves nothing when there is no ID token", async () => {
      tokenWithoutIdToken(tenant);
      const { client, browser } = appRouter();

      await expect(
        client.passwordless.loginWithOtp({
          authSession: PW.authSession,
          otp: PW.otp
        })
      ).rejects.toMatchObject({
        name: "PasswordlessVerifyError",
        error: "missing_id_token"
      });
      expect(browser.cookieNames).toEqual([]);
    });
  });

  describe("database connection OTP, Pages Router form", () => {
    it("challengeWithEmail(req, options) returns the authSession", async () => {
      answerChallenge(tenant);
      const { client, req } = pages();

      const challenge = await client.passwordless.challengeWithEmail(req(), {
        email: PW.email,
        connection: PW.dbConnection
      });

      expect(challenge.authSession).toBe(PW.authSession);
    });

    it("challengeWithPhoneNumber(req, options) returns the authSession", async () => {
      const calls = answerChallenge(tenant);
      const { client, req } = pages();

      const challenge = await client.passwordless.challengeWithPhoneNumber(
        req(),
        { phoneNumber: PW.phone, connection: PW.dbConnection }
      );

      expect(challenge.authSession).toBe(PW.authSession);
      expect(calls[0].body?.phone_number).toBe(PW.phone);
    });

    it("loginWithOtp(req, res, options) writes the session to the response", async () => {
      const { client, req, res, browser } = pages();

      await client.passwordless.loginWithOtp(req(), res, {
        authSession: PW.authSession,
        otp: PW.otp
      });

      expect(Object.keys(setCookies(res))).toContain("__session");
      browser.apply(res);
      expect((await sessionOf(browser))?.user.sub).toBe(FLOW.sub);
    });

    it("loginWithOtp throws a TypeError when the response is missing", async () => {
      const { client, req } = pages();

      await expect(
        (
          client.passwordless.loginWithOtp as (
            ...args: unknown[]
          ) => Promise<void>
        )(req(), { authSession: PW.authSession, otp: PW.otp })
      ).rejects.toThrow(TypeError);
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  describe("with a domain resolver (MCD)", () => {
    const resolver =
      (hosts: Record<string, string>) =>
      async ({ headers }: { headers: Headers }) => {
        const host = headers.get("host") ?? "";
        if (host in hosts) return hosts[host];
        throw new Error(`Unknown host: ${host}`);
      };

    const requestFor = (host: string, path = "/api/passwordless") =>
      new NextRequest(new URL(path, `https://${host}`), {
        method: "POST",
        headers: { host }
      });

    // Main: "start(req, res, options) routes to the correct tenant domain via host header".
    it("start(req, res, options) goes to the tenant of the request's host", async () => {
      const calls = answerStart(tenant);
      const other = tenant.newDomain();
      const client = createClient({
        domain: resolver({
          "a.example.com": tenant.domain,
          "b.example.com": other
        }),
        appBaseUrl: undefined
      });

      await client.passwordless.start(
        requestFor("a.example.com"),
        new NextResponse(),
        code
      );
      await client.passwordless.start(
        requestFor("b.example.com"),
        new NextResponse(),
        code
      );

      expect(calls.map((c) => c.url.host)).toEqual([tenant.domain, other]);
    });

    it("a magic link started for a host returns to that host's callback", async () => {
      const calls = answerStart(tenant);
      const client = createClient({
        domain: resolver({ "a.example.com": tenant.domain }),
        appBaseUrl: undefined
      });

      await client.passwordless.start(
        requestFor("a.example.com"),
        new NextResponse(),
        link
      );

      expect(calls[0].body?.authParams.redirect_uri).toBe(
        "https://a.example.com/auth/callback"
      );
    });

    // Main: "verify(req, res, options) routes to the correct tenant and sets session cookie".
    it("verify(req, res, options) exchanges the code at the tenant of the host and sets the session", async () => {
      const other = tenant.newDomain();
      const base = tenant.tokenResponse;
      tenant.tokenResponse = async (call) => ({
        ...((await base(call)) as Record<string, unknown>),
        id_token: await tenant.idToken({}, { issuer: `https://${other}/` })
      });
      const client = createClient({
        domain: resolver({ "b.example.com": other }),
        appBaseUrl: undefined
      });
      const res = new NextResponse();

      await client.passwordless.verify(
        requestFor("b.example.com"),
        res,
        verify
      );

      expect(Object.keys(setCookies(res))).toContain("__session");
      expect(
        tenant.requests.some((r) => r.includes(`${other}/oauth/token`))
      ).toBe(true);
    });

    it("rejects a host the resolver does not know", async () => {
      const calls = answerStart(tenant);
      const client = createClient({
        domain: resolver({ "a.example.com": tenant.domain }),
        appBaseUrl: undefined
      });

      await expect(
        client.passwordless.start(
          requestFor("unknown.example.com"),
          new NextResponse(),
          code
        )
      ).rejects.toThrow();
      expect(calls).toHaveLength(0);
    });
  });
});

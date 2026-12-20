import { NextResponse } from "next/server.js";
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
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  API,
  bearer,
  GRANT_TYPES,
  mfaRequiredResponse,
  RAW_MFA_TOKEN,
  sealedMfaToken,
  stepUpResponse,
  useMfaEndpoints,
  useMfaTokenEndpoint,
  type MfaTokenEndpoint
} from "../test/mfa-helpers.js";
import {
  challengeScenariosClient,
  enrollScenarios,
  getAuthenticatorsScenarios,
  verifyScenarios
} from "../test/mfa-scenarios-shared.js";
import { decryptMfaToken } from "../utils/mfa-utils.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  releaseAppRouterCookies();
  vi.useRealTimers();
});

const LIST = "/auth/mfa/authenticators";
const CHALLENGE = "/auth/mfa/challenge";
const ASSOCIATE = "/auth/mfa/associate";
const VERIFY = "/auth/mfa/verify";

// JWE compact form: five base64url parts.
const JWE =
  /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

interface Start {
  /** `Auth0Client` options. */
  client?: Parameters<typeof createClient>[0];
  /** What the refresh answers (default: `mfa_required` with an `otp` requirement). */
  refresh?: MfaTokenEndpoint["refresh"];
  /** What an MFA grant answers (default: a step-up token with an ID token). */
  verify?: MfaTokenEndpoint["verify"];
  /** The audience and scope the app asked for when it got the `mfa_required`. */
  token?: { audience?: string; scope?: string };
}

/**
 * A browser signed in through the login flow, with the MFA endpoints of the tenant mocked, and the
 * sealed `mfa_token` the app got from the `mfa_required` answer of a refresh.
 */
async function start({ client: options, refresh, verify, token }: Start = {}) {
  const mfa = useMfaTokenEndpoint(tenant, {
    ...(refresh && { refresh }),
    ...(verify && { verify })
  });
  const endpoints = useMfaEndpoints(tenant);
  const client = createClient(options);
  const browser = new Browser(client);
  await login(browser);
  const mfaToken = await sealedMfaToken(browser, token);
  return { client, browser, mfaToken, mfa, endpoints };
}

/** A browser with no session that holds nothing: the first login of a user who must pass MFA. */
const stranger = (browser: Browser) => new Browser(browser.client);

const sessionOf = async (browser: Browser) =>
  (await browser.client.getSession(browser.request("/"))) as any;

/** Moves the clock (only `Date`) forward, as time passing. */
function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

/** The error an async call rejects with. */
async function caught(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("expected the call to reject");
}

const list = (browser: Browser, token: string) =>
  browser.fetch(LIST, { headers: bearer(token) });
// The routes refuse a body that is not `application/json` (f9b44458). The harness sets that header
// for an object body; a string body is sent as it is, so a string here is a JSON body that is
// not valid, and it needs the header to reach the parser.
const jsonHeaders = (token?: string) => ({
  "content-type": "application/json",
  ...(token ? bearer(token) : undefined)
});
const challenge = (browser: Browser, body: Record<string, unknown> | string) =>
  browser.post(CHALLENGE, body, jsonHeaders());
const associate = (
  browser: Browser,
  token: string | undefined,
  body: Record<string, unknown> | string
) => browser.post(ASSOCIATE, body, jsonHeaders(token));
const verify = (
  browser: Browser,
  token: string | undefined,
  body: Record<string, unknown> | string
) => browser.post(VERIFY, body, jsonHeaders(token));

describe("the mfa_token an app gets", () => {
  it("is thrown by getAccessToken as an MfaRequiredError with the requirements and the description", async () => {
    const { browser } = await start();
    useAppRouterCookies(browser);

    const error = await caught(
      browser.client.getAccessToken({ audience: API })
    );

    expect(error.name).toBe("MfaRequiredError");
    expect(error.code).toBe("mfa_required");
    expect(error.error).toBe("mfa_required");
    expect(error.error_description).toBe("Multifactor authentication required");
    expect(error.message).toBe("Multifactor authentication required");
    expect(error.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
  });

  it("carries the OAuth2 error of the token endpoint as its cause", async () => {
    const { browser } = await start();
    useAppRouterCookies(browser);

    const error = await caught(
      browser.client.getAccessToken({ audience: API })
    );

    expect(error.cause.name).toBe("OAuth2Error");
    expect(error.cause.code).toBe("mfa_required");
  });

  it("serialises to the REST shape", async () => {
    const { browser } = await start();
    useAppRouterCookies(browser);

    const error = await caught(
      browser.client.getAccessToken({ audience: API })
    );

    expect(error.toJSON()).toEqual({
      error: "mfa_required",
      error_description: "Multifactor authentication required",
      mfa_token: error.mfa_token,
      mfa_requirements: { challenge: [{ type: "otp" }] }
    });
    expect(JSON.parse(JSON.stringify(error))).toMatchObject({
      error: "mfa_required",
      mfa_token: error.mfa_token
    });
  });

  it("is a JWE, and the raw token of Auth0 is not exposed", async () => {
    const { mfaToken } = await start();

    expect(mfaToken).toMatch(JWE);
    expect(mfaToken).not.toBe(RAW_MFA_TOKEN);
    expect(mfaToken).not.toContain(RAW_MFA_TOKEN);
  });

  it("is self-contained: the raw token, the audience, the scope and the requirements", async () => {
    const { mfaToken } = await start({
      token: { audience: API, scope: "read:data" }
    });

    expect(await decryptMfaToken(mfaToken, FLOW.secret)).toMatchObject({
      mfaToken: RAW_MFA_TOKEN,
      audience: API,
      scope: "read:data",
      mfaRequirements: { challenge: [{ type: "otp" }] }
    });
  });

  it("is sealed with the secret of the SDK: another secret cannot open it", async () => {
    const { mfaToken } = await start();

    await expect(
      decryptMfaToken(mfaToken, "b".repeat(64))
    ).rejects.toMatchObject({ code: "mfa_token_invalid" });
  });

  it("leaves no MFA state in the session, and the session as it was", async () => {
    const { browser } = await start();

    const session = await sessionOf(browser);

    expect(session.mfa).toBeUndefined();
    expect(session.tokenSet.accessToken).toBe("access-token-1");
    expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
  });

  it("has an empty mfa_token when Auth0 sent none (the user has to log in again)", async () => {
    useMfaTokenEndpoint(tenant, {
      refresh: () =>
        Response.json(
          {
            error: "mfa_required",
            error_description: "MFA required but no token"
          },
          { status: 403 }
        )
    });
    const browser = new Browser(createClient());
    await login(browser);
    useAppRouterCookies(browser);

    const error = await caught(
      browser.client.getAccessToken({ audience: API })
    );

    expect(error.code).toBe("mfa_required");
    expect(error.mfa_token).toBe("");
  });

  it("is thrown the same way by getAccessToken(req, res, options)", async () => {
    const { browser } = await start();

    const error = await caught(
      browser.client.getAccessToken(
        browser.request("/api"),
        NextResponse.next(),
        {
          refresh: true
        }
      )
    );

    expect(error.name).toBe("MfaRequiredError");
    expect(error.mfa_token).toMatch(JWE);
  });

  it("is sealed for the audience and scope of getAccessToken with a refresh forced on the login token", async () => {
    const { browser } = await start();
    useAppRouterCookies(browser);

    const error = await caught(
      browser.client.getAccessToken({ refresh: true })
    );

    expect(error.name).toBe("MfaRequiredError");
    expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject({
      mfaToken: RAW_MFA_TOKEN,
      audience: ""
    });
  });
});

describe("mfaTokenTtl", () => {
  it("is five minutes by default", async () => {
    const { browser, mfaToken, endpoints } = await start();

    advance(299);
    expect((await list(browser, mfaToken)).status).toBe(200);
    expect(endpoints.calls.authenticators).toHaveLength(1);

    // jose allows 15 seconds of clock tolerance.
    advance(20);
    const res = await list(browser, mfaToken);
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("mfa_token_expired");
    expect(endpoints.calls.authenticators).toHaveLength(1);
  });

  it("follows the mfaTokenTtl option", async () => {
    const { browser, mfaToken } = await start({ client: { mfaTokenTtl: 600 } });

    advance(599);
    expect((await list(browser, mfaToken)).status).toBe(200);

    advance(20);
    expect((await list(browser, mfaToken)).status).toBe(401);
  });

  it("follows AUTH0_MFA_TOKEN_TTL", async () => {
    vi.stubEnv("AUTH0_MFA_TOKEN_TTL", "60");
    const { browser, mfaToken } = await start();

    advance(59);
    expect((await list(browser, mfaToken)).status).toBe(200);

    advance(20);
    expect((await list(browser, mfaToken)).status).toBe(401);
  });

  it("falls back to five minutes, with a warning, for an invalid value", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { browser, mfaToken } = await start({
      client: { mfaTokenTtl: -5 }
    });

    expect(warn).toHaveBeenCalled();
    advance(299);
    expect((await list(browser, mfaToken)).status).toBe(200);
    advance(20);
    expect((await list(browser, mfaToken)).status).toBe(401);
    warn.mockRestore();
  });
});

describe("the mfa_token on every route", () => {
  type Call = (
    browser: Browser,
    token: string | undefined
  ) => Promise<NextResponse>;
  const routes: [string, Call][] = [
    [
      "GET /auth/mfa/authenticators",
      (b, t) =>
        b.fetch(LIST, {
          headers: t === undefined ? undefined : bearer(t)
        })
    ],
    [
      "POST /auth/mfa/challenge",
      (b, t) => challenge(b, { mfa_token: t, challenge_type: "otp" })
    ],
    [
      "POST /auth/mfa/associate",
      (b, t) => associate(b, t, { authenticator_types: ["otp"] })
    ],
    ["POST /auth/mfa/verify", (b, t) => verify(b, t, { otp: "123456" })]
  ];

  describe.each(routes)("%s", (_name, call) => {
    it("answers 401 mfa_token_invalid for a token that is not a JWE, without calling Auth0", async () => {
      const { browser, endpoints, mfa } = await start();

      const res = await call(browser, "malformed-token");

      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({
        error: "mfa_token_invalid",
        error_description: "MFA token is invalid."
      });
      expect(endpoints.calls.authenticators).toHaveLength(0);
      expect(endpoints.calls.challenge).toHaveLength(0);
      expect(endpoints.calls.associate).toHaveLength(0);
      expect(mfa.verifyCalls).toHaveLength(0);
    });

    it("answers 401 mfa_token_invalid for a token with a changed character", async () => {
      const { browser, mfaToken, mfa } = await start();
      const parts = mfaToken.split(".");
      const body = parts[3];
      parts[3] = `${body.slice(0, 5)}${body[5] === "A" ? "B" : "A"}${body.slice(6)}`;

      const res = await call(browser, parts.join("."));

      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("mfa_token_invalid");
      expect(mfa.verifyCalls).toHaveLength(0);
    });

    it("answers 401 mfa_token_invalid for a token sealed by another app (another secret)", async () => {
      const { browser } = await start();
      const other = new Browser(createClient({ secret: "c".repeat(64) }));
      await login(other);
      const foreign = await sealedMfaToken(other);

      const res = await call(browser, foreign);

      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("mfa_token_invalid");
    });

    it("answers 401 mfa_token_expired for a token past its lifetime, without calling Auth0", async () => {
      const { browser, mfaToken, endpoints, mfa } = await start();
      advance(320);

      const res = await call(browser, mfaToken);

      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({
        error: "mfa_token_expired",
        error_description: "MFA token has expired. Please restart the MFA flow."
      });
      expect(endpoints.calls.authenticators).toHaveLength(0);
      expect(endpoints.calls.challenge).toHaveLength(0);
      expect(endpoints.calls.associate).toHaveLength(0);
      expect(mfa.verifyCalls).toHaveLength(0);
    });
  });
});

describe("the Authorization header", () => {
  it.each([
    [
      "GET /auth/mfa/authenticators",
      (b: Browser, h?: Record<string, string>) => b.fetch(LIST, { headers: h })
    ],
    [
      "POST /auth/mfa/associate",
      (b: Browser, h?: Record<string, string>) =>
        b.post(ASSOCIATE, { authenticator_types: ["otp"] }, h)
    ],
    [
      "POST /auth/mfa/verify",
      (b: Browser, h?: Record<string, string>) =>
        b.post(VERIFY, { otp: "123456" }, h)
    ]
  ])(
    "%s answers 400 invalid_request without it, or with another scheme",
    async (_name, call) => {
      const { browser, endpoints, mfa } = await start();

      for (const headers of [
        undefined,
        { authorization: "Invalid format" },
        { authorization: "Basic abc" }
      ]) {
        const res = await call(browser, headers);

        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({
          error: "invalid_request",
          error_description: "Missing or invalid Authorization header"
        });
      }
      expect(endpoints.calls.authenticators).toHaveLength(0);
      expect(endpoints.calls.associate).toHaveLength(0);
      expect(mfa.verifyCalls).toHaveLength(0);
    }
  );

  it("answers 400 invalid_request for a bearer scheme with no token (the header value is trimmed)", async () => {
    const { browser } = await start();

    const res = await browser.fetch(LIST, {
      headers: { authorization: "Bearer " }
    });

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_request");
  });
});

describe("GET /auth/mfa/authenticators", () => {
  it("sends the raw mfa_token of Auth0 as the bearer token, and answers the list in Auth0's names", async () => {
    const { browser, mfaToken, endpoints } = await start();

    const res = await list(browser, mfaToken);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual([
      {
        id: "totp|dev_1",
        authenticator_type: "otp",
        type: "otp",
        active: true,
        name: "Authenticator app"
      }
    ]);
    expect(endpoints.calls.authenticators).toHaveLength(1);
    expect(endpoints.calls.authenticators[0].method).toBe("GET");
    expect(endpoints.calls.authenticators[0].headers.get("authorization")).toBe(
      `Bearer ${RAW_MFA_TOKEN}`
    );
  });

  it("needs no session: a first login has none", async () => {
    const { browser, mfaToken } = await start();

    const res = await list(stranger(browser), mfaToken);

    expect(res.status).toBe(200);
  });

  // As on main: Auth0's authenticator object is passed through, with the phone number and the
  // dates (e9b87265).
  it("passes Auth0's authenticator object through, with the phone number and the dates", async () => {
    const { browser, mfaToken, endpoints } = await start({
      refresh: () => mfaRequiredResponse({ requirements: undefined })
    });
    endpoints.answer("authenticators", {
      body: [
        {
          id: "sms|dev_2",
          authenticator_type: "oob",
          type: "oob",
          active: true,
          name: "+1***5678",
          phone_number: "+1***5678",
          created_at: "2024-01-01T00:00:00.000Z",
          last_auth: "2024-01-15T00:00:00.000Z"
        }
      ]
    });

    const body = await (await list(browser, mfaToken)).json();

    expect(body).toHaveLength(1);
    expect(body[0]).toMatchObject({
      id: "sms|dev_2",
      authenticator_type: "oob",
      type: "oob",
      active: true,
      name: "+1***5678"
    });
    expect(body[0]).toMatchObject({
      phone_number: "+1***5678",
      created_at: "2024-01-01T00:00:00.000Z",
      last_auth: "2024-01-15T00:00:00.000Z"
    });
  });

  describe("filtered by the challenge types of mfa_requirements", () => {
    const authenticators = [
      { id: "a1", authenticator_type: "otp", type: "otp", active: true },
      { id: "a2", authenticator_type: "oob", type: "oob", active: true },
      {
        id: "a3",
        authenticator_type: "recovery-code",
        type: "recovery-code",
        active: true
      }
    ];
    const idsFor = async (requirements: unknown) => {
      const { browser, mfaToken, endpoints } = await start({
        refresh: () => mfaRequiredResponse({ requirements })
      });
      endpoints.answer("authenticators", { body: authenticators });
      return (await (await list(browser, mfaToken)).json()).map(
        (a: { id: string }) => a.id
      );
    };

    it("keeps the types it lists", async () => {
      expect(await idsFor({ challenge: [{ type: "otp" }] })).toEqual(["a1"]);
      expect(
        await idsFor({
          challenge: [
            { type: "otp" },
            { type: "oob" },
            { type: "recovery-code" }
          ]
        })
      ).toEqual(["a1", "a2", "a3"]);
    });

    it("compares without regard to case", async () => {
      expect(await idsFor({ challenge: [{ type: "OTP" }] })).toEqual(["a1"]);
    });

    it("answers an empty list when none of the types match", async () => {
      expect(
        await idsFor({ challenge: [{ type: "webauthn-roaming" }] })
      ).toEqual([]);
    });

    it("returns all of them when the list is empty, or has no challenge, or there are no requirements", async () => {
      expect(await idsFor({ challenge: [] })).toEqual(["a1", "a2", "a3"]);
      expect(await idsFor({})).toEqual(["a1", "a2", "a3"]);
      expect(await idsFor({ enroll: [{ type: "otp" }] })).toEqual([
        "a1",
        "a2",
        "a3"
      ]);
      expect(await idsFor(undefined)).toEqual(["a1", "a2", "a3"]);
    });
  });

  it("answers an empty array when the user has no authenticator", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("authenticators", { body: [] });

    const res = await list(browser, mfaToken);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual([]);
  });

  it("passes on the error of Auth0 with status 400", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("authenticators", {
      status: 400,
      body: { error: "invalid_grant", error_description: "Invalid MFA token" }
    });

    const res = await list(browser, mfaToken);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_grant",
      error_description: "Invalid MFA token"
    });
  });

  it("answers 400 with Auth0's code when Auth0 fails with a 500", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("authenticators", {
      status: 500,
      body: {
        error: "server_error",
        error_description: "Failed to list authenticators"
      }
    });

    const res = await list(browser, mfaToken);

    expect(res.status).toBe(400);
    expect((await res.json()).error_description).toContain("authenticators");
  });

  it("answers only GET", async () => {
    const { browser, mfaToken, endpoints } = await start();

    const res = await browser.post(LIST, {}, bearer(mfaToken));

    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(endpoints.calls.authenticators).toHaveLength(0);
  });
});

describe("POST /auth/mfa/challenge", () => {
  it("takes the mfa_token from the body, sends the raw one with the client id, and answers in Auth0's names", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("challenge", {
      body: {
        challenge_type: "oob",
        oob_code: "abc123",
        binding_method: "prompt"
      }
    });

    const res = await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "oob",
      authenticator_id: "sms|dev_2"
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      challenge_type: "oob",
      oob_code: "abc123",
      binding_method: "prompt"
    });
    expect(endpoints.calls.challenge).toHaveLength(1);
    expect(endpoints.calls.challenge[0].method).toBe("POST");
    expect(endpoints.calls.challenge[0].body).toMatchObject({
      mfa_token: RAW_MFA_TOKEN,
      challenge_type: "oob",
      client_id: FLOW.clientId,
      authenticator_id: "sms|dev_2"
    });
  });

  it("answers an otp challenge, which has no code", async () => {
    const { browser, mfaToken } = await start();

    const res = await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "otp"
    });

    expect(await res.json()).toEqual({ challenge_type: "otp" });
  });

  it("sends the challenge as oob for the factor names of mfa_requirements, in any case", async () => {
    const cases: [string, string, string][] = [
      ["oob", "phone", "oob"],
      ["oob", "email", "oob"],
      ["oob", "push-notification", "oob"],
      ["phone", "phone", "oob"],
      ["sms", "phone", "oob"],
      ["voice", "phone", "oob"],
      ["email", "email", "oob"],
      ["push-notification", "push-notification", "oob"],
      ["otp", "otp", "otp"],
      ["OOB", "phone", "oob"]
    ];
    for (const [requested, required, expectedSent] of cases) {
      const { browser, mfaToken, endpoints } = await start({
        refresh: () =>
          mfaRequiredResponse({
            requirements: { challenge: [{ type: required }] }
          })
      });

      const res = await challenge(browser, {
        mfa_token: mfaToken,
        challenge_type: requested
      });

      expect(res.status).toBe(200);
      expect(endpoints.calls.challenge[0].body.challenge_type).toBe(
        expectedSent
      );
    }
  });

  it("sends a challenge type it does not know as it is (lowercased), and leaves the check to Auth0", async () => {
    const { browser, mfaToken, endpoints } = await start();

    await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "Passkey "
    });

    expect(endpoints.calls.challenge[0].body.challenge_type).toBe("passkey");
  });

  it("sends the challenge when there are no mfa_requirements", async () => {
    const { browser, mfaToken, endpoints } = await start({
      refresh: () => mfaRequiredResponse({ requirements: undefined })
    });

    const res = await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "oob"
    });

    expect(res.status).toBe(200);
    expect(endpoints.calls.challenge[0].body.challenge_type).toBe("oob");
  });

  it("answers 400 mfa_no_available_factors, and does not call Auth0, when mfa_requirements lists no challenge type", async () => {
    const { browser, mfaToken, endpoints } = await start({
      refresh: () => mfaRequiredResponse({ requirements: { challenge: [] } })
    });

    const res = await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "oob"
    });

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("mfa_no_available_factors");
    expect(endpoints.calls.challenge).toHaveLength(0);
  });

  it("does not send an empty authenticator_id", async () => {
    const { browser, mfaToken, endpoints } = await start();

    await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "otp",
      authenticator_id: ""
    });

    expect(endpoints.calls.challenge[0].body).not.toHaveProperty(
      "authenticator_id"
    );
  });

  describe("a body that is not valid", () => {
    it.each([
      [{ challenge_type: "otp" }, "Missing or invalid mfa_token"],
      [
        { mfa_token: "", challenge_type: "otp" },
        "Missing or invalid mfa_token"
      ],
      [{ mfa_token: 5, challenge_type: "otp" }, "Missing or invalid mfa_token"],
      [{ mfa_token: "x" }, "Missing or invalid challenge_type"],
      [
        { mfa_token: "x", challenge_type: "" },
        "Missing or invalid challenge_type"
      ],
      [
        { mfa_token: "x", challenge_type: "otp", authenticator_id: 5 },
        "Missing or invalid authenticator_id"
      ],
      ["not json", "Invalid JSON in request body"]
    ])("%j answers 400 invalid_request", async (body, description) => {
      const { browser, endpoints } = await start();

      const res = await challenge(browser, body as any);

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description: description
      });
      expect(endpoints.calls.challenge).toHaveLength(0);
    });

    it("does not read the token from the Authorization header", async () => {
      const { browser, mfaToken } = await start();

      const res = await browser.post(
        CHALLENGE,
        { challenge_type: "otp" },
        bearer(mfaToken)
      );

      expect(res.status).toBe(400);
      expect((await res.json()).error_description).toBe(
        "Missing or invalid mfa_token"
      );
    });

    it("does not read camelCase fields", async () => {
      const { browser, mfaToken } = await start();

      const res = await challenge(browser, {
        mfaToken,
        challengeType: "otp"
      });

      expect(res.status).toBe(400);
    });
  });

  it("passes on the error of Auth0 with status 400", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("challenge", {
      status: 400,
      body: {
        error: "invalid_request",
        error_description: "Invalid challenge type"
      }
    });

    const res = await challenge(browser, {
      mfa_token: mfaToken,
      challenge_type: "otp"
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_request",
      error_description: "Invalid challenge type"
    });
  });

  it("answers only POST", async () => {
    const { browser, endpoints } = await start();

    const res = await browser.get(CHALLENGE);

    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(endpoints.calls.challenge).toHaveLength(0);
  });
});

describe("POST /auth/mfa/associate", () => {
  it("enrolls an authenticator app: sends otp with the raw token, answers secret, barcode and recovery codes", async () => {
    const { browser, mfaToken, endpoints } = await start();

    const res = await associate(browser, mfaToken, {
      authenticator_types: ["otp"]
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      authenticator_type: "otp",
      secret: "base32secret",
      barcode_uri: "otpauth://totp/test",
      recovery_codes: ["rc-1"],
      id: "totp|dev_new"
    });
    expect(endpoints.calls.associate).toHaveLength(1);
    expect(endpoints.calls.associate[0].headers.get("authorization")).toBe(
      `Bearer ${RAW_MFA_TOKEN}`
    );
    expect(endpoints.calls.associate[0].body).toMatchObject({
      authenticator_types: ["otp"]
    });
  });

  it("answers camel-free names only: no camelCase field", async () => {
    const { browser, mfaToken } = await start();

    const body = await (
      await associate(browser, mfaToken, { authenticator_types: ["otp"] })
    ).json();

    expect(body).not.toHaveProperty("authenticatorType");
    expect(body).not.toHaveProperty("barcodeUri");
    expect(body).not.toHaveProperty("recoveryCodes");
  });

  describe("out of band", () => {
    const oobAnswer = (
      channel: string,
      extra: Record<string, unknown> = {}
    ) => ({
      body: {
        authenticator_type: "oob",
        oob_channel: channel,
        oob_code: "oob-abc",
        binding_method: "prompt",
        id: `${channel}|dev_3`,
        ...extra
      }
    });

    it("enrolls an SMS number: sends the channel and the phone number", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer("associate", oobAnswer("sms"));

      const res = await associate(browser, mfaToken, {
        authenticator_types: ["oob"],
        oob_channels: ["sms"],
        phone_number: "+15551234567"
      });

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        authenticator_type: "oob",
        oob_channel: "sms",
        oob_code: "oob-abc",
        binding_method: "prompt",
        id: "sms|dev_3"
      });
      expect(endpoints.calls.associate[0].body).toMatchObject({
        authenticator_types: ["oob"],
        oob_channels: ["sms"],
        phone_number: "+15551234567"
      });
    });

    it("enrolls an email address: sends the channel and the email", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer("associate", oobAnswer("email"));

      const res = await associate(browser, mfaToken, {
        authenticator_types: ["oob"],
        oob_channels: ["email"],
        email: "user@example.com"
      });

      expect(res.status).toBe(200);
      expect((await res.json()).oob_channel).toBe("email");
      expect(endpoints.calls.associate[0].body).toMatchObject({
        oob_channels: ["email"],
        email: "user@example.com"
      });
    });

    it("enrolls a push authenticator (the auth0 channel), with its barcode", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer(
        "associate",
        oobAnswer("auth0", { barcode_uri: "otpauth://push" })
      );

      const res = await associate(browser, mfaToken, {
        authenticator_types: ["oob"],
        oob_channels: ["auth0"]
      });

      expect(await res.json()).toMatchObject({
        oob_channel: "auth0",
        barcode_uri: "otpauth://push"
      });
      expect(endpoints.calls.associate[0].body).toMatchObject({
        oob_channels: ["auth0"]
      });
    });

    it("sends a voice call enrollment", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer("associate", oobAnswer("voice"));

      await associate(browser, mfaToken, {
        authenticator_types: ["oob"],
        oob_channels: ["voice"],
        phone_number: "+15551234567"
      });

      expect(endpoints.calls.associate[0].body.oob_channels).toEqual(["voice"]);
    });

    it("sends neither phone number nor email when they are empty", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer("associate", oobAnswer("auth0"));

      await associate(browser, mfaToken, {
        authenticator_types: ["oob"],
        oob_channels: ["auth0"],
        phone_number: "",
        email: ""
      });

      expect(endpoints.calls.associate[0].body).not.toHaveProperty(
        "phone_number"
      );
      expect(endpoints.calls.associate[0].body).not.toHaveProperty("email");
    });

    // Differs from main: MFA-5 the name of the authenticator is not in the answer.
    it("does not answer the name of the new authenticator", async () => {
      const { browser, mfaToken, endpoints } = await start();
      endpoints.answer("associate", oobAnswer("sms", { name: "My SMS" }));

      const body = await (
        await associate(browser, mfaToken, {
          authenticator_types: ["oob"],
          oob_channels: ["sms"],
          phone_number: "+15551234567"
        })
      ).json();

      expect(body).not.toHaveProperty("name");
    });
  });

  it("uses the first authenticator type when several are given", async () => {
    const { browser, mfaToken, endpoints } = await start();

    await associate(browser, mfaToken, { authenticator_types: ["otp", "oob"] });

    expect(endpoints.calls.associate[0].body.authenticator_types).toEqual([
      "otp"
    ]);
  });

  describe("a body that is not valid", () => {
    it.each([
      [{}, "Missing or invalid authenticator_types"],
      [{ authenticator_types: [] }, "Missing or invalid authenticator_types"],
      [
        { authenticator_types: "otp" },
        "Missing or invalid authenticator_types"
      ],
      [
        { authenticator_types: ["oob"] },
        "Missing or invalid oob_channels for OOB enrollment"
      ],
      [
        { authenticator_types: ["oob"], oob_channels: "sms" },
        "Missing or invalid oob_channels for OOB enrollment"
      ],
      [
        { authenticator_types: ["recovery-code"] },
        "Unsupported authenticator_type: recovery-code"
      ],
      [
        { authenticatorTypes: ["otp"] },
        "Missing or invalid authenticator_types"
      ],
      [
        { authenticator_types: ["oob"], oobChannels: ["sms"] },
        "Missing or invalid oob_channels for OOB enrollment"
      ],
      ["invalid-json", "Invalid JSON in request body"]
    ])("%j answers 400 invalid_request", async (body, description) => {
      const { browser, mfaToken, endpoints } = await start();

      const res = await associate(browser, mfaToken, body as any);

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description: description
      });
      expect(endpoints.calls.associate).toHaveLength(0);
    });
  });

  // The route's status table has no entry for an enrollment error, so the answer is 500 although the
  // body is Auth0's (the same on main).
  it("passes on the error of Auth0 in the body, with status 500", async () => {
    const { browser, mfaToken, endpoints } = await start();
    endpoints.answer("associate", {
      status: 400,
      body: {
        error: "invalid_request",
        error_description: "Invalid authenticator type"
      }
    });

    const res = await associate(browser, mfaToken, {
      authenticator_types: ["otp"]
    });

    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({
      error: "invalid_request",
      error_description: "Invalid authenticator type"
    });
  });

  it("answers only POST", async () => {
    const { browser, mfaToken, endpoints } = await start();

    const res = await browser.fetch(ASSOCIATE, { headers: bearer(mfaToken) });

    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(endpoints.calls.associate).toHaveLength(0);
  });
});

describe("POST /auth/mfa/verify", () => {
  const grantOf = (call: { body: URLSearchParams }) =>
    Object.fromEntries(call.body.entries());

  describe("the grant sent to Auth0", () => {
    it("sends an authenticator app code as the mfa-otp grant, with the raw token and the sealed audience", async () => {
      const { browser, mfaToken, mfa } = await start();

      await verify(browser, mfaToken, { otp: "123456" });

      expect(mfa.verifyCalls).toHaveLength(1);
      expect(grantOf(mfa.verifyCalls[0])).toMatchObject({
        grant_type: GRANT_TYPES.otp,
        mfa_token: RAW_MFA_TOKEN,
        otp: "123456",
        audience: API,
        client_id: FLOW.clientId
      });
    });

    // Differs from main: MFA-2 verify sends no scope; main sent the scope sealed in the token.
    it("sends no scope", async () => {
      const { browser, mfaToken, mfa } = await start({
        token: { audience: API, scope: "read:data" }
      });

      await verify(browser, mfaToken, { otp: "123456" });

      expect(mfa.verifyCalls[0].body.has("scope")).toBe(false);
    });

    it("sends an out-of-band code as the mfa-oob grant", async () => {
      const { browser, mfaToken, mfa } = await start();

      await verify(browser, mfaToken, {
        oob_code: "oob-abc",
        binding_code: "456"
      });

      expect(grantOf(mfa.verifyCalls[0])).toMatchObject({
        grant_type: GRANT_TYPES.oob,
        mfa_token: RAW_MFA_TOKEN,
        oob_code: "oob-abc",
        binding_code: "456",
        audience: API
      });
      expect(mfa.verifyCalls[0].body.has("otp")).toBe(false);
    });

    it("sends a recovery code as the mfa-recovery-code grant", async () => {
      const { browser, mfaToken, mfa } = await start();

      await verify(browser, mfaToken, { recovery_code: "abcd-efgh" });

      expect(grantOf(mfa.verifyCalls[0])).toMatchObject({
        grant_type: GRANT_TYPES.recovery,
        mfa_token: RAW_MFA_TOKEN,
        recovery_code: "abcd-efgh"
      });
    });

    it("uses the code when several credentials are given: otp first, then oob, then recovery", async () => {
      const { browser, mfaToken, mfa } = await start();

      await verify(browser, mfaToken, {
        otp: "123456",
        oob_code: "oob-abc",
        binding_code: "456",
        recovery_code: "abcd-efgh"
      });
      await verify(browser, mfaToken, {
        oob_code: "oob-abc",
        binding_code: "456",
        recovery_code: "abcd-efgh"
      });

      expect(mfa.verifyCalls[0].body.get("grant_type")).toBe(GRANT_TYPES.otp);
      expect(mfa.verifyCalls[1].body.get("grant_type")).toBe(GRANT_TYPES.oob);
    });

    it("sends no audience when the token was sealed with none", async () => {
      const { browser, mfa } = await start();
      useAppRouterCookies(browser);
      const error = await caught(
        browser.client.getAccessToken({ refresh: true })
      );

      await verify(browser, error.mfa_token, { otp: "123456" });

      expect(mfa.verifyCalls[0].body.has("audience")).toBe(false);
    });
  });

  describe("the answer", () => {
    it("is { success: true }, with the session cookie and no tokens", async () => {
      const { browser, mfaToken } = await start();

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ success: true });
      expect(Object.keys(setCookies(res))).toContain("__session__0");
    });

    // Differs from main: MFA-10 the no-cache headers are on a step-up too (main added them only when it started a session).
    it("is marked as not cacheable on a step-up", async () => {
      const { browser, mfaToken } = await start();

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.headers.get("cache-control")).toBe(
        "private, no-cache, no-store, must-revalidate, max-age=0"
      );
      expect(res.headers.get("pragma")).toBe("no-cache");
      expect(res.headers.get("expires")).toBe("0");
    });

    it("carries the new recovery code when the tenant rotates it, and never a token", async () => {
      const { browser, mfaToken } = await start({
        verify: async () =>
          stepUpResponse(tenant, {
            recovery_code: "NEW-RCOV-CODE-5678",
            refresh_token: "new-refresh-token"
          })
      });

      const body = await (
        await verify(browser, mfaToken, { recovery_code: "OLD-RCOV-CODE-1234" })
      ).json();

      expect(body).toEqual({
        success: true,
        recovery_code: "NEW-RCOV-CODE-5678"
      });
    });

    it("has no recovery_code when the tenant does not rotate it", async () => {
      const { browser, mfaToken } = await start();

      const body = await (
        await verify(browser, mfaToken, { recovery_code: "OLD-RCOV-CODE-1234" })
      ).json();

      expect(body).toEqual({ success: true });
    });
  });

  describe("the session after a step-up", () => {
    const entries = async (browser: Browser) =>
      ((await sessionOf(browser)).accessTokens ?? []) as any[];

    it("keeps the user and the login token, and holds the new token for its audience", async () => {
      const { browser, mfaToken } = await start();

      await verify(browser, mfaToken, { otp: "123456" });

      const session = await sessionOf(browser);
      expect(session.user.sub).toBe(FLOW.sub);
      expect(session.tokenSet.accessToken).toBe("access-token-1");
      expect(session.tokenSet.refreshToken).toBe("refresh-token-1");
      expect(await entries(browser)).toEqual([
        expect.objectContaining({
          accessToken: "mfa-access-token",
          audience: API,
          scope: "openid profile email offline_access"
        })
      ]);
    });

    it("serves the next getAccessToken for the audience from the session, with no refresh", async () => {
      const { browser, mfaToken, mfa } = await start();
      const refreshes = () =>
        tenant.tokenCalls.filter(
          (c) => c.body.get("grant_type") === "refresh_token"
        ).length;
      expect(refreshes()).toBe(1);
      await verify(browser, mfaToken, { otp: "123456" });
      expect(mfa.verifyCalls).toHaveLength(1);

      const res = await browser.get(`/auth/access-token?audience=${API}`);

      expect(res.status).toBe(200);
      expect((await res.json()).token).toBe("mfa-access-token");
      expect(refreshes()).toBe(1);
    });

    it("replaces the token for the same audience on a repeated step-up", async () => {
      let issued = 0;
      const { browser, mfaToken } = await start({
        verify: async () =>
          stepUpResponse(tenant, {
            access_token: `mfa-access-token-${++issued}`
          })
      });

      await verify(browser, mfaToken, { otp: "123456" });
      await verify(browser, mfaToken, { otp: "123456" });

      const forAudience = (await entries(browser)).filter(
        (t) => t.audience === API
      );
      expect(forAudience).toHaveLength(1);
      expect(forAudience[0].accessToken).toBe("mfa-access-token-2");
    });

    it("keeps separate entries for different audiences", async () => {
      const { browser, mfaToken } = await start();
      const second = await sealedMfaToken(browser, {
        audience: "https://api-b.example.com"
      });

      await verify(browser, mfaToken, { otp: "123456" });
      await verify(browser, second, { otp: "123456" });

      expect((await entries(browser)).map((t) => t.audience).sort()).toEqual(
        [API, "https://api-b.example.com"].sort()
      );
    });

    it("keeps separate entries for the same audience at different scopes", async () => {
      const scopes = ["read:data", "write:data"];
      let n = 0;
      const { browser, mfaToken } = await start({
        token: { audience: API, scope: "read:data" },
        verify: async () =>
          stepUpResponse(tenant, {
            access_token: `at-${n}`,
            scope: scopes[n++]
          })
      });
      const writeToken = await sealedMfaToken(browser, {
        audience: API,
        scope: "write:data"
      });

      await verify(browser, mfaToken, { otp: "123456" });
      await verify(browser, writeToken, { otp: "123456" });

      const forAudience = (await entries(browser)).filter(
        (t) => t.audience === API
      );
      expect(forAudience.map((t) => t.scope).sort()).toEqual([
        "read:data",
        "write:data"
      ]);
    });

    // Differs from main: MFA-1 the engine also takes the ID token and refresh token of the answer.
    it("replaces the ID token and the refresh token of the session when Auth0 sends new ones", async () => {
      const { browser, mfaToken } = await start({
        verify: async () =>
          stepUpResponse(tenant, {
            refresh_token: "rotated-refresh-token",
            id_token: await tenant.idToken({ name: "Stepped Up" })
          })
      });
      const before = (await sessionOf(browser)).tokenSet;

      await verify(browser, mfaToken, { otp: "123456" });

      const after = (await sessionOf(browser)).tokenSet;
      expect(after.refreshToken).toBe("rotated-refresh-token");
      expect(after.idToken).not.toBe(before.idToken);
    });

    // Differs from main: MFA-6 the app's beforeSessionSaved runs on a step-up too.
    it("runs the beforeSessionSaved hook of the app on the session", async () => {
      const hook = vi.fn(async (session: any) => ({
        ...session,
        user: { ...session.user, hooked: true }
      }));
      const { browser, mfaToken } = await start({
        client: { beforeSessionSaved: hook }
      });
      // The login ran the hook once.
      hook.mockClear();

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.status).toBe(200);
      expect(hook).toHaveBeenCalledTimes(1);
      expect((await sessionOf(browser)).user.hooked).toBe(true);
    });
  });

  it("gives the app's beforeSessionSaved the session as stored before the step-up as previousSession", async () => {
    const calls: any[][] = [];
    const { browser, mfaToken } = await start({
      client: {
        beforeSessionSaved: async (...args: any[]) => {
          calls.push(args);
          return args[0];
        }
      }
    });
    // The login built a new session: two arguments.
    expect(calls).toHaveLength(1);
    expect(calls[0]).toHaveLength(2);
    const before = await sessionOf(browser);
    calls.length = 0;

    const res = await verify(browser, mfaToken, { otp: "123456" });

    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toHaveLength(3);
    const [session, , previous] = calls[0];
    expect(previous.tokenSet.accessToken).toBe(before.tokenSet.accessToken);
    expect(previous.user.sub).toBe(before.user.sub);
    // The step-up adds its token for the new audience: the new session has it, the previous
    // session, as it was stored, does not.
    const tokensOf = (x: any) =>
      (x.accessTokens ?? []).map((t: any) => t.accessToken);
    expect(tokensOf(session)).toContain("mfa-access-token");
    expect(tokensOf(previous)).not.toContain("mfa-access-token");
    expect(tokensOf(previous)).toEqual(tokensOf(before));
  });

  // Differs from main: MFA-6 the hook runs on a step-up, so its error reaches the route (main never ran it here).
  it("answers 500 server_error, and saves nothing, when the app's beforeSessionSaved throws", async () => {
    let calls = 0;
    const { browser, mfaToken } = await start({
      client: {
        beforeSessionSaved: async (session) => {
          // The login runs the hook once; the step-up fails it.
          if (++calls > 1) throw new Error("hook failed");
          return session;
        }
      }
    });

    const res = await verify(browser, mfaToken, { otp: "123456" });

    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe("server_error");
    expect(Object.keys(setCookies(res))).toEqual([]);
  });

  describe("without a session (the first login of a user who must pass MFA)", () => {
    it("starts one from the ID token of the answer", async () => {
      const { browser, mfaToken } = await start();
      const newcomer = stranger(browser);

      const res = await verify(newcomer, mfaToken, { otp: "123456" });

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ success: true });
      const session = await sessionOf(newcomer);
      expect(session.user.sub).toBe(FLOW.sub);
      expect(session.tokenSet.accessToken).toBe("mfa-access-token");
    });

    // Differs from main: MFA-18 the login token carries the sealed audience (main left it empty).
    it("stores the sealed audience on the login token", async () => {
      const { browser, mfaToken } = await start();
      const newcomer = stranger(browser);

      await verify(newcomer, mfaToken, { otp: "123456" });

      expect((await sessionOf(newcomer)).tokenSet.audience).toBe(API);
    });

    it("answers 400 missing_session, and sets no session, when the answer has no ID token", async () => {
      const { browser, mfaToken } = await start({
        verify: async () => stepUpResponse(tenant, { id_token: undefined })
      });
      const newcomer = stranger(browser);

      const res = await verify(newcomer, mfaToken, { otp: "123456" });

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "missing_session",
        error_description:
          "MFA verification succeeded but no session could be established. Ensure 'openid' scope is requested."
      });
      expect(Object.keys(setCookies(res))).not.toContain("__session__0");
      expect(newcomer.cookieNames).toEqual([]);
    });

    it("keeps the session when the answer has no ID token but there is a session", async () => {
      const { browser, mfaToken } = await start({
        verify: async () => stepUpResponse(tenant, { id_token: undefined })
      });

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.status).toBe(200);
      expect((await sessionOf(browser)).accessTokens[0].accessToken).toBe(
        "mfa-access-token"
      );
    });
  });

  describe("chained MFA (Auth0 asks for MFA again)", () => {
    const chained =
      (status = 403) =>
      () =>
        mfaRequiredResponse({
          rawToken: "new-raw-mfa-token",
          requirements: { challenge: [{ type: "otp" }] },
          description: "Invalid OTP, retry required",
          status
        });

    it.each([400, 403])(
      "answers 403 with a new sealed token and the requirements (Auth0 status %s)",
      async (status) => {
        const { browser, mfaToken } = await start({ verify: chained(status) });

        const res = await verify(browser, mfaToken, { otp: "000000" });

        expect(res.status).toBe(403);
        const body = await res.json();
        expect(body).toEqual({
          error: "mfa_required",
          error_description: "Invalid OTP, retry required",
          mfa_token: expect.stringMatching(JWE),
          mfa_requirements: { challenge: [{ type: "otp" }] }
        });
        expect(body.mfa_token).not.toBe(mfaToken);
      }
    );

    it("seals the new raw token with the audience and the scope of the first one", async () => {
      const { browser, mfaToken } = await start({
        verify: chained(),
        token: { audience: API, scope: "read:data write:data" }
      });

      const body = await (
        await verify(browser, mfaToken, { otp: "000000" })
      ).json();

      expect(await decryptMfaToken(body.mfa_token, FLOW.secret)).toMatchObject({
        mfaToken: "new-raw-mfa-token",
        audience: API,
        scope: "read:data write:data"
      });
    });

    it("gives a token the next call can use", async () => {
      const { browser, mfaToken, endpoints } = await start({
        verify: chained()
      });
      const body = await (
        await verify(browser, mfaToken, { otp: "000000" })
      ).json();

      const res = await list(browser, body.mfa_token);

      expect(res.status).toBe(200);
      expect(
        endpoints.calls.authenticators[0].headers.get("authorization")
      ).toBe("Bearer new-raw-mfa-token");
    });

    it("saves nothing: no session change", async () => {
      const { browser, mfaToken } = await start({ verify: chained() });

      const res = await verify(browser, mfaToken, { otp: "000000" });

      expect(Object.keys(setCookies(res))).toEqual([]);
      expect((await sessionOf(browser)).accessTokens ?? []).toEqual([]);
    });
  });

  describe("errors of Auth0", () => {
    it.each([
      [400, "invalid_grant", "Invalid otp_code."],
      [403, "invalid_grant", "Invalid binding code"],
      [429, "too_many_attempts", "Too many attempts"]
    ])(
      "answers 400 with the error for a %s %s",
      async (status, error, description) => {
        const { browser, mfaToken } = await start({
          verify: () =>
            Response.json({ error, error_description: description }, { status })
        });

        const res = await verify(browser, mfaToken, { otp: "123456" });

        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({
          error,
          error_description: description
        });
      }
    );

    it("saves nothing when the grant fails", async () => {
      const { browser, mfaToken } = await start({
        verify: () =>
          Response.json(
            { error: "invalid_grant", error_description: "no" },
            { status: 400 }
          )
      });

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(Object.keys(setCookies(res))).toEqual([]);
    });

    // MFA-14: an answer with no Auth0 error body gives unknown_error, and no cause.
    it("answers 400 unknown_error when Auth0 answers with no error body", async () => {
      const { browser, mfaToken } = await start({
        verify: () => new Response("Bad gateway", { status: 502 })
      });

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("unknown_error");
    });

    it("answers 400 unknown_error when the request fails", async () => {
      const { browser, mfaToken } = await start({
        verify: () => Response.error()
      });

      const res = await verify(browser, mfaToken, { otp: "123456" });

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("unknown_error");
    });
  });

  describe("a body that is not valid", () => {
    it.each([
      [{}],
      [{ otp: "" }],
      [{ otp: 123456 }],
      [{ oob_code: "abc" }],
      [{ binding_code: "456" }],
      [{ recovery_code: "" }],
      [{ oobCode: "abc", bindingCode: "456" }],
      [{ recoveryCode: "abcd-efgh" }]
    ])(
      "%j answers 400 invalid_request, and does not call Auth0",
      async (body) => {
        const { browser, mfaToken, mfa } = await start();

        const res = await verify(browser, mfaToken, body);

        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({
          error: "invalid_request",
          error_description:
            "Missing verification credential (otp, oob_code+binding_code, or recovery_code required)"
        });
        expect(mfa.verifyCalls).toHaveLength(0);
      }
    );

    it("answers 400 invalid_request for a body that is not JSON", async () => {
      const { browser, mfaToken } = await start();

      const res = await verify(browser, mfaToken, "invalid-json");

      expect(res.status).toBe(400);
      expect((await res.json()).error_description).toBe(
        "Invalid JSON in request body"
      );
    });
  });

  // As on main: a step-up keeps the session (origin "refresh", 9454de79), so an ID token whose
  // session_expiry has passed is saved and answered 200.
  it("saves the tokens when the ID token's session_expiry has passed", async () => {
    const { browser, mfaToken } = await start({
      verify: async () =>
        stepUpResponse(tenant, {
          id_token: await tenant.idToken({
            session_expiry: Math.floor(Date.now() / 1000) - 60
          })
        })
    });

    const res = await verify(browser, mfaToken, { otp: "123456" });

    expect(res.status).toBe(200);
    expect(Object.keys(setCookies(res)).length).toBeGreaterThan(0);
  });

  it("answers only POST", async () => {
    const { browser, mfa } = await start();

    const res = await browser.get(VERIFY);

    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(mfa.verifyCalls).toHaveLength(0);
  });
});

describe("client.mfa (the server API)", () => {
  /** A sealed token and the App Router `cookies()` of the browser. */
  async function ready(options: Start = {}) {
    const s = await start(options);
    const cookies = useAppRouterCookies(s.browser);
    return { ...s, mfa_: s.client.mfa, cookies };
  }

  it("is the same object on every access", async () => {
    const { client } = await start();

    expect(client.mfa).toBe(client.mfa);
  });

  describe("getAuthenticators", () => {
    it("answers the authenticators in camelCase", async () => {
      const { mfa_, mfaToken } = await ready();

      const result = await mfa_.getAuthenticators({ mfaToken });

      expect(result).toEqual([
        expect.objectContaining({
          id: "totp|dev_1",
          authenticatorType: "otp",
          type: "otp",
          active: true,
          name: "Authenticator app"
        })
      ]);
    });

    // Differs from main: MFA-4 the engine reads oob_channels (a list or a string); main read oob_channel.
    it("reads the channel of an out-of-band authenticator from a list of channels, or from one string", async () => {
      const { mfa_, mfaToken, endpoints } = await ready({
        refresh: () => mfaRequiredResponse({ requirements: undefined })
      });
      endpoints.answer("authenticators", {
        body: [
          {
            id: "a",
            authenticator_type: "oob",
            type: "oob",
            active: true,
            oob_channels: ["sms"]
          },
          {
            id: "b",
            authenticator_type: "oob",
            type: "oob",
            active: true,
            oob_channels: "email"
          }
        ]
      });

      const result = await mfa_.getAuthenticators({ mfaToken });

      expect(result.map((a) => a.oobChannel)).toEqual(["sms", "email"]);
    });

    // As on main: oob_channel, the phone number and the dates are carried (e9b87265, 677c4416).
    it("carries oob_channel, the phone number and the dates of Auth0's answer", async () => {
      const { mfa_, mfaToken, endpoints } = await ready({
        refresh: () => mfaRequiredResponse({ requirements: undefined })
      });
      endpoints.answer("authenticators", {
        body: [
          {
            id: "sms|dev_2",
            authenticator_type: "oob",
            type: "oob",
            active: true,
            oob_channel: "sms",
            phone_number: "+1***5678",
            created_at: "2024-01-01T00:00:00.000Z",
            last_auth: "2024-01-15T00:00:00.000Z"
          }
        ]
      });

      const [authenticator] = await mfa_.getAuthenticators({ mfaToken });

      expect(authenticator.oobChannel).toBe("sms");
      expect(authenticator.phoneNumber).toBe("+1***5678");
      expect(authenticator.createdAt).toBe("2024-01-01T00:00:00.000Z");
      expect(authenticator.lastAuthenticatedAt).toBe(
        "2024-01-15T00:00:00.000Z"
      );
    });

    it("rejects a token that is not valid, or expired, with the code of the error", async () => {
      const { mfa_, mfaToken } = await ready();

      expect(
        (await caught(mfa_.getAuthenticators({ mfaToken: "garbage" }))).code
      ).toBe("mfa_token_invalid");
      advance(320);
      expect((await caught(mfa_.getAuthenticators({ mfaToken }))).code).toBe(
        "mfa_token_expired"
      );
    });

    it.each(getAuthenticatorsScenarios.map((s) => [s.name, s] as const))(
      "scenario: %s",
      async (_name, scenario) => {
        const { mfa_, mfaToken, endpoints } = await ready({
          refresh: () =>
            mfaRequiredResponse({
              requirements: scenario.input.mfaRequirements
            })
        });
        endpoints.answer("authenticators", scenario.mswResponse!);

        if (scenario.expectError) {
          scenario.expectError(
            await caught(mfa_.getAuthenticators({ mfaToken }))
          );
        } else {
          const result = await mfa_.getAuthenticators({ mfaToken });
          if (typeof scenario.expected === "function") {
            scenario.expected(result);
          } else {
            expect(result).toEqual(scenario.expected);
          }
        }
      }
    );
  });

  describe("challenge", () => {
    it("answers challengeType, oobCode and bindingMethod", async () => {
      const { mfa_, mfaToken, endpoints } = await ready();
      endpoints.answer("challenge", {
        body: {
          challenge_type: "oob",
          oob_code: "abc123",
          binding_method: "prompt"
        }
      });

      const result = await mfa_.challenge({
        mfaToken,
        challengeType: "oob",
        authenticatorId: "sms|dev_2"
      });

      expect(result).toEqual({
        challengeType: "oob",
        oobCode: "abc123",
        bindingMethod: "prompt"
      });
      expect(endpoints.calls.challenge[0].body).toMatchObject({
        mfa_token: RAW_MFA_TOKEN,
        challenge_type: "oob",
        authenticator_id: "sms|dev_2"
      });
    });

    it("maps the factor names of mfa_requirements to oob", async () => {
      const { mfa_, mfaToken, endpoints } = await ready({
        refresh: () =>
          mfaRequiredResponse({
            requirements: { challenge: [{ type: "phone" }] }
          })
      });

      await mfa_.challenge({ mfaToken, challengeType: "phone" });

      expect(endpoints.calls.challenge[0].body.challenge_type).toBe("oob");
    });

    it("throws mfa_no_available_factors, without calling Auth0, when mfa_requirements has no challenge type", async () => {
      const { mfa_, mfaToken, endpoints } = await ready({
        refresh: () => mfaRequiredResponse({ requirements: { challenge: [] } })
      });

      const error = await caught(
        mfa_.challenge({ mfaToken, challengeType: "otp" })
      );

      expect(error.code).toBe("mfa_no_available_factors");
      expect(endpoints.calls.challenge).toHaveLength(0);
    });

    it.each(challengeScenariosClient.map((s) => [s.name, s] as const))(
      "scenario: %s",
      async (_name, scenario) => {
        const { mfa_, mfaToken, endpoints } = await ready({
          refresh: () =>
            mfaRequiredResponse({
              requirements: scenario.input.mfaRequirements
            })
        });
        endpoints.answer("challenge", scenario.mswResponse!);
        const call = () =>
          mfa_.challenge({
            mfaToken,
            challengeType: scenario.input.challengeType,
            authenticatorId: scenario.input.authenticatorId
          });

        if (scenario.expectError) {
          scenario.expectError(await caught(call()));
        } else {
          const result = await call();
          if (typeof scenario.expected === "function") {
            scenario.expected(result);
          }
        }
      }
    );
  });

  describe("enroll", () => {
    const sms = {
      authenticator_type: "oob",
      oob_channel: "sms",
      oob_code: "abc",
      binding_method: "prompt",
      id: "sms|dev_3"
    };

    it("enrolls an authenticator app, in camelCase", async () => {
      const { mfa_, mfaToken } = await ready();

      const result = await mfa_.enroll({
        mfaToken,
        authenticatorTypes: ["otp"]
      });

      expect(result).toEqual({
        authenticatorType: "otp",
        id: "totp|dev_new",
        recoveryCodes: ["rc-1"],
        secret: "base32secret",
        barcodeUri: "otpauth://totp/test"
      });
    });

    it("enrolls out of band, in camelCase, without the name", async () => {
      const { mfa_, mfaToken, endpoints } = await ready();
      endpoints.answer("associate", { body: { ...sms, name: "My SMS" } });

      const result = await mfa_.enroll({
        mfaToken,
        authenticatorTypes: ["oob"],
        oobChannels: ["sms"],
        phoneNumber: "+15551234567"
      });

      expect(result).toMatchObject({
        authenticatorType: "oob",
        oobChannel: "sms",
        oobCode: "abc",
        bindingMethod: "prompt",
        id: "sms|dev_3"
      });
      // Differs from main: MFA-5.
      expect(result).not.toHaveProperty("name", "My SMS");
      expect(endpoints.calls.associate[0].body).toMatchObject({
        authenticator_types: ["oob"],
        oob_channels: ["sms"],
        phone_number: "+15551234567"
      });
    });

    it.each([
      [{ factorType: "otp" }, { authenticator_types: ["otp"] }],
      [
        { factorType: "sms", phoneNumber: "+15551234567" },
        {
          authenticator_types: ["oob"],
          oob_channels: ["sms"],
          phone_number: "+15551234567"
        }
      ],
      [
        { factorType: "voice", phoneNumber: "+15551234567" },
        {
          authenticator_types: ["oob"],
          oob_channels: ["voice"],
          phone_number: "+15551234567"
        }
      ],
      [
        { factorType: "email", email: "user@example.com" },
        {
          authenticator_types: ["oob"],
          oob_channels: ["email"],
          email: "user@example.com"
        }
      ],
      [
        { factorType: "push" },
        { authenticator_types: ["oob"], oob_channels: ["auth0"] }
      ]
    ])("sends %j as %j", async (options, expected) => {
      const { mfa_, mfaToken, endpoints } = await ready();
      endpoints.answer("associate", { body: sms });

      await mfa_.enroll({ mfaToken, ...options } as any);

      expect(endpoints.calls.associate[0].body).toMatchObject(expected);
    });

    it("throws invalid_request for an unknown factorType, or a phone factor with no number, before the token is read", async () => {
      const { mfa_, endpoints } = await ready();

      const unknown = await caught(
        mfa_.enroll({ mfaToken: "garbage", factorType: "fax" } as any)
      );
      const noPhone = await caught(
        mfa_.enroll({ mfaToken: "garbage", factorType: "sms" } as any)
      );

      expect(unknown.code).toBe("invalid_request");
      expect(unknown.message).toBe("Unknown factorType: fax");
      expect(noPhone.code).toBe("invalid_request");
      expect(noPhone.message).toBe(
        "phoneNumber is required for factorType: sms"
      );
      expect(endpoints.calls.associate).toHaveLength(0);
    });

    it("throws mfa_token_invalid for a token that is not valid", async () => {
      const { mfa_ } = await ready();

      const error = await caught(
        mfa_.enroll({ mfaToken: "garbage", authenticatorTypes: ["otp"] })
      );

      expect(error.code).toBe("mfa_token_invalid");
    });

    it.each(enrollScenarios.map((s) => [s.name, s] as const))(
      "scenario: %s",
      async (_name, scenario) => {
        const { mfa_, mfaToken, endpoints } = await ready();
        endpoints.answer("associate", scenario.mswResponse!);
        const call = () =>
          mfa_.enroll({
            mfaToken,
            authenticatorTypes: scenario.input.authenticatorTypes,
            ...(scenario.input.oobChannels && {
              oobChannels: scenario.input.oobChannels
            }),
            ...(scenario.input.phoneNumber && {
              phoneNumber: scenario.input.phoneNumber
            }),
            ...(scenario.input.email && { email: scenario.input.email })
          } as any);

        if (scenario.expectError) {
          scenario.expectError(await caught(call()));
        } else {
          const result = await call();
          if (typeof scenario.expected === "function") {
            scenario.expected(result);
          }
        }
      }
    );
  });

  describe("verify (App Router: the session is written to cookies())", () => {
    it("completes the step-up and writes the session cookie, answering { success: true }", async () => {
      const { mfa_, mfaToken, cookies, browser } = await ready();

      const result = await mfa_.verify({ mfaToken, otp: "123456" });

      expect(result).toEqual({ success: true });
      expect(cookies.writes.length).toBeGreaterThan(0);
      expect((await sessionOf(browser)).accessTokens[0]).toMatchObject({
        accessToken: "mfa-access-token",
        audience: API
      });
    });

    it("answers the new recovery code", async () => {
      const { mfa_, mfaToken } = await ready({
        verify: async () =>
          stepUpResponse(tenant, { recovery_code: "NEW-RCOV" })
      });

      expect(await mfa_.verify({ mfaToken, recoveryCode: "OLD-RCOV" })).toEqual(
        {
          success: true,
          recovery_code: "NEW-RCOV"
        }
      );
    });

    it("sends the oob grant for oobCode and bindingCode", async () => {
      const { mfa_, mfaToken, mfa } = await ready();

      await mfa_.verify({ mfaToken, oobCode: "oob-abc", bindingCode: "456" });

      expect(mfa.verifyCalls[0].body.get("grant_type")).toBe(GRANT_TYPES.oob);
    });

    it("throws MfaVerifyError invalid_request when no credential is given, and does not call Auth0", async () => {
      const { mfa_, mfaToken, mfa } = await ready();

      const error = await caught(mfa_.verify({ mfaToken } as any));
      const half = await caught(
        mfa_.verify({ mfaToken, oobCode: "oob-abc" } as any)
      );

      expect(error.name).toBe("MfaVerifyError");
      expect(error.code).toBe("invalid_request");
      expect(error.message).toBe(
        "At least one verification credential required (otp, oobCode+bindingCode, or recoveryCode)"
      );
      expect(half.code).toBe("invalid_request");
      expect(mfa.verifyCalls).toHaveLength(0);
    });

    it("throws the error of Auth0 as an MfaVerifyError with its code", async () => {
      const { mfa_, mfaToken } = await ready({
        verify: () =>
          Response.json(
            { error: "invalid_grant", error_description: "Invalid otp_code." },
            { status: 400 }
          )
      });

      const error = await caught(mfa_.verify({ mfaToken, otp: "000000" }));

      expect(error.name).toBe("MfaVerifyError");
      expect(error.code).toBe("invalid_grant");
      expect(error.error_description).toBe("Invalid otp_code.");
    });

    it("throws MfaRequiredError with a new sealed token for a chained MFA", async () => {
      const { mfa_, mfaToken } = await ready({
        verify: () =>
          mfaRequiredResponse({
            rawToken: "new-raw-mfa-token",
            description: "Invalid OTP, retry required"
          })
      });

      const error = await caught(mfa_.verify({ mfaToken, otp: "000000" }));

      expect(error.name).toBe("MfaRequiredError");
      expect(error.mfa_requirements).toEqual({ challenge: [{ type: "otp" }] });
      expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject(
        {
          mfaToken: "new-raw-mfa-token",
          audience: API
        }
      );
    });

    // Differs from main: MFA-8 a first login (no session) is handled; main threw missing_session.
    it("starts a session when there is none and the answer has an ID token", async () => {
      const s = await start();
      const newcomer = stranger(s.browser);
      useAppRouterCookies(newcomer);

      const result = await s.client.mfa.verify({
        mfaToken: s.mfaToken,
        otp: "123456"
      });

      expect(result).toEqual({ success: true });
      expect((await sessionOf(newcomer)).user.sub).toBe(FLOW.sub);
    });

    it("throws missing_session when there is no session and the answer has no ID token", async () => {
      const s = await start({
        verify: async () => stepUpResponse(tenant, { id_token: undefined })
      });
      const newcomer = stranger(s.browser);
      useAppRouterCookies(newcomer);

      const error = await caught(
        s.client.mfa.verify({ mfaToken: s.mfaToken, otp: "123456" })
      );

      expect(error.name).toBe("MfaVerifyError");
      expect(error.code).toBe("missing_session");
      expect(error.message).toBe("The user does not have an active session.");
      expect(newcomer.cookieNames).toEqual([]);
    });

    it("throws when Next refuses the cookie write (a Server Component), after the code is spent", async () => {
      const s = await start();
      useAppRouterCookies(s.browser, { readOnly: true });

      const error = await caught(
        s.client.mfa.verify({ mfaToken: s.mfaToken, otp: "123456" })
      );

      expect(error).toBeInstanceOf(Error);
      expect(s.mfa.verifyCalls).toHaveLength(1);
    });

    it("rejects an expired token before calling Auth0", async () => {
      const { mfa_, mfaToken, mfa } = await ready();
      advance(320);

      const error = await caught(mfa_.verify({ mfaToken, otp: "123456" }));

      expect(error.code).toBe("mfa_token_expired");
      expect(mfa.verifyCalls).toHaveLength(0);
    });
  });

  describe("verify (middleware: verify(req, res, options))", () => {
    it("writes the session to the response", async () => {
      const { client, browser, mfaToken } = await start();
      const res = NextResponse.next();

      const result = await client.mfa.verify(browser.request("/"), res, {
        mfaToken,
        otp: "123456"
      });

      expect(result).toEqual({ success: true });
      expect(Object.keys(setCookies(res))).toContain("__session__0");
      browser.apply(res);
      expect((await sessionOf(browser)).accessTokens[0].accessToken).toBe(
        "mfa-access-token"
      );
    });

    it("throws a TypeError for a call with the wrong number of arguments", async () => {
      const { client, browser, mfaToken } = await start();
      const req = browser.request("/");

      const noOptions = await caught(
        (client.mfa as any).verify(req, NextResponse.next())
      );
      const extra = await caught(
        (client.mfa as any).verify({ mfaToken, otp: "1" }, NextResponse.next())
      );

      expect(noOptions).toBeInstanceOf(TypeError);
      expect(noOptions.message).toBe(
        "verify(req, res, options): All three arguments required for Pages Router"
      );
      expect(extra).toBeInstanceOf(TypeError);
      expect(extra.message).toBe(
        "verify(options): Only one argument allowed for App Router"
      );
    });
  });

  describe("verify scenarios", () => {
    it.each(verifyScenarios.map((s) => [s.name, s] as const))(
      "%s",
      async (_name, scenario) => {
        const { mfa_, mfaToken, mfa } = await ready({
          refresh: () =>
            mfaRequiredResponse({
              requirements: scenario.input.mfaRequirements
            })
        });
        const { status, body } = scenario.mswResponse!;
        mfa.verify = async () =>
          status === 200
            ? stepUpResponse(tenant, body)
            : Response.json(body, { status });
        const credential = scenario.input.otp
          ? { otp: scenario.input.otp }
          : scenario.input.oobCode
            ? {
                oobCode: scenario.input.oobCode,
                bindingCode: scenario.input.bindingCode
              }
            : { recoveryCode: scenario.input.recoveryCode };

        if (scenario.expectError) {
          scenario.expectError(
            await caught(mfa_.verify({ mfaToken, ...credential } as any))
          );
        } else {
          const result = await mfa_.verify({ mfaToken, ...credential } as any);
          expect(result.success).toBe(true);
          expect(result.recovery_code).toBe(body.recovery_code);
        }
        const grant = mfa.verifyCalls[0].body;
        expect(grant.get("mfa_token")).toBe(RAW_MFA_TOKEN);
      }
    );
  });
});

describe("the routes", () => {
  const defaults = [LIST, CHALLENGE, ASSOCIATE, VERIFY];

  it("follow custom paths in the routes option, and the default ones stop answering", async () => {
    const { browser, mfaToken, endpoints, mfa } = await start({
      client: {
        routes: {
          mfaAuthenticators: "/api/mfa/list",
          mfaChallenge: "/api/mfa/challenge",
          mfaAssociate: "/api/mfa/enroll",
          mfaVerify: "/api/mfa/verify"
        }
      }
    });

    expect(
      (await browser.fetch("/api/mfa/list", { headers: bearer(mfaToken) }))
        .status
    ).toBe(200);
    expect(
      (
        await browser.post("/api/mfa/challenge", {
          mfa_token: mfaToken,
          challenge_type: "otp"
        })
      ).status
    ).toBe(200);
    expect(
      (
        await browser.post(
          "/api/mfa/enroll",
          { authenticator_types: ["otp"] },
          bearer(mfaToken)
        )
      ).status
    ).toBe(200);
    expect(
      (
        await browser.post(
          "/api/mfa/verify",
          { otp: "123456" },
          bearer(mfaToken)
        )
      ).status
    ).toBe(200);
    for (const path of defaults) {
      const res = await browser.fetch(path, {
        method: path === LIST ? "GET" : "POST",
        headers: bearer(mfaToken),
        body: path === LIST ? undefined : { mfa_token: mfaToken, otp: "1" }
      });
      expect(res.headers.get("x-middleware-next")).toBe("1");
    }
    expect(endpoints.calls.authenticators).toHaveLength(1);
    expect(mfa.verifyCalls).toHaveLength(1);
  });

  it("follow the NEXT_PUBLIC_MFA_*_ROUTE variables", async () => {
    vi.stubEnv("NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE", "/env/list");
    vi.stubEnv("NEXT_PUBLIC_MFA_CHALLENGE_ROUTE", "/env/challenge");
    vi.stubEnv("NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE", "/env/associate");
    vi.stubEnv("NEXT_PUBLIC_MFA_VERIFY_ROUTE", "/env/verify");
    const { browser, mfaToken } = await start();

    expect(
      (await browser.fetch("/env/list", { headers: bearer(mfaToken) })).status
    ).toBe(200);
    expect(
      (
        await browser.post("/env/challenge", {
          mfa_token: mfaToken,
          challenge_type: "otp"
        })
      ).status
    ).toBe(200);
    expect(
      (
        await browser.post(
          "/env/associate",
          { authenticator_types: ["otp"] },
          bearer(mfaToken)
        )
      ).status
    ).toBe(200);
    expect(
      (await browser.post("/env/verify", { otp: "123456" }, bearer(mfaToken)))
        .status
    ).toBe(200);
    expect(
      (await browser.fetch(LIST, { headers: bearer(mfaToken) })).headers.get(
        "x-middleware-next"
      )
    ).toBe("1");
  });

  it("answer under the Next.js base path", async () => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base-path");
    const s = await start();
    const browser = new Browser(s.client, FLOW.appBaseUrl, "/base-path");
    await login(browser);
    const mfaToken = await sealedMfaToken(browser);

    const listed = await browser.fetch(LIST, { headers: bearer(mfaToken) });
    const verified = await browser.post(
      VERIFY,
      { otp: "123456" },
      bearer(mfaToken)
    );

    expect(listed.status).toBe(200);
    expect(verified.status).toBe(200);
    expect(await verified.json()).toEqual({ success: true });
  });

  it("ignore a trailing slash", async () => {
    const { browser, mfaToken } = await start();

    const res = await browser.fetch(`${LIST}/`, { headers: bearer(mfaToken) });

    expect(res.status).toBe(200);
  });

  it("are answered for a request that carries a session cookie, without changing it", async () => {
    const { browser, mfaToken } = await start();
    const before = browser.cookieHeader;

    const res = await list(browser, mfaToken);

    expect(res.status).toBe(200);
    expect(browser.cookieHeader).toBe(before);
  });
});

describe("a whole step-up", () => {
  it("goes from the 403 of getAccessToken, through list, challenge and verify, to the token from the session", async () => {
    const { browser, endpoints, mfa } = await start({
      refresh: () =>
        mfaRequiredResponse({
          requirements: { challenge: [{ type: "otp" }, { type: "phone" }] }
        })
    });
    endpoints.answer("authenticators", {
      body: [
        {
          id: "totp|dev_1",
          authenticator_type: "otp",
          type: "otp",
          active: true
        },
        {
          id: "sms|dev_2",
          authenticator_type: "oob",
          type: "oob",
          active: true
        }
      ]
    });
    endpoints.answer("challenge", {
      body: {
        challenge_type: "oob",
        oob_code: "oob-abc",
        binding_method: "prompt"
      }
    });

    // 1. The app asks for a token for an API: Auth0 wants MFA.
    const denied = await browser.get(`/auth/access-token?audience=${API}`);
    expect(denied.status).toBe(403);
    const { mfa_token: mfaToken } = await denied.json();

    // 2. The page lists the authenticators the requirements allow (only otp matches a type).
    const authenticators = await (await list(browser, mfaToken)).json();
    expect(authenticators.map((a: { id: string }) => a.id)).toEqual([
      "totp|dev_1"
    ]);

    // 3. It challenges the SMS one, which Auth0 expects as oob.
    const challenged = await (
      await challenge(browser, {
        mfa_token: mfaToken,
        challenge_type: "phone",
        authenticator_id: "sms|dev_2"
      })
    ).json();
    expect(challenged.oob_code).toBe("oob-abc");

    // 4. The user types the code.
    const verified = await verify(browser, mfaToken, {
      oob_code: challenged.oob_code,
      binding_code: "123456"
    });
    expect(verified.status).toBe(200);
    expect(mfa.verifyCalls[0].body.get("grant_type")).toBe(GRANT_TYPES.oob);

    // 5. The token for the API is now in the session.
    const granted = await browser.get(`/auth/access-token?audience=${API}`);
    expect(granted.status).toBe(200);
    expect((await granted.json()).token).toBe("mfa-access-token");
  });

  it("starts the first login of a user whose login needed MFA", async () => {
    const { browser, mfaToken } = await start();
    const newcomer = stranger(browser);

    const verified = await verify(newcomer, mfaToken, { otp: "123456" });

    expect(verified.status).toBe(200);
    const profile = await newcomer.get("/auth/profile");
    expect(profile.status).toBe(200);
    expect((await profile.json()).sub).toBe(FLOW.sub);
  });
});

describe("chained MFA, the second step", () => {
  const requireAgainOnce = () => {
    let first = true;
    return async () => {
      if (first) {
        first = false;
        return mfaRequiredResponse({
          rawToken: "second-raw-token",
          description: "Another factor required"
        });
      }
      return stepUpResponse(tenant);
    };
  };

  it("finishes with the new token, which Auth0 receives as the raw token of the second grant", async () => {
    const { browser, mfaToken, mfa } = await start({
      verify: requireAgainOnce()
    });
    const chained = await (
      await verify(browser, mfaToken, { otp: "111111" })
    ).json();

    const res = await verify(browser, chained.mfa_token, { otp: "222222" });

    expect(res.status).toBe(200);
    expect(mfa.verifyCalls.map((c) => c.body.get("mfa_token"))).toEqual([
      RAW_MFA_TOKEN,
      "second-raw-token"
    ]);
    expect(mfa.verifyCalls[1].body.get("audience")).toBe(API);
    expect((await sessionOf(browser)).accessTokens[0].accessToken).toBe(
      "mfa-access-token"
    );
  });

  // The same on main: the token of a chained step lives five minutes whatever mfaTokenTtl says.
  it("lives five minutes, not mfaTokenTtl", async () => {
    const { browser, mfaToken } = await start({
      client: { mfaTokenTtl: 900 },
      verify: requireAgainOnce()
    });
    const chained = await (
      await verify(browser, mfaToken, { otp: "111111" })
    ).json();

    advance(299);
    expect((await list(browser, chained.mfa_token)).status).toBe(200);
    advance(20);
    expect((await list(browser, chained.mfa_token)).status).toBe(401);
    // The first token, sealed with the option, is still good.
    expect((await list(browser, mfaToken)).status).toBe(200);
  });
});

describe("a token sealed with no audience (the login token's own refresh)", () => {
  // Differs from main: MFA-1 a step-up token with the login token's audience and scope replaces the login token (main added an entry and kept serving the old token).
  it("is sent without an audience, and the answer is stored for the session itself", async () => {
    const { browser, mfa } = await start();
    useAppRouterCookies(browser);
    const error = await caught(
      browser.client.getAccessToken({ refresh: true })
    );
    expect(await decryptMfaToken(error.mfa_token, FLOW.secret)).toMatchObject({
      audience: ""
    });

    const res = await verify(browser, error.mfa_token, { otp: "123456" });

    expect(res.status).toBe(200);
    expect(mfa.verifyCalls[0].body.has("audience")).toBe(false);
    const session = await sessionOf(browser);
    // Whatever the layout, the new token is the one served for the login audience.
    const served = await browser.client.getAccessToken(
      browser.request("/"),
      NextResponse.next(),
      {}
    );
    expect(session.user.sub).toBe(FLOW.sub);
    expect(served.token).toBe("mfa-access-token");
  });
});

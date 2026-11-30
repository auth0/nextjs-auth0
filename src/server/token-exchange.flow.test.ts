import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  CustomTokenExchangeError,
  CustomTokenExchangeErrorCode,
  MfaRequiredError,
  SessionDomainMismatchError
} from "../errors/index.js";
import {
  applySetCookies,
  nextHeadersMock,
  pagesRequest,
  pagesResponse,
  pagesSetCookies,
  releaseAppRouterCookies,
  tokenBody,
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
  answerGrants,
  claimsOf,
  EXCHANGE_GRANT,
  exchangeBody,
  exchangeCalls,
  ID_TOKEN_TYPE,
  oauthError,
  refreshBodies,
  SESSION_TRANSFER_TYPE,
  sttBody
} from "../test/token-exchange-helpers.js";
import { decryptMfaToken } from "../utils/mfa-utils.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  releaseAppRouterCookies();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const SUBJECT_TYPE = "urn:acme:legacy-token";

/** The error an async call rejects with. */
async function caught(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("expected the call to reject");
}

/** The first token exchange request the tenant received. */
const firstExchange = () => exchangeCalls(tenant)[0];

describe("customTokenExchange", () => {
  const exchange = (
    options: Record<string, unknown> = {},
    client = createClient()
  ) =>
    client.customTokenExchange({
      subjectToken: "external-token",
      subjectTokenType: SUBJECT_TYPE,
      ...options
    } as never);

  describe("the request to Auth0", () => {
    it("sends a token exchange grant with the subject token and its type", async () => {
      await exchange();

      expect(exchangeCalls(tenant)).toHaveLength(1);
      const body = firstExchange();
      expect(body.get("grant_type")).toBe(EXCHANGE_GRANT);
      expect(body.get("subject_token")).toBe("external-token");
      expect(body.get("subject_token_type")).toBe(SUBJECT_TYPE);
    });

    it("authenticates the client and posts to the token endpoint of the tenant", async () => {
      await exchange();

      expect(tenant.requests).toContain(
        `POST https://${tenant.domain}/oauth/token`
      );
      const call = tenant.tokenCalls[0];
      const basic = call.headers.get("authorization");
      const inBody = call.body.get("client_secret");
      // The client secret goes in the body or in a Basic header, never both.
      expect(inBody !== null || basic?.startsWith("Basic ")).toBe(true);
    });

    it("asks for the default scope when none is given", async () => {
      await exchange();

      expect(firstExchange().get("scope")).toBe(
        "openid profile email offline_access"
      );
    });

    it("merges the scope given with the default scope", async () => {
      await exchange({ scope: "read:data write:data" });

      const scope = firstExchange().get("scope")!.split(" ");
      expect(scope).toEqual(
        expect.arrayContaining([
          "openid",
          "profile",
          "email",
          "offline_access",
          "read:data",
          "write:data"
        ])
      );
      expect(new Set(scope).size).toBe(scope.length);
    });

    it("sends no audience, organization or actor token when none is given", async () => {
      await exchange();

      const body = firstExchange();
      expect(body.has("audience")).toBe(false);
      expect(body.has("organization")).toBe(false);
      expect(body.has("actor_token")).toBe(false);
      expect(body.has("actor_token_type")).toBe(false);
    });

    it("sends the audience", async () => {
      await exchange({ audience: "https://api.example.com" });

      expect(firstExchange().get("audience")).toBe("https://api.example.com");
    });

    it("sends the organization", async () => {
      await exchange({ organization: "org_abc123" });

      expect(firstExchange().get("organization")).toBe("org_abc123");
    });

    it("sends the actor token and its type", async () => {
      await exchange({
        actorToken: "actor-jwt-token",
        actorTokenType: "urn:acme:actor-type"
      });

      const body = firstExchange();
      expect(body.get("actor_token")).toBe("actor-jwt-token");
      expect(body.get("actor_token_type")).toBe("urn:acme:actor-type");
    });

    it("leaves out an actor token type that has no actor token", async () => {
      await exchange({ actorTokenType: "urn:acme:actor-type" });

      const body = firstExchange();
      expect(body.has("actor_token")).toBe(false);
      expect(body.has("actor_token_type")).toBe(false);
    });

    it("sends the additional parameters", async () => {
      await exchange({
        additionalParameters: { custom_claim: "custom-value-123" }
      });

      expect(firstExchange().get("custom_claim")).toBe("custom-value-123");
    });

    it("sends additional parameters that are not strings as strings and drops null and undefined", async () => {
      await exchange({
        additionalParameters: {
          count: 3,
          flag: false,
          nothing: null,
          missing: undefined
        }
      });

      const body = firstExchange();
      expect(body.get("count")).toBe("3");
      expect(body.get("flag")).toBe("false");
      expect(body.has("nothing")).toBe(false);
      expect(body.has("missing")).toBe(false);
    });

    // Differs from main for `scope`, `subject_token`, `actor_token`, `resource`, `connection` and
    // `login_hint` (`client_id` and `grant_type` are set by main's client too): TX-3
    // additionalParameters keys the engine sets or reserves are dropped (main sent every key, so
    // a `scope` went out twice).
    it.each([
      "scope",
      "client_id",
      "grant_type",
      "subject_token",
      "actor_token",
      "resource",
      "connection",
      "login_hint"
    ])("does not let additionalParameters set `%s`", async (key) => {
      await exchange({
        scope: "read:data",
        additionalParameters: { [key]: "injected", custom: "kept" }
      });

      const body = firstExchange();
      expect(body.getAll(key)).not.toContain("injected");
      expect(body.get("custom")).toBe("kept");
      expect(body.get("subject_token")).toBe("external-token");
      expect(body.get("grant_type")).toBe(EXCHANGE_GRANT);
    });

    // Differs from main: D9 the audience given in additionalParameters is used as the option, with
    // a deprecation warning (once per parameter). main sent it without a warning.
    it("uses an audience given in additionalParameters and warns once", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      await exchange({
        additionalParameters: { audience: "https://a.example" }
      });
      await exchange({
        additionalParameters: { audience: "https://b.example" }
      });

      const bodies = exchangeCalls(tenant);
      expect(bodies.map((b) => b.getAll("audience"))).toEqual([
        ["https://a.example"],
        ["https://b.example"]
      ]);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).toContain(
        "additionalParameters.audience"
      );
    });

    // Differs from main: D9 (as above) for the organization.
    it("uses an organization given in additionalParameters and warns", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      await exchange({ additionalParameters: { organization: "org_x" } });

      expect(firstExchange().getAll("organization")).toEqual(["org_x"]);
      expect(warn).toHaveBeenCalledTimes(1);
    });

    // Differs from main: TX-3 / D9 main sent both audiences; the key in additionalParameters is
    // only used when the option is absent.
    it("prefers the audience option over the one in additionalParameters", async () => {
      vi.spyOn(console, "warn").mockImplementation(() => {});

      await exchange({
        audience: "https://option.example",
        additionalParameters: { audience: "https://extra.example" }
      });

      expect(firstExchange().getAll("audience")).toEqual([
        "https://option.example"
      ]);
    });
  });

  describe("input checks", () => {
    const rejects = async (options: Record<string, unknown>) => {
      const error = await caught(exchange(options));
      expect(exchangeCalls(tenant)).toHaveLength(0);
      expect(tenant.requests).toEqual([]);
      return error as CustomTokenExchangeError;
    };

    it.each([
      ["an empty string", ""],
      ["only spaces", "   "]
    ])("refuses a subject token that is %s", async (_name, subjectToken) => {
      const error = await rejects({ subjectToken });

      expect(error).toBeInstanceOf(CustomTokenExchangeError);
      expect(error.name).toBe("CustomTokenExchangeError");
      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.MISSING_SUBJECT_TOKEN
      );
      expect(error.message).toContain("required");
    });

    it("refuses a subject token type of fewer than 10 characters", async () => {
      const error = await rejects({ subjectTokenType: "urn:a:bcd" });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.INVALID_SUBJECT_TOKEN_TYPE
      );
      expect(error.message).toContain("at least 10 characters");
    });

    it("refuses a subject token type of more than 100 characters", async () => {
      const error = await rejects({
        subjectTokenType: "urn:acme:" + "x".repeat(92)
      });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.INVALID_SUBJECT_TOKEN_TYPE
      );
      expect(error.message).toContain("at most 100 characters");
    });

    it("refuses a subject token type that is not a URI", async () => {
      const error = await rejects({ subjectTokenType: "not-a-valid-uri" });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.INVALID_SUBJECT_TOKEN_TYPE
      );
      expect(error.message).toContain("valid URI");
    });

    it.each([
      ["exactly 10 characters", "urn:a:bcde"],
      ["exactly 100 characters", "urn:acme:" + "x".repeat(91)],
      ["a custom URN", "urn:acme:legacy-token"],
      ["an https URL", "https://example.com/token-type/v1"]
    ])(
      "accepts a subject token type of %s",
      async (_name, subjectTokenType) => {
        const result = await exchange({ subjectTokenType });

        expect(result.accessToken).toBeTruthy();
        expect(firstExchange().get("subject_token_type")).toBe(
          subjectTokenType
        );
      }
    );

    it("refuses an actor token without its type", async () => {
      const error = await rejects({ actorToken: "actor-token-value" });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN_TYPE
      );
      expect(error.message).toContain("actor_token_type is required");
    });

    it("refuses an actor token type that is not a URI", async () => {
      const error = await rejects({
        actorToken: "actor-token-value",
        actorTokenType: "not-a-valid-uri-1234"
      });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.INVALID_ACTOR_TOKEN_TYPE
      );
      expect(error.message).toContain("actor_token_type");
    });

    it.each([
      ["a URN shorter than 10 characters", "urn:a:bcd"],
      ["an http URL", "http://corporate-idp/id-token"]
    ])(
      "accepts an actor token type that is %s",
      async (_name, actorTokenType) => {
        await exchange({ actorToken: "actor-token-value", actorTokenType });

        expect(firstExchange().get("actor_token_type")).toBe(actorTokenType);
      }
    );

    it("runs the subject checks before the actor checks", async () => {
      const error = await rejects({
        subjectToken: "",
        actorToken: "actor-token-value"
      });

      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.MISSING_SUBJECT_TOKEN
      );
    });
  });

  describe("the result", () => {
    it("is the tokens Auth0 issued, in camelCase", async () => {
      const idToken = await tenant.idToken();
      answerGrants(tenant, {
        exchange: () =>
          exchangeBody({
            accessToken: "at-1",
            refreshToken: "rt-1",
            idToken,
            expiresIn: 1800,
            scope: "openid read:data"
          })
      });

      const result = await exchange();

      expect(result).toEqual({
        accessToken: "at-1",
        refreshToken: "rt-1",
        idToken,
        tokenType: expect.stringMatching(/^bearer$/i),
        expiresIn: 1800,
        scope: "openid read:data",
        act: undefined
      });
      for (const key of ["access_token", "refresh_token", "id_token"]) {
        expect(result).not.toHaveProperty(key);
      }
    });

    it("has no refresh token when Auth0 sends none (an actor token suppresses it)", async () => {
      answerGrants(tenant, {
        exchange: () => exchangeBody({ accessToken: "at-no-refresh" })
      });

      const result = await exchange({
        actorToken: "actor-jwt-token",
        actorTokenType: "urn:acme:actor-type"
      });

      expect(result.refreshToken).toBeUndefined();
      expect(result.accessToken).toBe("at-no-refresh");
    });

    it("has expiresIn NaN when Auth0 sends no expires_in", async () => {
      answerGrants(tenant, {
        exchange: () => exchangeBody({ expiresIn: null })
      });

      const result = await exchange();

      expect(result.expiresIn).toBeNaN();
    });

    it("returns the act claim of the ID token", async () => {
      const act = { sub: "agent|abc123", client_id: "agent-client" };
      const idToken = await tenant.idToken({ act });
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      const result = await exchange({
        actorToken: "actor-jwt-token",
        actorTokenType: "urn:acme:actor-type"
      });

      expect(result.act).toEqual(act);
    });

    it("keeps a nested delegation chain in act", async () => {
      const act = { sub: "service|xyz", act: { sub: "agent|abc123" } };
      const idToken = await tenant.idToken({ act });
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      const result = await exchange({
        actorToken: "actor-jwt-token",
        actorTokenType: "urn:acme:actor-type"
      });

      expect(result.act).toEqual(act);
      expect(result.act?.act?.sub).toBe("agent|abc123");
    });

    it("has no act when the ID token has none", async () => {
      const idToken = await tenant.idToken();
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      expect((await exchange()).act).toBeUndefined();
    });

    it("has no act when there is no ID token", async () => {
      answerGrants(tenant, { exchange: () => exchangeBody({}) });

      const result = await exchange();

      expect(result.idToken).toBeUndefined();
      expect(result.act).toBeUndefined();
    });

    it("has no sessionTransferToken field", async () => {
      const result = await exchange();

      expect(result).not.toHaveProperty("sessionTransferToken");
      expect(result).not.toHaveProperty("issuedTokenType");
    });
  });

  describe("organization", () => {
    it("returns the tokens when the ID token carries another organization than the one asked for", async () => {
      const idToken = await tenant.idToken({ org_id: "org_other" });
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      const result = await exchange({ organization: "org_asked" });

      expect(result.accessToken).toBe("exchanged-at");
      expect(firstExchange().get("organization")).toBe("org_asked");
    });

    it("returns the tokens when the ID token carries no organization at all", async () => {
      const idToken = await tenant.idToken();
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      const result = await exchange({ organization: "org_asked" });

      expect(result.idToken).toBe(idToken);
    });
  });

  describe("nothing is saved", () => {
    it("works without a session and writes no cookie", async () => {
      const browser = new Browser(createClient());
      const jar = useAppRouterCookies(browser);

      const result = await exchange({}, browser.client);

      expect(result.accessToken).toBe("access-token-1");
      expect(jar.writes).toEqual([]);
      expect(browser.cookieNames).toEqual([]);
    });

    it("leaves the session of a signed-in user as it was", async () => {
      const browser = new Browser(createClient());
      await login(browser);
      const before = browser.cookiesWithPrefix("__session");
      const jar = useAppRouterCookies(browser);

      await exchange({}, browser.client);

      expect(jar.writes).toEqual([]);
      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });
  });

  describe("errors from Auth0", () => {
    it("maps an invalid_grant answer to exchange_failed with the OAuth error as cause", async () => {
      answerGrants(tenant, {
        exchange: () =>
          oauthError(400, "invalid_grant", "Token validation failed in Action")
      });

      const error = await caught(exchange());

      expect(error).toBeInstanceOf(CustomTokenExchangeError);
      expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(error.cause.code).toBe("invalid_grant");
      expect(error.cause.message).toContain("Token validation failed");
    });

    it("maps a rate limit answer to exchange_failed with its error code", async () => {
      answerGrants(tenant, {
        exchange: () =>
          oauthError(429, "too_many_attempts", "Rate limit exceeded")
      });

      const error = await caught(exchange());

      expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(error.cause.code).toBe("too_many_attempts");
    });

    it("maps a 500 answer to exchange_failed with a cause", async () => {
      answerGrants(tenant, {
        exchange: () =>
          oauthError(500, "server_error", "Internal error in Action")
      });

      const error = await caught(exchange());

      expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(error.cause).toBeDefined();
    });

    it("maps an answer that is not JSON to exchange_failed", async () => {
      answerGrants(tenant, {
        exchange: () => new Response("bad gateway", { status: 502 })
      });

      const error = await caught(exchange());

      expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(error.cause).toBeDefined();
    });

    it("maps a failed discovery to exchange_failed", async () => {
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () =>
            HttpResponse.json({ error: "Discovery failed" }, { status: 500 })
        )
      );

      const error = await caught(exchange());

      expect(error).toBeInstanceOf(CustomTokenExchangeError);
      expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(error.message).toContain("discover");
      expect(tenant.tokenCalls).toHaveLength(0);
    });
  });

  describe("DPoP", () => {
    const dpopClient = async () =>
      createClient({
        useDPoP: true,
        dpopKeyPair: await generateDpopKeyPair(),
        dpopOptions: { retry: { delay: 5, jitter: false } }
      });

    beforeEach(() => {
      tenant.metadata = { dpop_signing_alg_values_supported: ["ES256"] };
    });

    it("sends a DPoP proof and returns the DPoP token type", async () => {
      answerGrants(tenant, {
        exchange: (call) =>
          exchangeBody({
            tokenType: call.headers.get("dpop") ? "DPoP" : "Bearer"
          })
      });

      const result = await exchange({}, await dpopClient());

      const proof = tenant.tokenCalls[0].headers.get("dpop");
      expect(proof).toBeTruthy();
      expect(claimsOf(proof!)).toMatchObject({
        htm: "POST",
        htu: `https://${tenant.domain}/oauth/token`
      });
      expect(result.tokenType.toLowerCase()).toBe("dpop");
    });

    it("retries once with the nonce Auth0 asks for", async () => {
      answerGrants(tenant, {
        exchange: (call) => {
          const nonce = claimsOf(call.headers.get("dpop")!).nonce;
          if (!nonce) {
            return new Response(
              JSON.stringify({
                error: "use_dpop_nonce",
                error_description: "DPoP nonce required"
              }),
              {
                status: 400,
                headers: {
                  "content-type": "application/json",
                  "dpop-nonce": "server-nonce-1"
                }
              }
            );
          }
          return exchangeBody({ tokenType: "DPoP" });
        }
      });

      const result = await exchange({}, await dpopClient());

      expect(result.tokenType.toLowerCase()).toBe("dpop");
      expect(tenant.tokenCalls).toHaveLength(2);
      expect(claimsOf(tenant.tokenCalls[1].headers.get("dpop")!).nonce).toBe(
        "server-nonce-1"
      );
    });

    it("sends no proof when DPoP is off", async () => {
      await exchange();

      expect(tenant.tokenCalls[0].headers.get("dpop")).toBeNull();
    });
  });

  describe("in resolver mode (a domain function)", () => {
    it("exchanges at the domain the function returns for the request headers", async () => {
      const seen: (string | null)[] = [];
      const client = createClient({
        domain: ({ headers }) => {
          seen.push(headers.get("x-tenant"));
          return tenant.domain;
        }
      });
      const { headers } = await import("next/headers.js");
      vi.mocked(headers).mockResolvedValueOnce(
        new Headers({ "x-tenant": "acme" })
      );

      await exchange({}, client);

      expect(seen).toContain("acme");
      expect(tenant.requests).toContain(
        `POST https://${tenant.domain}/oauth/token`
      );
    });

    it("exchanges at the other domain when the function answers another", async () => {
      const second = tenant.newDomain();
      const client = createClient({ domain: async () => second });
      const idToken = await tenant.idToken(
        {},
        { issuer: `https://${second}/` }
      );
      answerGrants(tenant, { exchange: () => exchangeBody({ idToken }) });

      await exchange({}, client);

      expect(tenant.requests).toContain(`POST https://${second}/oauth/token`);
      expect(tenant.requests.join("\n")).not.toContain(
        `https://${tenant.domain}/oauth/token`
      );
    });
  });

  describe("with a session", () => {
    it("does not need one and does not refresh the one it finds", async () => {
      const browser = new Browser(createClient());
      await login(browser);
      useAppRouterCookies(browser);
      tenant.tokenCalls.length = 0;

      await exchange({}, browser.client);

      expect(tenant.tokenCalls).toHaveLength(1);
      expect(firstExchange().get("grant_type")).toBe(EXCHANGE_GRANT);
    });
  });
});

// ---------------------------------------------------------------------------------------------
// requestSessionTransferToken
// ---------------------------------------------------------------------------------------------

const STT_SUBJECT_TYPE = "urn:acme:subject-token";

/** Moves the clock (only `Date`) forward, as time passing. */
function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

interface Agent {
  browser: Browser;
  /** The ID token the login put in the session. */
  idToken: string;
}

/**
 * An agent signed in through the real login flow. `login` replaces fields of the login token
 * response (`undefined` removes one); the token endpoint then answers the other grants with the
 * handlers given.
 */
async function signInAgent({
  options,
  login: overrides = {},
  idTokenClaims,
  refresh,
  exchange = () => sttBody()
}: {
  options?: Parameters<typeof createClient>[0];
  login?: Record<string, unknown>;
  idTokenClaims?: Record<string, unknown>;
  refresh?: Parameters<typeof answerGrants>[1]["refresh"];
  exchange?: Parameters<typeof answerGrants>[1]["exchange"];
} = {}): Promise<Agent> {
  const base = tenant.tokenResponse;
  let idToken = "";
  tenant.idTokenClaims = { ...idTokenClaims };
  tenant.tokenResponse = async (call) => {
    const body = (await base(call)) as Record<string, unknown>;
    const merged = { ...body, ...overrides };
    for (const [key, value] of Object.entries(merged)) {
      if (value === undefined) delete merged[key];
    }
    idToken = (merged.id_token as string) ?? "";
    return merged;
  };
  answerGrants(tenant, { exchange, refresh });
  const browser = new Browser(createClient(options));
  await login(browser);
  tenant.tokenCalls.length = 0;
  tenant.requests.length = 0;
  return { browser, idToken };
}

/** A refresh answer with a new ID token and a rotated refresh token. */
const refreshAnswer = async (claims: Record<string, unknown> = {}) =>
  tokenBody({
    accessToken: "at-refreshed",
    refreshToken: "refresh-token-2",
    idToken: await tenant.idToken(claims),
    scope: "openid profile email offline_access"
  });

const sessionOf = async (browser: Browser) =>
  (await browser.client.getSession(browser.request("/"))) as any;

describe("requestSessionTransferToken", () => {
  /** The App Router form, with `cookies()` backed by the browser. */
  const transfer = (
    browser: Browser,
    options: Record<string, unknown> = {},
    { readOnly = false }: { readOnly?: boolean } = {}
  ) => {
    useAppRouterCookies(browser, { readOnly });
    return browser.client.requestSessionTransferToken({
      subjectToken: "subject-1",
      subjectTokenType: STT_SUBJECT_TYPE,
      ...options
    } as never);
  };

  describe("the result", () => {
    // Differs from main: TX-4 tokenType is "n_a" (main returned Auth0's "N_A").
    it("is the session transfer token, its type, its lifetime and its token type", async () => {
      const { browser } = await signInAgent({
        exchange: () => sttBody({ token: "stt-abc", expiresIn: 60 })
      });

      const result = await transfer(browser);

      expect(result).toEqual({
        sessionTransferToken: "stt-abc",
        issuedTokenType: SESSION_TRANSFER_TYPE,
        expiresIn: 60,
        tokenType: "n_a"
      });
    });

    it("has no access token, ID token or act", async () => {
      const { browser } = await signInAgent();

      const result = await transfer(browser);

      for (const key of ["access_token", "accessToken", "idToken", "act"]) {
        expect(result).not.toHaveProperty(key);
      }
    });

    it("is never saved: no cookie is written and the session is as it was", async () => {
      const { browser } = await signInAgent();
      const before = browser.cookiesWithPrefix("__session");
      const jar = useAppRouterCookies(browser);

      await browser.client.requestSessionTransferToken({
        subjectToken: "subject-1",
        subjectTokenType: STT_SUBJECT_TYPE
      });

      expect(jar.writes).toEqual([]);
      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });
  });

  describe("the request to Auth0", () => {
    it("is a token exchange for the session transfer audience of the tenant", async () => {
      const { browser } = await signInAgent();

      await transfer(browser);

      expect(exchangeCalls(tenant)).toHaveLength(1);
      const body = firstExchange();
      expect(body.get("grant_type")).toBe(EXCHANGE_GRANT);
      expect(body.get("audience")).toBe(
        `urn:${tenant.domain}:session_transfer`
      );
      expect(body.get("subject_token")).toBe("subject-1");
      expect(body.get("subject_token_type")).toBe(STT_SUBJECT_TYPE);
    });

    it("asks for openid profile email, merged with the scope given", async () => {
      const { browser } = await signInAgent();

      await transfer(browser);
      await transfer(browser, { scope: "read:data" });

      const [first, second] = exchangeCalls(tenant);
      expect(first.get("scope")).toBe("openid profile email");
      expect(second.get("scope")!.split(" ").sort()).toEqual(
        ["email", "openid", "profile", "read:data"].sort()
      );
    });

    it("sends the reason and the organization", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, {
        reason: "Investigating TCK-4821",
        organization: "org_globex"
      });

      const body = firstExchange();
      expect(body.get("reason")).toBe("Investigating TCK-4821");
      expect(body.get("organization")).toBe("org_globex");
    });

    it("sends neither when they are not given", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, { reason: "", organization: "" });

      const body = firstExchange();
      expect(body.has("reason")).toBe(false);
      expect(body.has("organization")).toBe(false);
    });

    it("forwards the additional parameters", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, {
        additionalParameters: { ticket_id: "TCK-4821", count: 2, nothing: null }
      });

      const body = firstExchange();
      expect(body.get("ticket_id")).toBe("TCK-4821");
      expect(body.get("count")).toBe("2");
      expect(body.has("nothing")).toBe(false);
    });

    it("does not let additionalParameters override what the SDK sets", async () => {
      const { browser, idToken } = await signInAgent();

      await transfer(browser, {
        additionalParameters: {
          audience: "urn:evil:override",
          actor_token: "spoofed-actor",
          grant_type: "password",
          subject_token: "spoofed-subject"
        }
      });

      const body = firstExchange();
      expect(body.getAll("audience")).toEqual([
        `urn:${tenant.domain}:session_transfer`
      ]);
      expect(body.getAll("actor_token")).toEqual([idToken]);
      expect(body.getAll("grant_type")).toEqual([EXCHANGE_GRANT]);
      expect(body.getAll("subject_token")).toEqual(["subject-1"]);
    });

    it("does not duplicate the organization or the reason when they are also in additionalParameters", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, {
        organization: "org_legit",
        reason: "legit reason",
        additionalParameters: {
          organization: "org_injected",
          reason: "injected reason"
        }
      });

      const body = firstExchange();
      expect(body.getAll("organization")).toEqual(["org_legit"]);
      expect(body.getAll("reason")).toEqual(["legit reason"]);
    });

    // Differs from main: TX-6 a reason given only in additionalParameters is sent (main dropped
    // it from additionalParameters).
    it("sends a reason that is only in additionalParameters", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, {
        additionalParameters: { reason: "from extra" }
      });

      expect(firstExchange().getAll("reason")).toEqual(["from extra"]);
    });
  });

  describe("the actor", () => {
    it("is the ID token of the session by default", async () => {
      const { browser, idToken } = await signInAgent();

      await transfer(browser);

      const body = firstExchange();
      expect(body.get("actor_token")).toBe(idToken);
      expect(body.get("actor_token_type")).toBe(ID_TOKEN_TYPE);
      expect(refreshBodies(tenant)).toHaveLength(0);
    });

    it("is the explicit actor when one is given, even with a session", async () => {
      const { browser } = await signInAgent();

      await transfer(browser, {
        actor: { token: "explicit-actor", type: "urn:acme:actor" }
      });

      const body = firstExchange();
      expect(body.get("actor_token")).toBe("explicit-actor");
      expect(body.get("actor_token_type")).toBe("urn:acme:actor");
    });

    it("is the explicit actor when there is no session at all", async () => {
      const browser = new Browser(createClient());
      answerGrants(tenant, { exchange: () => sttBody() });

      const result = await transfer(browser, {
        actor: { token: "explicit-actor", type: ID_TOKEN_TYPE }
      });

      expect(result.sessionTransferToken).toBe("stt-opaque-1");
      expect(firstExchange().get("actor_token")).toBe("explicit-actor");
    });

    // Differs from main: TX-5 an explicit actor with no type is refused (main sent the string
    // "undefined" and Auth0 answered 400).
    it("refuses an explicit actor without a type before any request", async () => {
      const { browser } = await signInAgent();

      const error = await caught(
        transfer(browser, { actor: { token: "explicit-actor" } })
      );

      expect(error).toBeInstanceOf(CustomTokenExchangeError);
      expect(error.code).toBe(
        CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN_TYPE
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    // Differs from main: TX-6 the text of actor_unavailable for a blank actor (same code).
    it("refuses a blank explicit actor without refreshing the session", async () => {
      const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
      advance(2 * 3600);

      const error = await caught(
        transfer(browser, { actor: { token: "  ", type: ID_TOKEN_TYPE } })
      );

      expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("is unavailable without a session and without an explicit actor", async () => {
      const browser = new Browser(createClient());

      const error = await caught(transfer(browser));

      expect(error).toBeInstanceOf(CustomTokenExchangeError);
      expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("is unavailable when the session has no ID token", async () => {
      const { browser } = await signInAgent({ login: { id_token: undefined } });

      const error = await caught(transfer(browser));

      expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
      expect(exchangeCalls(tenant)).toHaveLength(0);
    });
  });
});

describe("requestSessionTransferToken: the actor ID token has expired", () => {
  const transfer = (
    browser: Browser,
    options: Record<string, unknown> = {}
  ) => {
    useAppRouterCookies(browser);
    return browser.client.requestSessionTransferToken({
      subjectToken: "subject-1",
      subjectTokenType: STT_SUBJECT_TYPE,
      ...options
    } as never);
  };

  it("is unavailable when there is no refresh token", async () => {
    const { browser } = await signInAgent({
      login: { refresh_token: undefined }
    });
    advance(2 * 3600);

    const error = await caught(transfer(browser));

    expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refreshes the session first, then uses the new ID token as actor", async () => {
    const { browser } = await signInAgent({
      refresh: () => refreshAnswer({ name: "Renamed Agent" })
    });
    advance(2 * 3600);

    const result = await transfer(browser);

    expect(result.sessionTransferToken).toBe("stt-opaque-1");
    const grants = tenant.tokenCalls.map((c) => c.body.get("grant_type"));
    expect(grants).toEqual(["refresh_token", EXCHANGE_GRANT]);
    const [refresh] = refreshBodies(tenant);
    expect(refresh.get("refresh_token")).toBe("refresh-token-1");
    const session = await sessionOf(browser);
    expect(session.tokenSet.refreshToken).toBe("refresh-token-2");
    expect(firstExchange().get("actor_token")).toBe(session.tokenSet.idToken);
    expect(session.user.name).toBe("Renamed Agent");
  });

  it("saves the refreshed session in the cookie for an App Router call", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(2 * 3600);
    const before = browser.cookiesWithPrefix("__session");

    await transfer(browser);

    expect(browser.cookiesWithPrefix("__session")).not.toEqual(before);
  });

  // Differs from main: E8 (engine margin) the engine refreshes an ID token that expires within
  // 30 seconds; main used it as it was.
  it("refreshes an ID token that expires within 30 seconds", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(3600 - 20);

    await transfer(browser);

    expect(refreshBodies(tenant)).toHaveLength(1);
  });

  it("does not refresh an ID token that is still valid", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(600);

    await transfer(browser);

    expect(refreshBodies(tenant)).toHaveLength(0);
  });

  it("runs beforeSessionSaved on the refreshed session and saves its result", async () => {
    const seen: unknown[] = [];
    const { browser } = await signInAgent({
      options: {
        beforeSessionSaved: async (session: any) => {
          seen.push(session.tokenSet?.refreshToken ?? session.refreshToken);
          return { ...session, user: { ...session.user, hooked: true } };
        }
      },
      refresh: () => refreshAnswer()
    });
    seen.length = 0;
    advance(2 * 3600);

    await transfer(browser);

    expect(seen).toHaveLength(1);
    expect((await sessionOf(browser)).user.hooked).toBe(true);
  });

  // Differs from main: E8 (3.4.5 plan 3.3) an error of beforeSessionSaved stops the call before
  // the exchange; main ran the exchange first and then threw the hook error.
  it("throws the error of beforeSessionSaved as it is and sends no exchange", async () => {
    const failure = new Error("hook failed");
    let armed = false;
    const { browser } = await signInAgent({
      options: {
        beforeSessionSaved: async (session: any) => {
          if (armed) throw failure;
          return session;
        }
      },
      refresh: () => refreshAnswer()
    });
    armed = true;
    advance(2 * 3600);
    const before = browser.cookiesWithPrefix("__session");

    const error = await caught(transfer(browser));

    expect(error).toBe(failure);
    expect(exchangeCalls(tenant)).toHaveLength(0);
    expect(browser.cookiesWithPrefix("__session")).toEqual(before);
  });

  it("is unavailable when the refresh fails", async () => {
    const { browser } = await signInAgent({
      refresh: () =>
        oauthError(400, "invalid_grant", "Unknown or invalid refresh token.")
    });
    advance(2 * 3600);

    const error = await caught(transfer(browser));

    expect(error).toBeInstanceOf(CustomTokenExchangeError);
    expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
    expect(exchangeCalls(tenant)).toHaveLength(0);
  });

  it("is unavailable when the refresh brings no ID token", async () => {
    const { browser } = await signInAgent({
      refresh: () => tokenBody({ accessToken: "at-x", refreshToken: "rt-x" })
    });
    advance(2 * 3600);

    const error = await caught(transfer(browser));

    expect(error.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
    expect(exchangeCalls(tenant)).toHaveLength(0);
  });

  it("throws MfaRequiredError when the refresh asks for MFA, with no exchange and the session unchanged", async () => {
    const { browser } = await signInAgent({
      refresh: () =>
        oauthError(403, "mfa_required", "Multifactor authentication required", {
          mfa_token: "raw-mfa-token"
        })
    });
    advance(2 * 3600);
    const before = browser.cookiesWithPrefix("__session");

    const error = await caught(transfer(browser));

    expect(error).toBeInstanceOf(MfaRequiredError);
    expect(error.mfa_token).toBeTruthy();
    expect(exchangeCalls(tenant)).toHaveLength(0);
    expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    const payload = await decryptMfaToken(error.mfa_token, FLOW.secret);
    expect(payload.mfaToken).toBe("raw-mfa-token");
    expect(payload.audience).toBe("");
    expect(payload.scope).toBe("openid profile email offline_access");
  });

  it("sends the explicit actor, not the expired session ID token", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(2 * 3600);

    await transfer(browser, {
      actor: { token: "explicit-actor", type: ID_TOKEN_TYPE }
    });

    expect(firstExchange().get("actor_token")).toBe("explicit-actor");
  });
});

describe("requestSessionTransferToken: errors and checks", () => {
  const transfer = (
    browser: Browser,
    options: Record<string, unknown> = {}
  ) => {
    useAppRouterCookies(browser);
    return browser.client.requestSessionTransferToken({
      subjectToken: "subject-1",
      subjectTokenType: STT_SUBJECT_TYPE,
      ...options
    } as never);
  };

  it.each([
    [
      "setactor_required",
      CustomTokenExchangeErrorCode.SETACTOR_REQUIRED,
      "setActor is required when requesting a session transfer token via token exchange."
    ],
    [
      "session_transfer_disabled",
      CustomTokenExchangeErrorCode.SESSION_TRANSFER_DISABLED,
      "Session Transfer Tokens cannot be requested on this tenant."
    ]
  ])("maps Auth0's %s answer to its code", async (error, code, description) => {
    const { browser } = await signInAgent({
      exchange: () => oauthError(400, error, description)
    });

    const thrown = await caught(transfer(browser));

    expect(thrown).toBeInstanceOf(CustomTokenExchangeError);
    expect(thrown.code).toBe(code);
    expect(thrown.cause.code).toBe(error);
  });

  it.each([
    [
      "a 500 answer",
      () => oauthError(500, "server_error", "Internal server error")
    ],
    [
      "an invalid_request answer",
      () => oauthError(400, "invalid_request", "Bad subject")
    ],
    [
      "an answer that is not JSON",
      () => new Response("bad gateway", { status: 502 })
    ]
  ])("maps %s to exchange_failed", async (_name, answer) => {
    const { browser } = await signInAgent({ exchange: answer });

    const error = await caught(transfer(browser));

    expect(error).toBeInstanceOf(CustomTokenExchangeError);
    expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
  });

  it("maps a token that is not a session transfer token to exchange_failed", async () => {
    const { browser } = await signInAgent({
      exchange: () => ({
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        access_token: "not-an-stt",
        token_type: "Bearer",
        expires_in: 60
      })
    });

    const error = await caught(transfer(browser));

    expect(error.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
  });

  it("refuses an empty subject token before any request", async () => {
    const { browser } = await signInAgent();

    const error = await caught(transfer(browser, { subjectToken: "" }));

    expect(error.code).toBe(CustomTokenExchangeErrorCode.MISSING_SUBJECT_TOKEN);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refuses a short subject token type before any request", async () => {
    const { browser } = await signInAgent();

    const error = await caught(
      transfer(browser, { subjectTokenType: "urn:a:b" })
    );

    expect(error.code).toBe(
      CustomTokenExchangeErrorCode.INVALID_SUBJECT_TOKEN_TYPE
    );
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("checks the subject before the actor", async () => {
    const browser = new Browser(createClient());

    const error = await caught(transfer(browser, { subjectToken: " " }));

    expect(error.code).toBe(CustomTokenExchangeErrorCode.MISSING_SUBJECT_TOKEN);
  });
});

describe("requestSessionTransferToken: call forms", () => {
  const options = {
    subjectToken: "subject-1",
    subjectTokenType: STT_SUBJECT_TYPE
  };

  it("works from the Pages Router (req, res, options) and saves a refreshed session in res", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(2 * 3600);
    const req = pagesRequest(browser);
    const res = pagesResponse(req);

    const result = await browser.client.requestSessionTransferToken(
      req as never,
      res as never,
      options
    );

    expect(result.sessionTransferToken).toBe("stt-opaque-1");
    const cookies = pagesSetCookies(res);
    expect(cookies.some((c) => c.startsWith("__session"))).toBe(true);
    applySetCookies(browser, cookies);
    expect((await sessionOf(browser)).tokenSet.refreshToken).toBe(
      "refresh-token-2"
    );
  });

  it("writes no cookie to res when the session was not refreshed", async () => {
    const { browser } = await signInAgent();
    const req = pagesRequest(browser);
    const res = pagesResponse(req);

    await browser.client.requestSessionTransferToken(
      req as never,
      res as never,
      options
    );

    expect(pagesSetCookies(res)).toEqual([]);
  });

  it("works with a NextRequest and a NextResponse and saves a refreshed session on the response", async () => {
    const { browser } = await signInAgent({ refresh: () => refreshAnswer() });
    advance(2 * 3600);
    const res = NextResponse.next();

    const result = await browser.client.requestSessionTransferToken(
      browser.request("/api/stt"),
      res,
      options
    );

    expect(result.sessionTransferToken).toBe("stt-opaque-1");
    expect(
      Object.keys(setCookies(res)).some((name) => name.startsWith("__session"))
    ).toBe(true);
    browser.apply(res);
    expect((await sessionOf(browser)).tokenSet.refreshToken).toBe(
      "refresh-token-2"
    );
  });

  it("uses the session of the request given, not the one of cookies()", async () => {
    const { browser, idToken } = await signInAgent();
    const other = new Browser(createClient());
    useAppRouterCookies(other);

    await browser.client.requestSessionTransferToken(
      browser.request("/api/stt"),
      NextResponse.next(),
      options
    );

    expect(firstExchange().get("actor_token")).toBe(idToken);
  });
});

describe("requestSessionTransferToken: DPoP", () => {
  it("sends a DPoP proof with the exchange", async () => {
    tenant.metadata = { dpop_signing_alg_values_supported: ["ES256"] };
    const { browser } = await signInAgent({
      options: {
        useDPoP: true,
        dpopKeyPair: await generateDpopKeyPair(),
        dpopOptions: { retry: { delay: 5, jitter: false } }
      }
    });
    useAppRouterCookies(browser);

    await browser.client.requestSessionTransferToken({
      subjectToken: "subject-1",
      subjectTokenType: STT_SUBJECT_TYPE
    });

    const proof = tenant.tokenCalls[0].headers.get("dpop");
    expect(proof).toBeTruthy();
    expect(claimsOf(proof!).htu).toBe(`https://${tenant.domain}/oauth/token`);
  });
});

describe("requestSessionTransferToken: resolver mode (a domain function)", () => {
  const stt = (browser: Browser, options: Record<string, unknown> = {}) => {
    useAppRouterCookies(browser);
    return browser.client.requestSessionTransferToken({
      subjectToken: "subject-1",
      subjectTokenType: STT_SUBJECT_TYPE,
      ...options
    } as never);
  };

  it("builds the audience from the domain the function answers", async () => {
    const { browser } = await signInAgent({
      options: { domain: async () => tenant.domain }
    });

    await stt(browser);

    expect(firstExchange().get("audience")).toBe(
      `urn:${tenant.domain}:session_transfer`
    );
  });

  it("uses the domain of the request for an explicit actor with no session", async () => {
    const second = tenant.newDomain();
    answerGrants(tenant, { exchange: () => sttBody() });
    const browser = new Browser(createClient({ domain: async () => second }));

    await stt(browser, { actor: { token: "explicit", type: ID_TOKEN_TYPE } });

    expect(firstExchange().get("audience")).toBe(
      `urn:${second}:session_transfer`
    );
    expect(tenant.requests).toContain(`POST https://${second}/oauth/token`);
  });

  it("refuses a session stored for another domain", async () => {
    let current = tenant.domain;
    const { browser } = await signInAgent({
      options: { domain: async () => current }
    });
    current = tenant.newDomain();

    const error = await caught(stt(browser));

    expect(error).toBeInstanceOf(SessionDomainMismatchError);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refuses a session stored for another domain even with an explicit actor", async () => {
    let current = tenant.domain;
    const { browser } = await signInAgent({
      options: { domain: async () => current }
    });
    current = tenant.newDomain();

    const error = await caught(
      stt(browser, { actor: { token: "explicit", type: ID_TOKEN_TYPE } })
    );

    expect(error).toBeInstanceOf(SessionDomainMismatchError);
  });
});

describe("buildSessionTransferRedirect", () => {
  const result = {
    sessionTransferToken: "stt_abc123",
    issuedTokenType: SESSION_TRANSFER_TYPE,
    expiresIn: 60
  };
  const client = () => createClient();

  it("redirects to the target login URL with the token", () => {
    const res = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login",
      result
    );

    expect(res.status).toBe(307);
    const url = new URL(res.headers.get("location")!);
    expect(url.origin).toBe("https://app.example.com");
    expect(url.pathname).toBe("/auth/login");
    expect(url.searchParams.get("session_transfer_token")).toBe("stt_abc123");
    expect(url.searchParams.has("organization")).toBe(false);
  });

  it("encodes the token so it round-trips", () => {
    const res = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login",
      { ...result, sessionTransferToken: "stt_with+special=chars&more" }
    );

    const url = new URL(res.headers.get("location")!);
    expect(url.searchParams.get("session_transfer_token")).toBe(
      "stt_with+special=chars&more"
    );
  });

  it("appends the organization when given and leaves out a blank one", () => {
    const withOrg = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login",
      result,
      { organization: "org_globex" }
    );
    const blank = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login",
      result,
      { organization: "" }
    );

    expect(
      new URL(withOrg.headers.get("location")!).searchParams.get("organization")
    ).toBe("org_globex");
    expect(
      new URL(blank.headers.get("location")!).searchParams.has("organization")
    ).toBe(false);
  });

  it("keeps the query of the target URL", () => {
    const res = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login?returnTo=/home",
      result
    );

    const url = new URL(res.headers.get("location")!);
    expect(url.searchParams.get("returnTo")).toBe("/home");
    expect(url.searchParams.get("session_transfer_token")).toBe("stt_abc123");
  });

  it("allows http on localhost", () => {
    const res = client().buildSessionTransferRedirect(
      "http://localhost:3001/auth/login",
      result
    );

    expect(new URL(res.headers.get("location")!).host).toBe("localhost:3001");
  });

  it.each([
    ["a relative URL", "/auth/login"],
    [
      "an http URL that is not on localhost",
      "http://app.example.com/auth/login"
    ],
    ["a URL that is not http or https", "javascript:alert(1)"]
  ])("refuses %s", (_name, target) => {
    expect(() => client().buildSessionTransferRedirect(target, result)).toThrow(
      CustomTokenExchangeError
    );
  });

  it("makes no request and writes no cookie", () => {
    const res = client().buildSessionTransferRedirect(
      "https://app.example.com/auth/login",
      result
    );

    expect(tenant.requests).toEqual([]);
    expect(res.headers.getSetCookie()).toEqual([]);
  });
});

describe("a login URL that carries a session transfer token", () => {
  it("forwards session_transfer_token to /authorize", async () => {
    const browser = new Browser(createClient());

    const res = await browser.get(
      "/auth/login?session_transfer_token=stt_opaque_abc"
    );

    const url = new URL(res.headers.get("location")!);
    expect(url.pathname).toBe("/authorize");
    expect(url.searchParams.get("session_transfer_token")).toBe(
      "stt_opaque_abc"
    );
  });
});

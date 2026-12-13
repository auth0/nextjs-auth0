import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  BackchannelAuthenticationError,
  BackchannelAuthenticationNotSupportedError,
  DiscoveryError,
  InvalidConfigurationError
} from "../errors/index.js";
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
  answerBackchannelAuthorize,
  answerGrants,
  callsFor,
  CIBA_GRANT,
  oauthError,
  withCiba,
  withFastPolling
} from "../test/token-exchange-helpers.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  releaseAppRouterCookies();
  vi.restoreAllMocks();
});

const HINT = { sub: "auth0|ciba-user" };

/** The error an async call rejects with. */
async function caught(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("expected the call to reject");
}

/** A token endpoint answer for an approved CIBA request. */
async function approved(fields: Record<string, unknown> = {}) {
  return {
    access_token: "ciba-at",
    refresh_token: "ciba-rt",
    id_token: await tenant.idToken({ sub: HINT.sub }),
    token_type: "Bearer",
    expires_in: 3600,
    scope: "openid profile email offline_access",
    ...fields
  };
}

/** A tenant that supports CIBA and approves the first poll. Returns what /bc-authorize received. */
function cibaTenant(
  respond: Parameters<typeof answerGrants>[1]["ciba"] = () => approved()
) {
  withCiba(tenant);
  answerGrants(tenant, { ciba: respond });
  return answerBackchannelAuthorize(tenant);
}

const getToken = (
  options: Record<string, unknown> = {},
  client = createClient()
) =>
  withFastPolling(vi, () =>
    client.getTokenByBackchannelAuth({
      bindingMessage: "Approve the login",
      loginHint: HINT,
      ...options
    } as never)
  );

describe("getTokenByBackchannelAuth", () => {
  describe("the request to /bc-authorize", () => {
    it("sends the client, the binding message, the user and the default scope", async () => {
      const received = cibaTenant();

      await getToken();

      expect(received).toHaveLength(1);
      const { body } = received[0];
      expect(body.get("client_id")).toBe(FLOW.clientId);
      expect(body.get("binding_message")).toBe("Approve the login");
      expect(body.get("scope")).toBe("openid profile email offline_access");
      expect(JSON.parse(body.get("login_hint")!)).toEqual({
        format: "iss_sub",
        iss: tenant.issuer,
        sub: HINT.sub
      });
    });

    it("authenticates the client", async () => {
      const received = cibaTenant();

      await getToken();

      const { body, headers } = received[0];
      expect(
        body.get("client_secret") === FLOW.clientSecret ||
          headers.get("authorization")?.startsWith("Basic ")
      ).toBe(true);
    });

    it("sends no requested_expiry, authorization_details, audience or redirect_uri by default", async () => {
      const received = cibaTenant();

      await getToken();

      const { body } = received[0];
      for (const key of [
        "requested_expiry",
        "authorization_details",
        "audience",
        "redirect_uri",
        "response_type",
        "code_challenge",
        "state",
        "nonce"
      ]) {
        expect(body.has(key)).toBe(false);
      }
    });

    it("sends requestedExpiry", async () => {
      const received = cibaTenant();

      await getToken({ requestedExpiry: 120 });

      expect(received[0].body.get("requested_expiry")).toBe("120");
    });

    it("sends authorizationDetails as JSON", async () => {
      const received = cibaTenant();
      const details = [{ type: "payment", amount: "10" }];

      await getToken({ authorizationDetails: details });

      expect(
        JSON.parse(received[0].body.get("authorization_details")!)
      ).toEqual(details);
    });

    it("sends the authorization parameters given for the call", async () => {
      const received = cibaTenant();

      await getToken({
        authorizationParams: {
          scope: "openid read:x",
          audience: "https://api.example.com",
          custom_param: "custom_value"
        }
      });

      const { body } = received[0];
      expect(body.get("scope")).toBe("openid read:x");
      expect(body.get("audience")).toBe("https://api.example.com");
      expect(body.get("custom_param")).toBe("custom_value");
    });

    it("sends the authorization parameters configured on the client", async () => {
      const received = cibaTenant();
      const client = createClient({
        authorizationParameters: {
          scope: "openid profile email offline_access custom_scope",
          audience: "urn:mystore:api",
          custom_param: "custom_value"
        }
      });

      await getToken({}, client);

      const { body } = received[0];
      expect(body.get("scope")).toBe(
        "openid profile email offline_access custom_scope"
      );
      expect(body.get("audience")).toBe("urn:mystore:api");
      expect(body.get("custom_param")).toBe("custom_value");
    });

    it("lets the parameters of the call win over the configured ones", async () => {
      const received = cibaTenant();
      const client = createClient({
        authorizationParameters: {
          scope: "openid configured",
          audience: "static-config-aud",
          custom_param: "configured"
        }
      });

      await getToken(
        {
          authorizationParams: {
            scope: "openid dynamic",
            audience: "dynamically-specific-aud"
          }
        },
        client
      );

      const { body } = received[0];
      expect(body.get("scope")).toBe("openid dynamic");
      expect(body.get("audience")).toBe("dynamically-specific-aud");
      expect(body.get("custom_param")).toBe("configured");
    });

    it("resolves a scope map for the configured audience", async () => {
      const received = cibaTenant();
      const client = createClient({
        authorizationParameters: {
          audience: "default-audience",
          scope: { "default-audience": "openid default-scope" }
        }
      });

      await getToken({}, client);

      expect(received[0].body.get("scope")).toBe("openid default-scope");
    });

    it("falls back to the default scope when a scope map has no entry for the audience", async () => {
      const received = cibaTenant();
      const client = createClient({
        authorizationParameters: {
          audience: "default-audience",
          scope: { "default-audience": "openid default-scope" }
        }
      });

      await getToken(
        { authorizationParams: { audience: "some-other-audience" } },
        client
      );

      expect(received[0].body.get("scope")).toBe(
        "openid profile email offline_access"
      );
    });

    it("drops the parameters the caller cannot set", async () => {
      const received = cibaTenant();

      await getToken({
        authorizationParams: {
          client_id: "other-client",
          redirect_uri: "http://evil.example/cb",
          response_type: "token",
          code_challenge: "cc",
          code_challenge_method: "plain",
          state: "s1",
          nonce: "n1",
          session_token: "evil",
          anon_transfer_token: "evil",
          custom_param: "kept"
        }
      });

      const { body } = received[0];
      expect(body.getAll("client_id")).toEqual([FLOW.clientId]);
      for (const key of [
        "redirect_uri",
        "response_type",
        "code_challenge",
        "code_challenge_method",
        "state",
        "nonce",
        "session_token",
        "anon_transfer_token"
      ]) {
        expect(body.has(key)).toBe(false);
      }
      expect(body.get("custom_param")).toBe("kept");
    });

    it("does not send configured parameters that are internal or null", async () => {
      const received = cibaTenant();
      const client = createClient({
        authorizationParameters: {
          redirect_uri: "http://evil.example/cb",
          nonce: "n1",
          state: "s1",
          gone: null,
          foo: "bar"
        } as never
      });

      await getToken({}, client);

      const { body } = received[0];
      expect(body.has("redirect_uri")).toBe(false);
      expect(body.has("nonce")).toBe(false);
      expect(body.has("state")).toBe(false);
      expect(body.has("gone")).toBe(false);
      expect(body.get("foo")).toBe("bar");
    });
  });

  describe("the result", () => {
    it("is the token set, the ID token claims and no session", async () => {
      cibaTenant(async () => approved());
      const browser = new Browser(createClient());
      const jar = useAppRouterCookies(browser);

      const result = await getToken({}, browser.client);

      expect(result).toEqual({
        tokenSet: {
          accessToken: "ciba-at",
          refreshToken: "ciba-rt",
          idToken: expect.any(String),
          scope: "openid profile email offline_access",
          expiresAt: expect.any(Number)
        },
        idTokenClaims: expect.objectContaining({
          sub: HINT.sub,
          iss: tenant.issuer,
          aud: FLOW.clientId
        }),
        authorizationDetails: undefined
      });
      expect(jar.writes).toEqual([]);
      expect(browser.cookieNames).toEqual([]);
      expect(await browser.client.getSession(browser.request("/"))).toBeNull();
    });

    it("computes expiresAt from expires_in", async () => {
      cibaTenant(async () => approved({ expires_in: 600 }));
      const before = Math.floor(Date.now() / 1000);

      const result = await getToken();

      expect(result.tokenSet.expiresAt).toBeGreaterThanOrEqual(before + 600);
      expect(result.tokenSet.expiresAt).toBeLessThanOrEqual(before + 605);
    });

    it("has no ID token claims when Auth0 sends no ID token", async () => {
      cibaTenant(async () => approved({ id_token: undefined }));

      const result = await getToken();

      expect(result.tokenSet.accessToken).toBe("ciba-at");
      expect(result.tokenSet.idToken).toBeUndefined();
      expect(result.idTokenClaims).toBeUndefined();
    });

    it("returns the authorization details Auth0 approved", async () => {
      const details = [{ type: "payment", amount: "10" }];
      cibaTenant(async () => approved({ authorization_details: details }));

      const result = await getToken({ authorizationDetails: details });

      expect(result.authorizationDetails).toEqual(details);
    });

    it("leaves a signed-in session as it is", async () => {
      cibaTenant(async () => approved());
      const browser = new Browser(createClient());
      await login(browser);
      const before = browser.cookiesWithPrefix("__session");
      const jar = useAppRouterCookies(browser);

      await getToken({}, browser.client);

      expect(jar.writes).toEqual([]);
      expect(browser.cookiesWithPrefix("__session")).toEqual(before);
    });
  });

  describe("polling", () => {
    const pollBody = () => callsFor(tenant, CIBA_GRANT);

    it("polls the token endpoint with the auth_req_id", async () => {
      cibaTenant();

      await getToken();

      expect(pollBody()).toHaveLength(1);
      const body = pollBody()[0].body;
      expect(body.get("grant_type")).toBe(CIBA_GRANT);
      expect(body.get("auth_req_id")).toBe("auth-req-1");
    });

    it("keeps polling while the user has not answered", async () => {
      cibaTenant((_call, count) =>
        count < 2
          ? oauthError(400, "authorization_pending", "pending")
          : approved()
      );

      const result = await getToken();

      expect(result.tokenSet.accessToken).toBe("ciba-at");
      expect(pollBody()).toHaveLength(2);
    });

    it("slows down when Auth0 asks to, then succeeds", async () => {
      cibaTenant((_call, count) =>
        count < 2 ? oauthError(400, "slow_down", "slow down") : approved()
      );

      const result = await getToken();

      expect(result.tokenSet.accessToken).toBe("ciba-at");
      expect(pollBody()).toHaveLength(2);
    });
  });

  describe("errors", () => {
    it("maps a denied request to BackchannelAuthenticationError with access_denied", async () => {
      cibaTenant(() =>
        oauthError(
          400,
          "access_denied",
          "The end-user denied the authorization request or it has been expired"
        )
      );

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
      expect(error.code).toBe("backchannel_authentication_error");
      expect(error.cause.code).toBe("access_denied");
    });

    it("maps an expired request to BackchannelAuthenticationError with expired_token", async () => {
      cibaTenant(() => oauthError(400, "expired_token", "The request expired"));

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
      expect(error.cause.code).toBe("expired_token");
    });

    it("denies after some pending answers", async () => {
      cibaTenant((_call, count) =>
        count < 2
          ? oauthError(400, "authorization_pending", "pending")
          : oauthError(400, "access_denied", "denied")
      );

      const error = await caught(getToken());

      expect(error.cause.code).toBe("access_denied");
    });

    it("maps an invalid_client answer of the token endpoint", async () => {
      cibaTenant(() => oauthError(401, "invalid_client", "bad client"));

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
      expect(error.cause.code).toBe("invalid_client");
    });

    it("maps a token endpoint answer that is not JSON", async () => {
      cibaTenant(() => new Response("bad gateway", { status: 502 }));

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
    });

    it("maps a token response without an access token", async () => {
      cibaTenant(() => ({ token_type: "Bearer", expires_in: 3600 }));

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
    });

    it("maps an unknown user answered by /bc-authorize", async () => {
      withCiba(tenant);
      answerBackchannelAuthorize(tenant, () =>
        oauthError(400, "unknown_user_id", "User ID is malformed or unknown")
      );

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
      expect(error.cause.code).toBe("unknown_user_id");
      expect(callsFor(tenant, CIBA_GRANT)).toHaveLength(0);
    });

    it("maps a /bc-authorize answer that is not JSON", async () => {
      withCiba(tenant);
      answerBackchannelAuthorize(
        tenant,
        () => new Response("bad gateway", { status: 502 })
      );

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
    });

    it("maps a /bc-authorize answer without an auth_req_id", async () => {
      withCiba(tenant);
      answerBackchannelAuthorize(tenant, () => ({
        expires_in: 60,
        interval: 1
      }));

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
    });

    it("throws BackchannelAuthenticationNotSupportedError when the tenant has no CIBA endpoint, before any request", async () => {
      const error = await caught(getToken());

      expect(error).toBeInstanceOf(BackchannelAuthenticationNotSupportedError);
      expect(error.code).toBe("backchannel_authentication_not_supported_error");
      expect(tenant.requests.filter((r) => r.includes("bc-authorize"))).toEqual(
        []
      );
      expect(tenant.tokenCalls).toHaveLength(0);
    });

    it("throws DiscoveryError when discovery fails", async () => {
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          () => HttpResponse.json({ error: "down" }, { status: 500 })
        )
      );

      const error = await caught(getToken());

      expect(error).toBeInstanceOf(DiscoveryError);
      expect(error.code).toBe("discovery_error");
    });
  });

  describe("DPoP", () => {
    it("sends no proof even when DPoP is configured", async () => {
      tenant.metadata = { dpop_signing_alg_values_supported: ["ES256"] };
      const received = cibaTenant();
      const client = createClient({
        useDPoP: true,
        dpopKeyPair: await generateDpopKeyPair()
      });

      await getToken({}, client);

      expect(received[0].headers.get("dpop")).toBeNull();
      expect(tenant.tokenCalls[0].headers.get("dpop")).toBeNull();
    });
  });

  describe("in resolver mode (a domain function)", () => {
    it("asks the domain the function returns for the request headers", async () => {
      const seen: (string | null)[] = [];
      const received = cibaTenant();
      const client = createClient({
        domain: ({ headers }) => {
          seen.push(headers.get("x-tenant"));
          return tenant.domain;
        }
      });
      const { headers } = await import("next/headers.js");
      vi.mocked(headers).mockResolvedValue(new Headers({ "x-tenant": "acme" }));

      const result = await getToken({}, client);

      expect(result.tokenSet.accessToken).toBe("ciba-at");
      expect(seen).toContain("acme");
      expect(received).toHaveLength(1);
    });

    it("uses the other domain when the function answers another", async () => {
      const second = tenant.newDomain();
      tenant.metadata = {
        backchannel_authentication_endpoint: `https://${second}/bc-authorize`
      };
      const bc: URLSearchParams[] = [];
      tenant.server.use(
        http.post(`https://${second}/bc-authorize`, async ({ request }) => {
          bc.push(new URLSearchParams(await request.text()));
          return HttpResponse.json({
            auth_req_id: "second-req",
            expires_in: 60,
            interval: 1
          });
        })
      );
      const idToken = await tenant.idToken(
        { sub: HINT.sub },
        { issuer: `https://${second}/` }
      );
      answerGrants(tenant, { ciba: () => approved({ id_token: idToken }) });
      const client = createClient({ domain: async () => second });

      await getToken({}, client);

      expect(bc).toHaveLength(1);
      expect(JSON.parse(bc[0].get("login_hint")!).iss).toBe(
        `https://${second}/`
      );
      expect(tenant.requests).toContain(`POST https://${second}/oauth/token`);
    });
  });

  describe("Enterprise Connect mode", () => {
    it("is blocked, since CIBA needs cross-request state", async () => {
      const client = createClient({
        enterpriseConnect: true,
        authorizationParameters: { scope: "openid profile email" }
      });

      const error = await caught(getToken({}, client));

      expect(error).toBeInstanceOf(InvalidConfigurationError);
      expect(tenant.requests).toEqual([]);
    });
  });
});

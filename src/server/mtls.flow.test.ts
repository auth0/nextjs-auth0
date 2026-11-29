import { NextResponse } from "next/server.js";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { MtlsErrorCode } from "../errors/index.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer,
  type TokenEndpointCall
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();
afterEach(() => vi.useRealTimers());

/**
 * A TLS client certificate cannot be simulated here. The `customFetch` stands for the TLS-aware
 * transport: it records every URL it is asked for and then calls the (mocked) network. What is
 * tested is which URL the SDK asks it for and what the request carries.
 */
function recordingFetch() {
  const urls: string[] = [];
  const customFetch = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      urls.push(
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url
      );
      return fetch(input, init);
    }
  );
  return { urls, customFetch: customFetch as unknown as typeof fetch };
}

interface MtlsTenantOptions {
  /** Fields of `mtls_endpoint_aliases` in discovery (`null`: none at all). */
  aliases?: Record<string, string> | null;
  ciba?: boolean;
}

/**
 * Makes the tenant advertise mTLS aliases on the `mtls.` host (the token endpoint answers as the
 * standard one does) and records what reaches them.
 */
function mtlsTenant({ aliases, ciba = false }: MtlsTenantOptions = {}) {
  const host = `mtls.${tenant.domain}`;
  const tokenCalls: (TokenEndpointCall & { url: string })[] = [];
  const revocations: URLSearchParams[] = [];
  const advertised =
    aliases === undefined
      ? {
          token_endpoint: `https://${host}/oauth/token`,
          revocation_endpoint: `https://${host}/oauth/revoke`,
          userinfo_endpoint: `https://${host}/userinfo`
        }
      : aliases;
  tenant.metadata = {
    ...(advertised && { mtls_endpoint_aliases: advertised }),
    ...(ciba && {
      backchannel_authentication_endpoint: `https://${tenant.domain}/bc-authorize`,
      backchannel_token_delivery_modes_supported: ["poll"]
    })
  };
  const answer = async ({ request }: { request: Request }) => {
    const call = {
      body: new URLSearchParams(await request.clone().text()),
      headers: request.headers
    };
    tokenCalls.push({ ...call, url: request.url });
    const result = await tenant.tokenResponse(call);
    return result instanceof Response ? result : HttpResponse.json(result);
  };
  tenant.server.use(
    // The alias the discovery document advertises, wherever it points.
    ...(advertised?.token_endpoint
      ? [http.post(advertised.token_endpoint, answer)]
      : []),
    http.post(`https://${host}/oauth/revoke`, async ({ request }) => {
      revocations.push(new URLSearchParams(await request.clone().text()));
      return new HttpResponse(null);
    }),
    http.post(`https://${tenant.domain}/bc-authorize`, () =>
      HttpResponse.json({
        auth_req_id: "test-auth-req-id",
        expires_in: 120,
        interval: 0.01
      })
    )
  );
  return { host, tokenCalls, revocations };
}

/** A client that authenticates with its certificate: no secret, a `customFetch`. */
function mtlsClient(
  customFetch: typeof fetch,
  options: Parameters<typeof createClient>[0] = {}
) {
  return createClient({
    useMtls: true,
    clientSecret: undefined,
    customFetch,
    ...options
  });
}

const standardTokenCalls = () =>
  tenant.requests.filter(
    (request) => request === `POST https://${tenant.domain}/oauth/token`
  );

/** Moves the clock (only `Date`) forward, as time passing. */
function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

describe("mTLS: the token endpoint alias", () => {
  it("sends the code exchange to mtls_endpoint_aliases.token_endpoint", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(mtls.tokenCalls).toHaveLength(1);
    expect(mtls.tokenCalls[0].url).toBe(`https://${mtls.host}/oauth/token`);
    expect(mtls.tokenCalls[0].body.get("grant_type")).toBe(
      "authorization_code"
    );
    expect(mtls.tokenCalls[0].body.get("code")).toBe("auth-code-1");
    // Nothing went to the plain endpoint.
    expect(tenant.tokenCalls).toHaveLength(0);
    expect(standardTokenCalls()).toEqual([]);
  });

  it("uses the alias the discovery document advertises, not one it derives", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant({
      aliases: {
        token_endpoint: `https://mtls-gateway.${tenant.domain}/certs/token`
      }
    });
    const browser = new Browser(mtlsClient(customFetch));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(mtls.tokenCalls).toHaveLength(1);
    expect(mtls.tokenCalls[0].url).toBe(
      `https://mtls-gateway.${tenant.domain}/certs/token`
    );
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("sends the refresh to the alias too", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) =>
      call.body.get("grant_type") === "refresh_token"
        ? {
            access_token: "at-refreshed",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "openid profile email offline_access"
          }
        : { ...(await base(call)), expires_in: 600 };
    const browser = new Browser(mtlsClient(customFetch));
    await login(browser);
    advance(700);

    const res = await browser.get("/auth/access-token");

    expect(res.status).toBe(200);
    expect((await res.json()).token).toBe("at-refreshed");
    const refresh = mtls.tokenCalls.filter(
      (call) => call.body.get("grant_type") === "refresh_token"
    );
    expect(refresh).toHaveLength(1);
    expect(refresh[0].url).toBe(`https://${mtls.host}/oauth/token`);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("sends the CIBA token poll to the alias", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant({ ciba: true });
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => ({
      ...(await base(call)),
      id_token: await tenant.idToken({ sub: FLOW.sub })
    });
    const client = mtlsClient(customFetch);

    const result = await client.getTokenByBackchannelAuth({
      bindingMessage: "test-binding-msg",
      loginHint: { sub: "user-123" }
    });

    expect(result.tokenSet.accessToken).toBe("access-token-1");
    expect(mtls.tokenCalls).toHaveLength(1);
    expect(mtls.tokenCalls[0].body.get("grant_type")).toBe(
      "urn:openid:params:grant-type:ciba"
    );
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("sends the refresh token revocation of a logout to the revocation alias", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));
    await login(browser);

    await browser.get("/auth/logout");

    expect(mtls.revocations).toHaveLength(1);
    expect(mtls.revocations[0].get("token")).toBe("refresh-token-1");
    expect(tenant.requests.filter((r) => r.endsWith("/oauth/revoke"))).toEqual([
      `POST https://${mtls.host}/oauth/revoke`
    ]);
  });

  it("is switched on by AUTH0_MTLS", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    vi.stubEnv("AUTH0_MTLS", "true");
    const browser = new Browser(
      createClient({ clientSecret: undefined, customFetch })
    );

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(mtls.tokenCalls).toHaveLength(1);
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("uses the plain token endpoint when mTLS is off, even if discovery has aliases", async () => {
    const mtls = mtlsTenant();
    const browser = new Browser(createClient());

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls).toHaveLength(1);
    expect(mtls.tokenCalls).toHaveLength(0);
  });
});

describe("mTLS: client authentication", () => {
  it("sends only client_id: no client_secret, no assertion, no Authorization header", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));

    await login(browser);

    const [call] = mtls.tokenCalls;
    expect(call.body.get("client_id")).toBe(FLOW.clientId);
    expect(call.body.has("client_secret")).toBe(false);
    expect(call.body.has("client_assertion")).toBe(false);
    expect(call.body.has("client_assertion_type")).toBe(false);
    expect(call.headers.has("authorization")).toBe(false);
  });

  it("sends the client secret when mTLS is off", async () => {
    mtlsTenant();
    const browser = new Browser(createClient());

    await login(browser);

    expect(tenant.tokenCalls[0].body.get("client_secret")).toBe(
      FLOW.clientSecret
    );
  });

  it("sends no DPoP proof to the alias", async () => {
    const { customFetch } = recordingFetch();
    const mtls = mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));

    await login(browser);

    expect(mtls.tokenCalls[0].headers.has("dpop")).toBe(false);
  });
});

describe("mTLS: the custom fetch", () => {
  it("carries the discovery, the token request and the revocation", async () => {
    const { customFetch, urls } = recordingFetch();
    const mtls = mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));

    await login(browser);
    await browser.get("/auth/logout");

    expect(urls).toContain(
      `https://${tenant.domain}/.well-known/openid-configuration`
    );
    expect(urls).toContain(`https://${mtls.host}/oauth/token`);
    expect(urls).toContain(`https://${mtls.host}/oauth/revoke`);
    // Every request of the SDK went through it: MSW saw nothing else.
    const seenByNetwork = tenant.requests.map((r) => r.split(" ")[1]);
    expect(urls.sort()).toEqual(seenByNetwork.sort());
  });

  it("carries only requests to the tenant", async () => {
    const { customFetch, urls } = recordingFetch();
    mtlsTenant();
    const browser = new Browser(mtlsClient(customFetch));

    await login(browser);

    for (const url of urls) {
      expect(new URL(url).host).toMatch(
        new RegExp(`^(mtls\\.)?${tenant.domain.replace(/\./g, "\\.")}$`)
      );
    }
  });

  it("is used for the token request when mTLS is off too", async () => {
    const { customFetch, urls } = recordingFetch();
    const browser = new Browser(createClient({ customFetch }));

    await login(browser);

    expect(urls).toContain(`https://${tenant.domain}/oauth/token`);
    expect(urls).toContain(
      `https://${tenant.domain}/.well-known/openid-configuration`
    );
  });
});

describe("mTLS: discovery without an alias", () => {
  /** A browser signed in by a client that does not use mTLS, handed to an mTLS client. */
  async function signedInWithoutMtls() {
    const base = tenant.tokenResponse;
    tenant.tokenResponse = async (call) => ({
      ...((await base(call)) as Record<string, unknown>),
      expires_in: 600
    });
    const plain = new Browser(createClient());
    await login(plain);
    return plain;
  }

  it("refuses to start a login", async () => {
    const { customFetch } = recordingFetch();
    mtlsTenant({ aliases: null });
    const browser = new Browser(mtlsClient(customFetch));

    const res = await browser.get("/auth/login");

    expect(res.status).toBe(500);
    expect(res.headers.get("location")).toBeNull();
    expect(tenant.tokenCalls).toHaveLength(0);
  });

  it("refuses to start a login when the aliases have no token_endpoint", async () => {
    const { customFetch } = recordingFetch();
    mtlsTenant({
      aliases: {
        revocation_endpoint: `https://mtls.${tenant.domain}/oauth/revoke`
      }
    });
    const browser = new Browser(mtlsClient(customFetch));

    const res = await browser.get("/auth/login");

    expect(res.status).toBe(500);
    expect(res.headers.get("location")).toBeNull();
  });

  it("refuses a refresh with the code mtls_endpoint_aliases_missing and sends no token request", async () => {
    const { customFetch } = recordingFetch();
    const plain = await signedInWithoutMtls();
    mtlsTenant({ aliases: null });
    const browser = new Browser(mtlsClient(customFetch));
    for (const [name, value] of plain.cookies) {
      browser.cookies.set(name, value);
    }
    const callsAfterLogin = tenant.tokenCalls.length;
    advance(700);

    const error = await browser.client
      .getAccessToken(browser.request("/"), NextResponse.next(), {
        refresh: true
      })
      .catch((e) => e);

    expect(error.code).toBe(MtlsErrorCode.MTLS_ENDPOINT_ALIASES_MISSING);
    expect(tenant.tokenCalls).toHaveLength(callsAfterLogin);
  });

  // Differs from main: EM-10 `main` threw a MtlsError; the branch throws the engine's
  // NotSupportedError with the same code (the SDK follow-up that maps it back is open).
  it("throws the engine's NotSupportedError, not a MtlsError", async () => {
    const { customFetch } = recordingFetch();
    const plain = await signedInWithoutMtls();
    const browser = new Browser(mtlsClient(customFetch));
    for (const [name, value] of plain.cookies) {
      browser.cookies.set(name, value);
    }
    advance(700);

    const error = await browser.client
      .getAccessToken(browser.request("/"), NextResponse.next(), {
        refresh: true
      })
      .catch((e) => e);

    expect(error.name).toBe("NotSupportedError");
    expect(error.message).toContain("mtls_endpoint_aliases.token_endpoint");
  });
});

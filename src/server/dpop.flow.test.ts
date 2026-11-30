import * as jose from "jose";
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance
} from "vitest";

import { DPoPError, DPoPErrorCode } from "../errors/index.js";
import {
  boundAccessToken,
  demandNonce,
  enablePar,
  es256Pair,
  nonceOf,
  pemOf,
  proofOf,
  proofsOf,
  thumbprintOf,
  type Es256Pair
} from "../test/dpop-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  locationOf,
  login,
  setupFlowServer,
  type FlowServer
} from "../test/flow-harness.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

// A short retry delay keeps the nonce tests fast.
const FAST_RETRY = { retry: { delay: 5, jitter: false } };

let warn: MockInstance<typeof console.warn>;
beforeEach(() => {
  warn = vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => {
  warn.mockRestore();
  vi.useRealTimers();
});

const warnings = () => warn.mock.calls.map((call) => String(call[0]));
const warned = (text: string) =>
  warnings().some((message) => message.includes(text));

/** A client with DPoP on and the key pair given (fast retry). */
function dpopClient(
  keyPair: Es256Pair,
  options: Parameters<typeof createClient>[0] = {}
) {
  return createClient({
    useDPoP: true,
    dpopKeyPair: keyPair,
    dpopOptions: FAST_RETRY,
    ...options
  });
}

const thumbprintOfUrl = (url: URL) => url.searchParams.get("dpop_jkt");

/** What the token endpoint received for the grant (`authorization_code`, `refresh_token`, ...). */
const callsOf = (grant: string) =>
  tenant.tokenCalls.filter((call) => call.body.get("grant_type") === grant);

/** Makes the tenant answer a refresh with a new token of the type given. */
function answerRefresh(tokenType: string, accessToken = "at-refreshed") {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    if (call.body.get("grant_type") !== "refresh_token") {
      return base(call);
    }
    return {
      access_token: accessToken,
      token_type: tokenType,
      expires_in: 3600,
      scope: "openid profile email offline_access"
    };
  };
}

/** Makes the login token response a DPoP-bound one. */
function answerLoginAs(
  tokenType: string,
  fields: Record<string, unknown> = {}
) {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    const response = await base(call);
    if (response instanceof Response) {
      return response;
    }
    return call.body.get("grant_type") === "authorization_code"
      ? { ...response, token_type: tokenType, ...fields }
      : response;
  };
}

/** Moves the clock (only `Date`) forward, as time passing. */
function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

/** The `/auth/access-token` answer of a browser (its token and token type). */
async function tokenOf(browser: Browser) {
  const res = await browser.get("/auth/access-token");
  return { status: res.status, body: await res.json() };
}

describe("DPoP at login: dpop_jkt on the authorize URL", () => {
  it("sends the thumbprint of the key pair's public key", async () => {
    const pair = await es256Pair();
    const browser = new Browser(dpopClient(pair));

    const res = await browser.get("/auth/login");

    const jkt = thumbprintOfUrl(locationOf(res));
    expect(jkt).toBe(await thumbprintOf(pair.publicKey));
    expect(jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("sends the same thumbprint on every login of the same key pair", async () => {
    const browser = new Browser(dpopClient(await es256Pair()));

    const first = thumbprintOfUrl(locationOf(await browser.get("/auth/login")));
    const second = thumbprintOfUrl(
      locationOf(await browser.get("/auth/login"))
    );

    expect(first).toBeTruthy();
    expect(second).toBe(first);
  });

  // Differs from main: E18 / LG-10 main sent `dpop_jkt` whenever a key pair was given, even with
  // useDPoP off; the branch sends it only with useDPoP on.
  it("is not sent when useDPoP is off, even with a key pair", async () => {
    const browser = new Browser(
      createClient({ useDPoP: false, dpopKeyPair: await es256Pair() })
    );

    const res = await browser.get("/auth/login");

    expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
  });

  it("is not sent when useDPoP is off and the keys are in the environment", async () => {
    const { privateKey, publicKey } = await pemOf(await es256Pair());
    vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", privateKey);
    vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", publicKey);
    const browser = new Browser(createClient({ useDPoP: false }));

    const res = await browser.get("/auth/login");

    expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
  });

  it("is not sent when DPoP is not configured at all", async () => {
    const res = await new Browser(createClient()).get("/auth/login");

    expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
  });

  it("is sent in the pushed authorization request when PAR is on", async () => {
    const par = enablePar(tenant);
    const pair = await es256Pair();
    const browser = new Browser(
      dpopClient(pair, { pushedAuthorizationRequests: true })
    );

    const res = await browser.get("/auth/login");

    expect(par.bodies).toHaveLength(1);
    expect(par.bodies[0].get("dpop_jkt")).toBe(
      await thumbprintOf(pair.publicKey)
    );
    // The authorize URL then only points at the pushed request.
    const url = locationOf(res);
    expect(url.searchParams.get("request_uri")).toBe(
      "urn:ietf:params:oauth:request_uri:1"
    );
    expect(url.searchParams.has("dpop_jkt")).toBe(false);
  });

  it("is not sent in the pushed authorization request when DPoP is off", async () => {
    const par = enablePar(tenant);
    const browser = new Browser(
      createClient({ pushedAuthorizationRequests: true })
    );

    await browser.get("/auth/login");

    expect(par.bodies).toHaveLength(1);
    expect(par.bodies[0].has("dpop_jkt")).toBe(false);
  });
});

describe("DPoP key pair configuration", () => {
  describe("from the options", () => {
    it("takes extractable CryptoKeys", async () => {
      const pair = await es256Pair(true);
      const browser = new Browser(dpopClient(pair));

      const { authorizeUrl, callbackRes } = await login(browser);

      expect(thumbprintOfUrl(authorizeUrl)).toBe(
        await thumbprintOf(pair.publicKey)
      );
      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].headers.get("dpop")).toBeTruthy();
    });

    it("takes a non-extractable private key (only the public key is exported)", async () => {
      const pair = await es256Pair(false);
      expect(pair.privateKey.extractable).toBe(false);
      const browser = new Browser(dpopClient(pair));

      const { authorizeUrl, callbackRes } = await login(browser);

      expect(thumbprintOfUrl(authorizeUrl)).toBe(
        await thumbprintOf(pair.publicKey)
      );
      expect(callbackRes.status).toBe(307);
      const [proof] = proofsOf(tenant);
      expect(proof?.header.jwk).toMatchObject({ kty: "EC", crv: "P-256" });
    });

    it("signs the proofs with the private key of the pair", async () => {
      const pair = await es256Pair();
      const browser = new Browser(dpopClient(pair));

      await login(browser);

      const [proof] = proofsOf(tenant);
      expect(proof?.header.jwk).toEqual(await jose.exportJWK(pair.publicKey));
    });

    it("wins over the keys in the environment, even invalid ones", async () => {
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "invalid-private-key");
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", "invalid-public-key");
      const pair = await es256Pair();
      const browser = new Browser(dpopClient(pair));

      const res = await browser.get("/auth/login");

      expect(thumbprintOfUrl(locationOf(res))).toBe(
        await thumbprintOf(pair.publicKey)
      );
      expect(warned("Failed to load DPoP keypair")).toBe(false);
    });
  });

  describe("from AUTH0_DPOP_PRIVATE_KEY and AUTH0_DPOP_PUBLIC_KEY", () => {
    it("loads a PEM key pair and uses it for the login and the code exchange", async () => {
      const pair = await es256Pair();
      const pem = await pemOf(pair);
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pem.privateKey);
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pem.publicKey);
      const browser = new Browser(
        createClient({ useDPoP: true, dpopOptions: FAST_RETRY })
      );

      const { authorizeUrl, callbackRes } = await login(browser);

      const expected = await thumbprintOf(pair.publicKey);
      expect(thumbprintOfUrl(authorizeUrl)).toBe(expected);
      expect(callbackRes.status).toBe(307);
      const [proof] = proofsOf(tenant);
      expect(proof).toBeDefined();
      expect(await jose.calculateJwkThumbprint(proof!.header.jwk)).toBe(
        expected
      );
      expect(warnings()).toEqual([]);
    });

    it("loads the pair only once for many requests", async () => {
      const pem = await pemOf(await es256Pair());
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pem.privateKey);
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pem.publicKey);
      const browser = new Browser(createClient({ useDPoP: true }));

      const first = thumbprintOfUrl(
        locationOf(await browser.get("/auth/login"))
      );
      const second = thumbprintOfUrl(
        locationOf(await browser.get("/auth/login"))
      );

      expect(first).toBeTruthy();
      expect(second).toBe(first);
    });

    it("falls back to bearer and warns when the PEM is not a key", async () => {
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "invalid-private-key");
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", "invalid-public-key");
      const browser = new Browser(createClient({ useDPoP: true }));

      const { authorizeUrl, callbackRes } = await login(browser);

      expect(authorizeUrl.searchParams.has("dpop_jkt")).toBe(false);
      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].headers.has("dpop")).toBe(false);
      expect(
        warned("Failed to load DPoP keypair from environment variables")
      ).toBe(true);
    });

    it("falls back to bearer when the key is not an elliptic curve key", async () => {
      const { generateKeyPairSync } = await import("node:crypto");
      const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
      vi.stubEnv(
        "AUTH0_DPOP_PRIVATE_KEY",
        rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
      );
      vi.stubEnv(
        "AUTH0_DPOP_PUBLIC_KEY",
        rsa.publicKey.export({ type: "spki", format: "pem" }).toString()
      );
      const browser = new Browser(createClient({ useDPoP: true }));

      const res = await browser.get("/auth/login");

      expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
      expect(warned("must be an Elliptic Curve key")).toBe(true);
    });

    it("falls back to bearer when the curve is not P-256", async () => {
      const { generateKeyPairSync } = await import("node:crypto");
      const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
      vi.stubEnv(
        "AUTH0_DPOP_PRIVATE_KEY",
        p384.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
      );
      vi.stubEnv(
        "AUTH0_DPOP_PUBLIC_KEY",
        p384.publicKey.export({ type: "spki", format: "pem" }).toString()
      );
      const browser = new Browser(createClient({ useDPoP: true }));

      const res = await browser.get("/auth/login");

      expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
      expect(warned("must use P-256 curve")).toBe(true);
    });

    it("falls back to bearer when the public key does not belong to the private key", async () => {
      const one = await pemOf(await es256Pair());
      const other = await pemOf(await es256Pair());
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", one.privateKey);
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", other.publicKey);
      const browser = new Browser(createClient({ useDPoP: true }));

      const { authorizeUrl, callbackRes } = await login(browser);

      expect(authorizeUrl.searchParams.has("dpop_jkt")).toBe(false);
      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].headers.has("dpop")).toBe(false);
      expect(warned("DPoP key pair validation failed")).toBe(true);
    });

    it.each([
      ["only the public key", { AUTH0_DPOP_PUBLIC_KEY: "public" }],
      ["only the private key", { AUTH0_DPOP_PRIVATE_KEY: "private" }]
    ])(
      "falls back to bearer and warns when %s is set",
      async (_name, variables) => {
        const pem = await pemOf(await es256Pair());
        for (const [name, kind] of Object.entries(variables)) {
          vi.stubEnv(name, kind === "public" ? pem.publicKey : pem.privateKey);
        }
        const browser = new Browser(createClient({ useDPoP: true }));

        const res = await browser.get("/auth/login");

        expect(locationOf(res).searchParams.has("dpop_jkt")).toBe(false);
        expect(
          warned("useDPoP is set to true but dpopKeyPair is not provided")
        ).toBe(true);
      }
    );
  });

  describe("useDPoP without a key pair", () => {
    it("warns when the client is created and falls back to bearer", async () => {
      const browser = new Browser(createClient({ useDPoP: true }));

      expect(
        warned("useDPoP is set to true but dpopKeyPair is not provided")
      ).toBe(true);
      const { authorizeUrl, callbackRes } = await login(browser);
      expect(authorizeUrl.searchParams.has("dpop_jkt")).toBe(false);
      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].headers.has("dpop")).toBe(false);
    });

    // Differs from main: SM-7 the login token carries token_type "bearer" (main sets it only after
    // a refresh).
    it("keeps a bearer token in the session", async () => {
      const browser = new Browser(createClient({ useDPoP: true }));

      await login(browser);

      expect((await tokenOf(browser)).body.token_type).toBe("bearer");
    });

    it("does not warn when DPoP is off", async () => {
      createClient();

      expect(warned("dpopKeyPair")).toBe(false);
    });
  });

  describe("dpopOptions", () => {
    it("refuses a negative retry delay when DPoP is first used", async () => {
      const browser = new Browser(
        dpopClient(await es256Pair(), {
          dpopOptions: { retry: { delay: -1 } }
        })
      );

      const error = await browser.get("/auth/login").catch((e) => e);

      expect(error).toBeInstanceOf(Error);
      expect(error.message).toBe("Retry delay must be non-negative");
    });

    it("warns about a clock tolerance above the recommended maximum, and goes on", async () => {
      const browser = new Browser(
        dpopClient(await es256Pair(), {
          dpopOptions: { clockTolerance: 400, ...FAST_RETRY }
        })
      );

      const res = await browser.get("/auth/login");

      expect(res.status).toBe(307);
      expect(warned("clockTolerance of 400s exceeds recommended maximum")).toBe(
        true
      );
    });

    it("warns about a clock tolerance from AUTH0_DPOP_CLOCK_TOLERANCE too", async () => {
      vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "400");
      const browser = new Browser(dpopClient(await es256Pair()));

      await browser.get("/auth/login");

      expect(warned("clockTolerance of 400s exceeds recommended maximum")).toBe(
        true
      );
    });
  });

  describe("a key pair that cannot be used", () => {
    // The thumbprint cannot be computed from a public key that is not a CryptoKey.
    it("fails the login with a DPoPError (dpop_jkt_calculation_failed)", async () => {
      const browser = new Browser(
        createClient({
          useDPoP: true,
          dpopKeyPair: {
            privateKey: {} as CryptoKey,
            publicKey: {} as CryptoKey
          }
        })
      );

      const error = await browser.get("/auth/login").catch((e) => e);

      expect(error).toBeInstanceOf(DPoPError);
      expect(error.code).toBe(DPoPErrorCode.DPOP_JKT_CALCULATION_FAILED);
      expect(error.message).toContain("failed to calculate key thumbprint");
    });
  });
});

describe("DPoP at the code exchange", () => {
  it("sends a DPoP proof with the code and the client authentication", async () => {
    const pair = await es256Pair();
    const browser = new Browser(dpopClient(pair));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls).toHaveLength(1);
    const call = tenant.tokenCalls[0];
    expect(call.body.get("grant_type")).toBe("authorization_code");
    expect(call.body.get("code")).toBe("auth-code-1");
    expect(call.body.get("client_secret")).toBe("test-client-secret");
    expect(call.headers.get("dpop")).toBeTruthy();
  });

  it("builds the proof as RFC 9449 asks: dpop+jwt, ES256, the public JWK, method, URL, time, id", async () => {
    const pair = await es256Pair();
    const browser = new Browser(dpopClient(pair));
    const before = Math.floor(Date.now() / 1000);

    const { authorizeUrl } = await login(browser);

    const proof = proofOf(tenant.tokenCalls[0].headers.get("dpop"));
    expect(proof.header).toMatchObject({ typ: "dpop+jwt", alg: "ES256" });
    expect(proof.header.jwk).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(proof.header.jwk.d).toBeUndefined();
    expect(await jose.calculateJwkThumbprint(proof.header.jwk)).toBe(
      thumbprintOfUrl(authorizeUrl)
    );
    expect(proof.claims.htm).toBe("POST");
    expect(proof.claims.htu).toBe(`https://${tenant.domain}/oauth/token`);
    expect(proof.claims.iat).toBeGreaterThanOrEqual(before - 1);
    expect(proof.claims.iat).toBeLessThanOrEqual(before + 5);
    expect(proof.claims.jti).toMatch(/.{16,}/);
    // No access token yet, and no nonce before the server asks for one.
    expect(proof.claims.ath).toBeUndefined();
    expect(proof.claims.nonce).toBeUndefined();
  });

  it("uses a new proof id for every request", async () => {
    const browser = new Browser(dpopClient(await es256Pair()));

    await login(browser);
    await login(browser);

    const ids = proofsOf(tenant).map((proof) => proof?.claims.jti);
    expect(ids).toHaveLength(2);
    expect(ids[0]).not.toBe(ids[1]);
  });

  it("sends no proof when useDPoP is off", async () => {
    const browser = new Browser(createClient());

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls[0].headers.has("dpop")).toBe(false);
  });

  // Differs from main: SM-7 the login token carries its token_type (main sets it only after a
  // refresh).
  it("keeps a DPoP-bound token (token_type DPoP, cnf.jkt) in the session", async () => {
    const pair = await es256Pair();
    const bound = await boundAccessToken(await thumbprintOf(pair.publicKey));
    answerLoginAs("DPoP", { access_token: bound });
    const browser = new Browser(dpopClient(pair));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    const { body } = await tokenOf(browser);
    expect(body.token).toBe(bound);
    expect(body.token_type).toBe("dpop");
  });

  // Differs from main: SM-7 the login token carries token_type "bearer" (main sets it only after
  // a refresh).
  it("accepts a Bearer token when the tenant does not bind it (as Auth0 does today)", async () => {
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls[0].headers.has("dpop")).toBe(true);
    expect((await tokenOf(browser)).body.token_type).toBe("bearer");
  });

  it("completes a login that used PAR, with the proof on the token request", async () => {
    const par = enablePar(tenant);
    const pair = await es256Pair();
    const browser = new Browser(
      dpopClient(pair, { pushedAuthorizationRequests: true })
    );
    await browser.get("/auth/login");
    const state = par.bodies[0].get("state");

    const res = await browser.get(
      `/auth/callback?code=auth-code-1&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(tenant.tokenCalls).toHaveLength(1);
    expect(proofsOf(tenant)[0]?.header).toMatchObject({ typ: "dpop+jwt" });
    expect((await tokenOf(browser)).status).toBe(200);
  });
});

describe("the DPoP nonce (use_dpop_nonce) at the token endpoint", () => {
  it("retries the code exchange once with the nonce the tenant sent", async () => {
    const nonce = demandNonce(tenant, { nonce: "server_nonce_value_123" });
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(locationOf(callbackRes).pathname).toBe("/");
    expect(browser.cookieNames.some((n) => n.startsWith("__session"))).toBe(
      true
    );
    const proofs = proofsOf(tenant);
    expect(proofs).toHaveLength(2);
    expect(proofs[0]?.claims).not.toHaveProperty("nonce");
    expect(nonceOf(proofs[1])).toBe(nonce);
    // The retry is the same request with a new proof.
    expect(proofs[1]?.claims.jti).not.toBe(proofs[0]?.claims.jti);
    expect(proofs[1]?.claims.htm).toBe("POST");
    expect(proofs[1]?.claims.htu).toBe(`https://${tenant.domain}/oauth/token`);
    expect(tenant.tokenCalls[1].body.get("code")).toBe("auth-code-1");
    expect(tenant.tokenCalls[1].body.toString()).toBe(
      tenant.tokenCalls[0].body.toString()
    );
  });

  it("retries the code exchange of a login that used PAR", async () => {
    const par = enablePar(tenant);
    const nonce = demandNonce(tenant);
    const browser = new Browser(
      dpopClient(await es256Pair(), { pushedAuthorizationRequests: true })
    );
    await browser.get("/auth/login");
    const state = par.bodies[0].get("state");

    const res = await browser.get(
      `/auth/callback?code=auth-code-1&state=${state}`
    );

    expect(res.status).toBe(307);
    expect(tenant.tokenCalls).toHaveLength(2);
    expect(nonceOf(proofsOf(tenant)[1])).toBe(nonce);
  });

  it("retries only once: a tenant that refuses the nonce too ends the login", async () => {
    demandNonce(tenant, { always: true });
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
    expect(tenant.tokenCalls).toHaveLength(2);
    expect(
      browser.cookieNames.filter((n) => n.startsWith("__session"))
    ).toEqual([]);
  });

  it("does not retry another error", async () => {
    tenant.tokenResponse = () =>
      new Response(
        JSON.stringify({
          error: "invalid_grant",
          error_description: "bad code"
        }),
        { status: 400, headers: { "content-type": "application/json" } }
      );
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
    expect(tenant.tokenCalls).toHaveLength(1);
  });

  it("is not asked for when DPoP is off: the tenant's use_dpop_nonce is an error", async () => {
    // Without DPoP no proof is sent; the tenant's nonce error is just an error.
    tenant.tokenResponse = () =>
      new Response(JSON.stringify({ error: "use_dpop_nonce" }), {
        status: 400,
        headers: {
          "content-type": "application/json",
          "dpop-nonce": "server-nonce-1"
        }
      });
    const browser = new Browser(createClient());

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
    expect(tenant.tokenCalls).toHaveLength(1);
  });

  // Differs from main, recorded in the gap list of P2-dpop-and-mtls.md (no ID): dpopOptions.retry
  // delay and jitter have no engine option, so the code exchange retries at once; main waits the
  // delay.
  it("retries the code exchange at once: dpopOptions.retry.delay is not applied", async () => {
    demandNonce(tenant);
    const browser = new Browser(
      dpopClient(await es256Pair(), {
        dpopOptions: { retry: { delay: 800, jitter: false } }
      })
    );
    const started = Date.now();

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls).toHaveLength(2);
    expect(Date.now() - started).toBeLessThan(600);
  });

  describe("on the other token requests", () => {
    it("retries a refresh with the nonce", async () => {
      const pair = await es256Pair();
      const browser = new Browser(dpopClient(pair));
      answerLoginAs("DPoP", { expires_in: 600 });
      answerRefresh("DPoP");
      await login(browser);
      advance(700);
      const nonce = demandNonce(tenant, {
        only: (call) => call.body.get("grant_type") === "refresh_token"
      });

      const { status, body } = await tokenOf(browser);

      expect(status).toBe(200);
      expect(body.token).toBe("at-refreshed");
      const refreshes = callsOf("refresh_token");
      expect(refreshes).toHaveLength(2);
      expect(
        nonceOf(proofOf(refreshes[0].headers.get("dpop")))
      ).toBeUndefined();
      expect(nonceOf(proofOf(refreshes[1].headers.get("dpop")))).toBe(nonce);
    });

    it("retries a custom token exchange with the nonce", async () => {
      const browser = new Browser(dpopClient(await es256Pair()));
      const base = tenant.tokenResponse;
      tenant.tokenResponse = async (call) =>
        call.body.get("grant_type") ===
        "urn:ietf:params:oauth:grant-type:token-exchange"
          ? {
              access_token: "exchanged-token",
              token_type: "Bearer",
              expires_in: 3600
            }
          : base(call);
      const nonce = demandNonce(tenant);

      const result = await browser.client.customTokenExchange({
        subjectToken: "legacy-token",
        subjectTokenType: "urn:acme:legacy-token",
        audience: "https://api.example.com"
      });

      expect(result.accessToken).toBe("exchanged-token");
      expect(tenant.tokenCalls).toHaveLength(2);
      expect(nonceOf(proofsOf(tenant)[1])).toBe(nonce);
    });
  });
});

describe("DPoP at refresh", () => {
  it("sends a proof with the refresh token and keeps the DPoP token type", async () => {
    const pair = await es256Pair();
    const browser = new Browser(dpopClient(pair));
    answerLoginAs("DPoP", { expires_in: 600 });
    answerRefresh("DPoP");
    await login(browser);
    advance(700);

    const { status, body } = await tokenOf(browser);

    expect(status).toBe(200);
    expect(body).toMatchObject({ token: "at-refreshed", token_type: "dpop" });
    const [refresh] = callsOf("refresh_token");
    expect(refresh.body.get("refresh_token")).toBe("refresh-token-1");
    const proof = proofOf(refresh.headers.get("dpop"));
    expect(proof.header).toMatchObject({ typ: "dpop+jwt", alg: "ES256" });
    expect(proof.claims.htm).toBe("POST");
    expect(proof.claims.htu).toBe(`https://${tenant.domain}/oauth/token`);
    expect(await jose.calculateJwkThumbprint(proof.header.jwk)).toBe(
      await thumbprintOf(pair.publicKey)
    );
  });

  it("sends no proof on a refresh when DPoP is off", async () => {
    const browser = new Browser(createClient());
    answerLoginAs("Bearer", { expires_in: 600 });
    answerRefresh("Bearer");
    await login(browser);
    advance(700);

    const { status } = await tokenOf(browser);

    expect(status).toBe(200);
    expect(callsOf("refresh_token")[0].headers.has("dpop")).toBe(false);
  });

  it("falls back to bearer on a refresh when the key pair could not be loaded", async () => {
    vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "invalid-private-key");
    vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", "invalid-public-key");
    const browser = new Browser(createClient({ useDPoP: true }));
    answerLoginAs("Bearer", { expires_in: 600 });
    answerRefresh("Bearer");
    await login(browser);
    advance(700);

    const { status } = await tokenOf(browser);

    expect(status).toBe(200);
    expect(callsOf("refresh_token")[0].headers.has("dpop")).toBe(false);
  });
});

/** Signs the ID token of the login with an expiry `expiresIn` (relative to now, e.g. `-5 minutes`). */
function idTokenExpiring(expiresIn: string, tenantRef: FlowServer = tenant) {
  const base = tenantRef.tokenResponse;
  tenantRef.tokenResponse = async (call) => {
    const response = await base(call);
    if (response instanceof Response) {
      return response;
    }
    const { iss, aud, iat, exp, ...claims } = jose.decodeJwt(
      response.id_token as string
    );
    void iss;
    void aud;
    void iat;
    void exp;
    return {
      ...response,
      id_token: await tenantRef.idToken(claims, { expiresIn })
    };
  };
}

describe("DPoP clock options at the code exchange (LG-7)", () => {
  const withClock = async (dpopOptions: Record<string, unknown>) =>
    new Browser(
      dpopClient(await es256Pair(), {
        dpopOptions: { ...FAST_RETRY, ...dpopOptions }
      })
    );

  it("accepts an ID token that expired a little ago, within the default tolerance", async () => {
    idTokenExpiring("-20 seconds");
    const browser = await withClock({});

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
  });

  it("refuses an ID token that expired beyond the default tolerance", async () => {
    idTokenExpiring("-5 minutes");
    const browser = await withClock({});

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
    expect(
      browser.cookieNames.filter((n) => n.startsWith("__session"))
    ).toEqual([]);
  });

  // Differs from main: LG-7 clockTolerance is not applied at the code exchange (the engine's
  // 30 s); main accepts this token.
  it("does not apply dpopOptions.clockTolerance to the ID token", async () => {
    idTokenExpiring("-5 minutes");
    const browser = await withClock({ clockTolerance: 600 });

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
  });

  // Differs from main: LG-7 (same, with the variable).
  it("does not apply AUTH0_DPOP_CLOCK_TOLERANCE to the ID token", async () => {
    vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "600");
    idTokenExpiring("-5 minutes");
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
  });

  // Differs from main: LG-7 clockSkew is not applied at the code exchange; main treats the clock
  // as 400 s ahead, so it refuses this token.
  it("does not apply dpopOptions.clockSkew to the ID token", async () => {
    idTokenExpiring("100 seconds");
    const browser = await withClock({ clockSkew: 400 });

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
  });

  // Differs from main: LG-7 (same, with the variable).
  it("does not apply AUTH0_DPOP_CLOCK_SKEW to the ID token", async () => {
    vi.stubEnv("AUTH0_DPOP_CLOCK_SKEW", "400");
    idTokenExpiring("100 seconds");
    const browser = new Browser(dpopClient(await es256Pair()));

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
  });

  // Differs from main: LG-7 / E8 main applied the options from the constructor, with DPoP off too.
  it("does not apply the clock options when DPoP is off", async () => {
    idTokenExpiring("-5 minutes");
    const browser = new Browser(
      createClient({ dpopOptions: { clockTolerance: 600 } })
    );

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(500);
  });
});

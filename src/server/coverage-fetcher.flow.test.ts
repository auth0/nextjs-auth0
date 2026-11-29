import { HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  nextHeadersMock,
  releaseAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  answerRefreshGrants,
  dpopClaims,
  nonceChallenge,
  recordUrl
} from "../test/proxy-helpers.js";
import { generateDpopKeyPair } from "./index.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();
afterEach(() => {
  releaseAppRouterCookies();
  vi.unstubAllGlobals();
});

const API = "https://api.example.com";

async function loggedIn(options: Parameters<typeof createClient>[0] = {}) {
  const client = createClient(options);
  const browser = new Browser(client);
  await login(browser);
  return { client, browser };
}

describe("an empty URL", () => {
  it("is refused with a TypeError when there is a base URL, and nothing is sent", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/`);
    const fetcher = await client.createFetcher(browser.request("/"), {
      baseUrl: API
    });

    const error = await fetcher.fetchWithAuth("").catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).toBe(
      "`url` must be absolute or `baseUrl` non-empty."
    );
    expect(seen).toHaveLength(0);
  });
});

describe("the second argument of fetchWithAuth", () => {
  it("is taken as no init at all when it is null: a GET with the session's token", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(`${API}/data`, null as never);

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].method).toBe("GET");
    expect(seen[0].headers.get("authorization")).toBe("Bearer access-token-1");
  });
});

describe("the retry after a DPoP nonce challenge", () => {
  const dpopClient = async () =>
    loggedIn({
      useDPoP: true,
      dpopKeyPair: await generateDpopKeyPair(),
      dpopOptions: { retry: { delay: 5, jitter: false } }
    });

  it("throws the error of the retry as it is when it is not a nonce challenge", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`, (_s, n) =>
      n === 1 ? nonceChallenge() : HttpResponse.error()
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const error = await fetcher
      .fetchWithAuth(`${API}/data`, { audience: API })
      .catch((e) => e);

    expect(seen).toHaveLength(2);
    expect(error).toBeInstanceOf(Error);
    expect(error.message).not.toMatch(/DPoP nonce error persisted/);
    // The retry carried the nonce the API had sent.
    expect(dpopClaims(seen[1].headers.get("dpop")).nonce).toBe(
      "server_nonce_123"
    );
  });

  it("throws a challenge that is not about the nonce with its own code, not the persisted-nonce error", async () => {
    const { client, browser } = await dpopClient();
    answerRefreshGrants(tenant, { tokenType: "DPoP" });
    const seen = recordUrl(tenant, "get", `${API}/data`, (_s, n) =>
      n === 1
        ? nonceChallenge()
        : new HttpResponse(JSON.stringify({ error: "invalid_token" }), {
            status: 401,
            headers: {
              "www-authenticate": 'DPoP error="invalid_token"',
              "content-type": "application/json"
            }
          })
    );
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const error = await fetcher
      .fetchWithAuth(`${API}/data`, { audience: API })
      .catch((e) => e);

    expect(seen).toHaveLength(2);
    expect(error.code).toBe("OAUTH_WWW_AUTHENTICATE_CHALLENGE");
    expect(error.message).not.toMatch(/DPoP nonce error persisted/);
  });
});

describe("the fetch it uses when none is given", () => {
  it("is the global fetch outside a browser", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const fetcher = await client.createFetcher(browser.request("/"), {});

    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
  });

  // The fetcher is also built where there is a `window` (the code is shared with browser bundles):
  // it uses that window's fetch, bound to it.
  it("is the fetch of the window when there is one", async () => {
    const { client, browser } = await loggedIn();
    const seen = recordUrl(tenant, "get", `${API}/data`);
    const globalFetch = globalThis.fetch;
    const windowFetch = vi.fn(function (this: unknown, ...args: unknown[]) {
      calls.push(this);
      return (globalFetch as (...a: unknown[]) => Promise<Response>)(...args);
    });
    const calls: unknown[] = [];
    const fakeWindow = { fetch: windowFetch };
    vi.stubGlobal("window", fakeWindow);

    const fetcher = await client.createFetcher(browser.request("/"), {});
    const res = await fetcher.fetchWithAuth(`${API}/data`);

    expect(res.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(windowFetch).toHaveBeenCalledTimes(1);
    expect(calls[0]).toBe(fakeWindow);
  });
});

describe("telemetry", () => {
  // The SDK's own headers are for requests to Auth0: an API that is not Auth0 does not get them.
  it.each([
    ["on", true],
    ["off", false]
  ])(
    "sends no Auth0-Client header to the API with enableTelemetry %s",
    async (_name, enableTelemetry) => {
      const { client, browser } = await loggedIn({ enableTelemetry });
      const seen = recordUrl(tenant, "get", `${API}/data`);
      const fetcher = await client.createFetcher(browser.request("/"), {});

      await fetcher.fetchWithAuth(`${API}/data`);

      expect(seen).toHaveLength(1);
      expect(seen[0].headers.get("auth0-client")).toBeNull();
      expect(seen[0].headers.get("authorization")).toBe(
        "Bearer access-token-1"
      );
    }
  );
});

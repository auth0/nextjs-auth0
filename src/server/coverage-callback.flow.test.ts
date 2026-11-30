import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  callback,
  onCallbackSpy,
  sessionOf,
  startLogin
} from "../test/callback-helpers.js";
import { es256Pair, proofOf } from "../test/dpop-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import { answerStart, PW } from "../test/passwordless-helpers.js";
import type { SessionData } from "../types/index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();

const defaultTokenResponse = tenant.tokenResponse;
beforeEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
});
afterEach(() => vi.restoreAllMocks());

/** An in-memory `SessionDataStore`, whose `set` can be made to fail. */
function memoryStore() {
  const rows = new Map<string, SessionData>();
  const store = {
    rows,
    get: vi.fn(async (id: string) => rows.get(id) ?? null),
    set: vi.fn(async (id: string, session: SessionData) => {
      rows.set(id, session);
    }),
    delete: vi.fn(async (id: string) => {
      rows.delete(id);
    })
  };
  return store;
}

/** What the token endpoint answers with the n-th call: distinct tokens for each login. */
function numberedTokens() {
  let n = 0;
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    n += 1;
    return {
      ...((await base(call)) as Record<string, unknown>),
      access_token: `access-token-${n}`,
      refresh_token: `refresh-token-${n}`
    };
  };
}

/** The message a popup page posts to the opener. */
function popupMessage(html: string) {
  const match = html.match(
    /postMessage\((\{.*?\}), window\.location\.origin\)/
  );
  if (!match) throw new Error(`No postMessage in the page: ${html}`);
  return JSON.parse(match[1]);
}

const popupLogin = (browser: Browser, query: Record<string, string> = {}) =>
  login(browser, { query: { challengeMode: "popup", ...query } });

describe("Enterprise Connect", () => {
  const enterprise = (extra: Record<string, unknown> = {}) => ({
    onCallback: onCallbackSpy("/welcome") as never,
    enterpriseConnect: true as const,
    ...extra
  });

  it("gives onCallback the domain and issuer of the login in resolver mode", async () => {
    const onCallback = onCallbackSpy("/welcome");
    const browser = new Browser(
      createClient(
        enterprise({ onCallback, domain: async () => tenant.domain }) as never
      )
    );

    await login(browser);

    expect(onCallback).toHaveBeenCalledTimes(1);
    const session = onCallback.mock.calls[0][2] as SessionData;
    expect(session.internal.mcd).toEqual({
      domain: tenant.domain,
      issuer: tenant.issuer
    });
  });

  it("gives onCallback no domain of the login in single domain mode", async () => {
    const onCallback = onCallbackSpy("/welcome");
    const browser = new Browser(
      createClient(enterprise({ onCallback }) as never)
    );

    await login(browser);

    const session = onCallback.mock.calls[0][2] as SessionData;
    expect(session.internal.mcd).toBeUndefined();
  });

  it("lets the error of onCallback reach the app, and does not call it again with that error", async () => {
    const onCallback = vi.fn(async () => {
      throw new Error("hook boom");
    });
    const browser = new Browser(
      createClient(enterprise({ onCallback }) as never)
    );
    const state = await startLogin(browser);

    await expect(callback(browser, state)).rejects.toThrow("hook boom");

    expect(onCallback).toHaveBeenCalledTimes(1);
    expect((onCallback.mock.calls as unknown[][])[0][0]).toBeNull();
    expect(
      browser.cookieNames.filter((n) => n.startsWith("__session"))
    ).toEqual([]);
  });
});

describe("a failure that is not an SDK error", () => {
  const failingStore = () => {
    const store = memoryStore();
    store.set.mockImplementation(async () => {
      throw new Error("store is down");
    });
    return store;
  };

  it("reaches the app as thrown when the session cannot be saved", async () => {
    const onCallback = onCallbackSpy();
    const browser = new Browser(
      createClient({
        sessionStore: failingStore(),
        onCallback: onCallback as never
      })
    );
    const state = await startLogin(browser);

    const error = await callback(browser, state).catch((e) => e);

    expect(error).toBeInstanceOf(Error);
    expect(error.message).toBe("store is down");
    // The hook saw the session before the save, and was not called for this error.
    expect(onCallback).toHaveBeenCalledTimes(1);
    expect(onCallback.mock.calls[0][0]).toBeNull();
  });

  it("reaches the app as thrown when a popup login's session cannot be saved", async () => {
    const onCallback = onCallbackSpy();
    const browser = new Browser(
      createClient({
        sessionStore: failingStore(),
        onCallback: onCallback as never
      })
    );
    const state = await startLogin(browser, { challengeMode: "popup" });

    const error = await callback(browser, state).catch((e) => e);

    expect(error).toBeInstanceOf(Error);
    expect(error.message).toBe("store is down");
    expect(onCallback.mock.calls.every(([e]) => e === null)).toBe(true);
  });
});

describe("a popup login", () => {
  it("sends a DPoP proof with the code exchange when DPoP is on", async () => {
    const keyPair = await es256Pair();
    const browser = new Browser(
      createClient({
        useDPoP: true,
        dpopKeyPair: keyPair,
        dpopOptions: { retry: { delay: 5, jitter: false } }
      })
    );

    const { callbackRes } = await popupLogin(browser);

    expect(popupMessage(await callbackRes.text())).toMatchObject({
      success: true
    });
    expect(tenant.tokenCalls).toHaveLength(1);
    const proof = proofOf(tenant.tokenCalls[0].headers.get("dpop"));
    expect(proof.claims.htm).toBe("POST");
    expect(proof.header.typ).toBe("dpop+jwt");
  });

  it("keeps the other audiences when it replaces the entry of one of them", async () => {
    numberedTokens();
    const browser = new Browser(createClient());
    await login(browser);
    await popupLogin(browser, { audience: "https://a.example.com" });
    await popupLogin(browser, { audience: "https://b.example.com" });

    await popupLogin(browser, { audience: "https://a.example.com" });

    const session = (await sessionOf(browser))!;
    expect(
      session.accessTokens!.map((t) => [t.audience, t.accessToken])
    ).toEqual([
      ["https://a.example.com", "access-token-4"],
      ["https://b.example.com", "access-token-3"]
    ]);
    expect(session.tokenSet.accessToken).toBe("access-token-1");
  });
});

describe("a callback whose transaction cookie cannot be read", () => {
  it("is an invalid state, and asks Auth0 for nothing", async () => {
    const onCallback = onCallbackSpy();
    const browser = new Browser(
      createClient({ onCallback: onCallback as never })
    );
    browser.cookies.set("__txn_abc", "not-a-valid-transaction");

    const res = await callback(browser, "abc");

    expect(res.status).toBe(307);
    const [error] = onCallback.mock.calls[0] as unknown as [
      { code: string; name: string }
    ];
    expect(error.name).toBe("InvalidStateError");
    expect(tenant.tokenCalls).toEqual([]);
  });
});

describe("a callback on a client whose tenant's discovery document cannot be read", () => {
  // Differs from main, not recorded: TP-COV-1 main exchanges the code at the configured domain and
  // fails with DiscoveryError; the branch exchanges it at the domain stored in the transaction
  // (SM-15 records the same engine rule for a stored session).
  // The issuer check asks the configured tenant for its metadata. When that fails, the check lets
  // the request through, and the code is exchanged with the tenant the login started on.
  it("does not refuse the callback as a wrong issuer: the login finishes on the tenant it started on", async () => {
    const first = new Browser(createClient());
    const state = await startLogin(first);
    const down = tenant.newDomain();
    tenant.server.use(
      http.get(
        `https://${down}/.well-known/openid-configuration`,
        () => new HttpResponse(null, { status: 500 })
      )
    );
    const onCallback = onCallbackSpy("/done");
    const second = new Browser(
      createClient({ domain: down, onCallback: onCallback as never })
    );
    for (const [name, value] of first.cookies) second.cookies.set(name, value);

    const res = await callback(second, state);

    expect(tenant.requests).toContain(
      `GET https://${down}/.well-known/openid-configuration`
    );
    expect(res.status).toBe(307);
    expect(new URL(res.headers.get("location")!).pathname).toBe("/done");
    expect(onCallback).toHaveBeenCalledTimes(1);
    expect(onCallback.mock.calls[0][0]).toBeNull();
    expect(tenant.tokenCalls).toHaveLength(1);
    expect(tenant.requests).toContain(`POST ${tenant.issuer}oauth/token`);
    expect((await sessionOf(second))?.user.sub).toBe(FLOW.sub);
  });
});

describe("the fixed transaction cookie when parallel transactions are on", () => {
  /** A login started without parallel transactions: no state in the authorize URL. */
  async function startSequentialLogin() {
    const sequential = new Browser(
      createClient({ enableParallelTransactions: false })
    );
    const res = await sequential.get("/auth/login");
    expect(
      new URL(res.headers.get("location")!).searchParams.has("state")
    ).toBe(false);
    expect(sequential.cookieNames).toContain("__txn_");
    return sequential;
  }

  // Differs from main: TS-4 with parallel transactions off, main sends `state` in the authorize URL
  // (the precondition below); the rest of the test passes on main.
  it("is not taken for a login in progress: a regular login's transaction is not a magic link", async () => {
    const onCallback = onCallbackSpy();
    const sequential = await startSequentialLogin();
    const parallel = new Browser(
      createClient({ onCallback: onCallback as never })
    );
    for (const [name, value] of sequential.cookies) {
      parallel.cookies.set(name, value);
    }

    await callback(parallel, "made-up-state");

    expect(onCallback).toHaveBeenCalledTimes(1);
    const [error] = onCallback.mock.calls[0] as unknown as [{ name: string }];
    expect(error.name).toBe("InvalidStateError");
    expect(tenant.tokenCalls).toEqual([]);
  });

  it("does not finish a magic link whose transaction was stored without parallel transactions", async () => {
    const calls = answerStart(tenant);
    const onCallback = onCallbackSpy();
    const sequential = new Browser(
      createClient({ enableParallelTransactions: false })
    );
    const started = await sequential.post("/auth/passwordless/start", {
      connection: "email",
      email: PW.email,
      send: "link"
    });
    expect(started.status).toBe(204);
    const state = calls[0].body?.authParams.state as string;
    expect(sequential.cookieNames).toEqual(["__txn_"]);
    const parallel = new Browser(
      createClient({ onCallback: onCallback as never })
    );
    for (const [name, value] of sequential.cookies) {
      parallel.cookies.set(name, value);
    }

    await callback(parallel, state);

    const [error] = onCallback.mock.calls[0] as unknown as [{ name: string }];
    expect(error.name).toBe("InvalidStateError");
    expect(tenant.tokenCalls).toEqual([]);
    expect(await sessionOf(parallel)).toBeNull();
  });
});

describe("the iss of a callback in resolver mode", () => {
  // An `iss` that is not a domain at all is a wrong issuer, as one of another domain is.
  it.each([
    ["has a space in the host", "https://bad host/"],
    ["is not a host", "!!!"]
  ])("refuses an iss that %s, before asking for tokens", async (_name, iss) => {
    const browser = new Browser(
      createClient({ domain: async () => tenant.domain })
    );
    const state = await startLogin(browser);

    const res = await callback(browser, state, { iss });

    expect(res.status).toBe(500);
    expect(await res.text()).toBe(
      "An error occurred during the authorization flow."
    );
    expect(tenant.tokenCalls).toHaveLength(0);
  });
});

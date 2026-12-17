import { afterEach, describe, expect, it, vi } from "vitest";

import {
  answerRefreshWith,
  LOGIN_SCOPE,
  nextHeadersMock,
  tokenBody
} from "../test/access-token-helpers.js";
import { withBrowser } from "../test/connected-accounts-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import type { SessionData, SessionDataStore } from "../types/index.js";

// How many times a call reads the app's `SessionDataStore`. Each read of a stateful store is a
// round trip to the app's database, so these numbers are pinned.
//
// A refresh reads it three more times than a cached token, on purpose, all in the engine:
// - after the refresh, to find out whether a logout deleted the session in the meantime
// - after `beforeSessionSaved`, to find out whether the session changed under the hook
// - before the write, to find out whether the row still exists, so a logout is not undone. A store
//   with `update()` does this in one atomic call instead, and that read goes away.
// The SDK reads the session once itself, for its checks, and hands that read to the engine's first
// read of the same call, so the row is not read twice in a row.

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();
const defaultLogin = tenant.tokenResponse;

afterEach(() => {
  vi.useRealTimers();
});

function countingStore({ withUpdate }: { withUpdate: boolean }) {
  const rows = new Map<string, SessionData>();
  const counts = { get: 0, set: 0, update: 0, delete: 0 };
  const store: SessionDataStore = {
    get: async (id) => {
      counts.get++;
      return rows.get(id) ?? null;
    },
    set: async (id, session) => {
      counts.set++;
      rows.set(id, session);
    },
    delete: async (id) => {
      counts.delete++;
      rows.delete(id);
    },
    ...(withUpdate && {
      update: async (id: string, session: SessionData) => {
        counts.update++;
        if (!rows.has(id)) return false;
        rows.set(id, session);
        return true;
      }
    })
  };
  return {
    rows,
    counts,
    store,
    reset: () => {
      counts.get = counts.set = counts.update = counts.delete = 0;
    }
  };
}

async function signedIn({ withUpdate = false } = {}) {
  // Short-lived tokens, so moving the clock makes the next call refresh.
  answerRefreshWith(
    tenant,
    async (call) => ({
      ...((await defaultLogin(call)) as object),
      expires_in: 600
    }),
    (r) =>
      tokenBody({
        accessToken: `at-${r.count}`,
        scope: r.scope ?? LOGIN_SCOPE,
        expiresIn: 600
      })
  );
  const kit = countingStore({ withUpdate });
  const auth0 = createClient({ sessionStore: kit.store });
  const browser = new Browser(auth0);
  await login(browser);
  kit.reset();
  return { ...kit, auth0, browser };
}

function advance(seconds: number) {
  if (!vi.isFakeTimers()) {
    vi.useFakeTimers({ toFake: ["Date"] });
  }
  vi.setSystemTime(Date.now() + seconds * 1000);
}

describe("reads of a stateful session store", () => {
  it("reads the session once to serve a token from it, and writes nothing", async () => {
    const { browser, counts } = await signedIn();

    const res = await browser.get("/auth/access-token");

    expect((await res.json()).token).toBe("access-token-1");
    expect(counts).toEqual({ get: 1, set: 0, update: 0, delete: 0 });
  });

  it("reads the session once for getSession()", async () => {
    const { auth0, browser, counts } = await signedIn();

    await auth0.getSession(browser.request("/"));

    expect(counts.get).toBe(1);
  });

  it("reads the session once to serve a connection token from it", async () => {
    const { auth0, browser, counts, reset } = await signedIn();
    const connectionToken = () =>
      withBrowser(browser, (req, res) =>
        auth0.getAccessTokenForConnection(
          { connection: "google-oauth2" },
          req,
          res
        )
      );
    await connectionToken();
    reset();

    await connectionToken();

    expect(counts.get).toBe(1);
    expect(counts.set).toBe(0);
  });

  it("reads the session once to log out, and deletes it", async () => {
    const { browser, counts } = await signedIn();

    const res = await browser.get("/auth/logout");

    expect(res.status).toBe(307);
    expect(counts).toEqual({ get: 1, set: 0, update: 0, delete: 1 });
  });

  it("reads it once per call for several calls in a row, and sees what the store holds each time", async () => {
    const { browser, counts } = await signedIn();

    await browser.get("/auth/access-token");
    await browser.get("/auth/access-token");
    await browser.get("/auth/access-token");

    expect(counts.get).toBe(3);
  });

  it("refreshes with three reads in the engine and one in the SDK, and writes with a read when the store has no update()", async () => {
    const { browser, counts } = await signedIn({ withUpdate: false });
    advance(700);

    const res = await browser.get("/auth/access-token");

    expect((await res.json()).token).toBe("at-1");
    // SDK 1, after the refresh 1, after the hook 1, before the write 1. The engine's first read
    // is the SDK's.
    expect(counts).toEqual({ get: 4, set: 1, update: 0, delete: 0 });
  });

  it("saves a refresh with update(), which removes the read before the write", async () => {
    const { browser, counts } = await signedIn({ withUpdate: true });
    advance(700);

    const res = await browser.get("/auth/access-token");

    expect((await res.json()).token).toBe("at-1");
    expect(counts).toEqual({ get: 3, set: 0, update: 1, delete: 0 });
  });

  describe("the session handed to the engine", () => {
    it("is not kept for the next call: a session deleted between two calls is gone for the second", async () => {
      const { browser, rows, counts } = await signedIn();
      const first = await browser.get("/auth/access-token");
      expect(first.status).toBe(200);

      rows.clear();
      counts.get = 0;
      const second = await browser.get("/auth/access-token");

      expect(second.status).toBe(401);
      expect(counts.get).toBeGreaterThan(0);
    });

    it("does not hide a logout that lands during the refresh: the engine's later reads go to the store", async () => {
      const { browser, rows, store, counts } = await signedIn({
        withUpdate: true
      });
      advance(700);
      const original = store.get;
      let reads = 0;
      store.get = async (id) => {
        reads++;
        // Reads of this call: 1 is the SDK's, handed to the engine; 2 is the engine's check after
        // the refresh answer came back. The logout landed before it.
        if (reads === 2) rows.clear();
        return original(id);
      };

      await browser.get("/auth/access-token");

      // The engine read the store, found no session, and did not save one over the logout. If the
      // first read had been served again, it would have written the session back.
      expect(rows.size).toBe(0);
      expect(counts.update).toBe(0);
      expect(counts.set).toBe(0);
    });
  });
});

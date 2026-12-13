import { afterEach, describe, expect, it, vi } from "vitest";

import {
  Browser,
  createClient,
  isolateEnvironment,
  locationOf,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import type { SessionData } from "../types/index.js";

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn().mockResolvedValue({ getAll: () => [] })
}));

const tenant = setupFlowServer();
isolateEnvironment();
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const nowSeconds = () => Math.floor(Date.now() / 1000);

describe("a stateful session whose ceiling is reached", () => {
  /** A store whose delete fails. */
  function brokenDeleteStore() {
    const rows = new Map<string, SessionData>();
    return {
      rows,
      get: vi.fn(async (id: string) => rows.get(id) ?? null),
      set: vi.fn(async (id: string, session: SessionData) => {
        rows.set(id, session);
      }),
      delete: vi.fn(async (id: string): Promise<void> => {
        void id;
        throw new Error("store is down");
      })
    };
  }

  it("reads as no session and warns when the stored row cannot be deleted", async () => {
    tenant.idTokenClaims = { session_expiry: nowSeconds() + 120 };
    const store = brokenDeleteStore();
    const browser = new Browser(createClient({ sessionStore: store }));
    await login(browser);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 100 * 1000);
    const session = await browser.client.getSession(browser.request("/"));

    expect(session).toBeNull();
    await vi.waitFor(() =>
      expect(warn).toHaveBeenCalledWith(
        "[auth0] Failed to delete session on ceiling expiry:",
        expect.objectContaining({ message: "store is down" })
      )
    );
    expect(store.delete).toHaveBeenCalledTimes(1);
    // The row is still there: the delete failed.
    expect(store.rows.size).toBe(1);
  });

  it("does not warn when the delete works", async () => {
    tenant.idTokenClaims = { session_expiry: nowSeconds() + 120 };
    const store = brokenDeleteStore();
    store.delete.mockImplementation(async () => undefined);
    const browser = new Browser(createClient({ sessionStore: store }));
    await login(browser);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 100 * 1000);
    await browser.client.getSession(browser.request("/"));

    await vi.waitFor(() => expect(store.delete).toHaveBeenCalledTimes(1));
    expect(warn).not.toHaveBeenCalled();
  });
});

describe("a path that starts with the base path twice", () => {
  // Next.js takes the base path out of `nextUrl.pathname`, so `/base-path/base-path/auth/login` reaches
  // the SDK as `/base-path/auth/login`. The SDK takes a leading base path off again (as main does),
  // so this path is the login route.
  it("is routed as the route without the base path", async () => {
    const browser = new Browser(createClient(), undefined, "/base-path");

    const res = await browser.get("/base-path/auth/login");

    expect(res.status).toBe(307);
    expect(locationOf(res).origin).toBe(`https://${tenant.domain}`);
    expect(locationOf(res).pathname).toBe("/authorize");
  });

  it("is the root of the app when nothing is left after the base path", async () => {
    const browser = new Browser(createClient(), undefined, "/base-path");

    const res = await browser.get("/base-path");

    // No route is `/`: the request goes on to the app.
    expect(res.headers.get("x-middleware-next")).toBe("1");
    expect(res.headers.get("location")).toBeNull();
  });

  it("keeps a path that does not start with the base path as it is", async () => {
    const browser = new Browser(createClient(), undefined, "/base-path");

    const res = await browser.get("/auth/login");

    expect(res.status).toBe(307);
    expect(locationOf(res).pathname).toBe("/authorize");
  });
});

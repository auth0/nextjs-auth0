import { NextRequest, NextResponse } from "next/server.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  PagesRouterRequest,
  PagesRouterResponse
} from "../../types/index.js";
import type { CookieContext } from "./context.js";

const jar = vi.hoisted(() => ({
  cookies: vi.fn(),
  headers: vi.fn()
}));
vi.mock("next/headers.js", () => jar);

const { withCallContext } = await import("./call-context.js");

const liveJar = (values: Record<string, string> = {}) => {
  const store = new Map(Object.entries(values));
  return {
    get: vi.fn((name: string) =>
      store.has(name) ? { name, value: store.get(name)! } : undefined
    ),
    getAll: vi.fn(() => [...store].map(([name, value]) => ({ name, value }))),
    has: vi.fn((name: string) => store.has(name)),
    set: vi.fn(),
    delete: vi.fn()
  };
};

const pagesReq = (): PagesRouterRequest =>
  ({
    headers: { cookie: "a=1", host: "app.example.com" },
    url: "/page"
  }) as unknown as PagesRouterRequest;

const pagesRes = () =>
  ({
    setHeader: vi.fn(),
    appendHeader: vi.fn()
  }) as unknown as PagesRouterResponse & {
    appendHeader: ReturnType<typeof vi.fn>;
  };

describe("withCallContext", () => {
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    jar.cookies.mockReset();
    jar.headers.mockReset();
    jar.headers.mockResolvedValue(new Headers());
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    warn.mockRestore();
  });

  describe("App Router, no request or response (a Server Component, Action or Route Handler)", () => {
    it("runs with the shared `cookies()` store and ignores refused writes by default", async () => {
      const store = liveJar({ a: "1" });
      jar.cookies.mockResolvedValue(store);
      let seen: CookieContext | undefined;

      const result = await withCallContext(
        undefined,
        undefined,
        async (ctx) => {
          seen = ctx;
          return "done";
        }
      );

      expect(result).toBe("done");
      expect(seen!.reqCookies).toBe(store);
      expect(seen!.resCookies).toBe(store);
      expect(seen!.ignoreWriteErrors).toBe(true);
    });

    it("lets a refused write throw when ignoreWriteErrors is false (MFA verify)", async () => {
      jar.cookies.mockResolvedValue(liveJar());
      let seen: CookieContext | undefined;

      await withCallContext(
        undefined,
        undefined,
        async (ctx) => {
          seen = ctx;
        },
        { ignoreWriteErrors: false }
      );

      expect(seen).not.toHaveProperty("ignoreWriteErrors");
    });

    it("warns in development when a write was refused, so the lost token set is noticed", async () => {
      vi.stubEnv("NODE_ENV", "development");
      jar.cookies.mockResolvedValue(liveJar());

      await withCallContext(undefined, undefined, async (ctx) => {
        ctx.writeFailed = true;
      });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("Failed to persist the updated token set")
      );
    });

    it("does not warn outside development", async () => {
      vi.stubEnv("NODE_ENV", "production");
      jar.cookies.mockResolvedValue(liveJar());

      await withCallContext(undefined, undefined, async (ctx) => {
        ctx.writeFailed = true;
      });

      expect(warn).not.toHaveBeenCalled();
    });

    it("does not warn when every write worked", async () => {
      vi.stubEnv("NODE_ENV", "development");
      jar.cookies.mockResolvedValue(liveJar());

      await withCallContext(undefined, undefined, async () => {});

      expect(warn).not.toHaveBeenCalled();
    });

    it("still warns when the call itself throws, and rethrows", async () => {
      vi.stubEnv("NODE_ENV", "development");
      jar.cookies.mockResolvedValue(liveJar());

      await expect(
        withCallContext(undefined, undefined, async (ctx) => {
          ctx.writeFailed = true;
          throw new Error("boom");
        })
      ).rejects.toThrow("boom");
      expect(warn).toHaveBeenCalledTimes(1);
    });
  });

  describe("a request without a response", () => {
    it("reads the session from the request and writes to `cookies()`", async () => {
      const store = liveJar();
      jar.cookies.mockResolvedValue(store);
      const req = new NextRequest("https://app.example.com/p", {
        headers: { cookie: "a=1" }
      });
      let seen: CookieContext | undefined;

      await withCallContext(req, undefined, async (ctx) => {
        seen = ctx;
      });

      expect(seen!.reqCookies.get("a")?.value).toBe("1");
      expect(seen!.resCookies).toBe(store);
      expect(seen!.ignoreWriteErrors).toBe(true);
    });

    it("drops the writes when `cookies()` is not available (the Pages Router), and warns in development", async () => {
      vi.stubEnv("NODE_ENV", "development");
      jar.cookies.mockRejectedValue(new Error("outside a request scope"));

      await withCallContext(pagesReq(), undefined, async (ctx) => {
        ctx.resCookies!.set("lost", "1");
      });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("Failed to persist the updated token set")
      );
    });

    it("does not warn about dropped writes outside development", async () => {
      vi.stubEnv("NODE_ENV", "production");
      jar.cookies.mockRejectedValue(new Error("outside a request scope"));

      await withCallContext(pagesReq(), undefined, async (ctx) => {
        ctx.resCookies!.set("lost", "1");
      });

      expect(warn).not.toHaveBeenCalled();
    });
  });

  describe("middleware (a request and a NextResponse)", () => {
    it("reads from the request and writes to the response", async () => {
      const req = new NextRequest("https://app.example.com/p", {
        headers: { cookie: "a=1" }
      });
      const res = NextResponse.next();
      let seen: CookieContext | undefined;

      await withCallContext(req, res, async (ctx) => {
        seen = ctx;
      });

      expect(seen!.reqCookies.get("a")?.value).toBe("1");
      expect(seen!.resCookies).toBe(res.cookies);
      expect(jar.cookies).not.toHaveBeenCalled();
    });

    it("accepts a plain Request", async () => {
      const req = new Request("https://app.example.com/p", {
        headers: { cookie: "a=1" }
      });
      const res = NextResponse.next();
      let seen: CookieContext | undefined;

      await withCallContext(req as never, res, async (ctx) => {
        seen = ctx;
      });

      expect(seen!.reqCookies.get("a")?.value).toBe("1");
      expect(seen!.resCookies).toBe(res.cookies);
    });
  });

  describe("Pages Router (a request and a response)", () => {
    it("reads the request's cookies and appends what was written as `Set-Cookie`", async () => {
      const res = pagesRes();
      let seenCookie: string | undefined;

      await withCallContext(pagesReq(), res, async (ctx) => {
        seenCookie = ctx.reqCookies.get("a")?.value;
        ctx.resCookies!.set("written", "1", { path: "/" });
      });

      expect(seenCookie).toBe("1");
      expect(res.appendHeader).toHaveBeenCalledTimes(1);
      expect(res.appendHeader.mock.calls[0][0]).toBe("set-cookie");
      expect(res.appendHeader.mock.calls[0][1]).toContain("written=1");
    });

    it("appends nothing when nothing was written", async () => {
      const res = pagesRes();

      await withCallContext(pagesReq(), res, async () => {});

      expect(res.appendHeader).not.toHaveBeenCalled();
    });

    it("appends what was written even when the call then throws", async () => {
      const res = pagesRes();

      await expect(
        withCallContext(pagesReq(), res, async (ctx) => {
          ctx.resCookies!.set("written", "1");
          throw new Error("boom");
        })
      ).rejects.toThrow("boom");

      expect(res.appendHeader).toHaveBeenCalledTimes(1);
    });

    it("gives the request's URL and headers to the call", async () => {
      let seen: CookieContext | undefined;

      await withCallContext(pagesReq(), pagesRes(), async (ctx) => {
        seen = ctx;
      });

      expect(seen!.url?.href).toBe("https://app.example.com/page");
      expect(seen!.headers?.get("host")).toBe("app.example.com");
    });
  });

  it("returns what the call returns, in every form", async () => {
    jar.cookies.mockResolvedValue(liveJar());

    expect(await withCallContext(undefined, undefined, async () => 1)).toBe(1);
    expect(
      await withCallContext(
        new NextRequest("https://app.example.com/"),
        NextResponse.next(),
        async () => 2
      )
    ).toBe(2);
    expect(await withCallContext(pagesReq(), pagesRes(), async () => 3)).toBe(
      3
    );
  });
});

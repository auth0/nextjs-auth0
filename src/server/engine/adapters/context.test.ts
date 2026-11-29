import { NextRequest, NextResponse } from "next/server.js";
import { RequestCookies } from "@edge-runtime/cookies";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { PagesRouterRequest } from "../../types/index.js";

const jar = vi.hoisted(() => ({
  cookies: vi.fn(),
  headers: vi.fn()
}));
vi.mock("next/headers.js", () => jar);

const {
  copyToCookieStore,
  middlewareContext,
  readContext,
  requestContext,
  sharedJarContext
} = await import("./context.js");

const liveJar = (values: Record<string, string> = {}) => {
  const store = new Map(Object.entries(values));
  return {
    get: vi.fn((name: string) =>
      store.has(name) ? { name, value: store.get(name)! } : undefined
    ),
    getAll: vi.fn(() => [...store].map(([name, value]) => ({ name, value }))),
    has: vi.fn((name: string) => store.has(name)),
    set: vi.fn((...args: unknown[]) => {
      const first = args[0];
      if (typeof first === "string") store.set(first, String(args[1]));
      else store.set((first as any).name, (first as any).value);
    }),
    delete: vi.fn((name: string) => store.delete(name))
  };
};

const pagesReq = (extra: Record<string, unknown> = {}): PagesRouterRequest =>
  ({
    headers: {
      cookie: "a=1; b=2",
      host: "app.example.com",
      "x-forwarded-proto": "http"
    },
    url: "/page?x=1",
    ...extra
  }) as unknown as PagesRouterRequest;

describe("context", () => {
  beforeEach(() => {
    jar.cookies.mockReset();
    jar.headers.mockReset();
  });

  describe("middlewareContext", () => {
    it("reads from the request and writes to the response", () => {
      const req = new NextRequest("https://app.example.com/auth/login?x=1", {
        headers: { cookie: "a=1", "x-test": "yes" }
      });
      const res = NextResponse.next();

      const ctx = middlewareContext(req, res);

      expect(ctx.reqCookies).toBe(req.cookies);
      expect(ctx.resCookies).toBe(res.cookies);
      expect(ctx.headers).toBe(req.headers);
      expect(ctx.url).toBe(req.nextUrl);
    });
  });

  describe("readContext", () => {
    it("reads a NextRequest as it is, with no way to write", async () => {
      const req = new NextRequest("https://app.example.com/p", {
        headers: { cookie: "a=1" }
      });

      const { ctx, nextReq } = await readContext(req);

      expect(nextReq).toBe(req);
      expect(ctx.reqCookies.get("a")?.value).toBe("1");
      expect(ctx.resCookies).toBeUndefined();
      expect(ctx.url?.pathname).toBe("/p");
      expect(ctx.headers).toBe(req.headers);
    });

    it("turns a plain Request into a NextRequest", async () => {
      const req = new Request("https://app.example.com/p?x=1", {
        headers: { cookie: "a=1" }
      });

      const { ctx, nextReq } = await readContext(req);

      expect(nextReq).toBeInstanceOf(NextRequest);
      expect(ctx.reqCookies.get("a")?.value).toBe("1");
      expect(ctx.url?.search).toBe("?x=1");
    });

    it("reads a Pages Router request: cookies from its headers, URL from host and protocol", async () => {
      const { ctx, nextReq } = await readContext(pagesReq());

      expect(nextReq).toBeUndefined();
      expect(ctx.reqCookies.get("a")?.value).toBe("1");
      expect(ctx.reqCookies.get("b")?.value).toBe("2");
      expect(ctx.url?.href).toBe("http://app.example.com/page?x=1");
      expect(ctx.headers?.get("host")).toBe("app.example.com");
      expect(ctx.resCookies).toBeUndefined();
    });

    it("has no URL for a Pages Router request without a Host header", async () => {
      const req = pagesReq();
      delete (req.headers as Record<string, unknown>).host;

      expect((await readContext(req)).ctx.url).toBeUndefined();
    });

    it("reads the framework's cookies and headers when there is no request (Server Components and Actions)", async () => {
      const store = liveJar({ a: "1" });
      const headers = new Headers({ "x-test": "1" });
      jar.cookies.mockResolvedValue(store);
      jar.headers.mockResolvedValue(headers);

      const { ctx, nextReq } = await readContext();

      expect(nextReq).toBeUndefined();
      expect(ctx.reqCookies).toBe(store);
      expect(ctx.headers).toBe(headers);
      expect(ctx.resCookies).toBeUndefined();
      expect(ctx.url).toBeUndefined();
    });
  });

  describe("requestContext", () => {
    it("gives a scratch response to collect writes, and keeps the request's own cookies", async () => {
      const req = new NextRequest("https://app.example.com/p", {
        headers: { cookie: "a=1" }
      });

      const { ctx, scratch, nextReq } = await requestContext(req);

      expect(nextReq).toBe(req);
      expect(ctx.reqCookies).toBe(req.cookies);
      expect(ctx.resCookies).toBe(scratch.cookies);
      expect(scratch).toBeInstanceOf(NextResponse);
    });

    it("works for a Pages Router request", async () => {
      const { ctx, scratch } = await requestContext(pagesReq());

      expect(ctx.reqCookies.get("a")?.value).toBe("1");
      expect(ctx.resCookies).toBe(scratch.cookies);
    });

    describe("with no request", () => {
      it("reads from a private copy, so a write mirrored into the request side never reaches the live store", async () => {
        const store = liveJar({ a: "1", "b c": "x y;z" });
        jar.cookies.mockResolvedValue(store);
        jar.headers.mockResolvedValue(new Headers());

        const { ctx } = await requestContext();

        expect(ctx.reqCookies).not.toBe(store);
        expect(ctx.reqCookies.get("a")?.value).toBe("1");
        (ctx.reqCookies as RequestCookies).set("mirrored", "v");
        expect(store.set).not.toHaveBeenCalled();
      });

      it("keeps values with spaces, semicolons and non-ASCII characters intact in the copy", async () => {
        const store = liveJar({ k: "a b;c=d é" });
        jar.cookies.mockResolvedValue(store);
        jar.headers.mockResolvedValue(new Headers());

        const { ctx } = await requestContext();

        expect(ctx.reqCookies.get("k")?.value).toBe("a b;c=d é");
      });

      it("collects writes in the scratch response", async () => {
        jar.cookies.mockResolvedValue(liveJar());
        jar.headers.mockResolvedValue(new Headers());

        const { ctx, scratch } = await requestContext();
        ctx.resCookies!.set("w", "1");

        expect(scratch.cookies.get("w")?.value).toBe("1");
      });
    });
  });

  describe("copyToCookieStore", () => {
    it("copies every cookie written to the scratch response onto the live store", async () => {
      const store = liveJar();
      jar.cookies.mockResolvedValue(store);
      const scratch = NextResponse.next();
      scratch.cookies.set("a", "1", { path: "/", httpOnly: true });
      scratch.cookies.set("b", "2");

      await copyToCookieStore(scratch);

      expect(store.set).toHaveBeenCalledTimes(2);
      expect(store.set).toHaveBeenCalledWith(
        expect.objectContaining({ name: "a", value: "1", httpOnly: true })
      );
      expect(store.set).toHaveBeenCalledWith(
        expect.objectContaining({ name: "b", value: "2" })
      );
    });

    it("stops quietly when the store refuses a write (a Server Component)", async () => {
      const store = liveJar();
      store.set.mockImplementation(() => {
        throw new Error("Cookies can only be modified in a Server Action");
      });
      jar.cookies.mockResolvedValue(store);
      const scratch = NextResponse.next();
      scratch.cookies.set("a", "1");
      scratch.cookies.set("b", "2");

      await expect(copyToCookieStore(scratch)).resolves.toBeUndefined();
      expect(store.set).toHaveBeenCalledTimes(1);
    });

    it("does nothing for an empty scratch response", async () => {
      const store = liveJar();
      jar.cookies.mockResolvedValue(store);

      await copyToCookieStore(NextResponse.next());

      expect(store.set).not.toHaveBeenCalled();
    });
  });

  describe("sharedJarContext", () => {
    it("reads and writes the same `cookies()` store", async () => {
      const store = liveJar();
      const headers = new Headers({ "x-test": "1" });
      jar.cookies.mockResolvedValue(store);
      jar.headers.mockResolvedValue(headers);

      const ctx = await sharedJarContext();

      expect(ctx.reqCookies).toBe(store);
      expect(ctx.resCookies).toBe(store);
      expect(ctx.headers).toBe(headers);
      expect(ctx).not.toHaveProperty("ignoreWriteErrors");
    });

    it("sets ignoreWriteErrors only when asked", async () => {
      jar.cookies.mockResolvedValue(liveJar());
      jar.headers.mockResolvedValue(new Headers());

      expect(
        (await sharedJarContext({ ignoreWriteErrors: true })).ignoreWriteErrors
      ).toBe(true);
      expect(
        await sharedJarContext({ ignoreWriteErrors: false })
      ).not.toHaveProperty("ignoreWriteErrors");
    });
  });
});

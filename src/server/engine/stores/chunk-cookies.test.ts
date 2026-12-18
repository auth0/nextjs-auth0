import type { CookieHandler } from "@auth0/auth0-server-js";
import { describe, expect, it, vi } from "vitest";

import { createCookieContext } from "../../../test/cookie-context.js";
import type { CookieContext } from "../adapters/context.js";
import { withChunkClearing, withChunkCookieNames } from "./chunk-cookies.js";

function createInnerHandler(
  cookies: Record<string, string> = {}
): CookieHandler<CookieContext> {
  return {
    getCookie: vi.fn((name: string) => cookies[name]),
    getCookies: vi.fn(() => ({ ...cookies })),
    setCookie: vi.fn(),
    deleteCookie: vi.fn()
  };
}

describe("withChunkCookieNames", () => {
  const { ctx } = createCookieContext();

  it("reads the engine's `name.<n>` from the cookie `name__<n>`", () => {
    const inner = createInnerHandler({ __session__2: "v" });
    const handler = withChunkCookieNames(inner, "__session");

    expect(handler.getCookie("__session.2", ctx)).toBe("v");
    expect(inner.getCookie).toHaveBeenCalledWith("__session__2", ctx);
  });

  it("writes the engine's `name.<n>` as the cookie `name__<n>`", () => {
    const inner = createInnerHandler();
    const handler = withChunkCookieNames(inner, "__session");
    const options = { path: "/" };

    handler.setCookie("__session.0", "v", options, ctx);

    expect(inner.setCookie).toHaveBeenCalledWith(
      "__session__0",
      "v",
      options,
      ctx
    );
  });

  it("deletes the engine's `name.<n>` as the cookie `name__<n>`", () => {
    const inner = createInnerHandler();
    const handler = withChunkCookieNames(inner, "__session");
    const options = { path: "/" };

    handler.deleteCookie("__session.3", ctx, options);

    expect(inner.deleteCookie).toHaveBeenCalledWith(
      "__session__3",
      ctx,
      options
    );
  });

  it("passes every other name through unchanged", () => {
    const inner = createInnerHandler();
    const handler = withChunkCookieNames(inner, "__session");

    handler.setCookie("__txn_abc", "v", {}, ctx);
    handler.setCookie("__session", "v", {}, ctx);
    handler.getCookie("other.1", ctx);

    expect(inner.setCookie).toHaveBeenCalledWith("__txn_abc", "v", {}, ctx);
    expect(inner.setCookie).toHaveBeenCalledWith("__session", "v", {}, ctx);
    expect(inner.getCookie).toHaveBeenCalledWith("other.1", ctx);
  });

  it("does not map indexes with leading zeros or non-digits", () => {
    const inner = createInnerHandler();
    const handler = withChunkCookieNames(inner, "__session");

    handler.getCookie("__session.01", ctx);
    handler.getCookie("__session.x", ctx);
    handler.getCookie("__session.", ctx);

    expect(inner.getCookie).toHaveBeenNthCalledWith(1, "__session.01", ctx);
    expect(inner.getCookie).toHaveBeenNthCalledWith(2, "__session.x", ctx);
    expect(inner.getCookie).toHaveBeenNthCalledWith(3, "__session.", ctx);
  });

  it("maps index 0 and multi-digit indexes", () => {
    const inner = createInnerHandler();
    const handler = withChunkCookieNames(inner, "__session");

    handler.getCookie("__session.0", ctx);
    handler.getCookie("__session.10", ctx);

    expect(inner.getCookie).toHaveBeenNthCalledWith(1, "__session__0", ctx);
    expect(inner.getCookie).toHaveBeenNthCalledWith(2, "__session__10", ctx);
  });

  describe("getCookies", () => {
    it("lists `name__<n>` as `name.<n>`", () => {
      const inner = createInnerHandler({
        __session__0: "A",
        __session__1: "B"
      });
      const handler = withChunkCookieNames(inner, "__session");

      expect(handler.getCookies(ctx)).toEqual({
        "__session.0": "A",
        "__session.1": "B"
      });
    });

    it("hides cookies really named `name.<n>` (v3 `appSession.<n>`)", () => {
      const inner = createInnerHandler({
        "appSession.0": "legacy",
        appSession__0: "current"
      });
      const handler = withChunkCookieNames(inner, "appSession");

      expect(handler.getCookies(ctx)).toEqual({ "appSession.0": "current" });
    });

    it("passes the other cookies through, including the unchunked name", () => {
      const inner = createInnerHandler({
        __session: "whole",
        __txn_abc: "txn",
        theme: "dark"
      });
      const handler = withChunkCookieNames(inner, "__session");

      expect(handler.getCookies(ctx)).toEqual({
        __session: "whole",
        __txn_abc: "txn",
        theme: "dark"
      });
    });

    it("keeps names that only look like chunks as they are", () => {
      const inner = createInnerHandler({
        __session__01: "a",
        __session__x: "b"
      });
      const handler = withChunkCookieNames(inner, "__session");

      expect(handler.getCookies(ctx)).toEqual({
        __session__01: "a",
        __session__x: "b"
      });
    });
  });
});

describe("withChunkClearing", () => {
  const deleteOptions = { path: "/", secure: true, httpOnly: true };

  /**
   * Runs `withChunkClearing` over a request with `requestCookies`. `engineRun` stands in for the
   * engine's save or delete, which mirrors its writes into the request cookies.
   */
  async function clear(
    requestCookies: Record<string, string>,
    operation: "set" | "delete",
    engineRun: (ctx: CookieContext) => void = () => {}
  ) {
    const { ctx } = createCookieContext(requestCookies);
    const handler = createInnerHandler();
    await withChunkClearing(
      handler,
      ctx,
      { name: "__session", deleteOptions, operation },
      async () => engineRun(ctx)
    );
    return {
      handler,
      ctx,
      deleted: vi.mocked(handler.deleteCookie).mock.calls.map(([name]) => name)
    };
  }

  const writeChunks = (count: number) => (ctx: CookieContext) => {
    for (let i = 0; i < count; i++) {
      ctx.reqCookies.set(`__session__${i}`, "v");
    }
  };

  it("runs the engine operation before it clears anything", async () => {
    const order: string[] = [];
    const { ctx } = createCookieContext();
    const handler = createInnerHandler();
    vi.mocked(handler.deleteCookie).mockImplementation(() => {
      order.push("delete");
    });

    await withChunkClearing(
      handler,
      ctx,
      { name: "__session", deleteOptions, operation: "set" },
      async () => {
        order.push("run");
      }
    );

    expect(order[0]).toBe("run");
    expect(order).toContain("delete");
  });

  it("after a save, deletes the chunks above the ones written, then the unchunked name", async () => {
    const { deleted, handler, ctx } = await clear({}, "set", writeChunks(2));

    expect(vi.mocked(handler.deleteCookie).mock.calls).toEqual([
      ["__session__2", ctx, deleteOptions],
      ["__session__3", ctx, deleteOptions],
      ["__session__4", ctx, deleteOptions],
      ["__session", ctx, deleteOptions]
    ]);
    expect(deleted).not.toContain("__session__0");
    expect(deleted).not.toContain("__session__1");
  });

  it("after a save that wrote no chunks, sweeps chunks 0 to 4 (the minimum sweep) and the unchunked name", async () => {
    const { deleted } = await clear({}, "set");

    expect(deleted).toEqual([
      "__session__0",
      "__session__1",
      "__session__2",
      "__session__3",
      "__session__4",
      "__session"
    ]);
  });

  it("after a save, deletes only the unchunked name when the chunks written reach the sweep", async () => {
    const { deleted } = await clear({}, "set", writeChunks(5));

    expect(deleted).toEqual(["__session"]);
  });

  it("counts the chunks written up to the first one with no value", async () => {
    const { deleted } = await clear({}, "set", (ctx) => {
      ctx.reqCookies.set("__session__0", "a");
      ctx.reqCookies.set("__session__1", "");
      ctx.reqCookies.set("__session__2", "c");
    });

    expect(deleted[0]).toBe("__session__1");
  });

  it("after a delete, clears every chunk from 0 and the unchunked name", async () => {
    const { deleted } = await clear({}, "delete");

    expect(deleted).toEqual([
      "__session__0",
      "__session__1",
      "__session__2",
      "__session__3",
      "__session__4",
      "__session"
    ]);
  });

  it("reaches chunks above the minimum sweep that the request arrived with", async () => {
    const { deleted } = await clear(
      { __session__0: "a", __session__7: "b" },
      "delete"
    );

    expect(deleted).toEqual([
      "__session__0",
      "__session__1",
      "__session__2",
      "__session__3",
      "__session__4",
      "__session__5",
      "__session__6",
      "__session__7",
      "__session"
    ]);
  });

  it("reads the highest chunk from the request as it arrived, before the engine changes it", async () => {
    const { deleted } = await clear({ __session__8: "b" }, "delete", (ctx) =>
      ctx.reqCookies.delete("__session__8")
    );

    expect(deleted).toContain("__session__8");
  });

  it("stays at the minimum sweep when the highest chunk is within it", async () => {
    const { deleted } = await clear(
      { __session__0: "a", __session__4: "b" },
      "delete"
    );

    expect(deleted).toHaveLength(6);
  });

  it("ignores cookies that are not chunks of the name", async () => {
    const { deleted } = await clear(
      { __session__9x: "a", other__9: "b", __session: "c" },
      "delete"
    );

    expect(deleted).toHaveLength(6);
  });

  it("does nothing after the engine operation without a context", async () => {
    const handler = createInnerHandler();
    const run = vi.fn(async () => {});

    await withChunkClearing(
      handler,
      undefined,
      { name: "__session", deleteOptions, operation: "delete" },
      run
    );

    expect(run).toHaveBeenCalledOnce();
    expect(handler.deleteCookie).not.toHaveBeenCalled();
  });
});

// The names of the cookies in a request come from the browser, so the sweep must not follow an
// index in one of them: a request is not allowed to make the server loop for as long as it likes.
describe("withChunkClearing with cookie names that someone else chose", () => {
  const deleteOptions = { path: "/", secure: true, httpOnly: true };

  async function clear(
    requestCookies: Record<string, string>,
    operation: "set" | "delete" = "delete",
    engineRun: (ctx: CookieContext) => void = () => {}
  ) {
    const { ctx } = createCookieContext(requestCookies);
    const handler = createInnerHandler();
    await withChunkClearing(
      handler,
      ctx,
      { name: "__session", deleteOptions, operation },
      async () => engineRun(ctx)
    );
    return vi.mocked(handler.deleteCookie).mock.calls.map(([name]) => name);
  }

  it("deletes a chunk with a huge index by its name, and does not walk the indexes below it", async () => {
    const deleted = await clear({ __session__100000: "x" }, "delete");

    // The sweep limit (chunks 0 to 31), the cookie that was sent, and the unchunked name. The
    // 99,968 indexes in between are not walked.
    expect(deleted).toHaveLength(32 + 1 + 1);
    expect(deleted).toContain("__session__100000");
    expect(deleted).toContain("__session");
  });

  it("stays bounded for several huge indexes: the sweep limit and one delete per cookie sent", async () => {
    const deleted = await clear(
      {
        __session__1000000: "a",
        __session__2000000: "b",
        __session__3000: "c",
        __session__9999999999: "d"
      },
      "delete"
    );

    // The sweep limit, one delete per cookie that was sent, and the unchunked name.
    expect(deleted.length).toBeLessThanOrEqual(32 + 4 + 1);
    for (const name of [
      "__session__1000000",
      "__session__2000000",
      "__session__3000",
      "__session__9999999999"
    ]) {
      expect(deleted).toContain(name);
    }
  });

  it("walks every index up to a realistic highest chunk, gaps included", async () => {
    const deleted = await clear({ __session__20: "x" }, "delete");

    expect(deleted).toEqual([
      ...Array.from({ length: 21 }, (_, i) => `__session__${i}`),
      "__session"
    ]);
  });

  it("deletes a chunk written with leading zeros under the name the browser sent", async () => {
    const deleted = await clear({ __session__007: "x" }, "delete");

    expect(deleted).toContain("__session__007");
  });

  it("after a save, does not delete the chunks it wrote, and still bounds the rest", async () => {
    const deleted = await clear(
      { __session__0: "a", __session__500000: "b" },
      "set",
      (ctx) => {
        ctx.reqCookies.set("__session__0", "new");
        ctx.reqCookies.set("__session__1", "new");
      }
    );

    expect(deleted).not.toContain("__session__0");
    expect(deleted).not.toContain("__session__1");
    expect(deleted).toContain("__session__500000");
    // Chunks 2 to 31, the cookie that was sent, and the unchunked name.
    expect(deleted.length).toBeLessThanOrEqual(30 + 1 + 1);
  });
});

import type { CookieHandler } from "@auth0/auth0-server-js";
import { describe, expect, it, vi } from "vitest";

import { createCookieContext } from "../../../test/cookie-context.js";
import type { CookieContext } from "../adapters/context.js";
import {
  clearChunks,
  countWrittenChunks,
  getClearUpTo,
  withChunkCookieNames
} from "./chunk-cookies.js";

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

describe("getClearUpTo", () => {
  it("is 5 (the minimum sweep) when the request has no chunks", () => {
    const { ctx } = createCookieContext();

    expect(getClearUpTo("__session", ctx)).toBe(5);
  });

  it("is 5 without a context", () => {
    expect(getClearUpTo("__session")).toBe(5);
  });

  it("stays 5 when the highest chunk is within the minimum sweep", () => {
    const { ctx } = createCookieContext({
      __session__0: "a",
      __session__4: "b"
    });

    expect(getClearUpTo("__session", ctx)).toBe(5);
  });

  it("grows to highest index + 1 when a chunk is above the minimum sweep", () => {
    const { ctx } = createCookieContext({
      __session__0: "a",
      __session__7: "b"
    });

    expect(getClearUpTo("__session", ctx)).toBe(8);
  });

  it("ignores cookies that are not chunks of the name", () => {
    const { ctx } = createCookieContext({
      __session__9x: "a",
      other__9: "b",
      __session: "c"
    });

    expect(getClearUpTo("__session", ctx)).toBe(5);
  });
});

describe("countWrittenChunks", () => {
  it("is 0 when there are no chunks", () => {
    const { ctx } = createCookieContext();

    expect(countWrittenChunks("__session", ctx)).toBe(0);
  });

  it("is 0 without a context", () => {
    expect(countWrittenChunks("__session")).toBe(0);
  });

  it("counts chunks from 0 up to the first one with no value", () => {
    const { ctx } = createCookieContext({
      __session__0: "a",
      __session__1: "b",
      __session__3: "d"
    });

    expect(countWrittenChunks("__session", ctx)).toBe(2);
  });

  it("stops at an empty chunk", () => {
    const { ctx } = createCookieContext({
      __session__0: "a",
      __session__1: "",
      __session__2: "c"
    });

    expect(countWrittenChunks("__session", ctx)).toBe(1);
  });
});

describe("clearChunks", () => {
  const deleteOptions = { path: "/", secure: true, httpOnly: true };

  function run(from: number, clearUpTo: number) {
    const { ctx } = createCookieContext();
    const handler = createInnerHandler();
    clearChunks(handler, ctx, {
      name: "__session",
      from,
      clearUpTo,
      deleteOptions
    });
    return { handler, ctx };
  }

  it("deletes the chunks from `from` up to `clearUpTo` and then the unchunked name", () => {
    const { handler, ctx } = run(1, 5);

    expect(vi.mocked(handler.deleteCookie).mock.calls).toEqual([
      ["__session__1", ctx, deleteOptions],
      ["__session__2", ctx, deleteOptions],
      ["__session__3", ctx, deleteOptions],
      ["__session__4", ctx, deleteOptions],
      ["__session", ctx, deleteOptions]
    ]);
  });

  it("deletes only the unchunked name when `from` reaches `clearUpTo`", () => {
    const { handler, ctx } = run(5, 5);

    expect(vi.mocked(handler.deleteCookie).mock.calls).toEqual([
      ["__session", ctx, deleteOptions]
    ]);
  });

  it("starts at chunk 0 for a delete", () => {
    const { handler } = run(0, 2);

    expect(
      vi.mocked(handler.deleteCookie).mock.calls.map(([name]) => name)
    ).toEqual(["__session__0", "__session__1", "__session"]);
  });

  it("does nothing without a context", () => {
    const handler = createInnerHandler();

    clearChunks(handler, undefined, {
      name: "__session",
      from: 0,
      clearUpTo: 5,
      deleteOptions
    });

    expect(handler.deleteCookie).not.toHaveBeenCalled();
  });
});

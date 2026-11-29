import { RequestCookies } from "@edge-runtime/cookies";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getAllChunkedCookies, getChunkedCookie } from "./chunks.js";

function cookiesFrom(jar: Record<string, string>): RequestCookies {
  const header = Object.entries(jar)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
  return new RequestCookies(new Headers(header ? { cookie: header } : {}));
}

describe("getChunkedCookie", () => {
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    warn.mockRestore();
  });

  it("returns undefined when no cookie or chunks exist", () => {
    expect(getChunkedCookie("__session", cookiesFrom({}))).toBeUndefined();
  });

  it("returns a single non-chunked cookie", () => {
    const jar = cookiesFrom({ __session: "value" });

    expect(getChunkedCookie("__session", jar)).toBe("value");
  });

  it("prefers the non-chunked cookie when chunks are also present", () => {
    const jar = cookiesFrom({
      __session: "whole",
      __session__0: "part0",
      __session__1: "part1"
    });

    expect(getChunkedCookie("__session", jar)).toBe("whole");
  });

  it("joins the chunks in index order", () => {
    const jar = cookiesFrom({
      __session__1: "B",
      __session__0: "A",
      __session__2: "C"
    });

    expect(getChunkedCookie("__session", jar)).toBe("ABC");
  });

  it("sorts chunk indexes numerically, not alphabetically", () => {
    const jar: Record<string, string> = {};
    const expected: string[] = [];
    for (let i = 0; i < 12; i++) {
      jar[`__session__${i}`] = String.fromCharCode(97 + i);
      expected.push(String.fromCharCode(97 + i));
    }

    expect(getChunkedCookie("__session", cookiesFrom(jar))).toBe(
      expected.join("")
    );
  });

  it("falls through to the chunks when the non-chunked cookie is empty", () => {
    const jar = cookiesFrom({
      __session: "",
      __session__0: "A",
      __session__1: "B"
    });

    expect(getChunkedCookie("__session", jar)).toBe("AB");
  });

  it("returns undefined and warns when a chunk is missing from the sequence", () => {
    const jar = cookiesFrom({ __session__0: "A", __session__2: "C" });

    expect(getChunkedCookie("__session", jar)).toBeUndefined();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining("Incomplete chunked cookie '__session'")
    );
  });

  it("returns undefined when the sequence does not start at 0", () => {
    const jar = cookiesFrom({ __session__1: "B", __session__2: "C" });

    expect(getChunkedCookie("__session", jar)).toBeUndefined();
    expect(warn).toHaveBeenCalled();
  });

  it("does not warn for a complete sequence", () => {
    getChunkedCookie(
      "__session",
      cookiesFrom({ __session__0: "A", __session__1: "B" })
    );

    expect(warn).not.toHaveBeenCalled();
  });

  describe("legacy `name.N` format", () => {
    it("joins `appSession.N` chunks when the legacy flag is set", () => {
      const jar = cookiesFrom({ "appSession.0": "A", "appSession.1": "B" });

      expect(getChunkedCookie("appSession", jar, true)).toBe("AB");
    });

    it("ignores `name.N` chunks without the legacy flag", () => {
      const jar = cookiesFrom({ "appSession.0": "A", "appSession.1": "B" });

      expect(getChunkedCookie("appSession", jar)).toBeUndefined();
    });

    it("ignores `name__N` chunks with the legacy flag", () => {
      const jar = cookiesFrom({ appSession__0: "A" });

      expect(getChunkedCookie("appSession", jar, true)).toBeUndefined();
    });

    it("warns for a gap in a legacy sequence", () => {
      const jar = cookiesFrom({ "appSession.0": "A", "appSession.2": "C" });

      expect(getChunkedCookie("appSession", jar, true)).toBeUndefined();
      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("Incomplete chunked cookie 'appSession'")
      );
    });
  });
});

describe("getAllChunkedCookies", () => {
  it("returns only cookies named exactly `name__<digits>`", () => {
    const jar = cookiesFrom({
      __session: "whole",
      __session__0: "A",
      __session__12: "B",
      __session__x: "no",
      __session__1x: "no",
      x__session__0: "no",
      other__0: "no"
    });

    const names = getAllChunkedCookies(jar, "__session")
      .map((c) => c.name)
      .sort();

    expect(names).toEqual(["__session__0", "__session__12"]);
  });

  it("returns an empty array when there are no chunks", () => {
    expect(getAllChunkedCookies(cookiesFrom({ a: "1" }), "__session")).toEqual(
      []
    );
  });

  it("matches `name.<digits>` only in legacy mode", () => {
    const jar = cookiesFrom({
      "appSession.0": "A",
      "appSession.10": "B",
      "appSession.x": "no",
      appSession__0: "no"
    });

    const names = getAllChunkedCookies(jar, "appSession", true)
      .map((c) => c.name)
      .sort();

    expect(names).toEqual(["appSession.0", "appSession.10"]);
  });

  it("keeps separate names apart (cached regexes do not leak)", () => {
    const jar = cookiesFrom({ a__0: "1", b__0: "2" });

    expect(getAllChunkedCookies(jar, "a").map((c) => c.name)).toEqual(["a__0"]);
    expect(getAllChunkedCookies(jar, "b").map((c) => c.name)).toEqual(["b__0"]);
    expect(getAllChunkedCookies(jar, "a").map((c) => c.name)).toEqual(["a__0"]);
  });
});

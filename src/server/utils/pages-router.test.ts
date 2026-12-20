import { ResponseCookies } from "@edge-runtime/cookies";
import { describe, expect, it, vi } from "vitest";

import type { PagesRouterResponse } from "../types/index.js";
import {
  appendPagesRouterCookies,
  setPagesRouterCookies
} from "./pages-router.js";

function writtenHeaders(...cookies: [string, string][]): Headers {
  const headers = new Headers();
  const jar = new ResponseCookies(headers);
  for (const [name, value] of cookies) jar.set(name, value, { path: "/" });
  return headers;
}

function createRes() {
  return {
    setHeader: vi.fn(),
    appendHeader: vi.fn()
  } as unknown as PagesRouterResponse & {
    setHeader: ReturnType<typeof vi.fn>;
    appendHeader: ReturnType<typeof vi.fn>;
  };
}

describe("setPagesRouterCookies", () => {
  it("sets `set-cookie` to the list of cookies that were written", () => {
    const res = createRes();

    setPagesRouterCookies(res, writtenHeaders(["a", "1"], ["b", "2"]));

    expect(res.setHeader).toHaveBeenCalledTimes(1);
    const [name, values] = res.setHeader.mock.calls[0];
    expect(name).toBe("set-cookie");
    expect(values).toHaveLength(2);
    expect(values[0]).toContain("a=1");
    expect(values[1]).toContain("b=2");
  });

  it("does not touch the response when nothing was written (a cookie the app set stays)", () => {
    const res = createRes();

    setPagesRouterCookies(res, new Headers());

    expect(res.setHeader).not.toHaveBeenCalled();
  });
});

describe("appendPagesRouterCookies", () => {
  it("appends each written cookie, so cookies the app already set are kept", () => {
    const res = createRes();

    appendPagesRouterCookies(res, writtenHeaders(["a", "1"], ["b", "2"]));

    expect(res.appendHeader).toHaveBeenCalledTimes(2);
    expect(res.appendHeader.mock.calls[0][0]).toBe("set-cookie");
    expect(res.appendHeader.mock.calls[0][1]).toContain("a=1");
    expect(res.appendHeader.mock.calls[1][1]).toContain("b=2");
  });

  it("appends nothing when nothing was written", () => {
    const res = createRes();

    appendPagesRouterCookies(res, new Headers());

    expect(res.appendHeader).not.toHaveBeenCalled();
  });
});

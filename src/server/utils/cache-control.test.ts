import { NextResponse } from "next/server.js";
import { describe, expect, it } from "vitest";

import { addCacheControlHeadersForSession } from "./cache-control.js";

describe("addCacheControlHeadersForSession", () => {
  it("unconditionally adds strict cache headers", () => {
    const res = NextResponse.next();

    addCacheControlHeadersForSession(res);

    expect(res.headers.get("Cache-Control")).toBe(
      "private, no-cache, no-store, must-revalidate, max-age=0"
    );
    expect(res.headers.get("Pragma")).toBe("no-cache");
    expect(res.headers.get("Expires")).toBe("0");
  });

  it("overwrites cache headers already set on the response", () => {
    const res = NextResponse.next();
    res.headers.set("Cache-Control", "public, max-age=3600");
    res.headers.set("Expires", "Wed, 21 Oct 2099 07:28:00 GMT");

    addCacheControlHeadersForSession(res);

    expect(res.headers.get("Cache-Control")).toBe(
      "private, no-cache, no-store, must-revalidate, max-age=0"
    );
    expect(res.headers.get("Expires")).toBe("0");
  });

  it("leaves unrelated headers alone", () => {
    const res = NextResponse.next();
    res.headers.set("X-Custom", "keep-me");

    addCacheControlHeadersForSession(res);

    expect(res.headers.get("X-Custom")).toBe("keep-me");
  });
});

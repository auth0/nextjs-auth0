import type { IncomingMessage } from "http";
import { describe, expect, it } from "vitest";

import {
  toHeadersFromIncomingMessage,
  toUrlFromPagesRouter
} from "./next-compat.js";

function pagesRequest(
  headers: IncomingMessage["headers"],
  url?: string
): IncomingMessage {
  return { headers, url } as IncomingMessage;
}

describe("next-compat (coverage)", () => {
  describe("toHeadersFromIncomingMessage", () => {
    it("copies single-valued headers", () => {
      const headers = toHeadersFromIncomingMessage(
        pagesRequest({ host: "example.com", "x-test": "1" })
      );

      expect(headers.get("host")).toBe("example.com");
      expect(headers.get("x-test")).toBe("1");
    });

    it("appends every value of an array header (such as set-cookie or cookie)", () => {
      const headers = toHeadersFromIncomingMessage(
        pagesRequest({ "x-multi": ["a", "b"] })
      );

      expect(headers.get("x-multi")).toBe("a, b");
    });

    it("skips headers whose value is undefined", () => {
      const headers = toHeadersFromIncomingMessage(
        pagesRequest({ "x-missing": undefined, "x-present": "yes" })
      );

      expect(headers.has("x-missing")).toBe(false);
      expect(headers.get("x-present")).toBe("yes");
    });

    it("returns empty headers when the request has none", () => {
      const headers = toHeadersFromIncomingMessage(pagesRequest({}));

      expect([...headers.keys()]).toEqual([]);
    });
  });

  describe("toUrlFromPagesRouter", () => {
    it("builds the URL from the host, the forwarded protocol and the request url", () => {
      const url = toUrlFromPagesRouter(
        pagesRequest(
          { host: "app.example.com", "x-forwarded-proto": "http" },
          "/api/auth/login?returnTo=%2Fx"
        )
      );

      expect(url?.href).toBe(
        "http://app.example.com/api/auth/login?returnTo=%2Fx"
      );
    });

    it("defaults the protocol to https when none is forwarded", () => {
      const url = toUrlFromPagesRouter(
        pagesRequest({ host: "app.example.com" }, "/p")
      );

      expect(url?.href).toBe("https://app.example.com/p");
    });

    it("defaults the path to / when the request has no url", () => {
      const url = toUrlFromPagesRouter(
        pagesRequest({ host: "app.example.com" })
      );

      expect(url?.href).toBe("https://app.example.com/");
    });

    it("uses the first value when host is an array", () => {
      const url = toUrlFromPagesRouter(
        pagesRequest(
          {
            host: ["first.example.com", "second.example.com"]
          } as unknown as IncomingMessage["headers"],
          "/p"
        )
      );

      expect(url?.host).toBe("first.example.com");
    });

    it("uses the first value when x-forwarded-proto is an array", () => {
      const url = toUrlFromPagesRouter(
        pagesRequest(
          { host: "app.example.com", "x-forwarded-proto": ["http", "https"] },
          "/p"
        )
      );

      expect(url?.protocol).toBe("http:");
    });

    it("returns undefined without a host header", () => {
      expect(
        toUrlFromPagesRouter(
          pagesRequest({ "x-forwarded-proto": "https" }, "/p")
        )
      ).toBeUndefined();
    });

    it("returns undefined when the URL cannot be built", () => {
      expect(
        toUrlFromPagesRouter(
          pagesRequest({ host: "bad host with spaces" }, "/p")
        )
      ).toBeUndefined();
    });
  });
});

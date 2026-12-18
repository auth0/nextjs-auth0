import { describe, expect, it } from "vitest";

import payloads from "../../test/fixtures/open-redirect-payloads.json" with { type: "json" };
import { resolveReturnTo } from "./start-login.js";

const BASE = "https://app.example.com";
const FALLBACK = "/";

describe("resolveReturnTo", () => {
  it("uses the fallback when there is no returnTo", () => {
    expect(resolveReturnTo(undefined, BASE, "/home")).toBe("/home");
    expect(resolveReturnTo("", BASE, "/home")).toBe("/home");
  });

  it.each([
    ["/dashboard", "/dashboard"],
    ["/dashboard?tab=1", "/dashboard?tab=1"],
    ["/dashboard#section", "/dashboard#section"],
    ["/a/b?x=1&y=2#top", "/a/b?x=1&y=2#top"],
    ["https://app.example.com/profile?x=1", "/profile?x=1"]
  ])("keeps %s", (input, expected) => {
    expect(resolveReturnTo(input, BASE, FALLBACK)).toBe(expected);
  });

  it.each([
    "/.//evil.example/x",
    "/.//evil.example",
    "/./\\evil.example/x",
    "//evil.example/x",
    "/\\evil.example",
    "https://app//evil.com",
    "https://app.example.com//evil.com",
    "https://evil.example/x"
  ])("falls back for %s", (input) => {
    expect(resolveReturnTo(input, BASE, "/home")).toBe("/home");
  });

  describe("open redirect payloads", () => {
    it("loads the payloads", () => {
      expect(payloads.length).toBeGreaterThan(0);
    });

    it.each(payloads.map((payload) => [payload]))(
      "never resolves %j off the app's origin",
      (payload) => {
        const result = resolveReturnTo(payload, BASE, FALLBACK);

        expect(result.startsWith("//")).toBe(false);
        expect(new URL(result, BASE).origin).toBe(BASE);
      }
    );
  });
});

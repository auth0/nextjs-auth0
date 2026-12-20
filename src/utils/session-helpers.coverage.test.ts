import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { isSessionCeilingReached } from "./session-helpers.js";

const NOW = 1_800_000_000;

describe("session-helpers (coverage)", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe("isSessionCeilingReached", () => {
    it("is false without a ceiling", () => {
      expect(isSessionCeilingReached(undefined)).toBe(false);
    });

    it("is false while the ceiling is more than 30 seconds away", () => {
      expect(isSessionCeilingReached(NOW + 31)).toBe(false);
    });

    it("is true from 30 seconds before the ceiling", () => {
      expect(isSessionCeilingReached(NOW + 30)).toBe(true);
      expect(isSessionCeilingReached(NOW - 1)).toBe(true);
    });
  });
});

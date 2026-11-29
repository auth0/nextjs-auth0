import { describe, expect, it } from "vitest";

import type { AccessTokenSet, TokenSet } from "../types/index.js";
import {
  accessTokenSetFromTokenSet,
  isBeforeOrEqual,
  normalizeExpiresAt,
  tokenSetFromAccessTokenSet
} from "./token-set-helpers.js";

describe("token-set-helpers (coverage)", () => {
  describe("normalizeExpiresAt", () => {
    it("returns a finite number as is", () => {
      expect(normalizeExpiresAt(1700000000)).toBe(1700000000);
      expect(normalizeExpiresAt(0)).toBe(0);
    });

    it("returns undefined for NaN and infinite numbers", () => {
      expect(normalizeExpiresAt(Number.NaN)).toBeUndefined();
      expect(normalizeExpiresAt(Number.POSITIVE_INFINITY)).toBeUndefined();
      expect(normalizeExpiresAt(Number.NEGATIVE_INFINITY)).toBeUndefined();
    });

    it("parses a numeric string", () => {
      expect(normalizeExpiresAt("1700000000")).toBe(1700000000);
      expect(normalizeExpiresAt(" 42 ")).toBe(42);
    });

    it("returns undefined for an empty or blank string", () => {
      expect(normalizeExpiresAt("")).toBeUndefined();
      expect(normalizeExpiresAt("   ")).toBeUndefined();
    });

    it("returns undefined for a string that is not a finite number", () => {
      expect(normalizeExpiresAt("soon")).toBeUndefined();
      expect(normalizeExpiresAt("Infinity")).toBeUndefined();
    });

    it("returns undefined for null and undefined", () => {
      expect(normalizeExpiresAt(null)).toBeUndefined();
      expect(normalizeExpiresAt(undefined)).toBeUndefined();
    });
  });

  describe("isBeforeOrEqual", () => {
    it("is true when the value is before the reference", () => {
      expect(isBeforeOrEqual(99, 100)).toBe(true);
    });

    it("is true when the value equals the reference", () => {
      expect(isBeforeOrEqual(100, 100)).toBe(true);
      expect(isBeforeOrEqual("100", 100)).toBe(true);
    });

    it("is false when the value is after the reference", () => {
      expect(isBeforeOrEqual(101, 100)).toBe(false);
    });

    it("is false when the value cannot be normalized", () => {
      expect(isBeforeOrEqual(undefined, 100)).toBe(false);
      expect(isBeforeOrEqual(null, 100)).toBe(false);
      expect(isBeforeOrEqual("abc", 100)).toBe(false);
      expect(isBeforeOrEqual(Number.NaN, 100)).toBe(false);
    });
  });

  describe("accessTokenSetFromTokenSet", () => {
    const base: TokenSet = {
      accessToken: "at",
      expiresAt: 1700000000,
      scope: "openid",
      requestedScope: "openid profile"
    };

    it("copies the token type when the token set has one", () => {
      expect(
        accessTokenSetFromTokenSet(
          { ...base, token_type: "DPoP" },
          { audience: "https://api" }
        )
      ).toEqual({
        accessToken: "at",
        expiresAt: 1700000000,
        audience: "https://api",
        scope: "openid",
        requestedScope: "openid profile",
        token_type: "DPoP"
      });
    });

    it("leaves the token type out when the token set has none", () => {
      const result = accessTokenSetFromTokenSet(base, {
        audience: "https://api"
      });

      expect("token_type" in result).toBe(false);
    });
  });

  describe("tokenSetFromAccessTokenSet", () => {
    const accessTokenSet: AccessTokenSet = {
      accessToken: "at",
      expiresAt: 1700000000,
      audience: "https://api",
      scope: "openid",
      requestedScope: "openid profile"
    };

    it("copies the token type when the access token set has one", () => {
      expect(
        tokenSetFromAccessTokenSet(
          { ...accessTokenSet, token_type: "Bearer" },
          { refreshToken: "rt" }
        )
      ).toEqual({
        refreshToken: "rt",
        accessToken: "at",
        expiresAt: 1700000000,
        scope: "openid",
        requestedScope: "openid profile",
        audience: "https://api",
        token_type: "Bearer"
      });
    });

    it("leaves the token type out when the access token set has none", () => {
      const result = tokenSetFromAccessTokenSet(accessTokenSet, {});

      expect("token_type" in result).toBe(false);
    });

    it("keeps the other token set fields and clears the access token fields when there is no access token set", () => {
      const result = tokenSetFromAccessTokenSet(undefined, {
        refreshToken: "rt",
        accessToken: "stale"
      });

      expect(result.refreshToken).toBe("rt");
      expect(result.accessToken).toBeUndefined();
      expect(result.expiresAt).toBeUndefined();
      expect(result.audience).toBeUndefined();
      expect("token_type" in result).toBe(false);
    });
  });
});

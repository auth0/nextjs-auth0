import { describe, expect, it } from "vitest";

import { mergeScopes } from "./token-set-helpers.js";

describe("token-set-helpers", () => {
  describe("mergeScopes", () => {
    it("should merge two scope strings without duplicates", () => {
      const scopes1 = "read:messages write:messages";
      const scopes2 = "delete:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages delete:messages");
    });

    it("should merge two scope strings with duplicates", () => {
      const scopes1 = "read:messages write:messages";
      const scopes2 = "read:messages delete:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages delete:messages");
    });

    it("should handle undefined scope strings", () => {
      const scopes1 = "read:messages write:messages";
      const scopes2 = undefined;

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages");
    });

    it("should handle null scope strings", () => {
      const scopes1 = null;
      const scopes2 = "read:messages write:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages");
    });

    it("should handle both undefined scope strings", () => {
      const result = mergeScopes(undefined, undefined);
      expect(result).toBe("");
    });

    it("should handle both null scope strings", () => {
      const result = mergeScopes(null, null);
      expect(result).toBe("");
    });

    it("should handle leading whitespace in scopes", () => {
      const scopes1 = "   read:messages write:messages";
      const scopes2 = "delete:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages delete:messages");
    });

    it("should handle trailing whitespace in scopes", () => {
      const scopes1 = "read:messages write:messages   ";
      const scopes2 = "delete:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages delete:messages");
    });

    it("should handle multiple consecutive spaces in scopes", () => {
      const scopes1 = "read:messages    write:messages";
      const scopes2 = "delete:messages   read:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages delete:messages");
    });

    it("should remove duplicate scopes", () => {
      const scopes1 = "read:messages read:messages";
      const scopes2 = "read:messages write:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages write:messages");
    });

    it("should handle empty string scopes", () => {
      const scopes1 = "";
      const scopes2 = "read:messages";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe("read:messages");
    });

    it("should handle both empty string scopes", () => {
      const result = mergeScopes("", "");
      expect(result).toBe("");
    });

    it("should handle complex real-world scenario", () => {
      const scopes1 = "openid profile email offline_access";
      const scopes2 = "read:messages write:messages openid";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe(
        "openid profile email offline_access read:messages write:messages"
      );
    });

    it("should handle scopes with unusual characters", () => {
      const scopes1 = "read:user/profile write:user/settings";
      const scopes2 = "delete:user/account read:user/profile";

      const result = mergeScopes(scopes1, scopes2);
      expect(result).toBe(
        "read:user/profile write:user/settings delete:user/account"
      );
    });
  });
});

import { describe, expect, it } from "vitest";

import { MfaTokenExpiredError, MfaTokenInvalidError } from "../errors/index.js";
import { generateSecret } from "../test/utils.js";
import {
  decryptMfaToken,
  encryptMfaToken,
  toAuth0ChallengeType
} from "./mfa-utils.js";

describe("mfa-utils", () => {
  describe("toAuth0ChallengeType", () => {
    it.each(["oob", "phone", "sms", "voice", "email", "push-notification"])(
      "maps %s to oob",
      (type) => {
        expect(toAuth0ChallengeType(type)).toBe("oob");
      }
    );

    it("keeps otp as otp", () => {
      expect(toAuth0ChallengeType("otp")).toBe("otp");
    });

    it("is case-insensitive and trims whitespace", () => {
      expect(toAuth0ChallengeType("  Email ")).toBe("oob");
      expect(toAuth0ChallengeType("OTP")).toBe("otp");
    });

    it("does not map recovery-code (not a valid challenge_type)", () => {
      expect(toAuth0ChallengeType("recovery-code")).toBe("recovery-code");
    });

    it("passes unknown values through for Auth0 to reject", () => {
      expect(toAuth0ChallengeType("future-type")).toBe("future-type");
    });
  });

  describe("encryptMfaToken/decryptMfaToken", async () => {
    const secret = await generateSecret(32);
    const incorrectSecret = await generateSecret(32);

    it("should encrypt and decrypt token successfully", async () => {
      const mfaToken = "raw-mfa-token-from-auth0";
      const audience = "https://api.example.com";
      const scope = "openid profile";
      const requirements = { challenge: [{ type: "totp" }] };
      const ttlSeconds = 300;

      const encrypted = await encryptMfaToken(
        mfaToken,
        audience,
        scope,
        requirements,
        secret,
        ttlSeconds
      );
      const decrypted = await decryptMfaToken(encrypted, secret);

      expect(decrypted.mfaToken).toBe(mfaToken);
      expect(decrypted.audience).toBe(audience);
      expect(decrypted.scope).toBe(scope);
      expect(decrypted.mfaRequirements).toEqual(requirements);
    });

    it("should throw MfaTokenInvalidError when decrypting with wrong secret", async () => {
      const mfaToken = "raw-mfa-token";
      const encrypted = await encryptMfaToken(
        mfaToken,
        "https://api.example.com",
        "openid",
        { challenge: [{ type: "totp" }] },
        secret,
        300
      );

      await expect(decryptMfaToken(encrypted, incorrectSecret)).rejects.toThrow(
        MfaTokenInvalidError
      );
    });

    it("should throw MfaTokenExpiredError when token is expired", async () => {
      const mfaToken = "raw-mfa-token";
      // Use negative TTL to create an already-expired token
      const ttlSeconds = -60;

      const encrypted = await encryptMfaToken(
        mfaToken,
        "https://api.example.com",
        "openid",
        { challenge: [{ type: "totp" }] },
        secret,
        ttlSeconds
      );

      await expect(decryptMfaToken(encrypted, secret)).rejects.toThrow(
        MfaTokenExpiredError
      );
    });

    it("should throw MfaTokenInvalidError for malformed token", async () => {
      const malformedToken = "not-a-valid-jwe";

      await expect(decryptMfaToken(malformedToken, secret)).rejects.toThrow(
        MfaTokenInvalidError
      );
    });
  });
});

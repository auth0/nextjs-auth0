import { describe, expect, it } from "vitest";

import { InvalidRequestError, MfaVerifyError } from "../errors/mfa-errors.js";
import {
  GRANT_TYPE_MFA_OOB,
  GRANT_TYPE_MFA_OTP,
  GRANT_TYPE_MFA_RECOVERY_CODE,
  type EnrollmentApiResponse,
  type VerifyMfaOptions
} from "../types/mfa.js";
import {
  buildEnrollmentResponse,
  buildVerifyParams,
  camelizeAuthenticator,
  camelizeChallengeResponse,
  getVerifyGrantType,
  transformVerifyBodyToOptions
} from "./mfa-transform-utils.js";

describe("mfa-transform-utils (coverage)", () => {
  describe("camelizeAuthenticator", () => {
    it("maps every snake_case field to its camelCase name", () => {
      expect(
        camelizeAuthenticator({
          id: "sms|dev_1",
          authenticator_type: "oob",
          type: "oob",
          active: true,
          name: "My phone",
          phone_number: "+1XXXXXX1234",
          oob_channel: "sms",
          created_at: "2025-01-01T00:00:00.000Z",
          last_auth: "2025-02-01T00:00:00.000Z"
        })
      ).toEqual({
        id: "sms|dev_1",
        authenticatorType: "oob",
        type: "oob",
        active: true,
        name: "My phone",
        phoneNumber: "+1XXXXXX1234",
        oobChannel: "sms",
        createdAt: "2025-01-01T00:00:00.000Z",
        lastAuthenticatedAt: "2025-02-01T00:00:00.000Z"
      });
    });

    it("leaves optional fields undefined", () => {
      const result = camelizeAuthenticator({
        id: "totp|1",
        authenticator_type: "otp",
        active: false
      });

      expect(result.id).toBe("totp|1");
      expect(result.active).toBe(false);
      expect(result.phoneNumber).toBeUndefined();
      expect(result.oobChannel).toBeUndefined();
      expect(result.lastAuthenticatedAt).toBeUndefined();
    });
  });

  describe("camelizeChallengeResponse", () => {
    it("maps an OOB challenge", () => {
      expect(
        camelizeChallengeResponse({
          challenge_type: "oob",
          oob_code: "oob-1",
          binding_method: "prompt"
        })
      ).toEqual({
        challengeType: "oob",
        oobCode: "oob-1",
        bindingMethod: "prompt"
      });
    });

    it("maps an OTP challenge, which has no OOB fields", () => {
      expect(camelizeChallengeResponse({ challenge_type: "otp" })).toEqual({
        challengeType: "otp",
        oobCode: undefined,
        bindingMethod: undefined
      });
    });
  });

  describe("buildEnrollmentResponse", () => {
    it("builds an otp response with the secret and barcode", () => {
      expect(
        buildEnrollmentResponse({
          authenticator_type: "otp",
          id: "totp|1",
          recovery_codes: ["rc1"],
          secret: "JBSWY3DP",
          barcode_uri: "otpauth://totp/x"
        })
      ).toEqual({
        authenticatorType: "otp",
        id: "totp|1",
        recoveryCodes: ["rc1"],
        secret: "JBSWY3DP",
        barcodeUri: "otpauth://totp/x"
      });
    });

    it("builds an oob response with the channel, name, code and binding", () => {
      expect(
        buildEnrollmentResponse({
          authenticator_type: "oob",
          id: "sms|1",
          oob_channel: "sms",
          name: "phone",
          oob_code: "oob-1",
          binding_method: "prompt"
        })
      ).toEqual({
        authenticatorType: "oob",
        id: "sms|1",
        recoveryCodes: undefined,
        oobChannel: "sms",
        name: "phone",
        oobCode: "oob-1",
        bindingMethod: "prompt",
        barcodeUri: undefined
      });
    });

    it("throws for an authenticator type it does not know, including email", () => {
      const response = {
        authenticator_type: "email",
        id: "email|1"
      } as EnrollmentApiResponse;

      expect(() => buildEnrollmentResponse(response)).toThrow(
        "Unknown authenticator type: email"
      );
    });
  });

  describe("transformVerifyBodyToOptions", () => {
    it("reads an otp", () => {
      expect(transformVerifyBodyToOptions({ otp: "123456" })).toEqual({
        otp: "123456"
      });
    });

    it("reads oob_code with binding_code", () => {
      expect(
        transformVerifyBodyToOptions({ oob_code: "o", binding_code: "b" })
      ).toEqual({ oobCode: "o", bindingCode: "b" });
    });

    it("reads a recovery_code", () => {
      expect(transformVerifyBodyToOptions({ recovery_code: "r" })).toEqual({
        recoveryCode: "r"
      });
    });

    it("prefers otp, then oob, then recovery when several are present", () => {
      expect(
        transformVerifyBodyToOptions({
          otp: "1",
          oob_code: "o",
          binding_code: "b",
          recovery_code: "r"
        })
      ).toEqual({ otp: "1" });
      expect(
        transformVerifyBodyToOptions({
          oob_code: "o",
          binding_code: "b",
          recovery_code: "r"
        })
      ).toEqual({ oobCode: "o", bindingCode: "b" });
    });

    it("does not accept oob_code without binding_code", () => {
      expect(() => transformVerifyBodyToOptions({ oob_code: "o" })).toThrow(
        new InvalidRequestError("Missing verification credential")
      );
    });

    it("does not accept camelCase fields", () => {
      expect(() =>
        transformVerifyBodyToOptions({ oobCode: "o", bindingCode: "b" })
      ).toThrow(InvalidRequestError);
      expect(() => transformVerifyBodyToOptions({ recoveryCode: "r" })).toThrow(
        "Missing verification credential"
      );
    });

    it("throws on an empty body", () => {
      expect(() => transformVerifyBodyToOptions({})).toThrow(
        InvalidRequestError
      );
    });
  });

  describe("buildVerifyParams", () => {
    it("sends the mfa token and an otp", () => {
      const params = buildVerifyParams({ mfaToken: "m", otp: "123" }, "m");

      expect(params.toString()).toBe("mfa_token=m&otp=123");
    });

    it("adds audience and scope when given, ahead of the credential", () => {
      const params = buildVerifyParams(
        { mfaToken: "m", otp: "123" },
        "m",
        "https://api",
        "read:x"
      );

      expect(params.get("audience")).toBe("https://api");
      expect(params.get("scope")).toBe("read:x");
      expect(params.get("otp")).toBe("123");
    });

    it("sends oob_code and binding_code together", () => {
      const params = buildVerifyParams(
        { mfaToken: "m", oobCode: "o", bindingCode: "b" },
        "m"
      );

      expect(params.get("oob_code")).toBe("o");
      expect(params.get("binding_code")).toBe("b");
      expect(params.has("otp")).toBe(false);
    });

    it("sends a recovery code", () => {
      const params = buildVerifyParams(
        { mfaToken: "m", recoveryCode: "r" },
        "m"
      );

      expect(params.get("recovery_code")).toBe("r");
    });

    it("uses the explicit mfa token argument, not the one in options", () => {
      const params = buildVerifyParams(
        { mfaToken: "from-options", otp: "1" },
        "from-argument"
      );

      expect(params.get("mfa_token")).toBe("from-argument");
    });

    it.each([
      ["an empty otp", { mfaToken: "m", otp: "" }],
      ["oobCode without bindingCode", { mfaToken: "m", oobCode: "o" }],
      ["bindingCode without oobCode", { mfaToken: "m", bindingCode: "b" }],
      ["an empty recoveryCode", { mfaToken: "m", recoveryCode: "" }],
      ["no credential", { mfaToken: "m" }]
    ])("throws an invalid_request MfaVerifyError for %s", (_label, options) => {
      let thrown: unknown;
      try {
        buildVerifyParams(options as unknown as VerifyMfaOptions, "m");
      } catch (e) {
        thrown = e;
      }

      expect(thrown).toBeInstanceOf(MfaVerifyError);
      expect((thrown as MfaVerifyError).error).toBe("invalid_request");
      expect((thrown as MfaVerifyError).error_description).toBe(
        "At least one verification credential required (otp, oobCode+bindingCode, or recoveryCode)"
      );
    });
  });

  describe("getVerifyGrantType", () => {
    it("picks the otp grant", () => {
      expect(getVerifyGrantType(new URLSearchParams({ otp: "1" }))).toBe(
        GRANT_TYPE_MFA_OTP
      );
    });

    it("picks the oob grant when both oob_code and binding_code are present", () => {
      expect(
        getVerifyGrantType(
          new URLSearchParams({ oob_code: "o", binding_code: "b" })
        )
      ).toBe(GRANT_TYPE_MFA_OOB);
    });

    it("picks the recovery code grant", () => {
      expect(
        getVerifyGrantType(new URLSearchParams({ recovery_code: "r" }))
      ).toBe(GRANT_TYPE_MFA_RECOVERY_CODE);
    });

    it("throws without any credential, and with oob_code alone", () => {
      expect(() => getVerifyGrantType(new URLSearchParams())).toThrow(
        MfaVerifyError
      );
      expect(() =>
        getVerifyGrantType(new URLSearchParams({ oob_code: "o" }))
      ).toThrow("No verification credential provided");
    });
  });
});

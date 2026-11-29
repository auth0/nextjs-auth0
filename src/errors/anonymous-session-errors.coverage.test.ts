import { describe, expect, it } from "vitest";

import {
  AnonymousSessionError,
  getStatusForAnonymousError,
  mapAnonymousErrorCode
} from "./anonymous-session-errors.js";
import { SdkError } from "./sdk-error.js";

describe("anonymous-session-errors (coverage)", () => {
  describe("AnonymousSessionError", () => {
    it("falls back to a generic message when none is given", () => {
      const err = new AnonymousSessionError("server_error");

      expect(err.message).toBe(
        "An error occurred while performing the anonymous session operation."
      );
      expect(err.code).toBe("server_error");
      expect(err.name).toBe("AnonymousSessionError");
      expect(err.description).toBeUndefined();
      expect(err.cause).toBeUndefined();
      expect(err).toBeInstanceOf(SdkError);
    });

    it("keeps the message, description and cause it is given", () => {
      const cause = { error: "x" };
      const err = new AnonymousSessionError("c", "msg", "desc", cause);

      expect(err.message).toBe("msg");
      expect(err.description).toBe("desc");
      expect(err.cause).toBe(cause);
    });
  });

  describe("mapAnonymousErrorCode", () => {
    it("uses the canned message of a known code", () => {
      const err = mapAnonymousErrorCode("session_expired");

      expect(err.code).toBe("session_expired");
      expect(err.message).toBe("The session has expired.");
      expect(err.description).toBeUndefined();
    });

    it("prefers the trimmed server description to the canned message", () => {
      const raw = { error: "invalid_target" };
      const err = mapAnonymousErrorCode(
        "invalid_target",
        "  audience https://x is not allowed  ",
        raw
      );

      expect(err.message).toBe("audience https://x is not allowed");
      expect(err.description).toBe("audience https://x is not allowed");
      expect(err.cause).toBe(raw);
    });

    it("ignores a blank server description", () => {
      const err = mapAnonymousErrorCode("invalid_scope", "   ");

      expect(err.message).toBe(
        "The requested scope is not granted to anonymous subjects."
      );
      expect(err.description).toBe("");
    });

    it("names an unknown code in the message", () => {
      const err = mapAnonymousErrorCode("brand_new_error");

      expect(err.code).toBe("brand_new_error");
      expect(err.message).toBe("An error occurred: brand_new_error");
    });

    it("strips everything but lowercase letters and underscores from an unknown code in the message", () => {
      const err = mapAnonymousErrorCode("Bad<script>_Code 42\n");

      expect(err.message).toBe("An error occurred: adscript_ode");
      // the code itself is passed through unchanged
      expect(err.code).toBe("Bad<script>_Code 42\n");
    });

    it("uses a static message when nothing of an unknown code survives the filter", () => {
      const err = mapAnonymousErrorCode("123-456");

      expect(err.message).toBe("An error occurred (unknown error code).");
    });
  });

  describe("getStatusForAnonymousError", () => {
    it.each([
      ["invalid_client", 401],
      ["feature_not_enabled", 403],
      ["unauthorized_client", 403],
      ["server_error", 500],
      ["invalid_response", 500],
      ["invalid_request", 400],
      ["metadata_too_large", 400],
      ["something_unknown", 400]
    ])("maps %s to %i", (code, status) => {
      expect(getStatusForAnonymousError(code)).toBe(status);
    });
  });
});

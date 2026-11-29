import { describe, expect, it } from "vitest";

import { AnonymousSessionError } from "../errors/anonymous-session-errors.js";
import { isRecoverableAnonymousError } from "./anonymous-session.js";

describe("isRecoverableAnonymousError", () => {
  it.each(["session_expired", "invalid_session_token"])(
    "is true for an error with code %s",
    (code) => {
      expect(isRecoverableAnonymousError(new AnonymousSessionError(code))).toBe(
        true
      );
      expect(isRecoverableAnonymousError({ code })).toBe(true);
    }
  );

  it.each([
    "server_error",
    "invalid_client",
    "metadata_too_large",
    "invalid_request"
  ])("is false for an error with code %s", (code) => {
    expect(isRecoverableAnonymousError(new AnonymousSessionError(code))).toBe(
      false
    );
  });

  it("is false when the code is not a string", () => {
    expect(isRecoverableAnonymousError({ code: 401 })).toBe(false);
    expect(isRecoverableAnonymousError({ code: null })).toBe(false);
  });

  it("is false for an object without a code", () => {
    expect(isRecoverableAnonymousError({ message: "session_expired" })).toBe(
      false
    );
    expect(isRecoverableAnonymousError(new Error("session_expired"))).toBe(
      false
    );
  });

  it("is false for values that are not objects", () => {
    expect(isRecoverableAnonymousError(undefined)).toBe(false);
    expect(isRecoverableAnonymousError(null)).toBe(false);
    expect(isRecoverableAnonymousError("session_expired")).toBe(false);
    expect(isRecoverableAnonymousError(0)).toBe(false);
  });
});

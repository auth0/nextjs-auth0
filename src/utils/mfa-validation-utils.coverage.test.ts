import { describe, expect, it } from "vitest";

import { InvalidRequestError } from "../errors/index.js";
import { extractPathParam } from "./mfa-validation-utils.js";

describe("extractPathParam", () => {
  it("returns the last path segment", () => {
    expect(extractPathParam("/me/v1/authenticators/auth_123", "id")).toBe(
      "auth_123"
    );
  });

  it("returns a pathname that is a single segment without a slash", () => {
    expect(extractPathParam("auth_123", "id")).toBe("auth_123");
  });

  it("throws, naming the parameter, when the pathname ends with a slash", () => {
    expect(() =>
      extractPathParam("/me/authenticators/", "authenticatorId")
    ).toThrow(new InvalidRequestError("Missing authenticatorId in URL"));
  });

  it("throws on an empty pathname", () => {
    expect(() => extractPathParam("", "id")).toThrow(InvalidRequestError);
    expect(() => extractPathParam("", "id")).toThrow("Missing id in URL");
  });

  it("throws an error whose code is invalid_request", () => {
    try {
      extractPathParam("/", "id");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect((e as InvalidRequestError).code).toBe("invalid_request");
    }
  });
});

import { describe, expect, it } from "vitest";

import { InvalidConfigurationError } from "../../errors/index.js";
import { createSecretCheck } from "./secret-check.js";

describe("createSecretCheck", () => {
  it.each([
    ["undefined", undefined],
    ["null", null],
    ["an empty string", ""],
    ["whitespace only", " \t\n "],
    ["a number", 12345],
    ["an object", {}]
  ])("throws InvalidConfigurationError for %s", (_label, secret) => {
    const check = createSecretCheck(secret);

    expect(() => check()).toThrow(InvalidConfigurationError);
  });

  it("keeps throwing on every call while the secret is missing", () => {
    const check = createSecretCheck("");

    expect(() => check()).toThrow(InvalidConfigurationError);
    expect(() => check()).toThrow(InvalidConfigurationError);
  });

  it("does not throw when it is created, only when it is called", () => {
    expect(() => createSecretCheck("")).not.toThrow();
  });

  it("passes for a valid secret and keeps passing", () => {
    const check = createSecretCheck("a".repeat(64));

    expect(() => check()).not.toThrow();
    expect(() => check()).not.toThrow();
  });
});

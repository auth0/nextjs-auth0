import { NextRequest } from "next/server.js";
import { describe, expect, it } from "vitest";

import { InvalidRequestError } from "../errors/index.js";
import { extractPathParam, parseJsonBody } from "./mfa-validation-utils.js";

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

describe("parseJsonBody", () => {
  function jsonRequest(
    headers: Record<string, string>,
    body = '{"a":1}'
  ): NextRequest {
    return new NextRequest("https://app.example.com/auth/mfa/verify", {
      method: "POST",
      headers,
      body
    });
  }

  it.each([
    ["application/json"],
    ["application/json; charset=utf-8"],
    ["APPLICATION/JSON"],
    ["Application/Json;charset=UTF-8"]
  ])("accepts the content type %s", async (contentType) => {
    await expect(
      parseJsonBody(jsonRequest({ "content-type": contentType }))
    ).resolves.toEqual({ a: 1 });
  });

  it.each([[undefined], ["same-origin"], ["none"]])(
    "accepts Sec-Fetch-Site %s",
    async (fetchSite) => {
      const headers: Record<string, string> = {
        "content-type": "application/json"
      };
      if (fetchSite) headers["sec-fetch-site"] = fetchSite;

      await expect(parseJsonBody(jsonRequest(headers))).resolves.toEqual({
        a: 1
      });
    }
  );

  it.each([
    ["text/plain"],
    ["text/plain;charset=UTF-8"],
    ["application/x-www-form-urlencoded"],
    ["multipart/form-data; boundary=x"],
    ["application/jsonp"],
    ["application/json-patch+json"]
  ])("rejects the content type %s", async (contentType) => {
    const promise = parseJsonBody(jsonRequest({ "content-type": contentType }));

    await expect(promise).rejects.toThrow(InvalidRequestError);
    await expect(promise).rejects.toThrow(
      "Content-Type must be application/json"
    );
  });

  it("rejects a request without a Content-Type", async () => {
    const req = new NextRequest("https://app.example.com/auth/mfa/verify", {
      method: "POST"
    });
    req.headers.delete("content-type");

    await expect(parseJsonBody(req)).rejects.toThrow(InvalidRequestError);
  });

  it.each([["cross-site"], ["same-site"]])(
    "rejects Sec-Fetch-Site %s",
    async (fetchSite) => {
      const promise = parseJsonBody(
        jsonRequest({
          "content-type": "application/json",
          "sec-fetch-site": fetchSite
        })
      );

      await expect(promise).rejects.toThrow(InvalidRequestError);
      await expect(promise).rejects.toThrow(
        "The request must come from the same origin"
      );
    }
  );

  it("still reports malformed JSON as Invalid JSON in request body", async () => {
    const promise = parseJsonBody(
      jsonRequest({ "content-type": "application/json" }, "{not json")
    );

    await expect(promise).rejects.toThrow(InvalidRequestError);
    await expect(promise).rejects.toThrow("Invalid JSON in request body");
  });
});

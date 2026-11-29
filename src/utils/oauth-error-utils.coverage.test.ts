import { describe, expect, it } from "vitest";

import { extractOAuthErrorDetails } from "./oauth-error-utils.js";

const jsonResponse = (body: unknown, status = 500) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" }
  });

describe("extractOAuthErrorDetails (coverage)", () => {
  it("returns an empty object for a non-object error", async () => {
    expect(await extractOAuthErrorDetails("invalid_grant")).toEqual({});
    expect(await extractOAuthErrorDetails(42)).toEqual({});
  });

  it("drops a direct error_description that is not a string", async () => {
    expect(
      await extractOAuthErrorDetails({
        error: "invalid_grant",
        error_description: { nested: true }
      })
    ).toEqual({ error: "invalid_grant", error_description: undefined });
  });

  it("does not treat a non-string `error` as a response body error", async () => {
    expect(await extractOAuthErrorDetails({ error: 500 })).toEqual({});
  });

  it("drops an error_description that is not a string in the Response cause", async () => {
    const err = {
      cause: jsonResponse({ error: "access_denied", error_description: 123 })
    };

    expect(await extractOAuthErrorDetails(err)).toEqual({
      error: "access_denied",
      error_description: undefined
    });
  });

  it("drops an error that is not a string in the Response cause", async () => {
    const err = {
      cause: jsonResponse({ error: { code: 1 }, error_description: "Denied" })
    };

    expect(await extractOAuthErrorDetails(err)).toEqual({
      error: undefined,
      error_description: "Denied"
    });
  });

  it("returns an empty object when the Response cause body is JSON but not an object", async () => {
    expect(
      await extractOAuthErrorDetails({ cause: jsonResponse("just text") })
    ).toEqual({});
    expect(
      await extractOAuthErrorDetails({ cause: jsonResponse(null) })
    ).toEqual({});
  });

  it("returns an empty object when the cause is not a Response", async () => {
    expect(
      await extractOAuthErrorDetails({ cause: new Error("boom") })
    ).toEqual({});
  });
});

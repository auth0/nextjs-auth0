/**
 * @vitest-environment jsdom
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AccessTokenError, MfaRequiredError } from "../../errors/index.js";
import { getAccessToken } from "./get-access-token.js";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("getAccessToken (coverage)", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  const savedRoute = process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
  const savedBasePath = process.env.NEXT_PUBLIC_BASE_PATH;

  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
    delete process.env.NEXT_PUBLIC_BASE_PATH;
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    if (savedRoute === undefined)
      delete process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
    else process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = savedRoute;
    if (savedBasePath === undefined) delete process.env.NEXT_PUBLIC_BASE_PATH;
    else process.env.NEXT_PUBLIC_BASE_PATH = savedBasePath;
  });

  describe("403 mfa_required", () => {
    it("uses default message and an empty mfa_token when the response omits them", async () => {
      fetchMock.mockResolvedValueOnce(json({ error: "mfa_required" }, 403));

      const err = await getAccessToken().catch((e): any => e);

      expect(err).toBeInstanceOf(MfaRequiredError);
      expect(err.message).toBe("Multi-factor authentication is required.");
      expect(err.mfa_token).toBe("");
      expect(err.mfa_requirements).toBeUndefined();
    });

    it("carries the description, mfa_token and requirements from the response", async () => {
      const requirements = { challenge: [{ type: "otp" }] };
      fetchMock.mockResolvedValueOnce(
        json(
          {
            error: "mfa_required",
            error_description: "Step-up needed",
            mfa_token: "enc-token",
            mfa_requirements: requirements
          },
          403
        )
      );

      const err = await getAccessToken().catch((e): any => e);

      expect(err).toBeInstanceOf(MfaRequiredError);
      expect(err.message).toBe("Step-up needed");
      expect(err.mfa_token).toBe("enc-token");
      expect(err.mfa_requirements).toEqual(requirements);
    });

    it("treats mfa_required on a non-403 status as an ordinary access token error", async () => {
      fetchMock.mockResolvedValueOnce(
        json({ error: "mfa_required", error_description: "nope" }, 401)
      );

      const err = await getAccessToken().catch((e): any => e);

      expect(err).toBeInstanceOf(AccessTokenError);
      expect(err).not.toBeInstanceOf(MfaRequiredError);
      expect(err.code).toBe("mfa_required");
      expect(err.message).toBe("nope");
    });
  });

  describe("error response shapes", () => {
    it("reads a flat OAuth error string and error_description", async () => {
      fetchMock.mockResolvedValueOnce(
        json(
          { error: "login_required", error_description: "Please log in" },
          401
        )
      );

      const err = await getAccessToken().catch((e): any => e);

      expect(err).toBeInstanceOf(AccessTokenError);
      expect(err.code).toBe("login_required");
      expect(err.message).toBe("Please log in");
    });

    it("reads the nested { error: { code, message } } shape", async () => {
      fetchMock.mockResolvedValueOnce(
        json({ error: { code: "missing_session", message: "No session" } }, 401)
      );

      const err = await getAccessToken().catch((e): any => e);

      expect(err).toBeInstanceOf(AccessTokenError);
      expect(err.code).toBe("missing_session");
      expect(err.message).toBe("No session");
    });

    it("throws a generic Error when the error body is not JSON", async () => {
      fetchMock.mockResolvedValueOnce(new Response("<html>", { status: 502 }));

      const err = await getAccessToken().catch((e): any => e);

      expect(err).not.toBeInstanceOf(AccessTokenError);
      expect(err.message).toBe(
        "An unexpected error occurred while trying to fetch the access token."
      );
    });
  });

  describe("request building", () => {
    beforeEach(() => {
      fetchMock.mockImplementation(async () =>
        json({ token: "tok", scope: "openid", expires_in: 60 })
      );
    });

    it("forwards mergeScopes=false only when it is explicitly false", async () => {
      await getAccessToken({ audience: "https://api", mergeScopes: false });
      await getAccessToken({ audience: "https://api", mergeScopes: true });
      await getAccessToken({ audience: "https://api" });

      const urls = fetchMock.mock.calls.map(([u]) => new URL(u, "http://x"));
      expect(urls[0].searchParams.get("mergeScopes")).toBe("false");
      expect(urls[0].searchParams.get("audience")).toBe("https://api");
      expect(urls[1].searchParams.has("mergeScopes")).toBe(false);
      expect(urls[2].searchParams.has("mergeScopes")).toBe(false);
    });

    it("sends no query string when no parameters are given", async () => {
      await getAccessToken();

      expect(fetchMock.mock.calls[0][0]).toBe("/auth/access-token");
    });

    it("prefers options.route over the env route, and the env route over the default", async () => {
      process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = "/env/token";

      await getAccessToken({ route: "/opt/token" });
      await getAccessToken();

      expect(fetchMock.mock.calls[0][0]).toBe("/opt/token");
      expect(fetchMock.mock.calls[1][0]).toBe("/env/token");
    });

    it("applies NEXT_PUBLIC_BASE_PATH to the route and keeps the query string", async () => {
      process.env.NEXT_PUBLIC_BASE_PATH = "/docs";

      await getAccessToken({ scope: "read:x" });

      expect(fetchMock.mock.calls[0][0]).toBe(
        "/docs/auth/access-token?scope=read%3Ax"
      );
    });

    it("returns the full response only with includeFullResponse", async () => {
      const full = await getAccessToken({ includeFullResponse: true });
      const token = await getAccessToken({ includeFullResponse: false });

      expect(full).toEqual({ token: "tok", scope: "openid", expires_in: 60 });
      expect(token).toBe("tok");
    });
  });
});

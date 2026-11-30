// @vitest-environment jsdom
// @vitest-environment-options {"url": "http://localhost:3000"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  AccessTokenError,
  MfaChallengeError,
  MfaEnrollmentError,
  MfaGetAuthenticatorsError,
  MfaRequiredError,
  MfaTokenExpiredError,
  MfaTokenInvalidError,
  MfaVerifyError
} from "../../errors/index.js";
import { mfa } from "./index.js";

const ROUTE_ENV = [
  "NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE",
  "NEXT_PUBLIC_MFA_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_MFA_VERIFY_ROUTE",
  "NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE",
  "NEXT_PUBLIC_ACCESS_TOKEN_ROUTE",
  "NEXT_PUBLIC_LOGIN_ROUTE",
  "NEXT_PUBLIC_BASE_PATH"
] as const;

const saved: Record<string, string | undefined> = {};
let fetchMock: ReturnType<typeof vi.fn>;

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

beforeEach(() => {
  for (const name of ROUTE_ENV) {
    saved[name] = process.env[name];
    delete process.env[name];
  }
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  for (const name of ROUTE_ENV) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
});

type Method = {
  label: string;
  call: () => Promise<any>;
  defaultPath: string;
  envName: (typeof ROUTE_ENV)[number];
  okBody: unknown;
  errorClass: new (...args: any[]) => Error;
};

const methods: Method[] = [
  {
    label: "getAuthenticators",
    call: () => mfa.getAuthenticators({ mfaToken: "tok" }),
    defaultPath: "/auth/mfa/authenticators",
    envName: "NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE",
    okBody: [],
    errorClass: MfaGetAuthenticatorsError
  },
  {
    label: "challenge",
    call: () => mfa.challenge({ mfaToken: "tok", challengeType: "oob" }),
    defaultPath: "/auth/mfa/challenge",
    envName: "NEXT_PUBLIC_MFA_CHALLENGE_ROUTE",
    okBody: { challenge_type: "oob" },
    errorClass: MfaChallengeError
  },
  {
    label: "verify",
    call: () => mfa.verify({ mfaToken: "tok", otp: "123456" }),
    defaultPath: "/auth/mfa/verify",
    envName: "NEXT_PUBLIC_MFA_VERIFY_ROUTE",
    okBody: { success: true },
    errorClass: MfaVerifyError
  },
  {
    label: "enroll",
    call: () =>
      mfa.enroll({ mfaToken: "tok", authenticatorTypes: ["otp"] } as any),
    defaultPath: "/auth/mfa/associate",
    envName: "NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE",
    okBody: {
      authenticator_type: "otp",
      id: "a1",
      secret: "S",
      barcode_uri: "otpauth://x"
    },
    errorClass: MfaEnrollmentError
  }
];

describe.each(methods)("mfa.$label", (m) => {
  it("uses the default route, and the base path and env route when configured", async () => {
    fetchMock.mockImplementation(async () => json(m.okBody));

    await m.call();
    expect(fetchMock.mock.calls[0][0]).toBe(m.defaultPath);

    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    await m.call();
    expect(fetchMock.mock.calls[1][0]).toBe(`/docs${m.defaultPath}`);

    delete process.env.NEXT_PUBLIC_BASE_PATH;
    process.env[m.envName] = "/custom/route";
    await m.call();
    expect(fetchMock.mock.calls[2][0]).toBe("/custom/route");
  });

  it("sends the MFA token as a Bearer header or in the body, never in the URL", async () => {
    fetchMock.mockImplementation(async () => json(m.okBody));

    await m.call();

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).not.toContain("tok");
    if (m.label === "challenge") {
      expect(JSON.parse(init.body).mfa_token).toBe("tok");
    } else {
      expect(init.headers.Authorization).toBe("Bearer tok");
    }
  });

  it("wraps a rejected fetch with an Error as client_error carrying its message", async () => {
    fetchMock.mockRejectedValueOnce(new Error("socket hang up"));

    const err = await m.call().catch((e): any => e);

    expect(err).toBeInstanceOf(m.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("socket hang up");
  });

  it("uses a generic message when fetch rejects with a non-Error value", async () => {
    fetchMock.mockRejectedValueOnce("boom");

    const err = await m.call().catch((e): any => e);

    expect(err).toBeInstanceOf(m.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Network or parsing error");
  });

  it("maps mfa_token_expired and mfa_token_invalid to their typed errors", async () => {
    fetchMock.mockResolvedValueOnce(json({ error: "mfa_token_expired" }, 401));
    const expired = await m.call().catch((e): any => e);

    fetchMock.mockResolvedValueOnce(json({ error: "mfa_token_invalid" }, 401));
    const invalid = await m.call().catch((e): any => e);

    expect(expired).toBeInstanceOf(MfaTokenExpiredError);
    expect(expired.code).toBe("mfa_token_expired");
    expect(invalid).toBeInstanceOf(MfaTokenInvalidError);
    expect(invalid.code).toBe("mfa_token_invalid");
  });

  it("falls back to unknown_error and a default description when the error body is empty", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 500));

    const err = await m.call().catch((e): any => e);

    expect(err).toBeInstanceOf(m.errorClass);
    expect(err.error).toBe("unknown_error");
    expect(err.error_description).toBe("Unknown error occurred");
  });

  it("passes a server error code and description through the route's error class", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ error: "too_many_attempts", error_description: "Slow down" }, 429)
    );

    const err = await m.call().catch((e): any => e);

    expect(err).toBeInstanceOf(m.errorClass);
    expect(err.error).toBe("too_many_attempts");
    expect(err.error_description).toBe("Slow down");
  });

  it("reports an unparseable error body as client_error", async () => {
    fetchMock.mockResolvedValueOnce(new Response("<html>", { status: 502 }));

    const err = await m.call().catch((e): any => e);

    expect(err).toBeInstanceOf(m.errorClass);
    expect(err.error).toBe("client_error");
  });
});

describe("mfa_required handling", () => {
  const body = {
    error: "mfa_required",
    error_description: "Next factor needed",
    mfa_token: "next-token",
    mfa_requirements: { challenge: [{ type: "otp" }] }
  };

  it("verify() throws MfaRequiredError carrying the next mfa_token and requirements", async () => {
    fetchMock.mockResolvedValueOnce(json(body, 403));

    const err = await mfa
      .verify({ mfaToken: "tok", otp: "123456" })
      .catch((e): any => e);

    expect(err).toBeInstanceOf(MfaRequiredError);
    expect(err.message).toBe("Next factor needed");
    expect(err.mfa_token).toBe("next-token");
    expect(err.mfa_requirements).toEqual(body.mfa_requirements);
  });

  // Same as main: the other routes do not re-throw MfaRequiredError, so it is
  // wrapped into the route's own error and the next mfa_token is not exposed.
  it("getAuthenticators() wraps MfaRequiredError as a client_error with its message", async () => {
    fetchMock.mockResolvedValueOnce(json(body, 403));

    const err = await mfa
      .getAuthenticators({ mfaToken: "tok" })
      .catch((e): any => e);

    expect(err).toBeInstanceOf(MfaGetAuthenticatorsError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Next factor needed");
  });
});

describe("mfa_no_available_factors", () => {
  // Same as main: parseError builds MfaNoAvailableFactorsError but the catch
  // blocks only re-throw the route's own error classes, so the typed error is
  // wrapped as a client_error that keeps the description.
  it("challenge() surfaces the description as a client_error", async () => {
    fetchMock.mockResolvedValueOnce(
      json(
        {
          error: "mfa_no_available_factors",
          error_description: "No factor can be used"
        },
        400
      )
    );

    const err = await mfa
      .challenge({ mfaToken: "tok", challengeType: "oob" })
      .catch((e): any => e);

    expect(err).toBeInstanceOf(MfaChallengeError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("No factor can be used");
  });
});

describe("request bodies", () => {
  beforeEach(() => {
    fetchMock.mockImplementation(async () =>
      json({
        authenticator_type: "otp",
        id: "a1",
        secret: "S",
        barcode_uri: "otpauth://x"
      })
    );
  });

  const bodyOf = (call = 0) => JSON.parse(fetchMock.mock.calls[call][1].body);

  it("challenge() includes authenticator_id only when given", async () => {
    await mfa.challenge({ mfaToken: "tok", challengeType: "oob" });
    await mfa.challenge({
      mfaToken: "tok",
      challengeType: "oob",
      authenticatorId: "sms|dev_1"
    });

    expect(bodyOf(0)).toEqual({ mfa_token: "tok", challenge_type: "oob" });
    expect(bodyOf(1)).toEqual({
      mfa_token: "tok",
      challenge_type: "oob",
      authenticator_id: "sms|dev_1"
    });
  });

  it("verify() maps each credential kind to its wire field", async () => {
    await mfa.verify({ mfaToken: "tok", otp: "111111" });
    await mfa.verify({ mfaToken: "tok", oobCode: "oob-1", bindingCode: "222" });
    await mfa.verify({ mfaToken: "tok", recoveryCode: "REC-1" });

    expect(bodyOf(0)).toEqual({ otp: "111111" });
    expect(bodyOf(1)).toEqual({ oob_code: "oob-1", binding_code: "222" });
    expect(bodyOf(2)).toEqual({ recovery_code: "REC-1" });
    expect(fetchMock.mock.calls[0][1].credentials).toBe("include");
  });

  it("verify() sends an empty body when the options carry no credential", async () => {
    await mfa.verify({ mfaToken: "tok" } as any);

    expect(bodyOf(0)).toEqual({});
  });

  it("enroll() maps oob options, phone number and email to the wire format", async () => {
    await mfa.enroll({
      mfaToken: "tok",
      authenticatorTypes: ["oob"],
      oobChannels: ["sms"],
      phoneNumber: "+14155550100"
    } as any);
    await mfa.enroll({
      mfaToken: "tok",
      authenticatorTypes: ["oob"],
      oobChannels: ["email"],
      email: "u@example.com"
    } as any);
    await mfa.enroll({
      mfaToken: "tok",
      authenticatorTypes: ["oob"],
      oobChannels: ["auth0"]
    } as any);

    expect(bodyOf(0)).toEqual({
      authenticator_types: ["oob"],
      oob_channels: ["sms"],
      phone_number: "+14155550100"
    });
    expect(bodyOf(1)).toEqual({
      authenticator_types: ["oob"],
      oob_channels: ["email"],
      email: "u@example.com"
    });
    expect(bodyOf(2)).toEqual({
      authenticator_types: ["oob"],
      oob_channels: ["auth0"]
    });
  });

  it("enroll() rejects an sms factorType without a phone number before calling the server", async () => {
    const err = await mfa
      .enroll({ mfaToken: "tok", factorType: "sms" } as any)
      .catch((e): any => e);

    expect(err).toBeInstanceOf(MfaEnrollmentError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toContain("phoneNumber is required");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("parseError fallback", () => {
  // The route argument is always one of the four known routes through the
  // public API, so the final fallback is only reachable by calling the private
  // method directly with a route it does not know and a URL that does not
  // identify a route either.
  it("returns an MfaVerifyError when neither the route nor the URL identify a route", () => {
    const err = (mfa as any).parseError(
      { error: "weird", error_description: "odd" },
      "unknown-route",
      "http://localhost:3000/somewhere/else"
    );

    expect(err).toBeInstanceOf(MfaVerifyError);
    expect(err.error).toBe("weird");
    expect(err.error_description).toBe("odd");
  });

  it("identifies the route from the URL when the route argument is unknown", () => {
    const parse = (url: string) =>
      (mfa as any).parseError({ error: "e", error_description: "d" }, "x", url);

    expect(parse("http://h/auth/mfa/authenticators")).toBeInstanceOf(
      MfaGetAuthenticatorsError
    );
    expect(parse("http://h/auth/mfa/challenge")).toBeInstanceOf(
      MfaChallengeError
    );
    expect(parse("http://h/auth/mfa/verify")).toBeInstanceOf(MfaVerifyError);
    expect(parse("http://h/auth/mfa/associate")).toBeInstanceOf(
      MfaEnrollmentError
    );
  });
});

describe("challengeWithPopup error messages", () => {
  let openSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    openSpy = vi.spyOn(window, "open").mockReturnValue({
      closed: false,
      close: vi.fn()
    } as unknown as Window);
  });

  function postMessage(data: unknown) {
    setTimeout(() => {
      window.dispatchEvent(
        new MessageEvent("message", { data, origin: window.location.origin })
      );
    }, 0);
  }

  it("turns an mfa_required popup error into MfaRequiredError with the popup message", async () => {
    const promise = mfa.challengeWithPopup({ audience: "https://api" });
    postMessage({
      type: "auth_complete",
      success: false,
      error: { code: "mfa_required", message: "Still needs MFA" }
    });

    const err = await promise.catch((e): any => e);

    expect(err).toBeInstanceOf(MfaRequiredError);
    expect(err.message).toBe("Still needs MFA");
    expect(err.mfa_token).toBe("");
  });

  it("turns other popup errors into AccessTokenError with the popup code and message", async () => {
    const denied = mfa.challengeWithPopup({ audience: "https://api" });
    postMessage({
      type: "auth_complete",
      success: false,
      error: { code: "access_denied", message: "User said no" }
    });
    const deniedErr = await denied.catch((e): any => e);

    const other = mfa.challengeWithPopup({ audience: "https://api" });
    postMessage({
      type: "auth_complete",
      success: false,
      error: { code: "server_error", message: "Boom" }
    });
    const otherErr = await other.catch((e): any => e);

    expect(deniedErr).toBeInstanceOf(AccessTokenError);
    expect(deniedErr.code).toBe("access_denied");
    expect(deniedErr.message).toBe("User said no");
    expect(otherErr).toBeInstanceOf(AccessTokenError);
    expect(otherErr.code).toBe("server_error");
    expect(otherErr.message).toBe("Boom");
    expect(openSpy).toHaveBeenCalledTimes(2);
  });

  it("uses NEXT_PUBLIC_LOGIN_ROUTE and the custom ACR values, prompt and popup size", async () => {
    process.env.NEXT_PUBLIC_LOGIN_ROUTE = "/custom/login";
    fetchMock.mockImplementation(async () =>
      json({ token: "t", scope: "openid", expires_in: 60 })
    );

    const promise = mfa.challengeWithPopup({
      audience: "https://api",
      acr_values: "urn:custom:acr",
      prompt: "login",
      returnTo: "/after",
      popupWidth: 321,
      popupHeight: 654,
      timeout: 5000
    });
    postMessage({ type: "auth_complete", success: true });
    const result = await promise;

    const [url, , features] = openSpy.mock.calls[0] as [string, string, string];
    const parsed = new URL(url, window.location.origin);
    expect(parsed.pathname).toBe("/custom/login");
    expect(parsed.searchParams.get("acr_values")).toBe("urn:custom:acr");
    expect(parsed.searchParams.get("prompt")).toBe("login");
    expect(parsed.searchParams.get("returnTo")).toBe("/after");
    expect(features).toContain("width=321");
    expect(features).toContain("height=654");
    expect(result.token).toBe("t");
  });
});

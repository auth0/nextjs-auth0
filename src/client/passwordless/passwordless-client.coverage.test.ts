import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  PasswordlessDbChallengeError,
  PasswordlessDbGetTokenError,
  PasswordlessStartError,
  PasswordlessVerifyError
} from "../../errors/index.js";
import { passwordless } from "./index.js";

const ROUTE_ENV = [
  "NEXT_PUBLIC_PASSWORDLESS_START_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE",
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
  for (const name of ROUTE_ENV) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
});

type Case = {
  label: string;
  call: () => Promise<any>;
  defaultPath: string;
  envName: (typeof ROUTE_ENV)[number];
  credentials: RequestCredentials;
  errorClass: new (...args: any[]) => Error;
  defaultDescription: string;
};

const emailBody = {
  connection: "email" as const,
  email: "user@example.com",
  send: "code" as const
};

const cases: Case[] = [
  {
    label: "start",
    call: () => passwordless.start(emailBody),
    defaultPath: "/auth/passwordless/start",
    envName: "NEXT_PUBLIC_PASSWORDLESS_START_ROUTE",
    credentials: "same-origin",
    errorClass: PasswordlessStartError,
    defaultDescription: "Passwordless start failed"
  },
  {
    label: "verify",
    call: () =>
      passwordless.verify({
        connection: "email",
        email: "user@example.com",
        verificationCode: "123456"
      }),
    defaultPath: "/auth/passwordless/verify",
    envName: "NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE",
    credentials: "include",
    errorClass: PasswordlessVerifyError,
    defaultDescription: "Passwordless verify failed"
  },
  {
    label: "challengeWithEmail",
    call: () =>
      passwordless.challengeWithEmail({ email: "user@example.com" } as any),
    defaultPath: "/auth/passwordless/otp/challenge",
    envName: "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
    credentials: "same-origin",
    errorClass: PasswordlessDbChallengeError,
    defaultDescription: "OTP challenge failed"
  },
  {
    label: "challengeWithPhoneNumber",
    call: () =>
      passwordless.challengeWithPhoneNumber({
        phoneNumber: "+14155550100"
      } as any),
    defaultPath: "/auth/passwordless/otp/challenge",
    envName: "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
    credentials: "same-origin",
    errorClass: PasswordlessDbChallengeError,
    defaultDescription: "OTP challenge failed"
  },
  {
    label: "loginWithOtp",
    call: () =>
      passwordless.loginWithOtp({
        authSession: "sess",
        otp: "123456"
      } as any),
    defaultPath: "/auth/passwordless/otp/token",
    envName: "NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE",
    credentials: "include",
    errorClass: PasswordlessDbGetTokenError,
    defaultDescription: "OTP token exchange failed"
  }
];

describe.each(cases)("passwordless.$label", (c) => {
  const okResponse = () =>
    c.label.startsWith("challenge")
      ? json({ authSession: "auth-session-1" })
      : new Response(null, { status: 204 });

  it("posts JSON to the default route with the documented credentials mode", async () => {
    fetchMock.mockResolvedValueOnce(okResponse());

    await c.call();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(c.defaultPath);
    expect(init.method).toBe("POST");
    expect(init.headers).toEqual({ "Content-Type": "application/json" });
    expect(init.credentials).toBe(c.credentials);
    expect(typeof init.body).toBe("string");
  });

  it("prefixes the default route with NEXT_PUBLIC_BASE_PATH", async () => {
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock.mockResolvedValueOnce(okResponse());

    await c.call();

    expect(fetchMock.mock.calls[0][0]).toBe(`/docs${c.defaultPath}`);
  });

  it("uses the route from the environment variable when it is set", async () => {
    process.env[c.envName] = "/custom/route";
    fetchMock.mockResolvedValueOnce(okResponse());

    await c.call();

    expect(fetchMock.mock.calls[0][0]).toBe("/custom/route");
  });

  it("wraps a rejected fetch with an Error as client_error carrying its message", async () => {
    fetchMock.mockRejectedValueOnce(new Error("connection reset"));

    const err = await c.call().catch((e): any => e);

    expect(err).toBeInstanceOf(c.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("connection reset");
    expect(err.cause).toBeUndefined();
  });

  it("uses a generic message when fetch rejects with a non-Error value", async () => {
    fetchMock.mockRejectedValueOnce("boom");

    const err = await c.call().catch((e): any => e);

    expect(err).toBeInstanceOf(c.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Network error");
  });

  it("reports client_error when the error response is not JSON", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response("<html>bad gateway</html>", { status: 502 })
    );

    const err = await c.call().catch((e): any => e);

    expect(err).toBeInstanceOf(c.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Failed to parse error response");
  });

  it("falls back to the default code and description when the error body has neither", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 400));

    const err = await c.call().catch((e): any => e);

    expect(err).toBeInstanceOf(c.errorClass);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe(c.defaultDescription);
  });

  it("passes the server error code and description through", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ error: "bad_otp", error_description: "The code is wrong" }, 400)
    );

    const err = await c.call().catch((e): any => e);

    expect(err).toBeInstanceOf(c.errorClass);
    expect(err.error).toBe("bad_otp");
    expect(err.error_description).toBe("The code is wrong");
  });
});

describe("mfa_required passthrough", () => {
  const mfaBody = {
    error: "mfa_required",
    error_description: "Multi-factor authentication required",
    mfa_token: "enc-mfa-token"
  };

  it("verify() throws the raw server object so callers can read mfa_token", async () => {
    fetchMock.mockResolvedValueOnce(json(mfaBody, 403));

    const err = await passwordless
      .verify({
        connection: "email",
        email: "user@example.com",
        verificationCode: "123456"
      })
      .catch((e): any => e);

    expect(err).toEqual(mfaBody);
    expect(err).not.toBeInstanceOf(PasswordlessVerifyError);
  });

  it("loginWithOtp() throws the raw server object so callers can read mfa_token", async () => {
    fetchMock.mockResolvedValueOnce(json(mfaBody, 403));

    const err = await passwordless
      .loginWithOtp({ authSession: "sess", otp: "123456" } as any)
      .catch((e): any => e);

    expect(err).toEqual(mfaBody);
    expect(err).not.toBeInstanceOf(PasswordlessDbGetTokenError);
  });
});

describe("challenge response handling", () => {
  it("returns only authSession from the challenge response", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ authSession: "auth-session-1", extra: "ignored" })
    );

    const result = await passwordless.challengeWithEmail({
      email: "user@example.com"
    } as any);

    expect(result).toEqual({ authSession: "auth-session-1" });
  });

  it("throws a PasswordlessDbChallengeError when a successful response body is not JSON", async () => {
    fetchMock.mockResolvedValueOnce(new Response("not json", { status: 200 }));

    const err = await passwordless
      .challengeWithPhoneNumber({ phoneNumber: "+14155550100" } as any)
      .catch((e): any => e);

    expect(err).toBeInstanceOf(PasswordlessDbChallengeError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Failed to parse challenge response");
  });
});

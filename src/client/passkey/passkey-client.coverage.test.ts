// @vitest-environment jsdom
// @vitest-environment-options {"url": "http://localhost:3000"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  PasskeyChallengeError,
  PasskeyEnrollmentChallengeError,
  PasskeyEnrollmentVerifyError,
  PasskeyGetTokenError,
  PasskeyRegisterError
} from "../../errors/index.js";
import { passkey, serializeCredential } from "./index.js";

const ROUTE_ENV = [
  "NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE",
  "NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE",
  "NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE",
  "NEXT_PUBLIC_BASE_PATH"
] as const;

const saved: Record<string, string | undefined> = {};
let fetchMock: ReturnType<typeof vi.fn>;
let createMock: ReturnType<typeof vi.fn>;
let getMock: ReturnType<typeof vi.fn>;

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function bytes(...values: number[]): ArrayBuffer {
  return new Uint8Array(values).buffer;
}

function asArray(buffer: ArrayBuffer): number[] {
  return Array.from(new Uint8Array(buffer));
}

function setCredentials(value: unknown) {
  Object.defineProperty(navigator, "credentials", {
    value,
    writable: true,
    configurable: true
  });
}

function makeCredential(
  response: Record<string, unknown>,
  extra: Record<string, unknown> = {}
): PublicKeyCredential {
  return {
    id: "cred-id",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    response,
    getClientExtensionResults: () => ({}),
    ...extra
  } as unknown as PublicKeyCredential;
}

const attestation = () =>
  makeCredential({
    clientDataJSON: bytes(9, 9),
    attestationObject: bytes(7)
  });

const assertion = () =>
  makeCredential({
    clientDataJSON: bytes(9, 9),
    authenticatorData: bytes(5),
    signature: bytes(6),
    userHandle: null
  });

const CHALLENGE = {
  authSession: "auth-session-1",
  authnParamsPublicKey: {
    challenge: "-_8", // bytes fb ff
    rp: { name: "App", id: "localhost" },
    user: { id: "AQID", name: "u@example.com", displayName: "U" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }]
  }
};

beforeEach(() => {
  for (const name of ROUTE_ENV) {
    saved[name] = process.env[name];
    delete process.env[name];
  }
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  createMock = vi.fn();
  getMock = vi.fn();
  setCredentials({ create: createMock, get: getMock });
  Object.defineProperty(window, "PublicKeyCredential", {
    value: class PublicKeyCredential {},
    writable: true,
    configurable: true
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  for (const name of ROUTE_ENV) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
});

describe("serializeCredential", () => {
  it("encodes buffers as unpadded base64url using - and _", () => {
    const credential = makeCredential(
      { clientDataJSON: bytes(0xfb, 0xff, 0xfe) },
      { rawId: bytes(0xfb, 0xff) }
    );

    const out = serializeCredential(credential);

    // 0xfb 0xff 0xfe -> "+//+" in base64, "-__-" in base64url
    expect(out.response.clientDataJSON).toBe("-__-");
    // 0xfb 0xff -> "+/8=" in base64, "-_8" in base64url (padding removed)
    expect(out.rawId).toBe("-_8");
  });

  it("copies the attachment and extension results, and defaults a missing attachment to null", () => {
    const withAttachment = serializeCredential(
      makeCredential(
        { clientDataJSON: bytes(1) },
        {
          authenticatorAttachment: "platform",
          getClientExtensionResults: () => ({ credProps: { rk: true } })
        }
      )
    );
    const without = serializeCredential(
      makeCredential({ clientDataJSON: bytes(1) })
    );

    expect(withAttachment.authenticatorAttachment).toBe("platform");
    expect(withAttachment.clientExtensionResults).toEqual({
      credProps: { rk: true }
    });
    expect(withAttachment.type).toBe("public-key");
    expect(without.authenticatorAttachment).toBeNull();
  });

  it("only includes the response fields the authenticator returned", () => {
    const out = serializeCredential(
      makeCredential({ clientDataJSON: bytes(1), attestationObject: bytes(2) })
    );

    expect(Object.keys(out.response).sort()).toEqual([
      "attestationObject",
      "clientDataJSON"
    ]);
  });

  it("encodes a non-empty userHandle and keeps an empty one as null", () => {
    const withHandle = serializeCredential(
      makeCredential({
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: bytes(0xfb, 0xff)
      })
    );
    const nullHandle = serializeCredential(assertion());

    expect(withHandle.response.userHandle).toBe("-_8");
    expect(withHandle.response.authenticatorData).toBe("Ag");
    expect(withHandle.response.signature).toBe("Aw");
    expect(nullHandle.response.userHandle).toBeNull();
  });
});

describe("WebAuthn support check", () => {
  it("rejects signup and login without calling the server when PublicKeyCredential is missing", async () => {
    Object.defineProperty(window, "PublicKeyCredential", {
      value: undefined,
      writable: true,
      configurable: true
    });

    const signupErr = await passkey.signup().catch((e): any => e);
    const loginErr = await passkey.login().catch((e): any => e);

    for (const err of [signupErr, loginErr]) {
      expect(err).toBeInstanceOf(PasskeyGetTokenError);
      expect(err.error).toBe("webauthn_not_supported");
      expect(err.error_description).toBe(
        "WebAuthn is not supported in this browser"
      );
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects when navigator.credentials.create is not a function", async () => {
    setCredentials({ get: getMock });

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_not_supported");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects when navigator.credentials.get is not a function", async () => {
    setCredentials({ create: createMock });

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_not_supported");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects when navigator.credentials is missing", async () => {
    setCredentials(undefined);

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_not_supported");
  });

  it("rejects when there is no window", async () => {
    vi.stubGlobal("window", undefined);

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_not_supported");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("signup", () => {
  it("uses the default routes and strips onVerificationRequired from the challenge body", async () => {
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    createMock.mockResolvedValueOnce(attestation());

    await passkey.signup({
      email: "u@example.com",
      onVerificationRequired: vi.fn()
    } as any);

    const [challengeUrl, challengeInit] = fetchMock.mock.calls[0];
    expect(challengeUrl).toBe("/auth/passkey/register");
    expect(challengeInit.method).toBe("POST");
    expect(challengeInit.credentials).toBe("same-origin");
    expect(JSON.parse(challengeInit.body)).toEqual({ email: "u@example.com" });

    const [verifyUrl, verifyInit] = fetchMock.mock.calls[1];
    expect(verifyUrl).toBe("/auth/passkey/get-token");
    const verifyBody = JSON.parse(verifyInit.body);
    expect(verifyBody.authSession).toBe("auth-session-1");
    expect(verifyBody.authResponse.id).toBe("cred-id");
    expect(verifyBody).not.toHaveProperty("verification");
  });

  it("prefixes the default routes with NEXT_PUBLIC_BASE_PATH", async () => {
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    createMock.mockResolvedValueOnce(attestation());

    await passkey.signup();

    expect(fetchMock.mock.calls[0][0]).toBe("/docs/auth/passkey/register");
    expect(fetchMock.mock.calls[1][0]).toBe("/docs/auth/passkey/get-token");
  });

  it("decodes the creation options into ArrayBuffers before calling create()", async () => {
    fetchMock
      .mockResolvedValueOnce(
        json({
          ...CHALLENGE,
          authnParamsPublicKey: {
            ...CHALLENGE.authnParamsPublicKey,
            excludeCredentials: [{ type: "public-key", id: "-_8" }]
          }
        })
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    createMock.mockResolvedValueOnce(attestation());

    await passkey.signup();

    const { publicKey } = createMock.mock.calls[0][0];
    expect(asArray(publicKey.challenge)).toEqual([0xfb, 0xff]);
    expect(asArray(publicKey.user.id)).toEqual([1, 2, 3]);
    expect(publicKey.user.name).toBe("u@example.com");
    expect(publicKey.excludeCredentials).toHaveLength(1);
    expect(publicKey.excludeCredentials[0].type).toBe("public-key");
    expect(asArray(publicKey.excludeCredentials[0].id)).toEqual([0xfb, 0xff]);
  });

  it("defaults excludeCredentials to an empty list when the challenge omits it", async () => {
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    createMock.mockResolvedValueOnce(attestation());

    await passkey.signup();

    expect(createMock.mock.calls[0][0].publicKey.excludeCredentials).toEqual(
      []
    );
  });

  it("wraps a challenge failure with the server code and keeps the body as cause", async () => {
    const body = { error: "invalid_request", error_description: "bad email" };
    fetchMock.mockResolvedValueOnce(json(body, 400));

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyRegisterError);
    expect(err.error).toBe("invalid_request");
    expect(err.error_description).toBe("bad email");
    expect(err.cause).toEqual(body);
    expect(createMock).not.toHaveBeenCalled();
  });

  it("falls back to client_error and a default description when the challenge failure has no code", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 500));

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyRegisterError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe(
      "Failed to get passkey signup challenge"
    );
    expect(err.cause).toBeUndefined();
  });

  it("reports a non-JSON challenge failure as client_error", async () => {
    fetchMock.mockResolvedValueOnce(new Response("oops", { status: 502 }));

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyRegisterError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Failed to parse error response");
  });

  it("fails with verification_required and never prompts for a passkey when no callback is given", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ ...CHALLENGE, verificationRequired: ["email"] })
    );

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("verification_required");
    expect(err.error_description).toContain("onVerificationRequired");
    expect(createMock).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("ignores an empty verificationRequired list", async () => {
    fetchMock
      .mockResolvedValueOnce(json({ ...CHALLENGE, verificationRequired: [] }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    createMock.mockResolvedValueOnce(attestation());

    await passkey.signup();

    expect(createMock).toHaveBeenCalledTimes(1);
  });

  it("uses the message of an error thrown by credentials.create", async () => {
    fetchMock.mockResolvedValueOnce(json(CHALLENGE));
    createMock.mockRejectedValueOnce(new Error("user cancelled"));

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_error");
    expect(err.error_description).toBe("user cancelled");
  });

  it("uses a default message when credentials.create rejects without one", async () => {
    fetchMock.mockResolvedValueOnce(json(CHALLENGE));
    createMock.mockRejectedValueOnce({});

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_error");
    expect(err.error_description).toBe("WebAuthn credential creation failed");
  });

  it("wraps a network failure on the verify call as client_error without a cause", async () => {
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"));
    createMock.mockResolvedValueOnce(attestation());

    const err = await passkey.signup().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Passkey verification failed");
    expect(err.cause).toBeUndefined();
  });

  describe("verification retries", () => {
    const wrongCode = {
      error: "invalid_grant",
      error_description: "Invalid or expired session",
      auth_session: "auth-session-2",
      verification_required: ["email"]
    };

    it("resubmits the same credential with the new auth session and the corrected codes", async () => {
      fetchMock
        .mockResolvedValueOnce(
          json({ ...CHALLENGE, verificationRequired: ["email"] })
        )
        .mockResolvedValueOnce(json(wrongCode, 400))
        .mockResolvedValueOnce(new Response(null, { status: 204 }));
      createMock.mockResolvedValueOnce(attestation());
      const onVerificationRequired = vi
        .fn()
        .mockResolvedValueOnce({ email: "111111" })
        .mockResolvedValueOnce({ email: "222222" });

      await passkey.signup({ onVerificationRequired });

      expect(createMock).toHaveBeenCalledTimes(1);
      expect(onVerificationRequired).toHaveBeenNthCalledWith(1, {
        verificationRequired: ["email"],
        isRetry: false
      });
      expect(onVerificationRequired).toHaveBeenNthCalledWith(2, {
        verificationRequired: ["email"],
        isRetry: true
      });
      const first = JSON.parse(fetchMock.mock.calls[1][1].body);
      const second = JSON.parse(fetchMock.mock.calls[2][1].body);
      expect(first.authSession).toBe("auth-session-1");
      expect(first.verification).toEqual({ email: "111111" });
      expect(second.authSession).toBe("auth-session-2");
      expect(second.verification).toEqual({ email: "222222" });
      expect(second.authResponse).toEqual(first.authResponse);
    });

    it("throws the verify error when a retryable failure arrives and there is no callback", async () => {
      fetchMock
        .mockResolvedValueOnce(json(CHALLENGE))
        .mockResolvedValueOnce(json(wrongCode, 400));
      createMock.mockResolvedValueOnce(attestation());

      const err = await passkey.signup().catch((e): any => e);

      expect(err).toBeInstanceOf(PasskeyGetTokenError);
      expect(err.error).toBe("invalid_grant");
      expect(err.isRetryable).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it("does not re-prompt when the retryable error lists no identifiers", async () => {
      const onVerificationRequired = vi.fn();
      fetchMock
        .mockResolvedValueOnce(json(CHALLENGE))
        .mockResolvedValueOnce(
          json({ ...wrongCode, verification_required: undefined }, 400)
        );
      createMock.mockResolvedValueOnce(attestation());

      const err = await passkey
        .signup({ onVerificationRequired })
        .catch((e): any => e);

      expect(err).toBeInstanceOf(PasskeyGetTokenError);
      expect(err.isRetryable).toBe(true);
      expect(onVerificationRequired).not.toHaveBeenCalled();
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it("does not re-prompt for a terminal error", async () => {
      const onVerificationRequired = vi.fn();
      fetchMock.mockResolvedValueOnce(json(CHALLENGE)).mockResolvedValueOnce(
        json(
          {
            error: "invalid_grant",
            error_description: "Session expired",
            verification_required: ["email"]
          },
          400
        )
      );
      createMock.mockResolvedValueOnce(attestation());

      const err = await passkey
        .signup({ onVerificationRequired })
        .catch((e): any => e);

      expect(err).toBeInstanceOf(PasskeyGetTokenError);
      expect(err.isRetryable).toBe(false);
      expect(onVerificationRequired).not.toHaveBeenCalled();
    });
  });
});

describe("login", () => {
  it("uses the default routes and sends an empty body when no options are given", async () => {
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    getMock.mockResolvedValueOnce(assertion());

    await passkey.login();

    expect(fetchMock.mock.calls[0][0]).toBe("/auth/passkey/challenge");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({});
    expect(fetchMock.mock.calls[1][0]).toBe("/auth/passkey/get-token");
    const verifyBody = JSON.parse(fetchMock.mock.calls[1][1].body);
    expect(verifyBody.authSession).toBe("auth-session-1");
    expect(verifyBody.authResponse.response.signature).toBe("Bg");
    expect(verifyBody).not.toHaveProperty("verification");
  });

  it("prefixes the default routes with NEXT_PUBLIC_BASE_PATH", async () => {
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    getMock.mockResolvedValueOnce(assertion());

    await passkey.login({ username: "u@example.com" } as any);

    expect(fetchMock.mock.calls[0][0]).toBe("/docs/auth/passkey/challenge");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({
      username: "u@example.com"
    });
  });

  it("decodes allowCredentials into ArrayBuffers and defaults it to an empty list", async () => {
    fetchMock
      .mockResolvedValueOnce(
        json({
          ...CHALLENGE,
          authnParamsPublicKey: {
            challenge: "-_8",
            allowCredentials: [{ type: "public-key", id: "-_8" }]
          }
        })
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        json({
          ...CHALLENGE,
          authnParamsPublicKey: { challenge: "-_8" }
        })
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    getMock.mockImplementation(async () => assertion());

    await passkey.login();
    await passkey.login();

    const first = getMock.mock.calls[0][0].publicKey;
    expect(asArray(first.challenge)).toEqual([0xfb, 0xff]);
    expect(first.allowCredentials).toHaveLength(1);
    expect(asArray(first.allowCredentials[0].id)).toEqual([0xfb, 0xff]);
    expect(getMock.mock.calls[1][0].publicKey.allowCredentials).toEqual([]);
  });

  it("falls back to client_error and a default description when the challenge failure has no code", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 500));

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyChallengeError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Failed to get passkey login challenge");
    expect(err.cause).toBeUndefined();
    expect(getMock).not.toHaveBeenCalled();
  });

  it("keeps the server body as cause when the challenge failure has a code", async () => {
    const body = { error: "rate_limit", error_description: "slow down" };
    fetchMock.mockResolvedValueOnce(json(body, 429));

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyChallengeError);
    expect(err.error).toBe("rate_limit");
    expect(err.cause).toEqual(body);
  });

  it("uses a default message when credentials.get rejects without one", async () => {
    fetchMock.mockResolvedValueOnce(json(CHALLENGE));
    getMock.mockRejectedValueOnce({});

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("webauthn_error");
    expect(err.error_description).toBe("WebAuthn credential assertion failed");
  });

  it("uses the message of an error thrown by credentials.get", async () => {
    fetchMock.mockResolvedValueOnce(json(CHALLENGE));
    getMock.mockRejectedValueOnce(new Error("timed out"));

    const err = await passkey.login().catch((e): any => e);

    expect(err.error).toBe("webauthn_error");
    expect(err.error_description).toBe("timed out");
  });

  it("falls back to client_error and a default description when verification fails without a code", async () => {
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(json({}, 400));
    getMock.mockResolvedValueOnce(assertion());

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Passkey verification failed");
    expect(err.cause).toBeUndefined();
  });

  it("keeps the server body as cause when verification fails with a code", async () => {
    const body = { error: "invalid_grant", error_description: "bad assertion" };
    fetchMock
      .mockResolvedValueOnce(json(CHALLENGE))
      .mockResolvedValueOnce(json(body, 403));
    getMock.mockResolvedValueOnce(assertion());

    const err = await passkey.login().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.error).toBe("invalid_grant");
    expect(err.error_description).toBe("bad assertion");
    expect(err.cause).toEqual(body);
    expect(err.isRetryable).toBe(false);
  });
});

describe("enrollmentChallenge", () => {
  const enrollmentChallenge = {
    authenticationMethodId: "pk_123",
    authSession: "sess",
    authnParamsPublicKey: { challenge: "abc" }
  };

  it("posts to the default route and returns the challenge", async () => {
    fetchMock.mockResolvedValueOnce(json(enrollmentChallenge));

    const result = await passkey.enrollmentChallenge({
      identityUserId: "u1"
    } as any);

    expect(result).toEqual(enrollmentChallenge);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/auth/passkey/enrollment-challenge");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({ identityUserId: "u1" });
  });

  it("sends an empty body when no options are given and honours the base path", async () => {
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock.mockResolvedValueOnce(json(enrollmentChallenge));

    await passkey.enrollmentChallenge();

    expect(fetchMock.mock.calls[0][0]).toBe(
      "/docs/auth/passkey/enrollment-challenge"
    );
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({});
  });

  it("uses the route from the environment variable when it is set", async () => {
    process.env.NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE = "/custom/ec";
    fetchMock.mockResolvedValueOnce(json(enrollmentChallenge));

    await passkey.enrollmentChallenge();

    expect(fetchMock.mock.calls[0][0]).toBe("/custom/ec");
  });

  it("maps a server error to PasskeyEnrollmentChallengeError", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ error: "insufficient_scope", error_description: "no scope" }, 403)
    );

    const err = await passkey.enrollmentChallenge().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentChallengeError);
    expect(err.error).toBe("insufficient_scope");
    expect(err.error_description).toBe("no scope");
  });

  it("uses unknown_error and a default description when the error body is empty", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 500));

    const err = await passkey.enrollmentChallenge().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentChallengeError);
    expect(err.error).toBe("unknown_error");
    expect(err.error_description).toBe(
      "Failed to get passkey enrollment challenge"
    );
  });

  it("uses unknown_error when fetch itself rejects", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));

    const err = await passkey.enrollmentChallenge().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentChallengeError);
    expect(err.error).toBe("unknown_error");
  });

  it("reports client_error when the error body is not JSON", async () => {
    fetchMock.mockResolvedValueOnce(new Response("nope", { status: 500 }));

    const err = await passkey.enrollmentChallenge().catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentChallengeError);
    expect(err.error).toBe("client_error");
    expect(err.error_description).toBe("Failed to parse error response");
  });

  it("rethrows mfa_required as the raw server object", async () => {
    const body = { error: "mfa_required", mfa_token: "tok" };
    fetchMock.mockResolvedValueOnce(json(body, 403));

    const err = await passkey.enrollmentChallenge().catch((e): any => e);

    expect(err).toEqual(body);
    expect(err).not.toBeInstanceOf(PasskeyEnrollmentChallengeError);
  });
});

describe("enrollmentVerify", () => {
  const options = {
    authenticationMethodId: "pk_123",
    authSession: "sess",
    authResponse: { id: "cred" }
  } as any;

  it("posts the options to the default route and returns the response", async () => {
    const verified = { id: "pk_123", type: "passkey" };
    fetchMock.mockResolvedValueOnce(json(verified, 201));

    const result = await passkey.enrollmentVerify(options);

    expect(result).toEqual(verified);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/auth/passkey/enrollment-verify");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual(options);
  });

  it("honours the base path and the environment route", async () => {
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock.mockImplementation(async () => json({ id: "pk_123" }));

    await passkey.enrollmentVerify(options);
    expect(fetchMock.mock.calls[0][0]).toBe(
      "/docs/auth/passkey/enrollment-verify"
    );

    delete process.env.NEXT_PUBLIC_BASE_PATH;
    process.env.NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE = "/custom/ev";
    await passkey.enrollmentVerify(options);
    expect(fetchMock.mock.calls[1][0]).toBe("/custom/ev");
  });

  it("resolves to undefined when the server answers 204", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

    await expect(passkey.enrollmentVerify(options)).resolves.toBeUndefined();
  });

  it("maps a server error to PasskeyEnrollmentVerifyError", async () => {
    fetchMock.mockResolvedValueOnce(
      json({ error: "duplicate", error_description: "already registered" }, 409)
    );

    const err = await passkey.enrollmentVerify(options).catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentVerifyError);
    expect(err.error).toBe("duplicate");
    expect(err.error_description).toBe("already registered");
  });

  it("uses unknown_error and a default description when the error body is empty", async () => {
    fetchMock.mockResolvedValueOnce(json({}, 500));

    const err = await passkey.enrollmentVerify(options).catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentVerifyError);
    expect(err.error).toBe("unknown_error");
    expect(err.error_description).toBe(
      "Passkey enrollment verification failed"
    );
  });

  it("uses unknown_error when fetch itself rejects", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));

    const err = await passkey.enrollmentVerify(options).catch((e): any => e);

    expect(err).toBeInstanceOf(PasskeyEnrollmentVerifyError);
    expect(err.error).toBe("unknown_error");
  });
});

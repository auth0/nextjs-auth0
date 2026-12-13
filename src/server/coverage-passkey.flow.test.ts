import { HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  nextHeadersMock,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";
import {
  answerMyAccountRefresh,
  AUTH_RESPONSE,
  ENROLLED_METHOD_ID,
  mockPasskeyApi
} from "../test/passkey-helpers.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();
afterEach(() => releaseAppRouterCookies());

const ENROLL_CHALLENGE = "/auth/passkey/enrollment-challenge";
const ENROLL_VERIFY = "/auth/passkey/enrollment-verify";

async function signedIn() {
  const api = mockPasskeyApi(tenant);
  answerMyAccountRefresh(tenant);
  const client = createClient();
  const browser = new Browser(client);
  await login(browser);
  return { api, client, browser };
}

const verifyBody = {
  authenticationMethodId: ENROLLED_METHOD_ID,
  authSession: "enroll-auth-session",
  authResponse: AUTH_RESPONSE
};

describe("POST /auth/passkey/enrollment-verify when Auth0's error answer has no usable body", () => {
  it("answers 400 unknown_error with the default description when the body is not JSON", async () => {
    const { browser, api } = await signedIn();
    api.enrollVerify.respond = () =>
      new HttpResponse("Bad Gateway", { status: 502 });

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "unknown_error",
      error_description: "Failed to verify passkey enrollment"
    });
  });

  it("answers 400 unknown_error with the default description when the JSON has no error field", async () => {
    const { browser, api } = await signedIn();
    api.enrollVerify.respond = () =>
      HttpResponse.json({ title: "Forbidden", status: 403 }, { status: 403 });

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "unknown_error",
      error_description: "Failed to verify passkey enrollment"
    });
  });

  it("answers with Auth0's error code and the default description when the error has none", async () => {
    const { browser, api } = await signedIn();
    api.enrollVerify.respond = () =>
      HttpResponse.json({ error: "invalid_grant" }, { status: 400 });

    const res = await browser.post(ENROLL_VERIFY, verifyBody);

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "invalid_grant",
      error_description: "Failed to verify passkey enrollment"
    });
  });
});

describe("POST /auth/passkey/enrollment-challenge when Auth0's error answer is not JSON", () => {
  it("answers 400 unknown_error with the default description", async () => {
    const { browser, api } = await signedIn();
    api.enrollChallenge.respond = () =>
      new HttpResponse("Bad Gateway", { status: 502 });

    const res = await browser.post(ENROLL_CHALLENGE, {});

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      error: "unknown_error",
      error_description: "Failed to get passkey enrollment challenge"
    });
  });
});

describe("client.passkey.enrollmentVerify() when Auth0's error answer has no usable body", () => {
  const options = {
    authenticationMethodId: ENROLLED_METHOD_ID,
    authSession: "enroll-auth-session",
    authResponse: AUTH_RESPONSE as never
  };

  it("throws unknown_error with the default description and no cause when the body is not JSON", async () => {
    const { client, browser, api } = await signedIn();
    useAppRouterCookies(browser);
    api.enrollVerify.respond = () =>
      new HttpResponse("Bad Gateway", { status: 502 });

    const error = await client.passkey
      .enrollmentVerify(options)
      .catch((e) => e);

    expect(error.name).toBe("PasskeyEnrollmentVerifyError");
    expect(error.code).toBe("passkey_enrollment_verify_error");
    expect(error.error).toBe("unknown_error");
    expect(error.error_description).toBe("Failed to verify passkey enrollment");
    expect(error.cause).toBeUndefined();
  });

  it("keeps the whole body as the cause when it carries an error code", async () => {
    const { client, browser, api } = await signedIn();
    useAppRouterCookies(browser);
    api.enrollVerify.respond = () =>
      HttpResponse.json({ error: "invalid_grant", extra: 1 }, { status: 400 });

    const error = await client.passkey
      .enrollmentVerify(options)
      .catch((e) => e);

    expect(error.error).toBe("invalid_grant");
    expect(error.error_description).toBe("Failed to verify passkey enrollment");
    expect(error.cause).toEqual({ error: "invalid_grant", extra: 1 });
  });
});

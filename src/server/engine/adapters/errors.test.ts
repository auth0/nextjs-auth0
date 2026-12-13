import { describe, expect, it } from "vitest";

import { AnonymousSessionError } from "../../../errors/anonymous-session-errors.js";
import {
  AccessTokenError,
  AccessTokenErrorCode,
  AccessTokenForConnectionError,
  AccessTokenForConnectionErrorCode,
  AuthorizationCodeGrantError,
  AuthorizationCodeGrantRequestError,
  AuthorizationError,
  BackchannelAuthenticationError,
  BackchannelLogoutError,
  CustomTokenExchangeError,
  CustomTokenExchangeErrorCode,
  DiscoveryError,
  EnterpriseConnectError,
  InvalidConfigurationError,
  InvalidStateError,
  MfaChallengeError,
  MfaEnrollmentError,
  MfaGetAuthenticatorsError,
  MfaRequiredError,
  MfaVerifyError,
  MtlsError,
  MtlsErrorCode,
  OAuth2Error,
  PasskeyChallengeError,
  PasskeyGetTokenError,
  PasskeyRegisterError,
  PasswordlessDbChallengeError,
  PasswordlessDbGetTokenError,
  PasswordlessStartError,
  PasswordlessVerifyError,
  SdkError,
  TokenRevocationError,
  TokenRevocationErrorCode
} from "../../../errors/index.js";
import { DEFAULT_MFA_CONTEXT_TTL_SECONDS } from "../../../utils/constants.js";
import { decryptMfaToken } from "../../../utils/mfa-utils.js";
import { decrypt } from "../../utils/encryption.js";
import {
  createErrorMapper,
  toSetupError,
  wrapFetch,
  type EngineOperation
} from "./errors.js";

const SECRET = "a".repeat(64);
const mapper = createErrorMapper({ secret: SECRET, mfaTokenTtl: 60 });

/** An error shaped like the engine's (`ApiError`): read by `code`, with Auth0's answer in `cause`. */
function engineError(
  code: string,
  {
    message,
    statusCode,
    cause
  }: {
    message?: string;
    statusCode?: number;
    cause?: Record<string, unknown>;
  } = {}
) {
  return Object.assign(new Error(message ?? code), {
    code,
    statusCode,
    cause
  });
}

const auth0Answer = (error: string, error_description = "") => ({
  error,
  error_description
});

describe("toSetupError", () => {
  it.each([
    "invalid_configuration_error",
    "missing_required_argument_error",
    "missing_client_auth_error"
  ])(
    "maps the engine's `%s` to InvalidConfigurationError with its message",
    (code) => {
      const mapped = toSetupError(engineError(code, { message: "bad domain" }));

      expect(mapped).toBeInstanceOf(InvalidConfigurationError);
      expect((mapped as Error).message).toBe("bad domain");
    }
  );

  it("maps the mTLS error to MtlsError, naming the SDK's own options", () => {
    const mapped = toSetupError(
      engineError("mtls_without_custom_fetch_not_supported")
    );

    expect(mapped).toBeInstanceOf(MtlsError);
    expect((mapped as MtlsError).code).toBe(
      MtlsErrorCode.MTLS_REQUIRES_CUSTOM_FETCH
    );
    expect((mapped as Error).message).toContain("customFetch");
  });

  it("maps the enterprise connect error", () => {
    expect(
      toSetupError(engineError("enterprise_connect_not_supported"))
    ).toBeInstanceOf(EnterpriseConnectError);
  });

  it("returns an SdkError, an unknown error and a non-object unchanged", () => {
    const sdk = new InvalidConfigurationError("x");
    const unknown = engineError("something_else");

    expect(toSetupError(sdk)).toBe(sdk);
    expect(toSetupError(unknown)).toBe(unknown);
    expect(toSetupError("boom")).toBe("boom");
    expect(toSetupError(null)).toBeNull();
  });
});

describe("createErrorMapper", () => {
  describe("what every operation shares", () => {
    const operations: EngineOperation[] = [
      "login",
      "callback",
      "refresh",
      "connectionToken",
      "revoke",
      "logout",
      "customTokenExchange",
      "mfaVerify",
      "passkeyGetToken",
      "anonymous"
    ];

    it.each(operations)("%s: maps a configuration error", async (operation) => {
      const mapped = await mapper.toSdkError(
        engineError("invalid_configuration_error", { message: "bad" }),
        operation
      );

      expect(mapped).toBeInstanceOf(InvalidConfigurationError);
    });

    it("returns our own errors unchanged, whatever the operation", async () => {
      const own = new AccessTokenError("x", "y");

      expect(await mapper.toSdkError(own, "refresh")).toBe(own);
    });

    it("returns a value that is not an object unchanged", async () => {
      expect(await mapper.toSdkError("boom", "refresh")).toBe("boom");
      expect(await mapper.toSdkError(undefined, "refresh")).toBeUndefined();
    });

    it("returns an error it does not recognise unchanged", async () => {
      const e = engineError("never_heard_of_it");

      expect(await mapper.toSdkError(e, "refresh")).toBe(e);
    });
  });

  describe("callEngine", () => {
    it("returns the result of a successful call", async () => {
      expect(await mapper.callEngine("refresh", () => 42)).toBe(42);
      expect(await mapper.callEngine("refresh", async () => "ok")).toBe("ok");
    });

    it("throws today's error for an async failure", async () => {
      await expect(
        mapper.callEngine("refresh", async () => {
          throw engineError("session_expired");
        })
      ).rejects.toBeInstanceOf(AccessTokenError);
    });

    it("throws today's error for a synchronous throw", async () => {
      await expect(
        mapper.callEngine("refresh", () => {
          throw engineError("missing_session_error");
        })
      ).rejects.toMatchObject({ code: AccessTokenErrorCode.MISSING_SESSION });
    });

    it("rethrows an unrecognised error as it is", async () => {
      const e = new Error("plain");

      await expect(
        mapper.callEngine("refresh", () => {
          throw e;
        })
      ).rejects.toBe(e);
    });
  });

  describe("refresh", () => {
    it("reports a missing refresh token before any request, with the engine's text for a missing access token", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_refresh_token_error", {
          message:
            "No access token found and a refresh token was not provided. The user needs to re-authenticate."
        }),
        "refresh"
      )) as AccessTokenError;

      expect(mapped).toBeInstanceOf(AccessTokenError);
      expect(mapped.code).toBe(AccessTokenErrorCode.MISSING_REFRESH_TOKEN);
      expect(mapped.message).toBe(
        "No access token found and a refresh token was not provided. The user needs to re-authenticate."
      );
    });

    it("uses the engine's expired-token text when the session held an access token", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_refresh_token_error", {
          message:
            "The access token has expired and a refresh token was not provided. The user needs to re-authenticate."
        }),
        "refresh"
      )) as AccessTokenError;

      expect(mapped.code).toBe(AccessTokenErrorCode.MISSING_REFRESH_TOKEN);
      expect(mapped.message).toBe(
        "The access token has expired and a refresh token was not provided. The user needs to re-authenticate."
      );
    });

    it("maps a refused refresh to FAILED_TO_REFRESH_TOKEN with Auth0's error as the cause", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_refresh_token_error", {
          cause: auth0Answer(
            "invalid_grant",
            "Unknown or invalid refresh token."
          )
        }),
        "refresh"
      )) as AccessTokenError;

      expect(mapped.code).toBe(AccessTokenErrorCode.FAILED_TO_REFRESH_TOKEN);
      expect(mapped.message).toBe(
        "The access token has expired and there was an error while trying to refresh it."
      );
      expect(mapped.cause).toBeInstanceOf(OAuth2Error);
      expect(mapped.cause).toMatchObject({
        code: "invalid_grant",
        message: "Unknown or invalid refresh token."
      });
    });

    it("falls back to `unknown_error` when the engine filled `error` with an empty string", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_refresh_token_error", {
          cause: { error: "", error_description: "" }
        }),
        "refresh"
      )) as AccessTokenError;

      expect(mapped.cause?.code).toBe("unknown_error");
    });

    it("maps `session_expired` and `missing_session_error`", async () => {
      expect(
        await mapper.toSdkError(engineError("session_expired"), "refresh")
      ).toMatchObject({ code: AccessTokenErrorCode.SESSION_EXPIRED });
      expect(
        await mapper.toSdkError(engineError("missing_session_error"), "refresh")
      ).toMatchObject({
        code: AccessTokenErrorCode.MISSING_SESSION,
        message: "The user does not have an active session."
      });
    });

    describe("when Auth0 asks for MFA", () => {
      const mfaCause = {
        error: "mfa_required",
        error_description: "Multifactor authentication required",
        mfa_token: "raw-mfa-token",
        mfa_requirements: { challenge: [{ type: "otp" }] }
      };

      it("throws MfaRequiredError whose `mfa_token` is encrypted with the call's audience and scope", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("token_by_refresh_token_error", { cause: mfaCause }),
          "refresh",
          { audience: "https://api.example.com", scope: "read:x" }
        )) as MfaRequiredError;

        expect(mapped).toBeInstanceOf(MfaRequiredError);
        expect(mapped.mfa_token).not.toBe("raw-mfa-token");
        expect(mapped.mfa_requirements).toEqual(mfaCause.mfa_requirements);
        expect(mapped.error_description).toBe(
          "Multifactor authentication required"
        );
        const context = await decryptMfaToken(mapped.mfa_token, SECRET);
        expect(context).toMatchObject({
          mfaToken: "raw-mfa-token",
          audience: "https://api.example.com",
          scope: "read:x"
        });
        expect(mapped.cause).toMatchObject({ code: "mfa_required" });
      });

      it("encrypts empty audience and scope when the call had none", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("token_by_refresh_token_error", { cause: mfaCause }),
          "refresh"
        )) as MfaRequiredError;

        expect(await decryptMfaToken(mapped.mfa_token, SECRET)).toMatchObject({
          audience: "",
          scope: ""
        });
      });

      it("has an empty token and asks the user to log in again when Auth0 gave no `mfa_token`", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("token_by_refresh_token_error", {
            cause: { error: "mfa_required", error_description: "" }
          }),
          "refresh"
        )) as MfaRequiredError;

        expect(mapped).toBeInstanceOf(MfaRequiredError);
        expect(mapped.mfa_token).toBe("");
        expect(mapped.error_description).toBe(
          "Multi-factor authentication is required. Please log in again."
        );
      });

      it("uses the default description when Auth0 gave a token but no description", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("token_by_refresh_token_error", {
            cause: { ...mfaCause, error_description: "" }
          }),
          "refresh"
        )) as MfaRequiredError;

        expect(mapped.error_description).toBe(
          "Multi-factor authentication is required."
        );
      });

      it("encrypts the token for `mfaTokenTtl` seconds", async () => {
        const short = createErrorMapper({ secret: SECRET, mfaTokenTtl: 120 });
        const mapped = (await short.toSdkError(
          engineError("token_by_refresh_token_error", { cause: mfaCause }),
          "refresh"
        )) as MfaRequiredError;

        const { payload } = (await decrypt(mapped.mfa_token, SECRET))!;
        const secondsLeft = payload.exp! - Date.now() / 1000;
        expect(secondsLeft).toBeGreaterThan(115);
        expect(secondsLeft).toBeLessThanOrEqual(120);
      });
    });

    it("maps a failed discovery (an `OAUTH_*` error) to DiscoveryError", async () => {
      const mapped = await mapper.toSdkError(
        engineError("OAUTH_RESPONSE_IS_NOT_CONFORM"),
        "refresh"
      );

      expect(mapped).toBeInstanceOf(DiscoveryError);
    });
  });

  describe("callback", () => {
    const callbackUrl = (qs: string) =>
      new URL(`https://app.example.com/auth/callback${qs}`);

    it("maps a missing transaction to InvalidStateError", async () => {
      expect(
        await mapper.toSdkError(
          engineError("missing_transaction_error"),
          "callback"
        )
      ).toBeInstanceOf(InvalidStateError);
    });

    it("maps a magic link whose state does not match to AuthorizationError", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("passwordless_verify_error"),
        "callback"
      )) as AuthorizationError;

      expect(mapped).toBeInstanceOf(AuthorizationError);
      expect(mapped.cause).toMatchObject({ code: "unknown_error" });
    });

    it("maps an `?error=` on the callback URL to AuthorizationError with Auth0's code and description", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_code_error"),
        "callback",
        {
          callbackUrl: callbackUrl(
            "?error=access_denied&error_description=Nope"
          )
        }
      )) as AuthorizationError;

      expect(mapped).toBeInstanceOf(AuthorizationError);
      expect(mapped.cause).toMatchObject({
        code: "access_denied",
        message: "Nope"
      });
    });

    it("maps a token request that got no response to AuthorizationCodeGrantRequestError", async () => {
      const mapped = await mapper.toSdkError(
        engineError("token_by_code_error", {
          message: "engine message",
          cause: { message: "fetch failed" }
        }),
        "callback",
        { callbackUrl: callbackUrl("?code=abc&state=s") }
      );

      expect(mapped).toBeInstanceOf(AuthorizationCodeGrantRequestError);
      expect((mapped as Error).message).toBe("fetch failed");
    });

    it("uses the engine's message when the cause has none", async () => {
      const mapped = await mapper.toSdkError(
        engineError("token_by_code_error", { message: "engine message" }),
        "callback"
      );

      expect(mapped).toBeInstanceOf(AuthorizationCodeGrantRequestError);
      expect((mapped as Error).message).toBe("engine message");
    });

    it("maps a refused code exchange to AuthorizationCodeGrantError with Auth0's error as the cause", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_by_code_error", {
          statusCode: 403,
          cause: auth0Answer("invalid_grant", "Invalid authorization code")
        }),
        "callback",
        { callbackUrl: callbackUrl("?code=abc&state=s") }
      )) as AuthorizationCodeGrantError;

      expect(mapped).toBeInstanceOf(AuthorizationCodeGrantError);
      expect(mapped.cause).toMatchObject({
        code: "invalid_grant",
        message: "Invalid authorization code"
      });
    });

    it("maps an organization mismatch to AuthorizationCodeGrantError", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("organization_validation_error", {
          message: "org mismatch"
        }),
        "callback"
      )) as AuthorizationCodeGrantError;

      expect(mapped).toBeInstanceOf(AuthorizationCodeGrantError);
      expect(mapped.cause).toMatchObject({
        code: "organization_validation_error",
        message: "org mismatch"
      });
    });

    it("maps a login whose session ceiling has already passed to SESSION_EXPIRED", async () => {
      expect(
        await mapper.toSdkError(engineError("session_expired"), "callback")
      ).toMatchObject({ code: AccessTokenErrorCode.SESSION_EXPIRED });
    });

    it("maps a failed discovery to DiscoveryError", async () => {
      expect(
        await mapper.toSdkError(
          engineError("OAUTH_INVALID_RESPONSE"),
          "callback"
        )
      ).toBeInstanceOf(DiscoveryError);
    });
  });

  describe("connectionToken", () => {
    it("maps a missing refresh token (no request was made)", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_for_connection_error"),
        "connectionToken"
      )) as AccessTokenForConnectionError;

      expect(mapped).toBeInstanceOf(AccessTokenForConnectionError);
      expect(mapped.code).toBe(
        AccessTokenForConnectionErrorCode.MISSING_REFRESH_TOKEN
      );
    });

    it("maps a refused exchange, with Auth0's error as the cause", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_for_connection_error", {
          cause: auth0Answer("access_denied", "no")
        }),
        "connectionToken"
      )) as AccessTokenForConnectionError;

      expect(mapped.code).toBe(
        AccessTokenForConnectionErrorCode.FAILED_TO_EXCHANGE
      );
      expect(mapped.cause).toMatchObject({
        code: "access_denied",
        message: "no"
      });
    });

    it("maps a missing session", async () => {
      expect(
        await mapper.toSdkError(
          engineError("missing_session_error"),
          "connectionToken"
        )
      ).toMatchObject({
        code: AccessTokenForConnectionErrorCode.MISSING_SESSION,
        message: "The user does not have an active session."
      });
    });
  });

  describe("revoke", () => {
    it("maps a failed revoke, with the cause's error and message", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_revocation_error", {
          cause: { error: "invalid_token", message: "bad token" }
        }),
        "revoke"
      )) as TokenRevocationError;

      expect(mapped).toBeInstanceOf(TokenRevocationError);
      expect(mapped.code).toBe(TokenRevocationErrorCode.FAILED_TO_REVOKE);
      expect(mapped.cause).toMatchObject({
        code: "invalid_token",
        message: "bad token"
      });
    });

    it("uses `revoke_failed` and the engine's message when there is no cause", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_revocation_error", { message: "engine says no" }),
        "revoke"
      )) as TokenRevocationError;

      expect(mapped.cause).toMatchObject({
        code: "revoke_failed",
        message: "engine says no"
      });
    });
  });

  describe("customTokenExchange", () => {
    it("maps an organization mismatch to EXCHANGE_FAILED", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("organization_validation_error", { message: "org?" }),
        "customTokenExchange"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(mapped.message).toBe("org?");
      expect(mapped.cause).toMatchObject({
        code: "organization_validation_error"
      });
    });

    it("maps a refused exchange, preferring Auth0's description over the cause message", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_exchange_error", {
          cause: {
            error: "invalid_request",
            error_description: "from Auth0",
            message: "m"
          }
        }),
        "customTokenExchange"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(mapped.message).toBe(
        "There was an error trying to exchange the token."
      );
      expect(mapped.cause).toMatchObject({
        code: "invalid_request",
        message: "from Auth0"
      });
    });

    it("falls back to the cause message, then the engine's message", async () => {
      const a = (await mapper.toSdkError(
        engineError("token_exchange_error", {
          cause: { message: "cause msg" }
        }),
        "customTokenExchange"
      )) as CustomTokenExchangeError;
      const b = (await mapper.toSdkError(
        engineError("token_exchange_error", { message: "engine msg" }),
        "customTokenExchange"
      )) as CustomTokenExchangeError;

      expect(a.cause).toMatchObject({
        code: "unknown_error",
        message: "cause msg"
      });
      expect(b.cause).toMatchObject({
        code: "unknown_error",
        message: "engine msg"
      });
    });

    it("maps a failed discovery", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("OAUTH_RESPONSE_IS_NOT_CONFORM", { message: "no doc" }),
        "customTokenExchange"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(mapped.message).toBe(
        "Failed to discover authorization server metadata."
      );
      expect(mapped.cause).toMatchObject({
        code: "discovery_error",
        message: "no doc"
      });
    });

    it("returns anything else unchanged", async () => {
      const e = engineError("whatever");

      expect(await mapper.toSdkError(e, "customTokenExchange")).toBe(e);
    });
  });

  describe("sessionTransfer", () => {
    it("maps an agent without a usable ID token to ACTOR_UNAVAILABLE", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("actor_unavailable", { message: "no actor" }),
        "sessionTransfer"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE);
      expect(mapped.message).toBe("no actor");
    });

    it("maps MFA asked while refreshing the agent's ID token to MfaRequiredError", async () => {
      const mapped = await mapper.toSdkError(
        engineError("actor_unavailable", {
          cause: { error: "mfa_required", mfa_token: "t" }
        }),
        "sessionTransfer"
      );

      expect(mapped).toBeInstanceOf(MfaRequiredError);
    });

    it("maps an unexpected issued token type to EXCHANGE_FAILED with the engine's text", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("unexpected_issued_token_type", { message: "wrong type" }),
        "sessionTransfer"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(CustomTokenExchangeErrorCode.EXCHANGE_FAILED);
      expect(mapped.message).toBe("wrong type");
    });

    it("maps an organization mismatch", async () => {
      expect(
        await mapper.toSdkError(
          engineError("organization_validation_error", { message: "x" }),
          "sessionTransfer"
        )
      ).toMatchObject({ code: CustomTokenExchangeErrorCode.EXCHANGE_FAILED });
    });

    it.each([
      ["setactor_required", CustomTokenExchangeErrorCode.SETACTOR_REQUIRED],
      [
        "session_transfer_disabled",
        CustomTokenExchangeErrorCode.SESSION_TRANSFER_DISABLED
      ],
      ["SETACTOR_REQUIRED", CustomTokenExchangeErrorCode.SETACTOR_REQUIRED],
      ["some_other_error", CustomTokenExchangeErrorCode.EXCHANGE_FAILED]
    ])("maps Auth0's `%s` to %s", async (auth0Code, expected) => {
      const mapped = (await mapper.toSdkError(
        engineError("token_exchange_error", {
          statusCode: 400,
          cause: auth0Answer(auth0Code, "described")
        }),
        "sessionTransfer"
      )) as CustomTokenExchangeError;

      expect(mapped.code).toBe(expected);
      expect(mapped.message).toBe("described");
      expect(mapped.cause).toMatchObject({
        code: auth0Code,
        message: "described"
      });
    });

    it("uses the canned text and the error code as the message when Auth0 gave no description", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_exchange_error", {
          statusCode: 400,
          cause: { error: "invalid_request", error_description: "" }
        }),
        "sessionTransfer"
      )) as CustomTokenExchangeError;

      expect(mapped.message).toBe(
        "There was an error trying to exchange the token for a Session Transfer Token."
      );
      expect(mapped.cause).toMatchObject({
        code: "invalid_request",
        message: "invalid_request"
      });
    });

    it("uses the request error as the cause message when Auth0 never answered", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("token_exchange_error", {
          cause: { message: "fetch failed" }
        }),
        "sessionTransfer"
      )) as CustomTokenExchangeError;

      expect(mapped.cause).toMatchObject({
        code: "unknown_error",
        message: "fetch failed"
      });
    });
  });

  describe("backchannelAuthentication", () => {
    it("maps a failed request to BackchannelAuthenticationError", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("backchannel_authentication_error", {
          cause: auth0Answer("access_denied", "user said no")
        }),
        "backchannelAuthentication"
      )) as BackchannelAuthenticationError;

      expect(mapped).toBeInstanceOf(BackchannelAuthenticationError);
      expect(mapped.cause).toMatchObject({
        code: "access_denied",
        message: "user said no"
      });
    });
  });

  describe("backchannelLogout", () => {
    it.each(["backchannel_logout_error", "verify_logout_token_error"])(
      "maps `%s` to BackchannelLogoutError with the engine's message",
      async (code) => {
        const mapped = await mapper.toSdkError(
          engineError(code, { message: "bad claim" }),
          "backchannelLogout"
        );

        expect(mapped).toBeInstanceOf(BackchannelLogoutError);
        expect((mapped as Error).message).toBe("bad claim");
      }
    );

    it("leaves a jose error (`ERR_J*`) unchanged", async () => {
      const e = engineError("ERR_JWT_EXPIRED");

      expect(await mapper.toSdkError(e, "backchannelLogout")).toBe(e);
    });

    it("leaves a network failure while fetching the key list unchanged", async () => {
      const failing = wrapFetch(async () => {
        throw new TypeError("fetch failed");
      });
      const caught = await failing(
        "https://tenant.auth0.com/.well-known/jwks.json"
      ).catch((e) => e);

      expect(await mapper.toSdkError(caught, "backchannelLogout")).toBe(caught);
    });

    it("maps a network failure while fetching the discovery document to DiscoveryError", async () => {
      const failing = wrapFetch(async () => {
        throw new TypeError("fetch failed");
      });
      const caught = await failing(
        "https://tenant.auth0.com/.well-known/openid-configuration"
      ).catch((e) => e);

      expect(
        await mapper.toSdkError(caught, "backchannelLogout")
      ).toBeInstanceOf(DiscoveryError);
    });
  });

  describe("anonymous", () => {
    it("maps an expired anonymous session", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("anonymous_session_expired"),
        "anonymous"
      )) as AnonymousSessionError;

      expect(mapped).toBeInstanceOf(AnonymousSessionError);
      expect(mapped.code).toBe("session_expired");
    });

    it("maps the engine's AnonymousSessionError by its code, keeping Auth0's description and body", async () => {
      const engine = Object.assign(new Error("m"), {
        name: "AnonymousSessionError",
        code: "invalid_scope",
        cause: { error_description: "scope refused", error: "invalid_scope" }
      });

      const mapped = (await mapper.toSdkError(
        engine,
        "anonymous"
      )) as AnonymousSessionError;

      expect(mapped).toBeInstanceOf(AnonymousSessionError);
      expect(mapped.code).toBe("invalid_scope");
      expect(mapped.message).toBe("scope refused");
    });

    it("returns another error unchanged", async () => {
      const e = engineError("whatever");

      expect(await mapper.toSdkError(e, "anonymous")).toBe(e);
    });
  });

  describe("login and setup", () => {
    it.each(["login", "setup"] as const)(
      "%s: returns the error unchanged",
      async (op) => {
        const e = engineError("authorization_error");

        expect(await mapper.toSdkError(e, op)).toBe(e);
      }
    );
  });

  describe("feature operations", () => {
    const features: {
      operation: EngineOperation;
      engineCode: string;
      ErrorClass: new (...a: never[]) => SdkError;
      defaultDescription: string;
      tokenEndpoint: boolean;
      unexpectedDescription?: string;
    }[] = [
      {
        operation: "mfaGetAuthenticators",
        engineCode: "mfa_list_authenticators_error",
        ErrorClass: MfaGetAuthenticatorsError,
        defaultDescription: "Failed to retrieve authenticators",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during authenticator retrieval"
      },
      {
        operation: "mfaEnroll",
        engineCode: "mfa_enrollment_error",
        ErrorClass: MfaEnrollmentError,
        defaultDescription: "Failed to enroll authenticator",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during MFA enrollment"
      },
      {
        operation: "mfaChallenge",
        engineCode: "mfa_challenge_error",
        ErrorClass: MfaChallengeError,
        defaultDescription: "Failed to initiate MFA challenge",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during MFA challenge"
      },
      {
        operation: "mfaVerify",
        engineCode: "mfa_verify_error",
        ErrorClass: MfaVerifyError,
        defaultDescription: "MFA verification failed",
        tokenEndpoint: true
      },
      {
        operation: "passkeyRegister",
        engineCode: "passkey_register_error",
        ErrorClass: PasskeyRegisterError,
        defaultDescription: "Failed to get passkey signup challenge",
        tokenEndpoint: false,
        unexpectedDescription:
          "Unexpected error during passkey signup challenge"
      },
      {
        operation: "passkeyChallenge",
        engineCode: "passkey_challenge_error",
        ErrorClass: PasskeyChallengeError,
        defaultDescription: "Failed to get passkey login challenge",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during passkey login challenge"
      },
      {
        operation: "passkeyGetToken",
        engineCode: "passkey_get_token_error",
        ErrorClass: PasskeyGetTokenError,
        defaultDescription: "Passkey verification failed",
        tokenEndpoint: true
      },
      {
        operation: "passwordlessStart",
        engineCode: "passwordless_start_error",
        ErrorClass: PasswordlessStartError,
        defaultDescription: "Failed to start passwordless flow",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during passwordless start"
      },
      {
        operation: "passwordlessVerify",
        engineCode: "passwordless_verify_error",
        ErrorClass: PasswordlessVerifyError,
        defaultDescription: "Passwordless verification failed",
        tokenEndpoint: true
      },
      {
        operation: "passwordlessDbChallenge",
        engineCode: "passwordless_challenge_error",
        ErrorClass: PasswordlessDbChallengeError,
        defaultDescription: "Failed to request OTP challenge",
        tokenEndpoint: false,
        unexpectedDescription: "Unexpected error during OTP challenge"
      },
      {
        operation: "passwordlessDbGetToken",
        engineCode: "passwordless_db_get_token_error",
        ErrorClass: PasswordlessDbGetTokenError,
        defaultDescription: "Passwordless DB token exchange failed",
        tokenEndpoint: true
      }
    ];

    describe.each(features)("$operation", (f) => {
      const map = (e: unknown, ctx?: Parameters<typeof mapper.toSdkError>[2]) =>
        mapper.toSdkError(e, f.operation, ctx) as Promise<
          SdkError & {
            error: string;
            error_description: string;
            cause?: unknown;
          }
        >;

      it("keeps Auth0's `error` and `error_description`, and the body as the cause", async () => {
        const mapped = await map(
          engineError(f.engineCode, {
            cause: auth0Answer("invalid_request", "Bad input")
          })
        );

        expect(mapped).toBeInstanceOf(f.ErrorClass);
        expect(mapped).toMatchObject({
          error: "invalid_request",
          error_description: "Bad input"
        });
        expect(mapped.cause).toEqual({
          error: "invalid_request",
          error_description: "Bad input"
        });
      });

      it("uses the default description when Auth0 gave none", async () => {
        const mapped = await map(
          engineError(f.engineCode, {
            cause: auth0Answer("invalid_request", "")
          })
        );

        expect(mapped.error_description).toBe(f.defaultDescription);
      });

      it("uses `unknown_error` and no cause when the engine's own code is in `cause.error` (no answer from Auth0)", async () => {
        const mapped = await map(
          engineError(f.engineCode, { cause: { error: f.engineCode } })
        );

        expect(mapped.error).toBe("unknown_error");
        expect(mapped.cause).toBeUndefined();
      });

      it("uses `unknown_error` when there is no cause at all", async () => {
        const mapped = await map(engineError(f.engineCode));

        expect(mapped).toBeInstanceOf(f.ErrorClass);
        expect(mapped.error).toBe("unknown_error");
        expect(mapped.error_description).toBe(f.defaultDescription);
      });

      if (f.tokenEndpoint) {
        it("uses the cause's message when Auth0 gave no description", async () => {
          const mapped = await map(
            engineError(f.engineCode, {
              cause: {
                error: "server_error",
                error_description: "",
                message: "HTTP 500"
              }
            })
          );

          expect(mapped.error_description).toBe("HTTP 500");
        });

        it("maps a failed discovery to the feature's error with `discovery_error`", async () => {
          const mapped = await map(
            engineError("OAUTH_RESPONSE_IS_NOT_CONFORM")
          );

          expect(mapped).toBeInstanceOf(f.ErrorClass);
          expect(mapped.error).toBe("discovery_error");
          expect(mapped.error_description).toBe(
            "Failed to discover authorization server metadata"
          );
        });

        it("returns another error unchanged", async () => {
          const e = engineError("something_else");

          expect(await map(e)).toBe(e);
        });

        it("maps a login whose session ceiling has passed to SESSION_EXPIRED", async () => {
          expect(await map(engineError("session_expired"))).toMatchObject({
            code: AccessTokenErrorCode.SESSION_EXPIRED
          });
        });
      } else {
        it("maps a failed fetch to `unexpected_error`", async () => {
          const failing = wrapFetch(async () => {
            throw new TypeError("fetch failed");
          });
          const caught = await failing("https://tenant.auth0.com/x").catch(
            (e) => e
          );
          const mapped = await map(caught);

          expect(mapped).toBeInstanceOf(f.ErrorClass);
          expect(mapped.error).toBe("unexpected_error");
          expect(mapped.error_description).toBe(f.unexpectedDescription);
        });

        it("maps a body that is not JSON to `unexpected_error`", async () => {
          const mapped = await map(new SyntaxError("Unexpected token"));

          expect(mapped).toBeInstanceOf(f.ErrorClass);
          expect(mapped.error).toBe("unexpected_error");
          expect(mapped.error_description).toBe(f.unexpectedDescription);
        });

        it("returns an error that did not come from the request unchanged", async () => {
          const e = new Error(
            "cookies can only be modified in a Server Action"
          );

          expect(await map(e)).toBe(e);
        });
      }
    });

    describe("MFA step-up on a token endpoint call", () => {
      const stepUp = engineError("passkey_get_token_error", {
        cause: {
          error: "mfa_required",
          error_description: "MFA needed",
          mfa_token: "raw",
          mfa_requirements: { enroll: [{ type: "otp" }] }
        }
      });

      it("throws MfaRequiredError when Auth0 gave an `mfa_token`", async () => {
        const mapped = (await mapper.toSdkError(stepUp, "passkeyGetToken", {
          audience: "https://api",
          scope: "s"
        })) as MfaRequiredError;

        expect(mapped).toBeInstanceOf(MfaRequiredError);
        expect(await decryptMfaToken(mapped.mfa_token, SECRET)).toMatchObject({
          mfaToken: "raw",
          audience: "https://api",
          scope: "s"
        });
      });

      it("does not step up without an `mfa_token` (not on MFA verify)", async () => {
        const mapped = await mapper.toSdkError(
          engineError("passkey_get_token_error", {
            cause: { error: "mfa_required", error_description: "needed" }
          }),
          "passkeyGetToken"
        );

        expect(mapped).toBeInstanceOf(PasskeyGetTokenError);
      });

      it("always steps up on MFA verify (chained MFA), with the default context lifetime and text", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("mfa_verify_error", {
            cause: { error: "mfa_required", mfa_token: "raw2" }
          }),
          "mfaVerify"
        )) as MfaRequiredError;

        expect(mapped).toBeInstanceOf(MfaRequiredError);
        expect(mapped.error_description).toBe("Additional MFA factor required");
        // The chained token lives for the default context lifetime, not `mfaTokenTtl` (60).
        const { payload } = (await decrypt(mapped.mfa_token, SECRET))!;
        const secondsLeft = payload.exp! - Date.now() / 1000;
        expect(secondsLeft).toBeGreaterThan(
          DEFAULT_MFA_CONTEXT_TTL_SECONDS - 5
        );
      });

      it("chained MFA with no `mfa_token` gives an empty token", async () => {
        const mapped = (await mapper.toSdkError(
          engineError("mfa_verify_error", { cause: { error: "mfa_required" } }),
          "mfaVerify"
        )) as MfaRequiredError;

        expect(mapped).toBeInstanceOf(MfaRequiredError);
        expect(mapped.mfa_token).toBe("");
      });
    });

    it("keeps a passkey signup verification challenge (`auth_session`, `verification_required`) in the cause", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("passkey_register_error", {
          cause: {
            error: "invalid_code",
            error_description: "wrong code",
            auth_session: "sess",
            verification_required: ["email"]
          }
        }),
        "passkeyRegister"
      )) as PasskeyRegisterError;

      expect(mapped.cause).toEqual({
        error: "invalid_code",
        error_description: "wrong code",
        auth_session: "sess",
        verification_required: ["email"]
      });
    });

    it("maps an organization mismatch on a passkey login to PasskeyGetTokenError with the engine's message", async () => {
      const mapped = (await mapper.toSdkError(
        engineError("organization_validation_error", {
          message: "org mismatch"
        }),
        "passkeyGetToken"
      )) as PasskeyGetTokenError;

      expect(mapped).toBeInstanceOf(PasskeyGetTokenError);
      expect(mapped).toMatchObject({
        error: "organization_validation_error",
        error_description: "org mismatch"
      });
    });
  });

  describe("wrapFetch", () => {
    it("returns the response of a fetch that works", async () => {
      const response = new Response("ok");
      const wrapped = wrapFetch(async () => response);

      expect(await wrapped("https://x.example.com/")).toBe(response);
    });

    it("rethrows the same error object", async () => {
      const failure = new TypeError("fetch failed");
      const wrapped = wrapFetch(async () => {
        throw failure;
      });

      await expect(wrapped("https://x.example.com/")).rejects.toBe(failure);
    });

    it.each([
      ["a string", (u: string) => u],
      ["a URL", (u: string) => new URL(u)],
      ["a Request", (u: string) => new Request(u)]
    ])(
      "recognises a failed discovery request given as %s",
      async (_label, make) => {
        const failure = new TypeError("fetch failed");
        const wrapped = wrapFetch(async () => {
          throw failure;
        });
        const url =
          "https://tenant.auth0.com/.well-known/oauth-authorization-server";

        const caught = await wrapped(make(url) as never).catch((e) => e);

        expect(await mapper.toSdkError(caught, "refresh")).toBeInstanceOf(
          DiscoveryError
        );
      }
    );

    it("maps a failed fetch of another URL on a refresh to DiscoveryError too (only discovery is left)", async () => {
      const failure = new TypeError("fetch failed");
      const wrapped = wrapFetch(async () => {
        throw failure;
      });
      const caught = await wrapped(
        "https://tenant.auth0.com/oauth/token"
      ).catch((e) => e);

      expect(await mapper.toSdkError(caught, "refresh")).toBeInstanceOf(
        DiscoveryError
      );
    });

    it("does not take a TypeError from somewhere else for a fetch error", async () => {
      const e = new TypeError("cannot read properties of undefined");

      expect(await mapper.toSdkError(e, "refresh")).toBe(e);
    });
  });
});

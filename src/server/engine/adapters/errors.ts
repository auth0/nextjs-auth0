import { mapAnonymousErrorCode } from "../../../errors/anonymous-session-errors.js";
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
  PoppyError,
  PoppyErrorCode,
  SdkError,
  TokenRevocationError,
  TokenRevocationErrorCode,
  type MfaRequirements
} from "../../../errors/index.js";
import type { PasskeyVerificationIdentifier } from "../../../types/index.js";
import {
  DEFAULT_MFA_CONTEXT_TTL_SECONDS,
  MISSING_SESSION_MESSAGE
} from "../../../utils/constants.js";
import { encryptMfaToken } from "../../../utils/mfa-utils.js";
import { mapSttServerError } from "../../../utils/session-transfer-helpers.js";

/**
 * The engine call an error came from. The same engine error means different things in
 * different calls, so the mapping is chosen per operation.
 */
export type EngineOperation =
  | "setup"
  | "login"
  | "callback"
  | "refresh"
  | "connectionToken"
  | "revoke"
  | "logout"
  | "customTokenExchange"
  | "sessionTransfer"
  | "backchannelAuthentication"
  | "backchannelLogout"
  | "mfaGetAuthenticators"
  | "mfaEnroll"
  | "mfaChallenge"
  | "mfaVerify"
  | "passkeyRegister"
  | "passkeyChallenge"
  | "passkeyGetToken"
  | "passwordlessStart"
  | "passwordlessVerify"
  | "passwordlessDbChallenge"
  | "passwordlessDbGetToken"
  | "anonymous";

export interface EngineErrorContext {
  /**
   * Audience and scope of the call, encrypted into the `mfa_token` of an `MfaRequiredError`.
   */
  audience?: string;
  scope?: string;
  /**
   * The callback URL (`callback` only), to tell an Auth0 `?error=` from a failed token request.
   */
  callbackUrl?: URL;
  /**
   * The `mergeScopes` of the `getAccessToken()` call (`refresh` only), sealed into the MFA token so
   * the verify saves the token for the same scope.
   */
  mergeScopes?: boolean;
  /**
   * What answered with `mfa_required` (`login`: a login method; `refresh`: `getAccessToken()` or the
   * session transfer's refresh), sealed into the MFA token and passed to the engine's `mfa.verify`,
   * which keeps the session for a refresh and takes the new identity for a login.
   */
  origin?: "login" | "refresh";
}

export interface ErrorMapperOptions {
  /**
   * `AUTH0_SECRET`, used to encrypt the `mfa_token`.
   */
  secret: string;
  /**
   * `mfaTokenTtl` in seconds, as today.
   */
  mfaTokenTtl: number;
}

export interface ErrorMapper {
  /**
   * Runs an engine call; on failure, throws the SDK's error for it (sync throws included).
   */
  callEngine<T>(
    operation: EngineOperation,
    fn: () => T | Promise<T>,
    ctx?: EngineErrorContext
  ): Promise<T>;
  /**
   * The SDK's error for an engine error. Errors it does not recognize are returned unchanged.
   */
  toSdkError(
    error: unknown,
    operation: EngineOperation,
    ctx?: EngineErrorContext
  ): Promise<unknown>;
}

// Shape of an engine error (`ApiError` in auth0-auth-js). Read by `code`, never `instanceof`:
// the engine ships CJS and ESM builds, so its classes can exist twice.
interface EngineError {
  code?: unknown;
  message?: string;
  statusCode?: number;
  cause?: {
    error?: string;
    error_description?: string;
    message?: string;
    mfa_token?: string;
    mfa_requirements?: MfaRequirements;
    auth_session?: string;
    verification_required?: PasskeyVerificationIdentifier[];
  };
  /** The response body as read (#390), on the engine's errors that carry the HTTP response. */
  body?: string;
}

// Errors thrown by `fetch` itself (network down, unknown host), recorded by `wrapFetch`. A
// `TypeError` from anywhere else (a store, a resolver) must not be taken for one.
const fetchErrors = new WeakSet<object>();
// The subset of `fetchErrors` whose request was the OpenID configuration (discovery), as opposed to
// the key list or any other request.
const discoveryFetchErrors = new WeakSet<object>();
const DISCOVERY_URL =
  /\/\.well-known\/(openid-configuration|oauth-authorization-server)/;

/**
 * Wraps the `fetch` given to the engine so the mapper can recognize network failures by identity.
 * The error is rethrown unchanged.
 */
export function wrapFetch(fetchFn: typeof fetch): typeof fetch {
  return async (input, init) => {
    try {
      return await fetchFn(input, init);
    } catch (e) {
      if (typeof e === "object" && e !== null) {
        fetchErrors.add(e);
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.href
              : input.url;
        if (DISCOVERY_URL.test(url)) discoveryFetchErrors.add(e);
      }
      throw e;
    }
  };
}

function codeOf(e: unknown): string | undefined {
  const code = (e as EngineError | null)?.code;
  return typeof code === "string" ? code : undefined;
}

/**
 * Why a passkey or passwordless call failed when it is not an error reply from Auth0, as the
 * engine classifies it (`reason`: `discovery`, `network`, `claim_mismatch` with the `claim`, or
 * `mtls_endpoint_aliases_missing`). Not set on every engine error.
 */
function failureOf(e: unknown): { reason: string; claim?: string } | undefined {
  const { reason, claim } = (e ?? {}) as { reason?: unknown; claim?: unknown };
  if (typeof reason !== "string") return undefined;
  return typeof claim === "string" ? { reason, claim } : { reason };
}

// A response body that was read and is not JSON. `undefined` (no response) is not.
function isNotJson(body: unknown): boolean {
  if (typeof body !== "string") return false;
  try {
    JSON.parse(body);
    return false;
  } catch {
    return true;
  }
}

function causeOf(e: unknown): EngineError["cause"] {
  const cause = (e as EngineError | null)?.cause;
  return typeof cause === "object" && cause !== null ? cause : undefined;
}

/**
 * A failure to fetch the OpenID configuration. Inside the engine every token endpoint call is
 * wrapped in an engine class, so an openid-client error (`OAUTH_*`) or a fetch error that reaches
 * us can only come from discovery.
 */
function isDiscoveryShaped(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false;
  return (
    codeOf(e)?.startsWith("OAUTH_") === true ||
    fetchErrors.has(e) ||
    isMtlsAliasMissing(e)
  );
}

// `useMtls` and a discovery document without `mtls_endpoint_aliases.token_endpoint`: the engine
// throws its own `NotSupportedError` before any request. It is reported as an `MtlsError`: the calls
// that wrap discovery failures (MFA, passkey, passwordless, token exchange) report that as a
// discovery failure, and the others report it as it is.
function isMtlsAliasMissing(e: unknown): boolean {
  return codeOf(e) === "mtls_endpoint_aliases_missing";
}

// A 2xx reply whose body is not JSON (a proxy or a maintenance page answered): the engine records
// the 2xx status and no Auth0 `error`. A network failure is not told apart: the engine records
// `0` for it, and also for an input it refuses before any request.
function isUnanswered(statusCode: number | undefined): boolean {
  return statusCode !== undefined && statusCode >= 200 && statusCode < 300;
}

function isEngineMfaRequired(e: unknown): boolean {
  return causeOf(e)?.error === "mfa_required";
}

// The engine fills a missing `error` / `error_description` with `""`, so `||`, not `??`.
function oauth2ErrorFrom(e: unknown, fallbackCode = "unknown_error") {
  const cause = causeOf(e);
  return new OAuth2Error({
    code: cause?.error || fallbackCode,
    message: cause?.error_description || undefined
  });
}

// `{ error, error_description }` cause of the MFA, passkey and passwordless classes, set only
// when Auth0 returned an `error`, as today. A wrong passkey signup verification code also
// carries `auth_session` and `verification_required`.
function apiErrorBodyFrom(e: unknown) {
  const cause = causeOf(e);
  return cause?.error
    ? {
        error: cause.error,
        error_description: cause.error_description ?? "",
        ...(cause.auth_session != null && { auth_session: cause.auth_session }),
        ...(cause.verification_required != null && {
          verification_required: cause.verification_required
        })
      }
    : undefined;
}

type FeatureErrorClass = new (
  error: string,
  error_description: string,
  cause?: { error: string; error_description: string }
) => SdkError;

interface FeatureMapping {
  ErrorClass: FeatureErrorClass;
  engineCode: string;
  // Description when Auth0 gave none.
  defaultDescription: string;
  // Calls to the token endpoint: discovery and MFA step-up apply. Other calls are plain HTTP
  // requests, where any other failure is `unexpected_error`, as today.
  tokenEndpoint?: boolean;
  unexpectedDescription?: string;
  // Passkey calls: a 429 is `too_many_requests` whatever Auth0's body says.
  rateLimited?: boolean;
  // Passwordless calls: a 2xx reply whose body is not JSON is `unexpected_error`.
  unansweredIsUnexpected?: boolean;
  // Calls with a phone number: the code for a number the engine refuses before the request (not
  // E.164), the code Auth0 gives for a malformed number.
  badPhoneCode?: string;
}

const featureMappings: Partial<Record<EngineOperation, FeatureMapping>> = {
  mfaGetAuthenticators: {
    ErrorClass: MfaGetAuthenticatorsError,
    engineCode: "mfa_list_authenticators_error",
    defaultDescription: "Failed to retrieve authenticators",
    unexpectedDescription: "Unexpected error during authenticator retrieval"
  },
  mfaEnroll: {
    ErrorClass: MfaEnrollmentError,
    engineCode: "mfa_enrollment_error",
    defaultDescription: "Failed to enroll authenticator",
    unexpectedDescription: "Unexpected error during MFA enrollment"
  },
  mfaChallenge: {
    ErrorClass: MfaChallengeError,
    engineCode: "mfa_challenge_error",
    defaultDescription: "Failed to initiate MFA challenge",
    unexpectedDescription: "Unexpected error during MFA challenge"
  },
  mfaVerify: {
    ErrorClass: MfaVerifyError,
    engineCode: "mfa_verify_error",
    defaultDescription: "MFA verification failed",
    tokenEndpoint: true
  },
  passkeyRegister: {
    rateLimited: true,
    ErrorClass: PasskeyRegisterError,
    engineCode: "passkey_register_error",
    defaultDescription: "Failed to get passkey signup challenge",
    unexpectedDescription: "Unexpected error during passkey signup challenge"
  },
  passkeyChallenge: {
    rateLimited: true,
    ErrorClass: PasskeyChallengeError,
    engineCode: "passkey_challenge_error",
    defaultDescription: "Failed to get passkey login challenge",
    unexpectedDescription: "Unexpected error during passkey login challenge"
  },
  passkeyGetToken: {
    rateLimited: true,
    ErrorClass: PasskeyGetTokenError,
    engineCode: "passkey_get_token_error",
    defaultDescription: "Passkey verification failed",
    tokenEndpoint: true
  },
  passwordlessStart: {
    badPhoneCode: "bad.phone_number",
    unansweredIsUnexpected: true,
    ErrorClass: PasswordlessStartError,
    engineCode: "passwordless_start_error",
    defaultDescription: "Failed to start passwordless flow",
    unexpectedDescription: "Unexpected error during passwordless start"
  },
  passwordlessVerify: {
    badPhoneCode: "invalid_request",
    ErrorClass: PasswordlessVerifyError,
    engineCode: "passwordless_verify_error",
    defaultDescription: "Passwordless verification failed",
    tokenEndpoint: true
  },
  passwordlessDbChallenge: {
    badPhoneCode: "invalid_request",
    unansweredIsUnexpected: true,
    ErrorClass: PasswordlessDbChallengeError,
    engineCode: "passwordless_challenge_error",
    defaultDescription: "Failed to request OTP challenge",
    unexpectedDescription: "Unexpected error during OTP challenge"
  },
  passwordlessDbGetToken: {
    ErrorClass: PasswordlessDbGetTokenError,
    engineCode: "passwordless_db_get_token_error",
    defaultDescription: "Passwordless DB token exchange failed",
    tokenEndpoint: true
  }
};

// The engine's text for a phone number that is not E.164, refused before the request.
function isBadPhoneNumber(message: string | undefined): boolean {
  return !!message?.startsWith("Phone number must be in E.164 format");
}

// A blank `organization`, which the engine refuses before the request. It does not check the ID token's
// organization on a token exchange.
function organizationErrorFrom(e: unknown) {
  return new CustomTokenExchangeError(
    CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
    (e as EngineError).message ?? "",
    new OAuth2Error({
      code: "organization_validation_error",
      message: (e as EngineError).message
    })
  );
}

// Rows that apply to every operation.
function fromAnyOperation(e: unknown, code: string | undefined) {
  switch (code) {
    case "invalid_configuration_error":
    case "missing_required_argument_error":
    case "missing_client_auth_error":
      return new InvalidConfigurationError((e as EngineError).message);
    case "mtls_without_custom_fetch_not_supported":
      return new MtlsError(
        MtlsErrorCode.MTLS_REQUIRES_CUSTOM_FETCH,
        "useMtls requires the customFetch option to be set with a TLS-aware implementation (e.g. Node.js undici with a client certificate). " +
          "The standard fetch global has no client certificate API. " +
          "See https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#mtls-mutual-tls-client-authentication for setup instructions."
      );
    case "enterprise_connect_not_supported":
      return new EnterpriseConnectError();
    // A login the `poppy` option refused. The engine's `reason` is for logs and stays out of the
    // message, which the default `onCallback` returns to the browser.
    case PoppyErrorCode.INVALID_GUEST:
    case PoppyErrorCode.INVALID_AGENT:
    case PoppyErrorCode.GUEST_NOT_SUPPORTED:
    case PoppyErrorCode.SIGN_IN_REQUIRED:
      return new PoppyError(code, undefined, (e as { reason?: string }).reason);
    default:
      return undefined;
  }
}

/**
 * The SDK's error for an error thrown while building the engine. Synchronous, so it can be used
 * in the `Auth0Client` constructor. Errors it does not recognize are returned unchanged.
 */
export function toSetupError(e: unknown): unknown {
  if (typeof e !== "object" || e === null || e instanceof SdkError) return e;
  return fromAnyOperation(e, codeOf(e)) ?? e;
}

/**
 * Turns engine errors into the SDK's error classes, codes and messages, so
 * `error.code` checks and `instanceof` checks on our classes keep working.
 *
 * - Engine errors are matched on `code`, and Auth0's error is read from `cause`.
 * - Our own errors (`SdkError`) and anything not recognized are returned unchanged.
 */
export function createErrorMapper({
  secret,
  mfaTokenTtl
}: ErrorMapperOptions): ErrorMapper {
  async function mfaRequiredFrom(
    e: unknown,
    ctx: EngineErrorContext | undefined,
    { chained = false }: { chained?: boolean } = {}
  ): Promise<MfaRequiredError> {
    const cause = causeOf(e);
    const mfaToken = cause?.mfa_token;
    const encryptedToken = mfaToken
      ? await encryptMfaToken(
          mfaToken,
          ctx?.audience ?? "",
          ctx?.scope ?? "",
          cause?.mfa_requirements,
          secret,
          chained ? DEFAULT_MFA_CONTEXT_TTL_SECONDS : mfaTokenTtl,
          { mergeScopes: ctx?.mergeScopes, origin: ctx?.origin }
        )
      : // No token to continue with: the user has to log in again.
        "";
    const description =
      cause?.error_description ||
      (chained
        ? "Additional MFA factor required"
        : mfaToken
          ? "Multi-factor authentication is required."
          : "Multi-factor authentication is required. Please log in again.");
    return new MfaRequiredError(
      description,
      encryptedToken,
      cause?.mfa_requirements,
      oauth2ErrorFrom(e, "mfa_required")
    );
  }

  async function fromFeature(
    e: unknown,
    code: string | undefined,
    mapping: FeatureMapping,
    ctx: EngineErrorContext | undefined,
    chainedMfa: boolean
  ): Promise<unknown> {
    const { ErrorClass } = mapping;
    // A login whose ID token `session_expiry` has already passed: the engine saves nothing.
    // The same error as on the callback.
    if (mapping.tokenEndpoint && code === "session_expired") {
      return new AccessTokenError(
        AccessTokenErrorCode.SESSION_EXPIRED,
        "The session has expired and the user must re-authenticate."
      );
    }
    // A 429 is identified by its status, never by its body: a limiter can answer with plain text,
    // and the JSON `error` differs between limiters. `too_many_attempts` (a brute-force block,
    // where waiting does not help) keeps its own code.
    if (
      mapping.rateLimited &&
      code === mapping.engineCode &&
      (e as EngineError).statusCode === 429
    ) {
      const cause = causeOf(e);
      const auth0Error =
        !!cause?.error &&
        cause.error !== "unknown_error" &&
        cause.error !== mapping.engineCode;
      return new ErrorClass(
        cause?.error === "too_many_attempts"
          ? "too_many_attempts"
          : "too_many_requests",
        cause?.error_description ||
          "Too many requests. Please try again later.",
        auth0Error ? apiErrorBodyFrom(e) : undefined
      );
    }
    const failure = failureOf(e);
    if (
      mapping.unansweredIsUnexpected &&
      code === mapping.engineCode &&
      !causeOf(e)?.error &&
      (failure?.reason === "network" ||
        isUnanswered((e as EngineError).statusCode))
    ) {
      return new ErrorClass("unexpected_error", mapping.unexpectedDescription!);
    }
    if (code === mapping.engineCode) {
      // A phone number the engine refuses before the request: its message says the expected
      // format, so it is kept, with the code Auth0 gives for a malformed number. The engine marks
      // this error only by its message (no reply, status or network reason).
      if (
        mapping.badPhoneCode &&
        !causeOf(e) &&
        isBadPhoneNumber((e as EngineError).message)
      ) {
        const message = (e as EngineError).message!;
        return new ErrorClass(mapping.badPhoneCode, message, {
          error: mapping.badPhoneCode,
          error_description: message
        });
      }
      // Step-up only when Auth0 gave an `mfa_token`, except on MFA verify (chained MFA).
      if (
        mapping.tokenEndpoint &&
        isEngineMfaRequired(e) &&
        (chainedMfa || causeOf(e)?.mfa_token)
      ) {
        return mfaRequiredFrom(e, ctx, { chained: chainedMfa });
      }
      // The engine's classification of a failure that is not an error reply from Auth0, with
      // the SDK's codes and texts for it.
      if (mapping.tokenEndpoint && failure?.reason === "discovery") {
        return new ErrorClass(
          "discovery_error",
          "Failed to discover authorization server metadata"
        );
      }
      if (mapping.tokenEndpoint && failure?.reason === "claim_mismatch") {
        if (failure.claim === "iss") {
          return new ErrorClass(
            "invalid_issuer",
            "ID token issuer mismatch. Check AUTH0_DOMAIN configuration."
          );
        }
        if (failure.claim === "aud") {
          return new ErrorClass(
            "invalid_audience",
            "ID token audience mismatch. Check AUTH0_CLIENT_ID configuration."
          );
        }
      }
      // The engine puts its own code in `cause.error` when Auth0 sent none (a network failure, a
      // body that is not JSON, a 5xx); that is not Auth0's error.
      const cause = causeOf(e);
      const auth0Error = cause?.error !== mapping.engineCode;
      // A plain HTTP call answered with a body that is not JSON: the engine's text for it
      // ("HTTP 502 Bad Gateway") is replaced by the SDK's default text, in the cause too.
      if (!mapping.tokenEndpoint && isNotJson((e as EngineError).body)) {
        return new ErrorClass(
          cause?.error || "unknown_error",
          mapping.defaultDescription,
          {
            error: cause?.error || "unknown_error",
            error_description: mapping.defaultDescription
          }
        );
      }
      return new ErrorClass(
        (auth0Error && cause?.error) || "unknown_error",
        cause?.error_description ||
          (mapping.tokenEndpoint ? cause?.message : undefined) ||
          mapping.defaultDescription,
        auth0Error ? apiErrorBodyFrom(e) : undefined
      );
    }
    if (mapping.tokenEndpoint) {
      return isDiscoveryShaped(e)
        ? new ErrorClass(
            "discovery_error",
            "Failed to discover authorization server metadata"
          )
        : e;
    }
    // Plain HTTP calls: any other failure of the request (network, a body that is not JSON). An
    // error from elsewhere, such as a cookie Next.js does not let this context write or a failing
    // store, is thrown as it is.
    if (
      code !== undefined ||
      fetchErrors.has(e as object) ||
      e instanceof SyntaxError
    ) {
      return new ErrorClass("unexpected_error", mapping.unexpectedDescription!);
    }
    return e;
  }

  async function toSdkError(
    e: unknown,
    operation: EngineOperation,
    ctx?: EngineErrorContext
  ): Promise<unknown> {
    if (typeof e !== "object" || e === null || e instanceof SdkError) return e;

    const code = codeOf(e);
    const anyMapped = fromAnyOperation(e, code);
    if (anyMapped) return anyMapped;

    // A blank `organization`, or an ID token whose organization differs (the engine checks both):
    // our passkey class with the engine's message.
    if (
      operation === "passkeyGetToken" &&
      code === "organization_validation_error"
    ) {
      return new PasskeyGetTokenError(
        "organization_validation_error",
        (e as EngineError).message ?? ""
      );
    }

    const feature = featureMappings[operation];
    if (feature) {
      return fromFeature(e, code, feature, ctx, operation === "mfaVerify");
    }

    switch (operation) {
      case "refresh":
        if (code === "token_by_refresh_token_error") {
          if (!causeOf(e)) {
            // Thrown before any request: no refresh token.
            // The engine's lookup decides the text: "No access token found and a
            // refresh token was not provided..." or "The access token has expired and a refresh
            // token was not provided...".
            return new AccessTokenError(
              AccessTokenErrorCode.MISSING_REFRESH_TOKEN,
              (e as EngineError).message ?? ""
            );
          }
          if (isEngineMfaRequired(e)) return mfaRequiredFrom(e, ctx);
          return new AccessTokenError(
            AccessTokenErrorCode.FAILED_TO_REFRESH_TOKEN,
            "The access token has expired and there was an error while trying to refresh it.",
            oauth2ErrorFrom(e)
          );
        }
        if (code === "session_expired") {
          return new AccessTokenError(
            AccessTokenErrorCode.SESSION_EXPIRED,
            "The session has expired and the user must re-authenticate."
          );
        }
        if (code === "missing_session_error") {
          return new AccessTokenError(
            AccessTokenErrorCode.MISSING_SESSION,
            MISSING_SESSION_MESSAGE
          );
        }
        break;

      case "callback": {
        if (code === "missing_transaction_error")
          return new InvalidStateError();
        // A magic link whose `state` does not match its transaction.
        if (code === "passwordless_verify_error") {
          return new AuthorizationError({
            cause: new OAuth2Error({ code: "unknown_error" })
          });
        }
        if (code === "token_by_code_error") {
          const authError = ctx?.callbackUrl?.searchParams.get("error");
          if (authError) {
            return new AuthorizationError({
              cause: new OAuth2Error({
                code: authError,
                message:
                  ctx?.callbackUrl?.searchParams.get("error_description") ??
                  undefined
              })
            });
          }
          // No `statusCode`: no response came back (network failure, timeout, or the request
          // could not be built). The engine sets it from the response it received.
          if ((e as EngineError).statusCode === undefined) {
            return new AuthorizationCodeGrantRequestError(
              causeOf(e)?.message || (e as EngineError).message
            );
          }
          return new AuthorizationCodeGrantError({ cause: oauth2ErrorFrom(e) });
        }
        if (code === "organization_validation_error") {
          // The ID token's organization is missing or different (the engine checks it).
          return new AuthorizationCodeGrantError({
            cause: new OAuth2Error({
              code: "organization_validation_error",
              message: (e as EngineError).message
            })
          });
        }
        if (code === "session_expired") {
          return new AccessTokenError(
            AccessTokenErrorCode.SESSION_EXPIRED,
            "The session has expired and the user must re-authenticate."
          );
        }
        break;
      }

      case "connectionToken":
        if (code === "token_for_connection_error") {
          if (!causeOf(e)) {
            return new AccessTokenForConnectionError(
              AccessTokenForConnectionErrorCode.MISSING_REFRESH_TOKEN,
              "A refresh token was not present, Connection Access Token requires a refresh token. The user needs to re-authenticate."
            );
          }
          return new AccessTokenForConnectionError(
            AccessTokenForConnectionErrorCode.FAILED_TO_EXCHANGE,
            "There was an error trying to exchange the refresh token for a connection access token.",
            oauth2ErrorFrom(e)
          );
        }
        if (code === "missing_session_error") {
          return new AccessTokenForConnectionError(
            AccessTokenForConnectionErrorCode.MISSING_SESSION,
            MISSING_SESSION_MESSAGE
          );
        }
        break;

      case "revoke":
        if (code === "token_revocation_error") {
          return new TokenRevocationError(
            TokenRevocationErrorCode.FAILED_TO_REVOKE,
            "An error occurred while trying to revoke the token.",
            new OAuth2Error({
              code: causeOf(e)?.error || "revoke_failed",
              message: causeOf(e)?.message || (e as EngineError).message
            })
          );
        }
        break;

      case "customTokenExchange":
        if (code === "organization_validation_error") {
          return organizationErrorFrom(e);
        }
        if (code === "token_exchange_error") {
          return new CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
            "There was an error trying to exchange the token.",
            new OAuth2Error({
              code: causeOf(e)?.error || "unknown_error",
              message:
                causeOf(e)?.error_description ||
                causeOf(e)?.message ||
                (e as EngineError).message
            })
          );
        }
        if (isDiscoveryShaped(e)) {
          return new CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
            "Failed to discover authorization server metadata.",
            new OAuth2Error({
              code: "discovery_error",
              message: (e as EngineError).message
            })
          );
        }
        return e;

      case "sessionTransfer":
        // MFA asked on the refresh of the agent's ID token.
        if (code === "actor_unavailable" && isEngineMfaRequired(e)) {
          return mfaRequiredFrom(e, ctx);
        }
        if (code === "actor_unavailable") {
          return new CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE,
            (e as EngineError).message ?? ""
          );
        }
        // Auth0 answered with a token that is not a session transfer token.
        if (code === "unexpected_issued_token_type") {
          return new CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
            (e as EngineError).message ?? ""
          );
        }
        if (code === "organization_validation_error") {
          return organizationErrorFrom(e);
        }
        if (code === "token_exchange_error") {
          const errorCode = causeOf(e)?.error || "unknown_error";
          const description = causeOf(e)?.error_description || undefined;
          return new CustomTokenExchangeError(
            mapSttServerError(errorCode) ??
              CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
            description ??
              "There was an error trying to exchange the token for a Session Transfer Token.",
            new OAuth2Error({
              code: errorCode,
              // As today: the error code when Auth0 answered, the request error when it did not.
              message:
                description ??
                ((e as EngineError).statusCode === undefined
                  ? causeOf(e)?.message || (e as EngineError).message
                  : errorCode)
            })
          );
        }
        if (isDiscoveryShaped(e)) {
          return new CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.EXCHANGE_FAILED,
            "Failed to discover authorization server metadata.",
            new OAuth2Error({
              code: "discovery_error",
              message: (e as EngineError).message
            })
          );
        }
        return e;

      case "backchannelAuthentication":
        if (code === "backchannel_authentication_error") {
          return new BackchannelAuthenticationError({
            cause: oauth2ErrorFrom(e)
          });
        }
        break;

      case "backchannelLogout":
        // A problem with the token's claims. A signature, expiry or audience error from jose
        // (`ERR_J*`) is left unchanged, so it is thrown as it is, and in resolver mode the route
        // answers with its fixed text.
        if (
          code === "backchannel_logout_error" ||
          code === "verify_logout_token_error"
        ) {
          return new BackchannelLogoutError((e as EngineError).message);
        }
        // The key list could not be fetched (network): not a discovery failure, so it is left
        // unchanged (the route answers it with its fixed text in resolver mode).
        if (fetchErrors.has(e) && !discoveryFetchErrors.has(e)) {
          return e;
        }
        break;

      case "anonymous":
        if (code === "anonymous_session_expired") {
          return mapAnonymousErrorCode("session_expired");
        }
        if (
          (e as { name?: unknown }).name === "AnonymousSessionError" &&
          code
        ) {
          const cause = causeOf(e);
          return mapAnonymousErrorCode(
            code,
            cause?.error_description || undefined,
            cause
          );
        }
        return e;

      case "setup":
      case "login":
        // Login failures become the route's 500 response; nothing to map.
        return e;
    }

    if (isMtlsAliasMissing(e)) {
      return new MtlsError(
        MtlsErrorCode.MTLS_ENDPOINT_ALIASES_MISSING,
        "useMtls is enabled but the authorization server discovery document does not advertise " +
          "mtls_endpoint_aliases.token_endpoint. Ensure mTLS is enabled on your Auth0 tenant and that requests " +
          "are routed through your custom domain."
      );
    }
    return isDiscoveryShaped(e) ? new DiscoveryError() : e;
  }

  async function callEngine<T>(
    operation: EngineOperation,
    fn: () => T | Promise<T>,
    ctx?: EngineErrorContext
  ): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      throw await toSdkError(e, operation, ctx);
    }
  }

  return { callEngine, toSdkError };
}

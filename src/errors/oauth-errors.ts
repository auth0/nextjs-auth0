import { SdkError } from "./sdk-error.js";

/**
 * Errors that come from Auth0 in the `redirect_uri` callback may contain reflected user input via the OpenID Connect `error` and `error_description` query parameter.
 * You should **not** render the error `message`, or `error` and `error_description` properties without properly escaping them first.
 *
 * @category Errors
 */
export class OAuth2Error extends SdkError {
  public code: string;

  constructor({ code, message }: { code: string; message?: string }) {
    super(
      message ??
        "An error occurred while interacting with the authorization server."
    );
    this.name = "OAuth2Error";
    this.code = code;
  }
}

/**
 * Reported when the OpenID Connect discovery document of the authorization server cannot be fetched. Some code paths throw it and others handle it internally and respond with an error, so do not rely on catching it.
 *
 * @category Configuration
 */
export class DiscoveryError extends SdkError {
  public code: string = "discovery_error";

  constructor(message?: string) {
    super(message ?? "Discovery failed for the OpenID Connect configuration.");
    this.name = "DiscoveryError";
  }
}

/**
 * Created when the callback request has no state parameter. It is not thrown to your code, the callback passes it to the `onCallback` hook.
 *
 * @category Login & Logout
 */
export class MissingStateError extends SdkError {
  public code: string = "missing_state";

  constructor(message?: string) {
    super(message ?? "The state parameter is missing.");
    this.name = "MissingStateError";
  }
}

/**
 * Created when the state of the callback cannot be matched to a login transaction, for example because the transaction cookie is missing. It is not thrown to your code, the callback passes it to the `onCallback` hook.
 *
 * @category Login & Logout
 */
export class InvalidStateError extends SdkError {
  public code: string = "invalid_state";

  constructor(message?: string) {
    super(
      message ?? "The state parameter is invalid or the transaction is missing."
    );
    this.name = "InvalidStateError";
  }
}

/**
 * Thrown when the SDK is configured incorrectly, for example when a required option or environment variable is missing or invalid.
 *
 * @category Configuration
 */
export class InvalidConfigurationError extends SdkError {
  public code: string = "invalid_configuration";

  constructor(message?: string) {
    super(message ?? "The configuration is invalid.");
    this.name = "InvalidConfigurationError";
  }
}

/**
 * Thrown when a method that is not available in Enterprise Connect mode is used.
 *
 * @category Login & Logout
 */
export class EnterpriseConnectError extends InvalidConfigurationError {
  public override code: string = "enterprise_connect_not_supported";

  constructor(message?: string) {
    super(
      message ?? "This method is not available in Enterprise Connect mode."
    );
    this.name = "EnterpriseConnectError";
  }
}

/**
 * Created when the authorization server returns an error to the callback, or rejects a pushed authorization request. It is not thrown to your code. A callback error is passed to the `onCallback` hook, and a rejected pushed authorization request makes the login route respond with a generic 500 error. The `cause` holds the error details the SDK could extract from the failure. When there are none, its `code` is `unknown_error`.
 *
 * @category Login & Logout
 */
export class AuthorizationError extends SdkError {
  public code: string = "authorization_error";
  public cause: OAuth2Error;

  constructor({ cause, message }: { cause: OAuth2Error; message?: string }) {
    super(message ?? "An error occurred during the authorization flow.");
    this.cause = cause;
    this.name = "AuthorizationError";
  }
}

/**
 * Created when the authorization code grant request cannot be prepared or sent. It is not thrown to your code, the callback passes it to the `onCallback` hook.
 *
 * @category Login & Logout
 */
export class AuthorizationCodeGrantRequestError extends SdkError {
  public code: string = "authorization_code_grant_request_error";

  constructor(message?: string) {
    super(
      message ??
        "An error occurred while preparing or performing the authorization code grant request."
    );
    this.name = "AuthorizationCodeGrantRequestError";
  }
}

/**
 * Created when the exchange of the authorization code for tokens fails. It is not thrown to your code, the callback passes it to the `onCallback` hook. The authorization server can reject the exchange, or the SDK can reject the token response when it fails validation, for example when the ID token nonce does not match the transaction. The `cause` holds the error details the SDK could extract from the failure. When there are none, its `code` is `unknown_error`.
 *
 * @category Login & Logout
 */
export class AuthorizationCodeGrantError extends SdkError {
  public code: string = "authorization_code_grant_error";
  public cause: OAuth2Error;

  constructor({ cause, message }: { cause: OAuth2Error; message?: string }) {
    super(
      message ??
        "An error occurred while trying to exchange the authorization code."
    );
    this.cause = cause;
    this.name = "AuthorizationCodeGrantError";
  }
}

/**
 * Created when backchannel logout processing fails, for example when the logout token has an invalid claim. It is not thrown to your code, the backchannel logout route responds with a 400 error.
 *
 * @category Login & Logout
 */
export class BackchannelLogoutError extends SdkError {
  public code: string = "backchannel_logout_error";

  constructor(message?: string) {
    super(
      message ??
        "An error occurred while completing the backchannel logout request."
    );
    this.name = "BackchannelLogoutError";
  }
}

/**
 * Thrown when Client-Initiated Backchannel Authentication is used but the authorization server does not support it.
 *
 * @category Login & Logout
 */
export class BackchannelAuthenticationNotSupportedError extends SdkError {
  public code: string = "backchannel_authentication_not_supported_error";

  constructor() {
    super(
      "The authorization server does not support backchannel authentication. Learn how to enable it here: https://auth0.com/docs/get-started/applications/configure-client-initiated-backchannel-authentication"
    );
    this.name = "BackchannelAuthenticationNotSupportedError";
  }
}

/**
 * Thrown when Client-Initiated Backchannel Authentication fails. The `cause`, when present, holds the error details the SDK could extract from the failure.
 *
 * @category Login & Logout
 */
export class BackchannelAuthenticationError extends SdkError {
  public code: string = "backchannel_authentication_error";
  public cause?: OAuth2Error;

  constructor({ cause }: { cause?: OAuth2Error }) {
    super(
      "There was an error when trying to use Client-Initiated Backchannel Authentication."
    );
    this.cause = cause;
    this.name = "BackchannelAuthenticationError";
  }
}

/**
 * Codes that tell why an access token could not be retrieved or refreshed.
 *
 * @category Access Tokens
 */
export enum AccessTokenErrorCode {
  /** There is no session, so there is no access token to return. */
  MISSING_SESSION = "missing_session",
  /** There is no access token or it has expired, and the session has no refresh token to renew it. */
  MISSING_REFRESH_TOKEN = "missing_refresh_token",
  /** The access token could not be renewed with the refresh token. */
  FAILED_TO_REFRESH_TOKEN = "failed_to_refresh_token",
  /** The session has expired and the user must re-authenticate. */
  SESSION_EXPIRED = "session_expired"
}

/**
 * Thrown when an access token cannot be retrieved or refreshed. The `code` tells the reason, see `AccessTokenErrorCode`, and the `cause`, when present, holds the error details the SDK could extract from the failure.
 *
 * @category Access Tokens
 */
export class AccessTokenError extends SdkError {
  public code: string;
  public cause?: OAuth2Error;

  constructor(code: string, message: string, cause?: OAuth2Error) {
    super(message);
    this.name = "AccessTokenError";
    this.code = code;
    this.cause = cause;
  }
}

/**
 * Enum representing error codes related to access tokens for connections.
 *
 * @category Access Tokens
 */
export enum AccessTokenForConnectionErrorCode {
  /**
   * The session is missing.
   */
  MISSING_SESSION = "missing_session",

  /**
   * The refresh token is missing.
   */
  MISSING_REFRESH_TOKEN = "missing_refresh_token",

  /**
   * Failed to exchange the refresh token.
   */
  FAILED_TO_EXCHANGE = "failed_to_exchange_refresh_token"
}

/**
 * Error class representing an access token for connection error.
 * Extends the `SdkError` class.
 *
 * @category Access Tokens
 */
export class AccessTokenForConnectionError extends SdkError {
  /**
   * The error code associated with the access token error.
   */
  public code: string;
  public cause?: OAuth2Error;

  /**
   * Constructs a new `AccessTokenForConnectionError` instance.
   *
   * @param code - The error code.
   * @param message - The error message.
   * @param cause - The OAuth2 cause of the error.
   */
  constructor(code: string, message: string, cause?: OAuth2Error) {
    super(message);
    this.name = "AccessTokenForConnectionError";
    this.code = code;
    this.cause = cause;
  }
}

/**
 * Error codes for refresh token revocation errors.
 *
 * @category Access Tokens
 */
export enum TokenRevocationErrorCode {
  /**
   * No session exists for the current request.
   */
  MISSING_SESSION = "missing_session",

  /**
   * The session (or request) has no refresh token to revoke.
   */
  MISSING_REFRESH_TOKEN = "missing_refresh_token",

  /**
   * The revocation request to Auth0 failed.
   */
  FAILED_TO_REVOKE = "failed_to_revoke"
}

/**
 * Error class representing a refresh token revocation error.
 * Extends the `SdkError` class.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc7009 RFC 7009 Token Revocation}
 *
 * @category Access Tokens
 */
export class TokenRevocationError extends SdkError {
  /**
   * The error code associated with the revocation error.
   */
  public code: string;
  /**
   * The underlying OAuth2 error that caused this error (if applicable).
   */
  public cause?: OAuth2Error;

  /**
   * Constructs a new `TokenRevocationError` instance.
   *
   * @param code - The error code.
   * @param message - The error message.
   * @param cause - The OAuth2 cause of the error.
   */
  constructor(code: string, message: string, cause?: OAuth2Error) {
    super(message);
    this.name = "TokenRevocationError";
    this.code = code;
    this.cause = cause;
  }
}

/**
 * Error codes for Custom Token Exchange errors.
 *
 * @category Access Tokens
 */
export enum CustomTokenExchangeErrorCode {
  /**
   * The subject_token is missing or empty.
   */
  MISSING_SUBJECT_TOKEN = "missing_subject_token",

  /**
   * The subject_token_type is not a valid URI, wrong length, or uses a reserved namespace.
   */
  INVALID_SUBJECT_TOKEN_TYPE = "invalid_subject_token_type",

  /**
   * The actor_token was provided without actor_token_type.
   */
  MISSING_ACTOR_TOKEN_TYPE = "missing_actor_token_type",

  /**
   * The actor_token_type is not a valid URI.
   */
  INVALID_ACTOR_TOKEN_TYPE = "invalid_actor_token_type",

  /**
   * The token exchange request failed.
   */
  EXCHANGE_FAILED = "exchange_failed",

  /**
   * No actor could be resolved for the STT exchange: no explicit `actor` was passed
   * and no usable session ID token is available (missing or expired with no refresh token).
   * Thrown client-side before any network call.
   */
  ACTOR_UNAVAILABLE = "actor_unavailable",

  /**
   * The CTE Action did not call `setActor`, which is required when requesting an STT.
   * Surfaces the server 400 response.
   */
  SETACTOR_REQUIRED = "setactor_required",

  /**
   * The `cte_session_transfer_token` feature flag is disabled on the tenant.
   * Surfaces the server 400 response.
   */
  SESSION_TRANSFER_DISABLED = "session_transfer_disabled"
}

/**
 * Error class representing a Custom Token Exchange error.
 * Extends the `SdkError` class.
 *
 * This error is thrown when a Custom Token Exchange operation fails,
 * such as validation errors or server-side token exchange failures.
 *
 * @see {@link https://auth0.com/docs/authenticate/custom-token-exchange Auth0 Custom Token Exchange Documentation}
 *
 * @category Access Tokens
 */
export class CustomTokenExchangeError extends SdkError {
  /**
   * The error code associated with the custom token exchange error.
   */
  public code: string;
  /**
   * The underlying OAuth2 error that caused this error (if applicable).
   */
  public cause?: OAuth2Error;

  /**
   * Constructs a new `CustomTokenExchangeError` instance.
   *
   * @param code - The error code.
   * @param message - The error message.
   * @param cause - The OAuth2 cause of the error.
   */
  constructor(code: string, message: string, cause?: OAuth2Error) {
    super(message);
    this.name = "CustomTokenExchangeError";
    this.code = code;
    this.cause = cause;
  }
}

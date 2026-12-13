import { SdkError } from "./sdk-error.js";

/**
 * Error class for anonymous session operations.
 * Maps authorization server error codes to SDK errors; distinguishes recoverable
 * (silent recovery) from non-recoverable (throw to caller).
 *
 * @category Session
 */
export class AnonymousSessionError extends SdkError {
  public code: string;
  public description?: string;
  public cause?: unknown;

  /**
   * Construct an AnonymousSessionError.
   * @param code - Error code from auth server or SDK validation (e.g., "metadata_too_large")
   * @param message - Human-readable error message; defaults to generic message
   * @param description - Server's error_description field (optional)
   * @param cause - Raw error body or underlying cause (optional)
   */
  constructor(
    code: string,
    message?: string,
    description?: string,
    cause?: unknown
  ) {
    super(
      message ??
        "An error occurred while performing the anonymous session operation."
    );
    this.name = "AnonymousSessionError";
    this.code = code;
    this.description = description;
    this.cause = cause;
  }
}

/**
 * Map authorization server error response to AnonymousSessionError.
 * Populates the description and cause fields from the server response.
 *
 * @param code - Error code from the authorization server or SDK validation.
 * @param serverDescription - Optional `error_description` reported by the authorization
 * server. When present it is preferred over the canned message, because the
 * server description names the concrete cause (which audience was rejected,
 * which scope was refused) while the canned message only restates the code.
 * @param rawBody - Raw error body or underlying cause (optional)
 * @returns An `AnonymousSessionError` carrying the code, a message and the cause.
 *
 * @category Session
 */
export function mapAnonymousErrorCode(
  code: string,
  serverDescription?: string,
  rawBody?: unknown
): AnonymousSessionError {
  const codeToMessage: Record<string, string> = {
    metadata_too_large: "The metadata object exceeds the 1KB limit.",
    invalid_session_token: "The session token is invalid or malformed.",
    invalid_target:
      "The audience is unresolved or the resource server does not allow anonymous access.",
    invalid_scope: "The requested scope is not granted to anonymous subjects.",
    invalid_client: "Client authentication failed.",
    feature_not_enabled: "Anonymous sessions are not enabled on this tenant.",
    unauthorized_client: "This client is not enabled for anonymous sessions.",
    server_error: "The authorization server encountered an error.",
    invalid_request: "The request is malformed.",
    invalid_response:
      "The authorization server returned an invalid or incomplete response.",
    session_expired: "The session has expired."
  };

  const trimmedDescription = serverDescription?.trim();

  // The `code` in the last-resort fallback message is the raw `error` field from
  // the authorization server's HTTP response, i.e. attacker-influenceable, upstream
  // content. Any known code is already handled by `codeToMessage` above, so this
  // branch is only reached for an unrecognized value. Sanitize it to the charset
  // real OAuth/OIDC error codes use (lowercase letters + underscore) before
  // interpolating, so a malformed or hostile value cannot inject markup/control
  // characters into an error string an application might surface. An empty result
  // (nothing survived the filter) degrades to a static message.
  const sanitizedCode = code.replace(/[^a-z_]/g, "");
  const fallbackMessage = sanitizedCode
    ? `An error occurred: ${sanitizedCode}`
    : "An error occurred (unknown error code).";

  return new AnonymousSessionError(
    code,
    trimmedDescription || codeToMessage[code] || fallbackMessage,
    trimmedDescription,
    rawBody
  );
}

/**
 * Map an anonymous-session error code to its HTTP status.
 * 401 invalid_client; 403 feature_not_enabled / unauthorized_client;
 * 500 server_error / invalid_response; 400 for every other (client/request) code.
 *
 * @param code - The anonymous-session error code.
 * @returns The HTTP status code for that error code.
 *
 * @category Session
 */
export function getStatusForAnonymousError(code: string): number {
  switch (code) {
    case "invalid_client":
      return 401;
    case "feature_not_enabled":
    case "unauthorized_client":
      return 403;
    // A Poppy guest is in the browser and would be overwritten.
    case "poppy_guest_active":
      return 409;
    // `server_error` is an authorization-server fault; `invalid_response` is a
    // protocol violation the SDK raises when Auth0 returns a malformed payload
    // (out-of-range `expires_in`, missing `session_token`). Neither is the
    // caller's fault, so both surface as 5xx rather than a misleading 400.
    case "server_error":
    case "invalid_response":
      return 500;
    default:
      return 400;
  }
}

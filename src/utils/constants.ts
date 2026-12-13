/**
 * The default scopes to request when none are provided.
 * These scopes provide basic user information and authentication capabilities.
 */
export const DEFAULT_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access"
].join(" ");

/**
 * Default scopes for Session Transfer Token exchanges — same as {@link DEFAULT_SCOPES}
 * minus `offline_access`. Auth0 silently drops `offline_access` for STT-issued
 * impersonation sessions, so requesting it here would just be a scope the server ignores.
 */
export const DEFAULT_STT_SCOPES = ["openid", "profile", "email"].join(" ");

/**
 * Default clock skew in seconds for DPoP proof validation.
 *
 * Clock skew adjusts the assumed current time when validating DPoP proofs.
 * Use positive values when the local clock is behind the server,
 * negative values when the local clock is ahead.
 *
 * @default 0 - No clock adjustment needed
 */
export const DEFAULT_DPOP_CLOCK_SKEW = 0;

/**
 * Default clock tolerance in seconds for DPoP proof validation.
 *
 * Allows for reasonable clock differences between client and server during
 * DPoP proof validation. Higher values are more permissive but may weaken
 * security by allowing replay attacks within a wider time window.
 *
 * @default 30 - Allows 30 seconds clock difference
 */
export const DEFAULT_DPOP_CLOCK_TOLERANCE = 30;

/**
 * Maximum recommended clock tolerance in seconds for DPoP proof validation.
 *
 * Values exceeding this threshold may significantly weaken DPoP security
 * by allowing replay attacks within a wider time window. Production
 * applications should use NTP for clock synchronization instead of
 * increasing tolerance beyond this limit.
 *
 * @default 300 - 5 minutes maximum recommended tolerance
 */
export const MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE = 300;

/**
 * Default retry delay in milliseconds for DPoP nonce errors.
 *
 * When a DPoP nonce error occurs, the SDK waits this duration before
 * retrying the request with the new nonce provided by the server.
 * This helps prevent overwhelming the server with rapid retry attempts.
 *
 * @default 100 - 100 milliseconds delay
 */
export const DEFAULT_RETRY_DELAY = 100;

/**
 * Default jitter setting for retry delay.
 *
 * When enabled, adds randomness to the retry delay (50-100% of configured delay)
 * to prevent thundering herd effects when multiple clients encounter
 * nonce errors simultaneously.
 *
 * @default true - Jitter enabled for better load distribution
 */
export const DEFAULT_RETRY_JITTER = true;

/**
 * Default TTL for MFA context in seconds.
 * Controls how long encrypted mfa_token and session MFA context remain valid.
 * Matches Auth0's mfa_token expiration (5 minutes).
 *
 * @default 300 - 5 minutes (300 seconds)
 */
export const DEFAULT_MFA_CONTEXT_TTL_SECONDS = 5 * 60; // 5 minutes (300 seconds)

/**
 * Default popup window width in pixels.
 */
export const DEFAULT_POPUP_WIDTH = 400;

/**
 * Default popup window height in pixels.
 */
export const DEFAULT_POPUP_HEIGHT = 600;

/**
 * Default popup timeout in milliseconds (60 seconds).
 */
export const DEFAULT_POPUP_TIMEOUT = 60000;

/**
 * Delay before popup auto-closes after sending postMessage (milliseconds).
 */
export const AUTO_CLOSE_DELAY = 2000;

/**
 * Interval for polling `popup.closed` state (milliseconds).
 */
export const POLL_INTERVAL = 500;

/**
 * Default time limit for each HTTP request the SDK makes, in milliseconds (30 seconds).
 * Used when `httpTimeout` is not set.
 */
export const DEFAULT_HTTP_TIMEOUT_MS = 30_000;

/**
 * The message of the errors for a call that needs a signed-in user when there is no session.
 */
export const MISSING_SESSION_MESSAGE =
  "The user does not have an active session.";

/**
 * Default name prefix of the transaction cookie (`__txn_{state}`).
 */
export const TRANSACTION_COOKIE_PREFIX = "__txn_";

/**
 * Default lifetime of the transaction cookie, in seconds (1 hour).
 */
export const DEFAULT_TRANSACTION_MAX_AGE = 60 * 60;

/**
 * Largest value of a field the transaction stores that comes from the login request (`returnTo`,
 * `audience`), in bytes. A longer value is clamped to keep the cookie small.
 */
export const MAX_TRANSACTION_FIELD_BYTES = 2048;

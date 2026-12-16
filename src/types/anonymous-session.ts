/**
 * Anonymous Session Types for @auth0/nextjs-auth0
 * Public API types and configuration contracts for anonymous sessions
 */

import type * as jose from "jose";

/**
 * Session object returned to SDK consumers (access token exposed, session token stays server-side)
 *
 * @category Session
 */
export interface AnonymousSession {
  /**
   * Anonymous subject (extracted from the access token's `sub` claim):
   * `anon@{uuid}` for an anonymous session, or the guest's `anon_poppy@…`
   * subject for a Poppy agent guest.
   */
  id: string;
  /** Bearer token for API calls; validates per access_token JWT expiry */
  accessToken: string;
  /** Unix seconds at which accessToken expires */
  expiresAt: number;
  /** User-set top-level key-value metadata, max 1KB serialized, optional */
  metadata?: Record<string, unknown>;
}

/**
 * Metadata payload shape for client updates
 *
 * @category Session
 */
export type AnonymousSessionMetadata = Record<string, unknown>;

/**
 * Config block for auth0.ts setup
 *
 * @category Session
 */
export interface AnonymousSessionConfig {
  /** Master switch. Defaults to false: routes not mounted, methods no-op */
  enabled: boolean;
  /**
   * Audience requested for the anonymous access token. When omitted the
   * authorization server applies the tenant default. The resource server must
   * allow anonymous access, otherwise the server reports `invalid_target`.
   */
  audience?: string;
  /**
   * Space-separated scopes requested for the anonymous access token. When
   * omitted the authorization server applies the tenant default. Scopes that
   * are not granted to anonymous subjects are reported as `invalid_scope`.
   */
  scope?: string;
  cookie?: {
    /** Cookie name. Defaults to "auth0_anon" */
    name?: string;
    /** SameSite attribute. Defaults to "lax" */
    sameSite?: "lax" | "strict" | "none";
    /** Secure flag. Defaults to true */
    secure?: boolean;
    /** Cookie max age in seconds. Defaults to 2592000 (30 days). */
    maxAge?: number;
  };
  /**
   * When true (default), the local auth0_anon cookie is deleted after a
   * successful login callback, once the authenticated session is established.
   * Abandoned logins leave the cookie intact. Clears local (app-domain) cookie
   * only; the tenant-domain auth0_anon cookie is not affected (server-to-server
   * cannot forward the browser cookie to clear it — accepted gap for EA).
   */
  clearAnonymousSessionOnLogin?: boolean;
}

/**
 * Hook options shape
 *
 * @category Session
 */
export type UseAnonymousSessionOptions = {
  /**
   * Custom route for the anonymous session endpoint.
   * If not specified, falls back to the NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE environment variable or "/auth/anonymous-session".
   */
  route?: string;
};

/**
 * Internal cookie payload (stays encrypted in cookie; never surfaces to SDK consumer)
 */
export interface AnonymousCookiePayload extends jose.JWTPayload {
  // Opaque, non-API handle for renewal/metadata. Always present for anonymous
  // sessions created through /anonymous/token; absent for a Poppy guest, which
  // comes from a browser join and cannot be renewed.
  session_token?: string;
  access_token: string; // standard bearer token
  expires_at: number; // Unix seconds, access token expiry
  metadata?: Record<string, unknown>; // last persisted metadata
  // Set only for a Personal Agent's signed-out (guest) login. Its `sub` is the
  // guest's anonymous ID token `sub`, kept so the session never depends on the
  // access token being a decodable JWT.
  poppy?: import("./poppy.js").PoppyAgentState;
}

/**
 * Server-side token response from POST /anonymous/token in create/renew mode.
 * CASCADE-v2 M5: Authorization server wire response includes session_expires_in (30d),
 * but SDK deliberately ignores it; renewal is error-driven/reactive only (no expiry check).
 *
 * NOTE: this shape covers only the create (201) and renew (200) responses, whose
 * `token_type` is "Bearer". It does NOT describe the transfer-ticket mint response
 * (`token_type: "N_A"`, `anon_transfer_token`), which `mintTransferToken` parses
 * directly as `Record<string, unknown>`. Do not reuse this interface for the mint call.
 */
export interface AnonymousTokenResponse {
  token_type: "Bearer";
  session_token?: string; // present only on create (HTTP 201); omitted on renew (HTTP 200)
  access_token: string;
  expires_in: number;
  scope?: string; // optional: AS may omit if no scope requested or default scope applied
  metadata?: Record<string, unknown>; // merged metadata returned by Auth0
  session_expires_in?: number; // present on wire (30d); intentionally unused by SDK
}

/**
 * Helper: check if error is recoverable (silent recovery path)
 */
export function isRecoverableAnonymousError(err: unknown): boolean {
  // Check if error is AnonymousSessionError with code session_expired or invalid_session_token
  if (
    err &&
    typeof err === "object" &&
    "code" in err &&
    typeof (err as { code: unknown }).code === "string"
  ) {
    const code = (err as { code: string }).code;
    return code === "session_expired" || code === "invalid_session_token";
  }
  return false;
}

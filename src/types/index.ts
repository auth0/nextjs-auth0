/**
 * Types for SDK options, sessions, tokens and feature APIs, imported from
 * `@auth0/nextjs-auth0/types`. This entry point ships types only, so import
 * with `import type`. Constants listed here cannot be imported as values from
 * this path.
 *
 * @packageDocumentation
 */
import { AuthorizationParameters } from "./authorize.js";
import { ConnectionTokenSet, type ActClaim } from "./token-vault.js";

/**
 * The tokens returned by the authorization server, with the time at which the access token expires.
 *
 * @category Access Tokens
 */
export interface TokenSet {
  accessToken: string;
  idToken?: string;
  scope?: string;
  requestedScope?: string;
  refreshToken?: string;
  expiresAt: number; // the time at which the access token expires in seconds since epoch
  audience?: string;
  // the type of the access token, lowercase: "bearer" or "dpop". Compare it case-insensitively.
  token_type?: string;
}

/**
 * An access token stored in the session for one audience.
 *
 * @category Access Tokens
 */
export interface AccessTokenSet {
  /** The access token. */
  accessToken: string;
  /** The scopes granted for this token. */
  scope?: string;
  /** The scopes that were requested for this token. */
  requestedScope?: string;
  /** The audience the access token was issued for. */
  audience: string;
  /** The time at which the access token expires, in seconds since epoch. */
  expiresAt: number;
  /** The type of the access token in lowercase: `"bearer"` or `"dpop"`. Compare it case-insensitively. */
  token_type?: string;
}

/**
 * Data stored in the session: the user profile, the token set and any
 * per-audience access tokens.
 *
 * The index signature allows custom top-level fields. Custom top-level fields named `domain`, `idToken`, `refreshToken`, `tokenSets` or `sessionExpiresAt` are not saved, because the SDK uses those names for its own session fields. Use another name, or keep the data in `session.user`.
 *
 * @category Session
 */
export interface SessionData {
  user: User;
  tokenSet: TokenSet;
  accessTokens?: AccessTokenSet[];
  internal: {
    // the session ID from the authorization server (the `sid` claim of the ID token).
    // Absent when the ID token has no `sid`, for example after a passwordless login.
    sid: string;
    // the time at which the session was created in seconds since epoch
    createdAt: number;
    // MCD metadata: domain and issuer used to authenticate this session
    mcd?: import("./mcd.js").MCDMetadata;
    // IPSIE session_expiry ceiling (Unix seconds) stamped at login from the ID token.
    // Absent when the connection has no session_expiry claim — existing behavior is unchanged.
    sessionExpiresAt?: number;
    // Poppy agent state, set only when a Personal Agent signs in (`poppy` option).
    poppy?: import("./poppy.js").PoppyAgentState;
  };
  connectionTokenSets?: ConnectionTokenSet[];
  [key: string]: unknown;
}

/**
 * Interface for a custom session data store.
 *
 * **TTL contract:** every successful write method (`set`, `update`) must reset the session
 * TTL/expiry so that active sessions are not silently expired between requests.
 *
 * @category Session
 */
export interface SessionDataStore {
  /**
   * Gets the session from the store given a session ID.
   */
  get(id: string): Promise<SessionData | null>;

  /**
   * Upsert a session in the store given a session ID and `SessionData`.
   */
  set(id: string, session: SessionData): Promise<void>;

  /**
   * Optional: update the session by its ID only if it already exists.
   * Return `true` if updated, `false` if not found.
   *
   * Implement it. Saving a session that already exists (a token refresh, the rolling session)
   * must not bring back a session that a logout deleted a moment earlier. Without `update()` the
   * SDK reads the row first and writes only if it is still there, which costs one more read of
   * your store on every save and still leaves a small gap between the read and the write. With
   * `update()`, that is one atomic call, for example `UPDATE ... WHERE id = ?` and a check of the
   * number of rows changed.
   */
  update?(id: string, session: SessionData): Promise<boolean>;

  /**
   * Destroys the session with the given session ID.
   */
  delete(id: string): Promise<void>;

  /**
   * Deletes the session with the given logout token which may contain a session ID or a user ID, or both.
   *
   * **MCD resolver mode:** When using multiple custom domains with a domain resolver,
   * implementations MUST filter on the `iss` field in addition to `sub`/`sid` to
   * ensure sessions are only deleted for the matching issuer. Custom domains on the
   * same tenant share signing keys, so failing to filter on `iss` allows a logout
   * token from one domain to delete sessions created by a different domain.
   */
  deleteByLogoutToken?(logoutToken: LogoutToken): Promise<void>;
}

/**
 * The claims of a validated back-channel logout token that identify the session to end.
 *
 * @category Login & Logout
 */
export type LogoutToken = { sub?: string; sid?: string; iss?: string };

/**
 * Profile of the logged-in user, built from the ID token claims.
 *
 * @category Session
 */
export interface User {
  sub: string;
  name?: string;
  nickname?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  email?: string;
  email_verified?: boolean;
  /**
   * The organization ID that the user belongs to.
   * This field is populated when the user logs in through an organization.
   */
  org_id?: string;
  /**
   * The actor claim from the ID token, present in delegation/impersonation flows (RFC 8693).
   * Set by an Auth0 Action via `api.authentication.setActor()`.
   */
  act?: ActClaim;
  /**
   * IPSIE session ceiling — absolute Unix timestamp (seconds) after which the
   * upstream IdP session has expired. Present only when the enterprise connection
   * has `id_token_session_expiry_supported: true`. The SDK enforces this as a hard
   * ceiling on the local session; reads return no-session once it passes.
   */
  session_expiry?: number;
  /**
   * The effective `my_org:*` permissions for the authenticated user within their
   * current organization. Derived from directly assigned and effective roles.
   * Populated automatically from the ID token — no additional scope required.
   * Applies to user tokens only (M2M flows do not produce an ID token).
   */
  "urn:auth0:my_org_current_user_permissions"?: string[];

  [key: string]: any;
}

export type {
  Auth0ClientOptions,
  PagesRouterRequest,
  PagesRouterResponse
} from "../server/types/options.js";

export type {
  BeforeSessionSavedHook,
  OnCallbackHook,
  RoutesOptions,
  OnCallbackContext,
  Routes
} from "../server/types/index.js";

export type { TransactionCookieOptions } from "../server/types/transaction.js";

export type {
  BeforeSessionRolledHook,
  SessionConfiguration,
  SessionCookieOptions,
  SessionStoreOptions
} from "../server/types/session.js";

export type {
  CookieOptions,
  ReadonlyRequestCookies
} from "../server/types/cookies.js";

export type {
  TransactionStoreOptions,
  TransactionState
} from "../server/types/transaction.js";

/**
 * Logout strategy options for controlling logout endpoint selection.
 *
 * @category Login & Logout
 */
export type LogoutStrategy = "auto" | "oidc" | "v2";

/**
 * Options for Client-Initiated Backchannel Authentication.
 *
 * @category Login & Logout
 */
export interface BackchannelAuthenticationOptions {
  /**
   * Human-readable message to be displayed at the consumption device and authentication device.
   * This allows the user to ensure the transaction initiated by the consumption device is the same that triggers the action on the authentication device.
   */
  bindingMessage: string;
  /**
   * The login hint to inform which user to use.
   */
  loginHint: {
    /**
     * The `sub` claim of the user that is trying to login using Client-Initiated Backchannel Authentication, and to which a push notification to authorize the login will be sent.
     */
    sub: string;
  };
  /**
   * Set a custom expiry time for the CIBA flow in seconds. Defaults to 300 seconds (5 minutes) if not set.
   */
  requestedExpiry?: number;
  /**
   * Optional authorization details to use Rich Authorization Requests (RAR).
   * @see https://auth0.com/docs/get-started/apis/configure-rich-authorization-requests
   */
  authorizationDetails?: AuthorizationDetails[];
  /**
   * Authorization Parameters to be sent with the authorization request.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * The result of a successful Client-Initiated Backchannel Authentication. It has the token set, the ID token claims and the authorization details.
 *
 * @category Login & Logout
 */
export interface BackchannelAuthenticationResponse {
  tokenSet: TokenSet;
  idTokenClaims?: { [key: string]: any };
  authorizationDetails?: AuthorizationDetails[];
}

/**
 * An authorization detail of a Rich Authorization Request. It has a type and any other parameters that are defined for that type.
 *
 * @category Login & Logout
 */
export interface AuthorizationDetails {
  /** The type of the authorization detail. */
  readonly type: string;
  readonly [parameter: string]: unknown;
}

/**
 * Options for getting an access token, for example to force a refresh or to get a token for another audience or scope.
 *
 * @category Access Tokens
 */
export type GetAccessTokenOptions = {
  refresh?: boolean | null;
  scope?: string | null;
  /**
   * Please note: If you are passing audience, ensure that the used audiences and scopes are
   * part of the Application's Refresh Token Policies in Auth0 when configuring Multi-Resource Refresh Tokens (MRRT).
   * {@link https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token | See Auth0 Documentation on Multi-resource Refresh Tokens}
   */
  audience?: string | null;
  /**
   * Control scope merging behavior.
   * When true (default): merge global scopes for default audience.
   * When false: use ONLY requested scope (no global merge).
   * Used by challengeWithPopup() to prevent global scope pollution.
   */
  mergeScopes?: boolean;
};

/**
 * Options for proxying a request to another API with an access token, such as the path to proxy, the target base URL, the audience and the scope.
 *
 * @category Access Tokens
 */
export type ProxyOptions = {
  proxyPath: string;
  targetBaseUrl: string;
  audience: string;
  scope: string | null;
  /** Force a fresh token exchange instead of returning a cached/unexpired token. */
  forceTokenRefresh?: boolean;
};

export {
  AuthorizationParameters,
  StartEnterpriseLoginOptions,
  StartInteractiveLoginOptions
} from "./authorize.js";
/** @primaryExport */
export {
  AccessTokenForConnectionOptions,
  ActClaim,
  ConnectionTokenSet,
  CustomTokenExchangeOptions,
  CustomTokenExchangeResponse,
  GRANT_TYPE_CUSTOM_TOKEN_EXCHANGE,
  SessionTransferTokenOptions,
  SessionTransferTokenResult,
  SUBJECT_TOKEN_TYPES,
  TOKEN_TYPES
} from "./token-vault.js";
export {
  ConnectAccountOptions,
  ConnectedAccount,
  DisconnectAccountOptions,
  RESPONSE_TYPES
} from "./connected-accounts.js";
export type { ChallengeWithPopupOptions } from "../client/mfa/index.js";
export type { AccessTokenResponse } from "../client/helpers/get-access-token.js";
export type { AuthCompleteMessage } from "../utils/popup-helpers.js";
export {
  MfaClient,
  Authenticator,
  ChallengeResponse,
  EnrollmentResponse,
  EnrollOptions,
  EnrollOtpOptions,
  EnrollOobOptions,
  FactorType,
  EnrollFactorTypeOtpOptions,
  EnrollFactorTypeOobOptions,
  MfaVerifyResponse,
  VerifyMfaOptions,
  VerifyMfaOptionsBase,
  VerifyMfaWithOtpOptions,
  VerifyMfaWithOobOptions,
  VerifyMfaWithRecoveryCodeOptions,
  MfaContext,
  GRANT_TYPE_MFA_OTP,
  GRANT_TYPE_MFA_OOB,
  GRANT_TYPE_MFA_RECOVERY_CODE,
  AuthenticatorApiResponse,
  ChallengeApiResponse,
  EnrollmentApiResponse
} from "./mfa.js";

/** @primaryExport */
export type {
  DomainResolver,
  DiscoveryCacheOptions,
  MCDMetadata
} from "./mcd.js";

export {
  PasswordlessClient,
  PasswordlessStartOptions,
  PasswordlessStartEmailOptions,
  PasswordlessStartSmsOptions,
  PasswordlessVerifyOptions,
  PasswordlessVerifyEmailOptions,
  PasswordlessVerifySmsOptions,
  PasswordlessVerifyTokenResponse,
  GRANT_TYPE_PASSWORDLESS_OTP,
  PasswordlessDbChallenge,
  PasswordlessDbChallengeEmailOptions,
  PasswordlessDbChallengePhoneOptions,
  PasswordlessDbDeliveryMethod,
  PasswordlessDbGetTokenOptions
} from "./passwordless.js";

export {
  GRANT_TYPE_PASSKEY,
  PasskeyRegisterOptions,
  PasskeyChallengeOptions,
  PasskeyRegisterResponse,
  PasskeyChallengeResponse,
  PasskeyAuthResponse,
  PasskeyGetTokenOptions,
  PasskeyEnrollmentChallengeOptions,
  PasskeyEnrollmentChallengeResponse,
  PasskeyEnrollmentVerifyOptions,
  PasskeyEnrollmentVerifyResponse,
  PasskeyClient,
  PasskeyBrowserClient,
  PasskeyCreationOptionsJSON,
  PasskeyRequestOptionsJSON,
  PasskeyCredentialDescriptorJSON,
  PasskeyVerificationIdentifier,
  PasskeyDeliveryMethod,
  PasskeyVerificationCodes,
  PasskeyVerificationContext
} from "./passkey.js";

export type {
  AnonymousSession,
  AnonymousSessionMetadata,
  AnonymousSessionConfig,
  UseAnonymousSessionOptions
} from "./anonymous-session.js";

export type {
  PoppyConfig,
  PoppyOptions,
  PoppyAgentState,
  PoppyContext,
  PoppyAgentContext,
  PoppyActClaim,
  PoppyBrowserClient,
  PoppyProtectedResource
} from "./poppy.js";

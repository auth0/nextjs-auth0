import type { IncomingMessage, ServerResponse } from "http";
import type { ParsedUrlQuery } from "querystring";
import { cookies, headers as getHeaders } from "next/headers.js";
import { NextRequest, NextResponse } from "next/server.js";
import { NextApiHandler, NextApiRequest, NextApiResponse } from "next/types.js";

import {
  AccessTokenError,
  AccessTokenErrorCode,
  AccessTokenForConnectionError,
  AccessTokenForConnectionErrorCode,
  ConnectAccountError,
  ConnectAccountErrorCodes,
  ConnectedAccountsError,
  ConnectedAccountsErrorCodes,
  InvalidConfigurationError,
  MfaRequiredError,
  TokenRevocationError,
  TokenRevocationErrorCode
} from "../errors/index.js";
import { DpopKeyPair, DpopOptions } from "../types/dpop.js";
import {
  AccessTokenForConnectionOptions,
  AnonymousSession,
  AnonymousSessionConfig,
  AuthorizationParameters,
  BackchannelAuthenticationOptions,
  ConnectAccountOptions,
  ConnectedAccount,
  CustomTokenExchangeOptions,
  CustomTokenExchangeResponse,
  DisconnectAccountOptions,
  GetAccessTokenOptions,
  LogoutStrategy,
  SessionData,
  SessionDataStore,
  SessionTransferTokenOptions,
  SessionTransferTokenResult,
  StartEnterpriseLoginOptions,
  StartInteractiveLoginOptions,
  User
} from "../types/index.js";
import type { DiscoveryCacheOptions, DomainResolver } from "../types/mcd.js";
import type { PoppyContext, PoppyOptions } from "../types/poppy.js";
import {
  DEFAULT_MFA_CONTEXT_TTL_SECONDS,
  DEFAULT_SCOPES
} from "../utils/constants.js";
import { resolvePoppyRuntime } from "../utils/poppy-helpers.js";
import { isRequest } from "../utils/request.js";
import { getSessionChangesAfterGetAccessToken } from "../utils/session-changes-helpers.js";
import { buildSessionTransferRedirectUrl } from "../utils/session-transfer-helpers.js";
import { isFederatedDomain } from "../utils/webfingerCache.js";
import { AuthClientProvider } from "./auth-client-provider.js";
import {
  AuthClient,
  BeforeSessionSavedHook,
  OnCallbackHook,
  Routes,
  RoutesOptions
} from "./auth-client.js";
import { RequestCookies, ResponseCookies } from "./cookies.js";
import { DiscoveryCache } from "./discovery-cache.js";
import { applyEnterpriseConnectRestrictions } from "./enterprise-connect.js";
import { AccessTokenFactory, CustomFetchImpl, Fetcher } from "./fetcher.js";
import * as withApiAuthRequired from "./helpers/with-api-auth-required.js";
import {
  appRouteHandlerFactory,
  AppRouterPageRoute,
  AppRouterPageRouteOpts,
  PageRoute,
  pageRouteHandlerFactory,
  WithPageAuthRequiredAppRouterOptions,
  WithPageAuthRequiredPageRouterOptions
} from "./helpers/with-page-auth-required.js";
import { ServerMfaClient } from "./mfa/server-mfa-client.js";
import {
  toHeadersFromIncomingMessage,
  toNextRequest,
  toNextResponse,
  toUrlFromPagesRouter
} from "./next-compat.js";
import { ServerPasskeyClient } from "./passkey/server-passkey-client.js";
import { ServerPasswordlessClient } from "./passwordless/server-passwordless-client.js";
import { ServerPoppyClient } from "./poppy/server-poppy-client.js";
import {
  AbstractSessionStore,
  SessionConfiguration,
  SessionCookieOptions
} from "./session/abstract-session-store.js";
import { StatefulSessionStore } from "./session/stateful-session-store.js";
import { StatelessSessionStore } from "./session/stateless-session-store.js";
import {
  TransactionCookieOptions,
  TransactionStore
} from "./transaction-store.js";

/**
 * Options to configure the Auth0 client. Many of them can also be set with environment variables, see each option.
 *
 * @category Configuration
 */
export interface Auth0ClientOptions {
  // authorization server configuration
  /**
   * The Auth0 domain for the tenant.
   *
   * - `string`: Static domain (e.g., `"example.us.auth0.com"`). Existing behavior preserved.
   * - `DomainResolver`: Async function resolving domain per-request from headers.
   *   Enables Multiple Custom Domains (MCD) for B2C multi-brand, B2B SaaS, or domain migration.
   *
   * Falls back to `AUTH0_DOMAIN` environment variable if not provided.
   *
   * @see {@link DomainResolver} for resolver signature and examples.
   * @see [MCD Examples](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#multiple-custom-domains-mcd)
   */
  domain?: string | DomainResolver;
  /**
   * The Auth0 client ID.
   *
   * If it's not specified, it will be loaded from the `AUTH0_CLIENT_ID` environment variable.
   */
  clientId?: string;
  /**
   * The Auth0 client secret.
   *
   * If it's not specified, it will be loaded from the `AUTH0_CLIENT_SECRET` environment variable.
   */
  clientSecret?: string;
  /**
   * Additional parameters to send to the `/authorize` endpoint.
   */
  authorizationParameters?: AuthorizationParameters;
  /**
   * If enabled, the SDK will use the Pushed Authorization Requests (PAR) protocol when communicating with the authorization server.
   */
  pushedAuthorizationRequests?: boolean;
  /**
   * Private key for use with `private_key_jwt` clients.
   * This should be a string that is the contents of a PEM file or a CryptoKey.
   */
  clientAssertionSigningKey?: string | CryptoKey;
  /**
   * The algorithm used to sign the client assertion JWT.
   * Uses one of `token_endpoint_auth_signing_alg_values_supported` if not specified.
   * If the Authorization Server discovery document does not list `token_endpoint_auth_signing_alg_values_supported`
   * this property will be required.
   */
  clientAssertionSigningAlg?: string;

  // application configuration
  /**
   * The URL of your application (e.g.: `http://localhost:3000`).
   *
   * Can be a single URL string, or an array of allowed base URLs. When an array is
   * provided, the SDK validates the incoming request origin against the list and uses
   * the matching entry (allow-list mode). This is useful for multi-domain or preview
   * deployments where you want to restrict which origins are accepted.
   *
   * If it's not specified, it will be loaded from the `APP_BASE_URL` environment variable.
   * Multiple origins can be provided as a comma-separated string (e.g. `https://app.example.com,https://myapp.vercel.app`).
   * If neither is provided, the SDK will infer it from the request host at runtime.
   */
  appBaseUrl?: string | string[];
  /**
   * A 32-byte, hex-encoded secret used for encrypting cookies.
   *
   * If it's not specified, it will be loaded from the `AUTH0_SECRET` environment variable.
   */
  secret?: string;
  /**
   * The path to redirect the user to after successfully authenticating. Defaults to `/`.
   */
  signInReturnToPath?: string;

  // session configuration
  /**
   * Configure the session timeouts and whether to use rolling sessions or not.
   *
   * See [Session configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#session-configuration) for additional details.
   */
  session?: SessionConfiguration;

  // transaction cookie configuration
  /**
   * Configure the transaction cookie used to store the state of the authentication transaction.
   */
  transactionCookie?: TransactionCookieOptions;

  // logout configuration
  /**
   * Configure the logout strategy to use.
   *
   * - `'auto'` (default): Attempts OIDC RP-Initiated Logout first, falls back to `/v2/logout` if not supported
   * - `'oidc'`: Always uses OIDC RP-Initiated Logout (requires RP-Initiated Logout to be enabled)
   * - `'v2'`: Always uses the Auth0 `/v2/logout` endpoint (supports wildcards in allowed logout URLs)
   */
  logoutStrategy?: LogoutStrategy;

  /**
   * Configure whether to include id_token_hint in OIDC logout URLs.
   *
   * **Recommended (default)**: Set to `true` to include `id_token_hint` parameter.
   * Auth0 recommends using `id_token_hint` for secure logout as per the
   * OIDC specification.
   *
   * **Alternative approach**: Set to `false` if your application cannot securely
   * store ID tokens. When disabled, only `logout_hint` (session ID), `client_id`,
   * and `post_logout_redirect_uri` are sent.
   *
   *
   * @see https://auth0.com/docs/authenticate/login/logout/log-users-out-of-auth0#oidc-logout-endpoint-parameters
   * @default true (recommended and backwards compatible)
   */
  includeIdTokenHintInOIDCLogoutUrl?: boolean;

  // hooks
  /**
   * A method to manipulate the session before persisting it.
   *
   * See [beforeSessionSaved](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#beforesessionsaved) for additional details
   */
  beforeSessionSaved?: BeforeSessionSavedHook;
  /**
   * A method to handle errors or manage redirects after attempting to authenticate.
   *
   * See [onCallback](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#oncallback) for additional details
   */
  onCallback?: OnCallbackHook;

  /**
   * Enable Enterprise Connect mode.
   *
   * Set to `true` when Auth0 acts as a pure SSO relay and your application owns
   * the session. `onCallback` must persist identity and return a `NextResponse`
   * with your session cookie. Session-backed methods (`getSession`, `getAccessToken`,
   * etc.) throw rather than returning `null`. Incompatible config (`offline_access`
   * scope, static `organization`) is reported at initialization.
   *
   * @see [Enterprise Connect](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#enterprise-connect-b2b-integration) for additional details
   */
  enterpriseConnect?: true;

  // provide a session store to persist sessions in your own data store
  /**
   * A custom session store implementation used to persist sessions to a data store.
   *
   * See [Database sessions](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#database-sessions) for additional details.
   */
  sessionStore?: SessionDataStore;

  /**
   * Configure the paths for the authentication routes.
   *
   * See [Custom routes](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#custom-routes) for additional details.
   */
  routes?: RoutesOptions;

  /**
   * Allow insecure requests to be made to the authorization server. This can be useful when testing
   * with a mock OIDC provider that does not support TLS, locally.
   * This option can only be used when NODE_ENV is not set to `production`.
   */
  allowInsecureRequests?: boolean;

  /**
   * Integer value for the HTTP timeout in milliseconds for authentication requests.
   * Defaults to `5000` ms.
   */
  httpTimeout?: number;

  /**
   * Boolean value to opt-out of sending the library name and version to your authorization server
   * via the `Auth0-Client` header. Defaults to `true`.
   */
  enableTelemetry?: boolean;

  /**
   * Boolean value to enable the `/auth/access-token` endpoint for use in the client app.
   *
   * Defaults to `true`.
   *
   * NOTE: Set this to `false` if your client does not need to directly interact with resource servers (Token Mediating Backend). This will be false for most apps.
   *
   * A security best practice is to disable this to avoid exposing access tokens to the client app.
   *
   * See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps#name-token-mediating-backend
   */
  enableAccessTokenEndpoint?: boolean;

  /**
   * Number of seconds to refresh access tokens early when calling `getAccessToken`.
   * This is a server-side buffer applied to token expiration checks. For example,
   * with a buffer of 60 seconds, tokens expiring within the next minute will be
   * refreshed proactively when a refresh token is available.
   *
   * Defaults to `0` (no early refresh).
   */
  tokenRefreshBuffer?: number;

  /**
   * If true, the profile endpoint will return a 204 No Content response when the user is not authenticated
   * instead of returning a 401 Unauthorized response.
   *
   * Defaults to `false`.
   */
  noContentProfileResponseWhenUnauthenticated?: boolean;

  /**
   * Controls whether multiple parallel login transactions are allowed.
   * When `false`, only one transaction cookie is kept at a time.
   * When `true`, multiple transaction cookies can coexist, which supports multiple tabs.
   *
   * Defaults to `true`.
   *
   * @default true
   */
  enableParallelTransactions?: boolean;

  /**
   * If true, the `/auth/connect` endpoint will be mounted to enable users to connect additional accounts.
   */
  enableConnectAccountEndpoint?: boolean;

  // DPoP Configuration
  /**
   * Enable DPoP (Demonstrating Proof-of-Possession) for enhanced OAuth 2.0 security.
   *
   * When enabled, the SDK will:
   * - Generate DPoP proofs for token requests and protected resource requests
   * - Bind access tokens cryptographically to the client's key pair
   * - Prevent token theft and replay attacks
   * - Handle DPoP nonce errors with automatic retry logic
   *
   * DPoP requires an ES256 key pair that can be provided via `dpopKeyPair` option
   * or loaded from environment variables `AUTH0_DPOP_PUBLIC_KEY` and `AUTH0_DPOP_PRIVATE_KEY`.
   *
   * @default false
   *
   * @example Enable DPoP with generated keys
   * ```typescript
   * import { generateKeyPair } from "oauth4webapi";
   *
   * const dpopKeyPair = await generateKeyPair("ES256");
   *
   * const auth0 = new Auth0Client({
   *   useDPoP: true,
   *   dpopKeyPair
   * });
   * ```
   *
   * @example Enable DPoP with environment variables
   * ```typescript
   * // .env.local
   * // AUTH0_DPOP_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----..."
   * // AUTH0_DPOP_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----..."
   *
   * const auth0 = new Auth0Client({
   *   useDPoP: true
   *   // Keys loaded automatically from environment
   * });
   * ```
   *
   * @see {@link https://datatracker.ietf.org/doc/html/rfc9449 | RFC 9449: OAuth 2.0 Demonstrating Proof-of-Possession at the Application Layer (DPoP)}
   */
  useDPoP?: boolean;

  /**
   * ES256 key pair for DPoP proof generation.
   *
   * If not provided when `useDPoP` is true, the SDK will attempt to load keys from
   * environment variables `AUTH0_DPOP_PUBLIC_KEY` and `AUTH0_DPOP_PRIVATE_KEY`.
   * Keys must be in PEM format and use the P-256 elliptic curve.
   *
   * @example Provide key pair directly
   * ```typescript
   * import { generateKeyPair } from "oauth4webapi";
   *
   * const keyPair = await generateKeyPair("ES256");
   *
   * const auth0 = new Auth0Client({
   *   useDPoP: true,
   *   dpopKeyPair: keyPair
   * });
   * ```
   *
   * @example Load from files
   * ```typescript
   * import { importSPKI, importPKCS8 } from "jose";
   * import { readFileSync } from "fs";
   *
   * const publicKeyPem = readFileSync("dpop-public.pem", "utf8");
   * const privateKeyPem = readFileSync("dpop-private.pem", "utf8");
   *
   * const auth0 = new Auth0Client({
   *   useDPoP: true,
   *   dpopKeyPair: {
   *     publicKey: await importSPKI(publicKeyPem, "ES256"),
   *     privateKey: await importPKCS8(privateKeyPem, "ES256")
   *   }
   * });
   * ```
   *
   * @see {@link DpopKeyPair} for the key pair interface
   * @see {@link server!generateDpopKeyPair} for generating new key pairs
   */
  dpopKeyPair?: DpopKeyPair;

  /**
   * Configuration options for DPoP timing validation and retry behavior.
   *
   * These options control how the SDK validates DPoP proof timing and handles
   * nonce errors. Proper configuration is important for both security and reliability.
   *
   * @example Basic configuration
   * ```typescript
   * const auth0 = new Auth0Client({
   *   useDPoP: true,
   *   dpopOptions: {
   *     clockTolerance: 60,    // Allow 60 seconds clock difference
   *     clockSkew: 0,          // No clock adjustment needed
   *     retry: {
   *       delay: 200,          // 200ms delay before retry
   *       jitter: true         // Add randomness to prevent thundering herd
   *     }
   *   }
   * });
   * ```
   *
   * @example Environment variable configuration
   * ```bash
   * # .env.local
   * AUTH0_DPOP_CLOCK_SKEW=0
   * AUTH0_DPOP_CLOCK_TOLERANCE=30
   * AUTH0_RETRY_DELAY=100
   * AUTH0_RETRY_JITTER=true
   * ```
   *
   * @see {@link DpopOptions} for detailed option descriptions
   */
  dpopOptions?: DpopOptions;

  // mTLS Configuration
  /**
   * Enable mTLS (Mutual TLS, RFC 8705) client authentication.
   *
   * When `true`, the SDK authenticates with Auth0 using a client TLS certificate
   * instead of a client secret or private-key JWT. Access tokens issued by Auth0
   * will be certificate-bound (`cnf.x5t#S256` claim), providing strong proof-of-possession
   * protection against token theft.
   *
   * Using mTLS requires:
   * 1. A TLS-aware `customFetch` implementation that attaches your client certificate
   *    (e.g. Node.js `undici` configured with `connect: { key, cert }`).
   * 2. The mTLS feature to be enabled on your Auth0 tenant.
   *
   * You do **not** need to provide `clientSecret` or `clientAssertionSigningKey`
   * when `useMtls` is `true` — the certificate is the sole client credential.
   *
   * Can also be enabled by setting the `AUTH0_MTLS=true` environment variable.
   *
   * @default false
   *
   * @example
   * ```typescript
   * import { Agent, fetch as undiciFetch } from "undici";
   * import { readFileSync } from "fs";
   *
   * const tlsAgent = new Agent({
   *   connect: {
   *     key: readFileSync("client.key"),
   *     cert: readFileSync("client.crt")
   *   }
   * });
   *
   * export const auth0 = new Auth0Client({
   *   useMtls: true,
   *   customFetch: (url, init) =>
   *     undiciFetch(url, { ...init, dispatcher: tlsAgent })
   * });
   * ```
   *
   * @see {@link https://datatracker.ietf.org/doc/html/rfc8705 | RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication}
   */
  useMtls?: boolean;

  /**
   * A custom `fetch` implementation used for all outbound requests to Auth0.
   *
   * Required when `useMtls` is `true` — provide a TLS-aware implementation that
   * attaches your client certificate to every request (e.g. `undici` with
   * `connect: { key, cert }`).
   *
   * Can also be used independently (without mTLS) to proxy requests, add custom
   * headers, or inject test doubles in unit tests.
   *
   * @example
   * ```typescript
   * import { Agent, fetch as undiciFetch } from "undici";
   *
   * const tlsAgent = new Agent({ connect: { cert, key } });
   *
   * export const auth0 = new Auth0Client({
   *   useMtls: true,
   *   customFetch: (url, init) =>
   *     undiciFetch(url, { ...init, dispatcher: tlsAgent })
   * });
   * ```
   */
  customFetch?: typeof fetch;

  /**
   * MFA context TTL in seconds. Controls how long encrypted mfa_token remains valid.
   * Default: 300 (5 minutes, matching Auth0's mfa_token expiration)
   *
   * Can also be set via AUTH0_MFA_TOKEN_TTL environment variable.
   *
   * @example
   * ```typescript
   * const auth0 = new Auth0Client({
   *   mfaTokenTtl: 600 // 10 minutes
   * });
   * ```
   */
  mfaTokenTtl?: number;

  /**
   * Content Security Policy nonce for inline scripts in popup flows.
   *
   * Required when your application uses CSP and the popup-based step-up
   * authentication flow (challengeMode: 'popup'). The nonce is
   * injected into the inline `<script>` tag of the postMessage HTML response.
   *
   * @example
   * ```typescript
   * const auth0 = new Auth0Client({
   *   cspNonce: crypto.randomUUID()
   * });
   * ```
   */
  cspNonce?: string;

  /**
   * Configuration for the OIDC discovery metadata cache.
   * Controls TTL and maximum cached issuers for MCD resolver mode.
   * Also applies in static mode (single cached entry).
   *
   * @see {@link DiscoveryCacheOptions}
   * @see [MCD Examples](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#multiple-custom-domains-mcd)
   */
  discoveryCache?: DiscoveryCacheOptions;

  /**
   * Configuration for anonymous sessions (EA feature).
   * When enabled, allows pre-login identity with 1KB metadata.
   * Defaults to disabled; when disabled, routes are not mounted and methods return null.
   */
  anonymousSession?: AnonymousSessionConfig;

  /**
   * Poppy (Personal Agent Protocol) support. Beta and subject to
   * change.
   *
   * When set, the SDK serves `poppy.config`, the `poppy.json` written by
   * `auth0 poppy config`, as written at `/.well-known/poppy.json`, and builds
   * `/.well-known/oauth-protected-resource` from its `organization.domain` and
   * `auth.issuer`. The middleware matcher must include `/.well-known/:path*`.
   *
   * It also handles agent logins from Auth0's browser join, and
   * {@link Auth0Client.poppy | auth0.poppy.getContext()} reports who is
   * driving. A login that looks like a guest but isn't a valid one is refused
   * with a `PoppyError`, and the `onCallback` and `beforeSessionSaved` hooks
   * are not called for a guest. See `guides/poppy.md` for the full behavior.
   *
   * An invalid `organization.domain` or `auth.issuer` throws an
   * `InvalidConfigurationError` here, so it fails at startup instead of being
   * served to agents. Check the rest of the file with `auth0 poppy doctor`.
   *
   * @example
   * ```ts
   * import poppyConfig from "./poppy.json";
   *
   * export const auth0 = new Auth0Client({ poppy: { config: poppyConfig } });
   * ```
   */
  poppy?: PoppyOptions;
}

/**
 * A request of the Pages Router, which is a Node.js incoming message or a Next.js API request.
 *
 * @category Session
 */
export type PagesRouterRequest = IncomingMessage | NextApiRequest;
/**
 * A response of the Pages Router, which is a Node.js server response or a Next.js API response.
 *
 * @category Session
 */
export type PagesRouterResponse =
  ServerResponse<IncomingMessage> | NextApiResponse;

/**
 * Main server-side entry point of the SDK. Create one instance per app and use
 * it to mount the auth routes, read the session and get access tokens.
 *
 * @category Getting Started
 */
export class Auth0Client {
  private transactionStore: TransactionStore;
  private sessionStore: AbstractSessionStore;
  private provider: AuthClientProvider;
  private routes: Routes;
  private _mfa?: ServerMfaClient;
  private _passwordless?: ServerPasswordlessClient;
  private _passkey?: ServerPasskeyClient;
  private _poppy?: ServerPoppyClient;
  #options: Auth0ClientOptions;

  /** @category Getting Started */
  constructor(options: Auth0ClientOptions = {}) {
    this.#options = options;

    // Extract and validate required options
    const {
      domain,
      clientId,
      clientSecret,
      appBaseUrl,
      secret,
      clientAssertionSigningKey
    } = this.validateAndExtractRequiredOptions(options);

    const clientAssertionSigningAlg =
      options.clientAssertionSigningAlg ||
      process.env.AUTH0_CLIENT_ASSERTION_SIGNING_ALG;

    // Early warning if DPoP is enabled but no keypair (doesn't require crypto)
    if (options.useDPoP && !options.dpopKeyPair) {
      const privateKeyEnv = process.env.AUTH0_DPOP_PRIVATE_KEY;
      const publicKeyEnv = process.env.AUTH0_DPOP_PUBLIC_KEY;
      const hasBothKeys = Boolean(privateKeyEnv && publicKeyEnv);

      if (!hasBothKeys) {
        console.warn(
          "WARNING: useDPoP is set to true but dpopKeyPair is not provided. " +
            "DPoP will not be used and protected requests will use bearer authentication instead. " +
            "To enable DPoP, provide a dpopKeyPair in the Auth0Client options or set " +
            "AUTH0_DPOP_PUBLIC_KEY and AUTH0_DPOP_PRIVATE_KEY environment variables."
        );
      }
      // Note: If both env vars ARE present, validation happens lazily on first DPoP operation
      // This prevents crypto module from being bundled when useDPoP=false
    }

    // Resolve MFA token TTL from options or environment variable
    const mfaTokenTtl = this.resolveMfaTokenTtl(
      options.mfaTokenTtl,
      process.env.AUTH0_MFA_TOKEN_TTL
    );

    const tokenRefreshBufferOption = options.tokenRefreshBuffer;
    if (tokenRefreshBufferOption != null) {
      if (
        typeof tokenRefreshBufferOption !== "number" ||
        !Number.isFinite(tokenRefreshBufferOption) ||
        tokenRefreshBufferOption < 0
      ) {
        throw new TypeError(
          "tokenRefreshBuffer must be a non-negative number of seconds."
        );
      }
    }
    const tokenRefreshBuffer = tokenRefreshBufferOption ?? 0;

    // Resolved once here, not per AuthClient: nothing in it depends on the
    // request's domain, and a broken config should fail at startup.
    const poppy = options.poppy
      ? resolvePoppyRuntime(options.poppy)
      : undefined;
    // Poppy has one issuer, and the discovery files name it, so it can't serve
    // a domain that changes per request.
    if (poppy && typeof options.domain === "function") {
      throw new InvalidConfigurationError(
        "Invalid poppy option: Poppy can't be used with a domain resolver, because it has one issuer. Set domain to a string."
      );
    }
    // Enterprise Connect keeps no session cookie of its own, while a guest
    // lives in this app's cookie: the two don't fit together.
    if (poppy && options.enterpriseConnect) {
      throw new InvalidConfigurationError(
        "Invalid poppy option: Poppy can't be used with enterpriseConnect."
      );
    }

    // Auto-detect base path for cookie configuration
    const basePath = process.env.NEXT_PUBLIC_BASE_PATH;

    // Agents fetch the discovery files at the host root, which an app with a
    // basePath never receives.
    if (poppy && basePath && basePath !== "/") {
      console.warn(
        `[nextjs-auth0] Poppy: with basePath "${basePath}", the discovery files are served at ${basePath}/.well-known/poppy.json, but agents fetch /.well-known/poppy.json at the host root. Serve them at the root, for example with a rewrite or a proxy.`
      );
    }

    // Session cookie secure can be configured via options or AUTH0_COOKIE_SECURE.
    const envCookieSecure = process.env.AUTH0_COOKIE_SECURE;
    const sessionSecureExplicit =
      options.session?.cookie?.secure ??
      (envCookieSecure !== undefined ? envCookieSecure === "true" : undefined);

    const sessionCookieOptions: SessionCookieOptions = {
      name: options.session?.cookie?.name ?? "__session",
      secure: sessionSecureExplicit ?? false,
      sameSite:
        options.session?.cookie?.sameSite ??
        (process.env.AUTH0_COOKIE_SAME_SITE as "lax" | "strict" | "none") ??
        "lax",
      path:
        options.session?.cookie?.path ??
        process.env.AUTH0_COOKIE_PATH ??
        basePath ??
        "/",
      transient:
        options.session?.cookie?.transient ??
        process.env.AUTH0_COOKIE_TRANSIENT === "true",
      domain: options.session?.cookie?.domain ?? process.env.AUTH0_COOKIE_DOMAIN
    };

    // Transaction cookies only support secure via options (no env var).
    const transactionSecureExplicit = options.transactionCookie?.secure;
    const transactionCookieOptions: TransactionCookieOptions = {
      prefix: options.transactionCookie?.prefix ?? "__txn_",
      secure: transactionSecureExplicit ?? false,
      sameSite: options.transactionCookie?.sameSite ?? "lax",
      path: options.transactionCookie?.path ?? basePath ?? "/",
      maxAge: options.transactionCookie?.maxAge ?? 3600,
      domain:
        options.transactionCookie?.domain ?? process.env.AUTH0_COOKIE_DOMAIN
    };

    // Anonymous session cookies only support secure via options (no env var).
    const anonSecureExplicit = options.anonymousSession?.cookie?.secure;
    // Local spread copy so we never mutate the caller's options.anonymousSession.cookie
    // in place (mirrors the session/transaction pattern of computing security on a local object).
    const anonCookieOptions = options.anonymousSession?.cookie
      ? { ...options.anonymousSession.cookie }
      : options.anonymousSession?.cookie;

    if (appBaseUrl) {
      const usesHttps = Array.isArray(appBaseUrl)
        ? appBaseUrl.every((url) => new URL(url).protocol === "https:")
        : new URL(appBaseUrl).protocol === "https:";

      // Only enforce secure cookies when the configured base URL(s) are all https.
      if (usesHttps) {
        sessionCookieOptions.secure = true;
        transactionCookieOptions.secure = true;
        // Force anonymous session cookie secure=true when appBaseUrl is https
        if (anonCookieOptions) {
          anonCookieOptions.secure = true;
        }
      }
    } else if (process.env.NODE_ENV === "production") {
      // No appBaseUrl is configured, so the SDK relies on the request host at runtime.
      // In production we require secure cookies for this dynamic mode (and fail fast if
      // a cookie is explicitly marked insecure) to avoid shipping non-secure defaults.
      if (sessionSecureExplicit === false) {
        throw new InvalidConfigurationError(
          "Session cookies must be marked secure in production when appBaseUrl is not configured. Set AUTH0_COOKIE_SECURE=true or session.cookie.secure=true."
        );
      }

      if (transactionSecureExplicit === false) {
        throw new InvalidConfigurationError(
          "Transaction cookies must be marked secure in production when appBaseUrl is not configured. Set transactionCookie.secure=true."
        );
      }

      if (anonSecureExplicit === false) {
        throw new InvalidConfigurationError(
          "Anonymous session cookies must be marked secure in production when appBaseUrl is not configured. Set anonymousSession.cookie.secure=true."
        );
      }

      sessionCookieOptions.secure = true;
      transactionCookieOptions.secure = true;
      // Force anonymous session cookie secure=true in production with no appBaseUrl
      if (anonCookieOptions) {
        anonCookieOptions.secure = true;
      }
    } else if (
      process.env.NODE_ENV === "development" &&
      (sessionSecureExplicit === false ||
        transactionSecureExplicit === false ||
        anonSecureExplicit === false)
    ) {
      // Warn during development when dynamic base URL resolution is combined with
      // explicitly insecure cookies, since production will reject this configuration.
      console.warn(
        "'appBaseUrl' is not configured and cookies are explicitly marked insecure. This is allowed in development, but will throw in production. Configure appBaseUrl or set secure=true for session/transaction/anonymous-session cookies."
      );
    }

    this.routes = {
      login: process.env.NEXT_PUBLIC_LOGIN_ROUTE || "/auth/login",
      logout: "/auth/logout",
      callback: "/auth/callback",
      backChannelLogout: "/auth/backchannel-logout",
      profile: process.env.NEXT_PUBLIC_PROFILE_ROUTE || "/auth/profile",
      accessToken:
        process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE || "/auth/access-token",
      federatedDomain:
        process.env.NEXT_PUBLIC_FEDERATED_DOMAIN_ROUTE ||
        "/auth/federated-domain",
      connectAccount: "/auth/connect",
      mfaAuthenticators:
        process.env.NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE ||
        "/auth/mfa/authenticators",
      mfaChallenge:
        process.env.NEXT_PUBLIC_MFA_CHALLENGE_ROUTE || "/auth/mfa/challenge",
      mfaVerify: process.env.NEXT_PUBLIC_MFA_VERIFY_ROUTE || "/auth/mfa/verify",
      mfaAssociate:
        process.env.NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE || "/auth/mfa/associate",
      // deleteAuthenticator uses mfaAuthenticators route with DELETE method
      passwordlessStart:
        process.env.NEXT_PUBLIC_PASSWORDLESS_START_ROUTE ||
        "/auth/passwordless/start",
      passwordlessVerify:
        process.env.NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE ||
        "/auth/passwordless/verify",
      passwordlessDbOtpChallenge:
        process.env.NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE ||
        "/auth/passwordless/otp/challenge",
      passwordlessDbGetToken:
        process.env.NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE ||
        "/auth/passwordless/otp/token",
      passkeyRegister:
        process.env.NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE ||
        "/auth/passkey/register",
      passkeyChallenge:
        process.env.NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE ||
        "/auth/passkey/challenge",
      passkeyGetToken:
        process.env.NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE ||
        "/auth/passkey/get-token",
      passkeyEnrollmentChallenge:
        process.env.NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE ||
        "/auth/passkey/enrollment-challenge",
      passkeyEnrollmentVerify:
        process.env.NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE ||
        "/auth/passkey/enrollment-verify",
      anonymousSession:
        process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE ||
        "/auth/anonymous-session",
      anonymousSessionLogout:
        process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_LOGOUT_ROUTE ||
        "/auth/anonymous-session/logout",
      poppyContext:
        process.env.NEXT_PUBLIC_POPPY_CONTEXT_ROUTE || "/auth/poppy-context",
      ...options.routes
    };

    this.transactionStore = new TransactionStore({
      secret,
      cookieOptions: transactionCookieOptions,
      enableParallelTransactions: options.enableParallelTransactions ?? true
    });

    this.sessionStore = options.sessionStore
      ? new StatefulSessionStore({
          ...options.session,
          secret,
          store: options.sessionStore,
          cookieOptions: sessionCookieOptions
        })
      : new StatelessSessionStore({
          ...options.session,
          secret,
          cookieOptions: sessionCookieOptions
        });

    // Create discovery cache for the provider
    const discoveryCache = new DiscoveryCache(options.discoveryCache);

    // When AUTH0_DOMAIN is not available at module evaluation time (e.g. during a
    // Next.js standalone build that injects env vars only at runtime), `domain` will
    // be undefined. Passing undefined to AuthClientProvider causes it to throw
    // immediately in the constructor, which breaks the build.
    //
    // Work around this by converting a missing domain into a DomainResolver that
    // reads AUTH0_DOMAIN lazily on the first request. If the env var is still absent
    // at request time, the resolver will throw with a clear error message.
    //
    // If domain is already a string or a DomainResolver function, it is used as-is.
    const domainForProvider: string | DomainResolver =
      domain ||
      (() => {
        const runtimeDomain = process.env.AUTH0_DOMAIN;
        if (!runtimeDomain) {
          throw new InvalidConfigurationError(
            "Missing: domain: Set AUTH0_DOMAIN env var or pass domain in options."
          );
        }
        return runtimeDomain;
      });

    if (options.enterpriseConnect) {
      this.disableSessionMembersForEnterpriseConnect();

      const scope = options.authorizationParameters?.scope ?? DEFAULT_SCOPES;

      if (
        typeof scope === "string" &&
        scope.split(/\s+/).includes("offline_access")
      ) {
        console.warn(
          "WARNING: 'offline_access' is in scope but Enterprise Connect clients are not " +
            "issued refresh tokens. Set authorizationParameters.scope to " +
            "'openid profile email' to drop it — the default scope includes offline_access."
        );
      }

      if (options.authorizationParameters?.organization) {
        console.warn(
          "WARNING: enterpriseConnect is true but a static 'organization' is set in " +
            "authorizationParameters. In Enterprise Connect the organization is resolved " +
            "per login by Home Realm Discovery from the login_hint email domain. A static " +
            "value routes every enterprise customer to the same organization, breaking " +
            "multi-customer deployments. Leave 'organization' unset unless this client " +
            "serves exactly one organization."
        );
      }
    }

    // Create provider that manages AuthClient instances
    // Note: We defer the provider reference in the factory to avoid circular reference during construction.
    // The factory captures 'this' by reference, and will read this.provider when called later (not during construction).
    this.provider = new AuthClientProvider({
      domain: domainForProvider,
      allowInsecureRequests: options.allowInsecureRequests,
      createAuthClient: (domainForClient, issuerForClient) => {
        return new AuthClient({
          transactionStore: this.transactionStore,
          sessionStore: this.sessionStore,

          domain: domainForClient,
          issuer: issuerForClient,
          clientId,
          clientSecret,
          clientAssertionSigningKey,
          clientAssertionSigningAlg,
          authorizationParameters: options.authorizationParameters,
          pushedAuthorizationRequests: options.pushedAuthorizationRequests,

          appBaseUrl,
          secret,
          signInReturnToPath: options.signInReturnToPath,
          logoutStrategy: options.logoutStrategy,
          includeIdTokenHintInOIDCLogoutUrl:
            options.includeIdTokenHintInOIDCLogoutUrl,

          beforeSessionSaved: options.beforeSessionSaved,
          onCallback: options.onCallback,
          enterpriseConnect: options.enterpriseConnect,

          routes: this.routes,

          allowInsecureRequests: options.allowInsecureRequests,
          httpTimeout: options.httpTimeout,
          enableTelemetry: options.enableTelemetry,
          enableAccessTokenEndpoint: options.enableAccessTokenEndpoint,
          noContentProfileResponseWhenUnauthenticated:
            options.noContentProfileResponseWhenUnauthenticated,
          enableConnectAccountEndpoint: options.enableConnectAccountEndpoint,
          tokenRefreshBuffer,
          useDPoP: options.useDPoP || false,
          dpopKeyPair: options.dpopKeyPair,
          dpopOptions: options.dpopOptions,
          useMtls: options.useMtls ?? process.env.AUTH0_MTLS === "true",
          fetch: options.customFetch,
          mfaTokenTtl,
          cspNonce: options.cspNonce,
          anonymousSession: options.anonymousSession
            ? {
                ...options.anonymousSession,
                ...(anonCookieOptions !== undefined
                  ? { cookie: anonCookieOptions }
                  : {})
              }
            : options.anonymousSession,
          poppy,
          discoveryCache,
          provider: this.provider
        });
      }
    });

    // Update provider references in any already-created AuthClients (static mode)
    // This is needed because the factory in static mode is called during AuthClientProvider construction,
    // before this.provider is fully assigned. The closure captures 'this', so by this point it will be valid.
    const staticClient = this.provider.getAuthClientForStaticMode();
    if (staticClient) {
      staticClient.provider = this.provider;
    }

    // Next.js 16's `proxy.ts` convention (and some `middleware.ts` setups) commonly
    // re-export this method directly, e.g. `export default auth0.middleware;`, rather
    // than wrapping it in a closure like `(req) => auth0.middleware(req)`. When the
    // method is invoked that way, it is detached from the `Auth0Client` instance, so
    // `this` is `undefined` inside the method body (per JS strict-mode semantics for
    // unbound method calls), causing a `TypeError: Cannot read properties of
    // undefined (reading 'provider')` on every request. Binding here makes
    // `auth0.middleware` safe to pass around as a plain function reference.
    this.middleware = this.middleware.bind(this);
  }

  /**
   * middleware mounts the SDK routes to run as a middleware function.
   *
   * @category Getting Started
   */
  async middleware(req: Request | NextRequest): Promise<NextResponse> {
    const nextReq = toNextRequest(req);
    const authClient = await this.provider.forRequest(
      nextReq.headers,
      nextReq.nextUrl
    );
    return authClient.handler.bind(authClient)(nextReq);
  }

  /**
   * getSession returns the session data for the current request.
   *
   * This method can be used in Server Components, Server Actions, and Route Handlers in the **App Router**.
   *
   * @category Getting Started
   */
  async getSession(): Promise<SessionData | null>;

  /**
   * getSession returns the session data for the current request.
   *
   * This method can be used in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getSession(
    req: PagesRouterRequest | NextRequest
  ): Promise<SessionData | null>;

  /**
   * getSession returns the session data for the current request.
   */
  async getSession(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<SessionData | null> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    // extract cookies
    let reqCookies:
      RequestCookies | import("./cookies.js").ReadonlyRequestCookies;
    if (normalizedReq) {
      reqCookies =
        normalizedReq instanceof NextRequest
          ? normalizedReq.cookies
          : this.createRequestCookies(normalizedReq);
    } else {
      reqCookies = await cookies();
    }

    const { error, session } =
      await authClient.getSessionWithDomainCheck(reqCookies);
    if (error) throw error;
    return session;
  }

  /**
   * getAnonymousSession returns the current anonymous session, or null when there is
   * none (or the feature is disabled). It never throws for a missing, malformed, or
   * expired cookie. Mirrors {@link getSession}.
   *
   * Use in Server Components, Server Actions, and Route Handlers in the **App Router**.
   *
   * @category Session
   */
  async getAnonymousSession(): Promise<AnonymousSession | null>;

  /**
   * getAnonymousSession returns the current anonymous session, or null when there is none.
   *
   * Use in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getAnonymousSession(
    req: PagesRouterRequest | NextRequest
  ): Promise<AnonymousSession | null>;

  async getAnonymousSession(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<AnonymousSession | null> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    let reqCookies:
      RequestCookies | import("./cookies.js").ReadonlyRequestCookies;
    if (normalizedReq) {
      reqCookies =
        normalizedReq instanceof NextRequest
          ? normalizedReq.cookies
          : this.createRequestCookies(normalizedReq);
    } else {
      reqCookies = await cookies();
    }

    // Read-only surface: the method signature carries no response, so renewal
    // is deferred (D7). Access-token renewal is persisted through the route
    // handler (handleGetAnonymousSession), which owns a writable response.
    return authClient.getAnonymousSession(reqCookies as RequestCookies);
  }

  /** Backs `auth0.poppy.getContext()`. */
  async #getPoppyContext(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<PoppyContext> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    let reqCookies:
      RequestCookies | import("./cookies.js").ReadonlyRequestCookies;
    if (normalizedReq) {
      reqCookies =
        normalizedReq instanceof NextRequest
          ? normalizedReq.cookies
          : this.createRequestCookies(normalizedReq);
    } else {
      reqCookies = await cookies();
    }

    return authClient.getPoppyContext(reqCookies);
  }

  /**
   * createAnonymousSession creates a fresh anonymous session, persists the cookie, and
   * returns the session. Throws `AnonymousSessionError` on any authorization-server error.
   *
   * Metadata is set once at creation and cannot be changed after (CASCADE-v2 M2).
   * Validates metadata against 1KB cap before network call; oversize → metadata_too_large.
   *
   * **App Router only (creation).** Creating an anonymous session requires writing a
   * Set-Cookie header onto a `NextResponse`, which is only possible in the App Router
   * (Server Actions and Route Handlers). Use in Server Actions (zero-arg form).
   *
   * For reading an existing session in any context, use {@link getAnonymousSession},
   * which is read-only and never creates or sets a cookie.
   *
   * @category Session
   */
  async createAnonymousSession(options?: {
    metadata?: Record<string, unknown>;
    audience?: string;
    scope?: string;
  }): Promise<AnonymousSession>;

  /**
   * createAnonymousSession creates a fresh anonymous session with optional creation-time metadata
   * and persists the cookie onto the passed response.
   *
   * Metadata is set once at creation and cannot be changed after (CASCADE-v2 M2).
   * Validates metadata against 1KB cap before network call; oversize → metadata_too_large.
   *
   * Use in Route Handlers (**App Router** only — `res` must be a `NextResponse`).
   * The response writes cookies via `res.cookies`, which requires a `NextResponse`; a
   * Pages Router `ServerResponse` / `NextApiResponse` does not have a `cookies` jar.
   * Creation is App Router only for now. {@link getAnonymousSession} is read-only and
   * never creates or sets a cookie, so it cannot be used to create a session in the
   * Pages Router.
   */
  async createAnonymousSession(
    req: PagesRouterRequest | NextRequest,
    res: NextResponse,
    options?: {
      metadata?: Record<string, unknown>;
      audience?: string;
      scope?: string;
    }
  ): Promise<AnonymousSession>;

  async createAnonymousSession(
    req?:
      | Request
      | PagesRouterRequest
      | NextRequest
      | {
          metadata?: Record<string, unknown>;
          audience?: string;
          scope?: string;
        },
    res?: NextResponse,
    options?: {
      metadata?: Record<string, unknown>;
      audience?: string;
      scope?: string;
    }
  ): Promise<AnonymousSession> {
    // Resolve overload: zero-arg (options) vs req/res forms
    let normalizedReq: NextRequest | PagesRouterRequest | undefined;
    let opts:
      | {
          metadata?: Record<string, unknown>;
          audience?: string;
          scope?: string;
        }
      | undefined;

    if (req && typeof req === "object" && !("url" in req)) {
      // Zero-arg form: createAnonymousSession(options)
      opts = req as {
        metadata?: Record<string, unknown>;
        audience?: string;
        scope?: string;
      };
      normalizedReq = undefined;
    } else {
      // Req/res form: createAnonymousSession(req, res, options)
      normalizedReq = req as NextRequest | PagesRouterRequest;
      opts = options;
    }

    const { authClient, normalizedReq: resolvedReq } =
      await this.resolveRequestContext(normalizedReq as any);

    let reqCookies: RequestCookies;
    let resCookies: ResponseCookies;
    if (resolvedReq) {
      if (!res) {
        throw new TypeError(
          "createAnonymousSession(req, res): The 'res' argument is missing. Both 'req' and 'res' must be provided together for Route Handler or Pages Router usage."
        );
      }
      reqCookies =
        resolvedReq instanceof NextRequest
          ? resolvedReq.cookies
          : (this.createRequestCookies(resolvedReq) as RequestCookies);
      resCookies = res.cookies;
    } else {
      // Server Action (App Router): next/headers cookies() is writable here.
      const cookieStore = await cookies();
      reqCookies = cookieStore as unknown as RequestCookies;
      resCookies = cookieStore as unknown as ResponseCookies;
    }

    return authClient.createAnonymousSession(reqCookies, resCookies, opts);
  }

  /**
   * Fetches session using an already-resolved AuthClient, avoiding double resolver invocation.
   * @internal
   */
  private async getSessionFromAuthClient(
    authClient: AuthClient,
    req?: PagesRouterRequest | NextRequest
  ): Promise<SessionData | null> {
    let reqCookies:
      RequestCookies | import("./cookies.js").ReadonlyRequestCookies;
    if (req) {
      reqCookies =
        req instanceof NextRequest
          ? req.cookies
          : this.createRequestCookies(req);
    } else {
      reqCookies = await cookies();
    }
    const { error, session } =
      await authClient.getSessionWithDomainCheck(reqCookies);
    if (error) throw error;
    return session;
  }

  /**
   * getAccessToken returns the access token.
   *
   * This method can be used in Server Components, Server Actions, and Route Handlers in the **App Router**.
   *
   * NOTE: Server Components cannot set cookies. Calling `getAccessToken()` in a Server Component will cause the access token to be refreshed, if it is expired, and the updated token set will not be persisted.
   * It is recommended to call `getAccessToken(req, res)` in the middleware if you need to retrieve the access token in a Server Component to ensure the updated token set is persisted.
   *
   * @param options Optional configuration for getting the access token.
   * @param options.refresh Force a refresh of the access token.
   *
   * @category Access Tokens
   */
  async getAccessToken(options?: GetAccessTokenOptions): Promise<{
    token: string;
    expiresAt: number;
    scope?: string;
    token_type?: string;
    audience?: string;
  }>;

  /**
   * getAccessToken returns the access token.
   *
   * This method can be used in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   *
   * @param req The request object.
   * @param res The response object.
   * @param options Optional configuration for getting the access token.
   * @param options.refresh Force a refresh of the access token.
   */
  async getAccessToken(
    req: PagesRouterRequest | NextRequest,
    res: PagesRouterResponse | NextResponse,
    options?: GetAccessTokenOptions
  ): Promise<{
    token: string;
    expiresAt: number;
    scope?: string;
    token_type?: string;
    audience?: string;
  }>;

  /**
   * getAccessToken returns the access token.
   *
   * Please note: If you are passing audience, ensure that the used audiences and scopes are
   * part of the Application's Refresh Token Policies in Auth0 when configuring Multi-Resource Refresh Tokens (MRRT).
   * {@link https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token | See Auth0 Documentation on Multi-resource Refresh Tokens}
   *
   * NOTE: Server Components cannot set cookies. Calling `getAccessToken()` in a Server Component will cause the access token to be refreshed, if it is expired, and the updated token set will not be persisted.
   * It is recommended to call `getAccessToken(req, res)` in the middleware if you need to retrieve the access token in a Server Component to ensure the updated token set is persisted.
   */
  async getAccessToken(
    arg1?: PagesRouterRequest | NextRequest | GetAccessTokenOptions,
    arg2?: PagesRouterResponse | NextResponse,
    arg3?: GetAccessTokenOptions
  ): Promise<{
    token: string;
    expiresAt: number;
    scope?: string;
    token_type?: string;
    audience?: string;
  }> {
    const defaultOptions: GetAccessTokenOptions = {
      refresh: false
    };

    let req: PagesRouterRequest | NextRequest | undefined = undefined;
    let res: PagesRouterResponse | NextResponse | undefined = undefined;
    let options: GetAccessTokenOptions = {};

    // Determine which overload was called based on arguments
    if (
      arg1 &&
      (arg1 instanceof Request || typeof (arg1 as any).headers === "object")
    ) {
      // Case: getAccessToken(req, res, options?)
      req = arg1 as PagesRouterRequest | NextRequest;
      res = arg2; // arg2 must be Response if arg1 is Request
      // Merge provided options (arg3) with defaults
      options = { ...defaultOptions, ...(arg3 ?? {}) };
      if (!res) {
        throw new TypeError(
          "getAccessToken(req, res): The 'res' argument is missing. Both 'req' and 'res' must be provided together for Pages Router or middleware usage."
        );
      }
    } else {
      // Case: getAccessToken(options?) or getAccessToken()
      // arg1 (if present) must be options, arg2 and arg3 must be undefined.
      if (arg2 !== undefined || arg3 !== undefined) {
        throw new TypeError(
          "getAccessToken: Invalid arguments. Valid signatures are getAccessToken(), getAccessToken(options), or getAccessToken(req, res, options)."
        );
      }
      // Merge provided options (arg1) with defaults
      options = {
        ...defaultOptions,
        ...((arg1 as GetAccessTokenOptions) ?? {})
      };
    }

    return this.executeGetAccessToken(req, res, options);
  }

  /**
   * Core implementation of getAccessToken that performs the actual token retrieval.
   * This is separated to enable request coalescing via the cache.
   */
  private async executeGetAccessToken(
    req: PagesRouterRequest | NextRequest | undefined,
    res: PagesRouterResponse | NextResponse | undefined,
    options: GetAccessTokenOptions
  ): Promise<{
    token: string;
    expiresAt: number;
    scope?: string;
    token_type?: string;
    audience?: string;
  }> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    if (!session) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        "The user does not have an active session."
      );
    }

    const [error, getTokenSetResponse] = await authClient.getTokenSet(
      session,
      options
    );
    if (error) {
      // For MFA required errors, save session with MFA context before throwing
      // Note: getTokenSet mutates session.mfa by reference when MFA is required
      if (error instanceof MfaRequiredError) {
        await this.saveToSession(session, req, res);
      }
      throw error;
    }
    const { tokenSet, idTokenClaims } = getTokenSetResponse;
    // update the session with the new token set, if necessary
    const sessionChanges = getSessionChangesAfterGetAccessToken(
      session,
      tokenSet,
      {
        scope: this.#options.authorizationParameters?.scope ?? DEFAULT_SCOPES,
        audience: this.#options.authorizationParameters?.audience
      }
    );

    if (sessionChanges) {
      // snapshot before `session.user` is replaced below
      const previousSession = structuredClone(session);
      if (idTokenClaims) {
        session.user = idTokenClaims as User;
      }
      // call beforeSessionSaved callback if present
      // if not then filter id_token claims with default rules
      const finalSession = await authClient.finalizeSession(
        { ...session, ...sessionChanges },
        tokenSet.idToken,
        previousSession
      );
      await this.saveToSession(finalSession, req, res);
    }

    return {
      token: tokenSet.accessToken,
      scope: tokenSet.scope,
      expiresAt: tokenSet.expiresAt,
      token_type: tokenSet.token_type,
      audience: tokenSet.audience
    };
  }

  /**
   * Retrieves an access token for a connection.
   *
   * This method can be used in Server Components, Server Actions, and Route Handlers in the **App Router**.
   *
   * NOTE: Server Components cannot set cookies. Calling `getAccessTokenForConnection()` in a Server Component will cause the access token to be refreshed, if it is expired, and the updated token set will not be persisted.
   * It is recommended to call `getAccessTokenForConnection(req, res)` in the middleware if you need to retrieve the access token in a Server Component to ensure the updated token set is persisted.
   *
   * @category Access Tokens
   */
  async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions
  ): Promise<{ token: string; expiresAt: number }>;

  /**
   * Retrieves an access token for a connection.
   *
   * This method can be used in middleware and `getServerSideProps`, API routes in the **Pages Router**.
   */
  async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions,
    req: PagesRouterRequest | NextRequest | Request | undefined,
    res: PagesRouterResponse | NextResponse | undefined
  ): Promise<{ token: string; expiresAt: number }>;

  /**
   * Retrieves an access token for a connection.
   *
   * This method attempts to obtain an access token for a specified connection.
   * It first checks if a session exists, either from the provided request or from cookies.
   * If no session is found, it throws a `AccessTokenForConnectionError` indicating
   * that the user does not have an active session.
   *
   * @param {AccessTokenForConnectionOptions} options - Options for retrieving an access token for a connection.
   * @param {PagesRouterRequest | NextRequest} [req] - An optional request object from which to extract session information.
   * @param {PagesRouterResponse | NextResponse} [res] - An optional response object from which to extract session information.
   *
   * @throws {AccessTokenForConnectionError} If the user does not have an active session.
   * @throws {Error} If there is an error during the token exchange process.
   *
   * @returns {Promise<{ token: string; expiresAt: number; scope?: string }} An object containing the access token and its expiration time.
   */
  async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions,
    req?: PagesRouterRequest | NextRequest | Request,
    res?: PagesRouterResponse | NextResponse
  ): Promise<{ token: string; expiresAt: number; scope?: string }> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    // Connection tokens follow the upstream IdP's own token TTLs and are not
    // subject to the IPSIE primary session ceiling — skip only the ceiling check,
    // MCD domain validation still applies.
    let reqCookies:
      RequestCookies | import("./cookies.js").ReadonlyRequestCookies;
    if (normalizedReq) {
      reqCookies =
        normalizedReq instanceof NextRequest
          ? normalizedReq.cookies
          : this.createRequestCookies(normalizedReq);
    } else {
      reqCookies = await cookies();
    }
    const { error: sessionError, session } =
      await authClient.getSessionWithDomainCheck(reqCookies, {
        skipCeilingCheck: true
      });
    if (sessionError) throw sessionError;

    if (!session) {
      throw new AccessTokenForConnectionError(
        AccessTokenForConnectionErrorCode.MISSING_SESSION,
        "The user does not have an active session."
      );
    }

    // Find the connection token set in the session. Treat "no hint" as its own
    // key rather than a wildcard: a call without `login_hint` matches only
    // entries that also have no `loginHint`. This preserves multi-account
    // isolation — an unhinted call cannot select a hinted entry and later
    // overwrite it with an unhinted token, which would erase the hint from the
    // session. Sessions written before the multi-account feature have no
    // `loginHint` on any entry, so unhinted calls still match them (back-compat).
    const existingTokenSet = session.connectionTokenSets?.find(
      (tokenSet) =>
        tokenSet.connection === options.connection &&
        (options.login_hint
          ? tokenSet.loginHint === options.login_hint
          : !tokenSet.loginHint)
    );

    const [error, retrievedTokenSet] = await authClient.getConnectionTokenSet(
      session.tokenSet,
      existingTokenSet,
      options
    );

    if (error !== null) {
      // The refresh-token -> connection-token exchange failed (e.g. the upstream
      // refresh token was revoked or expired). Any connection token we had
      // cached for this account is now dead, so drop it from the session and
      // persist the change. This deletes the orphaned `__FC` cookie via the
      // stateless session store, preventing it from lingering and contributing
      // to request-header bloat (see gh-2450). Then rethrow the original error.
      if (
        existingTokenSet &&
        error.code === AccessTokenForConnectionErrorCode.FAILED_TO_EXCHANGE &&
        session.connectionTokenSets?.length
      ) {
        const remaining = session.connectionTokenSets.filter(
          (tokenSet) => tokenSet !== existingTokenSet
        );
        const { connectionTokenSets: _removed, ...rest } = session;
        await this.saveToSession(
          remaining.length ? { ...rest, connectionTokenSets: remaining } : rest,
          normalizedReq,
          res
        );
      }

      throw error;
    }

    // If we didn't have a corresponding connection token set in the session
    // or if the one we have in the session does not match the one we received
    // We want to update the store incase we retrieved a token set.
    if (
      retrievedTokenSet &&
      (!existingTokenSet ||
        retrievedTokenSet.accessToken !== existingTokenSet.accessToken ||
        retrievedTokenSet.expiresAt !== existingTokenSet.expiresAt ||
        retrievedTokenSet.scope !== existingTokenSet.scope)
    ) {
      let tokenSets;

      // If we already had the connection token set in the session
      // we need to update the item in the array
      // If not, we need to add it.
      if (existingTokenSet) {
        // Replace only the specific entry we matched, by identity. Matching on
        // connection (+ optional login_hint) again would, when no login_hint is
        // supplied, overwrite every entry for the connection with this single
        // token set, collapsing distinct per-account tokens into duplicates.
        tokenSets = session.connectionTokenSets?.map((tokenSet) =>
          tokenSet === existingTokenSet ? retrievedTokenSet : tokenSet
        );
      } else {
        tokenSets = [...(session.connectionTokenSets || []), retrievedTokenSet];
      }

      await this.saveToSession(
        {
          ...session,
          connectionTokenSets: tokenSets
        },
        normalizedReq,
        res
      );
    }

    return {
      token: retrievedTokenSet.accessToken,
      scope: retrievedTokenSet.scope,
      expiresAt: retrievedTokenSet.expiresAt
    };
  }

  /**
   * Exchanges an external token for Auth0 tokens using Custom Token Exchange (RFC 8693).
   *
   * This is a server-only method that does NOT modify the session.
   * The returned tokens can be used independently or stored by the developer.
   *
   * **Note**: CTE tokens are not cached. The caller is responsible for token storage if needed.
   *
   * This method can be used in Server Actions, Route Handlers, and API routes.
   *
   * @param options - The custom token exchange options
   * @returns The token exchange response containing access token and optionally id/refresh tokens
   * @throws {CustomTokenExchangeError} If validation fails or the exchange request fails
   *
   * @example
   * ```typescript
   * const result = await auth0.customTokenExchange({
   *   subjectToken: legacyIdToken,
   *   subjectTokenType: 'urn:acme:legacy-token',
   *   audience: 'https://api.example.com',
   *   scope: 'read:data'
   * });
   *
   * console.log(result.accessToken);
   * ```
   *
   * @see {@link https://auth0.com/docs/authenticate/custom-token-exchange Auth0 CTE Documentation}
   *
   * @category Access Tokens
   */
  async customTokenExchange(
    options: CustomTokenExchangeOptions
  ): Promise<CustomTokenExchangeResponse> {
    const reqHeaders = await getHeaders();
    const authClient = await this.provider.forRequest(reqHeaders, undefined);

    const [error, response] = await authClient.customTokenExchange(options);

    if (error !== null) {
      throw error;
    }

    return response;
  }

  /**
   * Revokes the refresh token stored in the current session at the Auth0
   * `/oauth/revoke` endpoint (RFC 7009).
   *
   * Auth0 will also invalidate all access tokens issued under the same
   * authorization grant — any subsequent API calls using those tokens will
   * fail. The local session cookie is not cleared — use `handleLogout`
   * (which already revokes on logout) for a full logout.
   *
   * @param options For the Pages Router, pass the request object so the session can be read.
   *
   * @throws {TokenRevocationError} If no session or refresh token exists, or the revocation request fails.
   *
   * @see {@link https://datatracker.ietf.org/doc/html/rfc7009 RFC 7009 Token Revocation}
   *
   * @category Access Tokens
   */
  async revokeRefreshToken(options?: {
    req?: PagesRouterRequest | NextRequest;
  }): Promise<void> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(
      options?.req
    );

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    if (!session) {
      throw new TokenRevocationError(
        TokenRevocationErrorCode.MISSING_SESSION,
        "The user does not have an active session."
      );
    }

    if (!session.tokenSet.refreshToken?.trim()) {
      throw new TokenRevocationError(
        TokenRevocationErrorCode.MISSING_REFRESH_TOKEN,
        "The session does not contain a refresh token to revoke."
      );
    }

    const [error] = await authClient.revokeToken(
      session.tokenSet.refreshToken,
      "refresh_token"
    );

    if (error !== null) {
      throw error;
    }
  }

  /**
   * Requests a Session Transfer Token (STT) that lets an authenticated agent
   * establish a web session **as a customer** in a target app — without the customer's password.
   *
   * This method can be used in Server Components, Server Actions, and Route Handlers in the
   * **App Router**.
   *
   * NOTE: Server Components cannot set cookies. If the actor's ID token needs a silent refresh
   * (see below), calling this from a Server Component will refresh the token but the updated
   * token set will not be persisted. Prefer calling this from a Route Handler or Server Action.
   *
   * The SDK fills in `audience`, `grant_type`, `actor_token`, and `actor_token_type` automatically.
   * The actor defaults to the agent session's ID token. If the ID token is expired and a
   * refresh token is available the SDK silently refreshes the session first — the refreshed
   * token set is persisted back to the session cookie (through the `beforeSessionSaved` hook,
   * if configured), since refresh token rotation invalidates the old refresh token still held
   * in the session. If no refresh token is available this throws `ACTOR_UNAVAILABLE`. If the
   * refresh itself requires MFA step-up, this throws `MfaRequiredError`.
   *
   * Use the result with `buildSessionTransferRedirect` to redirect the agent's browser
   * to the target app's login URL.
   *
   * **The returned STT is one-shot (~60s) and must never be cached.**
   *
   * @example
   * ```typescript
   * // app/api/stt/route.ts — App Router Route Handler
   * const result = await auth0.requestSessionTransferToken({
   *   subjectToken: mySubjectToken,
   *   subjectTokenType: "urn:acme:subject",
   *   reason: "Investigating ticket #1234"
   * });
   * return auth0.buildSessionTransferRedirect("https://app.example.com/auth/login", result);
   * ```
   *
   * @category Session
   */
  async requestSessionTransferToken(
    options: SessionTransferTokenOptions
  ): Promise<SessionTransferTokenResult>;

  /**
   * Requests a Session Transfer Token (STT) that lets an authenticated agent
   * establish a web session **as a customer** in a target app — without the customer's password.
   *
   * This method can be used in middleware and `getServerSideProps`, API routes in the
   * **Pages Router**.
   *
   * @param req The request object.
   * @param res The response object.
   * @param options STT exchange options.
   *
   * @example
   * ```typescript
   * // pages/api/stt.ts — Pages Router API route
   * const result = await auth0.requestSessionTransferToken(req, res, {
   *   subjectToken: mySubjectToken,
   *   subjectTokenType: "urn:acme:subject"
   * });
   * ```
   */
  async requestSessionTransferToken(
    req: PagesRouterRequest | NextRequest,
    res: PagesRouterResponse | NextResponse,
    options: SessionTransferTokenOptions
  ): Promise<SessionTransferTokenResult>;

  async requestSessionTransferToken(
    arg1: SessionTransferTokenOptions | PagesRouterRequest | NextRequest,
    arg2?: PagesRouterResponse | NextResponse,
    arg3?: SessionTransferTokenOptions
  ): Promise<SessionTransferTokenResult> {
    let req: PagesRouterRequest | NextRequest | undefined;
    let res: PagesRouterResponse | NextResponse | undefined;
    let options: SessionTransferTokenOptions;

    // Determine which overload was called based on arguments — same pattern as getAccessToken.
    if (
      arg1 &&
      (arg1 instanceof Request || typeof (arg1 as any).headers === "object")
    ) {
      // Case: requestSessionTransferToken(req, res, options)
      req = arg1 as PagesRouterRequest | NextRequest;
      res = arg2;
      options = arg3 as SessionTransferTokenOptions;
    } else {
      // Case: requestSessionTransferToken(options)
      options = arg1 as SessionTransferTokenOptions;
    }

    const { authClient, normalizedReq } = await this.resolveRequestContext(req);
    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    const [error, result, refreshedSession] =
      await authClient.requestSessionTransferToken(options, session);

    if (error !== null) {
      throw error;
    }

    if (refreshedSession) {
      // Route through finalizeSession so a configured beforeSessionSaved hook runs (or
      // default ID token claim filtering is applied) — same as every other refresh-and-save
      // path (e.g. executeGetAccessToken).
      const finalSession = await authClient.finalizeSession(
        refreshedSession,
        refreshedSession.tokenSet.idToken,
        // refreshedSession shares nested data with `session`, so snapshot it
        session ? structuredClone(session) : undefined
      );
      await this.saveToSession(finalSession, req, res);
    }

    return result;
  }

  /**
   * Builds a `NextResponse` redirect that carries the STT to the target app's login route.
   *
   * Returns a redirect to `targetLoginUrl?session_transfer_token=<encoded>(&organization=…)`.
   * Pure URL builder — no network call, nothing written to session.
   *
   * @param targetLoginUrl - The target app's login URL. Must be a trusted, app-controlled value.
   * @param result - The `SessionTransferTokenResult` from `requestSessionTransferToken`
   * @param opts - Optional: `organization` to append (same value passed to `requestSessionTransferToken`)
   *
   * @example
   * ```typescript
   * const result = await auth0.requestSessionTransferToken({ subjectToken, subjectTokenType });
   * return auth0.buildSessionTransferRedirect("https://app.example.com/auth/login", result);
   * ```
   *
   * @category Session
   */
  buildSessionTransferRedirect(
    targetLoginUrl: string,
    result: SessionTransferTokenResult,
    opts?: { organization?: string }
  ): NextResponse {
    // buildSessionTransferRedirect is a pure URL builder — delegate directly
    // to any AuthClient instance since it uses no per-request state.
    const staticClient = this.provider.getAuthClientForStaticMode();
    if (staticClient) {
      return staticClient.buildSessionTransferRedirect(
        targetLoginUrl,
        result,
        opts
      );
    }
    // Fallback for resolver mode with no static client. Uses the same shared
    // URL builder (with the same absolute-URL guard) as the core AuthClient,
    // so behaviour is identical on both paths.
    const url = buildSessionTransferRedirectUrl(
      targetLoginUrl,
      result.sessionTransferToken,
      opts
    );
    return NextResponse.redirect(url);
  }

  /**
   * MFA API for server-side operations.
   *
   * Provides access to MFA methods that require encrypted mfa_token from MfaRequiredError:
   * - getAuthenticators: List enrolled MFA factors
   * - challenge: Initiate MFA challenge (OTP/OOB)
   * - verify: Complete MFA verification
   *
   * @example Handling MFA required scenario
   * ```typescript
   * try {
   *   const { token } = await auth0.getAccessToken({ audience: 'https://api.example.com' });
   * } catch (error) {
   *   if (error instanceof MfaRequiredError) {
   *     // Get available authenticators
   *     const authenticators = await auth0.mfa.getAuthenticators({
   *       mfaToken: error.mfa_token
   *     });
   *
   *     // Initiate challenge
   *     const challenge = await auth0.mfa.challenge({
   *       mfaToken: error.mfa_token,
   *       challengeType: 'otp',
   *       authenticatorId: authenticators[0].id
   *     });
   *
   *     // Verify code — tokens stored in session cookie, not in response body
   *     await auth0.mfa.verify({
   *       mfaToken: error.mfa_token,
   *       otp: '123456'
   *     });
   *     // Retrieve the access token from the session after verify
   *     const token = await auth0.getAccessToken();
   *   }
   * }
   * ```
   *
   * @category MFA
   */
  get mfa(): ServerMfaClient {
    if (!this._mfa) {
      this._mfa = new ServerMfaClient(this.provider);
    }
    return this._mfa;
  }

  /**
   * Access server-side passwordless authentication operations.
   * Use `auth0.passwordless.start()` to send an OTP, and
   * `auth0.passwordless.verify()` to verify the code and log the user in.
   *
   * @category Passwordless
   */
  get passwordless(): ServerPasswordlessClient {
    if (!this._passwordless) {
      this._passwordless = new ServerPasswordlessClient(this.provider);
    }
    return this._passwordless;
  }

  /**
   * Access server-side passkey (WebAuthn) authentication and enrollment operations.
   *
   * Authentication: `auth0.passkey.register()`, `auth0.passkey.challenge()`, `auth0.passkey.getToken()`
   * Enrollment: `auth0.passkey.enrollmentChallenge()`, `auth0.passkey.enrollmentVerify()`
   *
   * @category Passkeys
   */
  get passkey(): ServerPasskeyClient {
    if (!this._passkey) {
      this._passkey = new ServerPasskeyClient(this.provider);
    }
    return this._passkey;
  }

  /**
   * Access Poppy (Personal Agent Protocol) operations. Beta and
   * subject to change.
   *
   * `auth0.poppy.getContext()` says who is driving the current request: a
   * person, or a Personal Agent as a guest or signed in.
   *
   * @category Session
   */
  get poppy(): ServerPoppyClient {
    if (!this._poppy) {
      this._poppy = new ServerPoppyClient((req) => this.#getPoppyContext(req));
    }
    return this._poppy;
  }

  /**
   * updateSession updates the session of the currently authenticated user. If the user does not have a session, an error is thrown.
   *
   * This method can be used in middleware and `getServerSideProps`, API routes, and middleware in the **Pages Router**.
   *
   * @category Session
   */
  async updateSession(
    req: PagesRouterRequest | NextRequest | Request,
    res: PagesRouterResponse | NextResponse | Response,
    session: SessionData
  ): Promise<void>;

  /**
   * updateSession updates the session of the currently authenticated user. If the user does not have a session, an error is thrown.
   *
   * This method can be used in Server Actions and Route Handlers in the **App Router**.
   */
  async updateSession(session: SessionData): Promise<void>;

  /**
   * updateSession updates the session of the currently authenticated user. If the user does not have a session, an error is thrown.
   */
  async updateSession(
    reqOrSession: PagesRouterRequest | NextRequest | Request | SessionData,
    res?: PagesRouterResponse | NextResponse | Response,
    sessionData?: SessionData
  ) {
    // Normalize plain Request (Next 16 Node runtime) to NextRequest
    if (
      reqOrSession instanceof Request &&
      !(reqOrSession instanceof NextRequest)
    ) {
      reqOrSession = toNextRequest(reqOrSession);
    }

    // Normalize plain Response (Next 16 Node runtime) to NextResponse
    if (res && res instanceof Response && !(res instanceof NextResponse)) {
      res = toNextResponse(res);
    }

    if (!res) {
      // app router: Server Actions, Route Handlers
      const existingSession = await this.getSession();

      if (!existingSession) {
        throw new Error("The user is not authenticated.");
      }

      const updatedSession = reqOrSession as SessionData;
      if (!updatedSession) {
        throw new Error("The session data is missing.");
      }

      await this.sessionStore.set(await cookies(), await cookies(), {
        ...updatedSession,
        internal: {
          ...existingSession.internal
        }
      });
    } else {
      const req = reqOrSession as PagesRouterRequest | NextRequest;

      if (!sessionData) {
        throw new Error("The session data is missing.");
      }

      if (req instanceof NextRequest && res instanceof NextResponse) {
        // middleware usage
        const existingSession = await this.getSession(req);

        if (!existingSession) {
          throw new Error("The user is not authenticated.");
        }

        await this.sessionStore.set(req.cookies, res.cookies, {
          ...sessionData,
          internal: {
            ...existingSession.internal
          }
        });
      } else {
        // pages router usage
        const existingSession = await this.getSession(
          req as PagesRouterRequest
        );

        if (!existingSession) {
          throw new Error("The user is not authenticated.");
        }

        const resHeaders = new Headers();
        const resCookies = new ResponseCookies(resHeaders);
        const updatedSession = sessionData as SessionData;
        const reqCookies = this.createRequestCookies(req as PagesRouterRequest);
        const pagesRouterRes = res as PagesRouterResponse;

        await this.sessionStore.set(reqCookies, resCookies, {
          ...updatedSession,
          internal: {
            ...existingSession.internal
          }
        });

        // Handle multiple set-cookie headers properly
        // resHeaders.entries() yields each set-cookie header separately,
        // but res.setHeader() overwrites previous values. We need to collect
        // all set-cookie values and set them as an array.
        // Note: Per the Web API specification, the Headers API normalizes header names
        // to lowercase, so comparing key.toLowerCase() === "set-cookie" is safe.
        const setCookieValues: string[] = [];
        const otherHeaders: Record<string, string> = {};

        for (const [key, value] of resHeaders.entries()) {
          if (key.toLowerCase() === "set-cookie") {
            setCookieValues.push(value);
          } else {
            otherHeaders[key] = value;
          }
        }
        // Set all cookies at once as an array if any exist
        if (setCookieValues.length > 0) {
          pagesRouterRes.setHeader("set-cookie", setCookieValues);
        }

        // Set non-cookie headers normally
        for (const [key, value] of Object.entries(otherHeaders)) {
          pagesRouterRes.setHeader(key, value);
        }
      }
    }
  }

  private createRequestCookies(req: PagesRouterRequest) {
    return new RequestCookies(toHeadersFromIncomingMessage(req));
  }

  /** @see applyEnterpriseConnectRestrictions */
  private disableSessionMembersForEnterpriseConnect(): void {
    applyEnterpriseConnectRestrictions(this);
  }

  /**
   * Resolves request context from any Next.js server context into a uniform shape.
   *
   * Handles the 3-way branch:
   * - Request / NextRequest: extracts headers + nextUrl from nextReq
   * - PagesRouterRequest (IncomingMessage): converts headers, constructs URL
   * - No request (Server Components / Actions): uses next/headers, url is undefined
   *
   * @returns authClient and normalizedReq for downstream use.
   *   Cookies are NOT included — only getSession needs them, and it handles
   *   cookie extraction internally to avoid eagerly calling cookies() outside
   *   request scope (which would throw in Server Components when called from
   *   methods that don't need cookies, like getAccessToken).
   * @internal
   */
  private async resolveRequestContext(
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<{
    authClient: AuthClient;
    normalizedReq?: NextRequest | PagesRouterRequest;
  }> {
    if (req) {
      if (req instanceof Request) {
        const nextReq = toNextRequest(req);
        const authClient = await this.provider.forRequest(
          nextReq.headers,
          nextReq.nextUrl
        );
        return { authClient, normalizedReq: nextReq };
      }

      // Pages Router (IncomingMessage / NextApiRequest)
      const reqHeaders = toHeadersFromIncomingMessage(req);
      const url = toUrlFromPagesRouter(req);
      const authClient = await this.provider.forRequest(reqHeaders, url);
      return {
        authClient,
        normalizedReq: req as PagesRouterRequest
      };
    }

    // Server Components / Server Actions — no request object
    const reqHeaders = await getHeaders();
    const authClient = await this.provider.forRequest(reqHeaders, undefined);
    return { authClient };
  }

  /**
   * Mints a My Account API access token. Minting can silently refresh the
   * primary token, which rotates (and invalidates) the shared refresh token, so
   * that rotation must be persisted or the next refresh triggers reuse-detection
   * and logs the user out.
   *
   * Returns the access token, the session reflecting any rotation, and a
   * `sessionChanged` flag indicating whether the mint rotated the token set.
   *
   * By default the rotated session is persisted here. Callers that write the
   * session again afterwards (e.g. to prune connectionTokenSets) should pass
   * `persist: false` and perform a single write from the returned `session`,
   * so the response does not carry two conflicting `Set-Cookie` writes for the
   * same session and connection cookies. Such callers must start from the
   * returned `session` (not a fresh cookie re-read): in the Pages Router,
   * request cookies are rebuilt from the original request headers and never
   * reflect writes made during this request, so a re-read would clobber the
   * rotated refresh token. When `persist` is false and the caller ends up not
   * writing (nothing to prune), it must still persist the rotated session when
   * `sessionChanged` is true.
   * @internal
   */
  private async mintMyAccountToken(
    options: GetAccessTokenOptions & { audience: string; scope: string },
    req?: NextRequest | PagesRouterRequest,
    res?: PagesRouterResponse | NextResponse,
    { persist = true }: { persist?: boolean } = {}
  ): Promise<{
    token: string;
    expiresAt: number;
    audience?: string;
    session: SessionData;
    sessionChanged: boolean;
  }> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );
    if (!session) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        "The user does not have an active session."
      );
    }

    const [error, tokenSetResponse] = await authClient.getTokenSet(
      session,
      options
    );
    if (error) {
      throw error;
    }

    const { tokenSet, idTokenClaims } = tokenSetResponse;
    const sessionChanges = getSessionChangesAfterGetAccessToken(
      session,
      tokenSet,
      {
        scope: this.#options.authorizationParameters?.scope ?? DEFAULT_SCOPES,
        audience: this.#options.authorizationParameters?.audience
      }
    );

    let persistedSession: SessionData = session;
    const sessionChanged = !!sessionChanges;
    if (sessionChanges) {
      // snapshot before `session.user` is replaced below
      const previousSession = structuredClone(session);
      if (idTokenClaims) {
        session.user = idTokenClaims as User;
      }
      const finalSession = await authClient.finalizeSession(
        { ...session, ...sessionChanges },
        tokenSet.idToken,
        previousSession
      );
      persistedSession = finalSession;
      if (persist) {
        await this.saveToSession(finalSession, req, res);
      }
    }

    return {
      token: tokenSet.accessToken,
      expiresAt: tokenSet.expiresAt,
      audience: tokenSet.audience,
      session: persistedSession,
      sessionChanged
    };
  }

  /**
   * startInteractiveLogin redirects the user to the authorization server to log in.
   *
   * Pass the request when one is available (Route Handlers, middleware, the Pages
   * Router). The request is what lets the SDK read this browser's cookies, which
   * is how an active anonymous session is linked to the login transaction. In a
   * Server Action, where there is no request object, cookies are read through
   * `next/headers` instead.
   *
   * @category Login & Logout
   */
  async startInteractiveLogin(
    options: StartInteractiveLoginOptions = {},
    req?: Request | PagesRouterRequest | NextRequest
  ): Promise<NextResponse> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    if (normalizedReq instanceof NextRequest) {
      return authClient.startInteractiveLogin(options, normalizedReq);
    }

    // No NextRequest to hand down, so supply the request cookies separately:
    // the Pages Router request carries them in its headers, and a Server Action
    // reads them through next/headers. Forwarding cookies is required so
    // TransactionStore.save() can run __txn_* cookie eviction — without them
    // stale transaction cookies accumulate unbounded for logins started from
    // Server Actions.
    const reqCookies = normalizedReq
      ? (this.createRequestCookies(normalizedReq) as RequestCookies)
      : ((await cookies()) as unknown as RequestCookies);

    return authClient.startInteractiveLogin(options, undefined, reqCookies);
  }

  /**
   * Login entry point for {@link Auth0ClientOptions.enterpriseConnect} mode.
   *
   * Runs Home Realm Discovery on the email domain. Returns a `NextResponse`
   * redirect (with `login_hint` set) when the domain is federated, or `null`
   * when it is not — allowing the caller to fall back to its own login.
   *
   * Must be called from a Route Handler (not a Server Action) so the transaction
   * cookie is returned to the browser.
   *
   * @param options - `email` is required; `authorizationParameters`, `returnTo`,
   *   and `challengeMode` are forwarded to the underlying login.
   * @returns Redirect response for a federated domain, or `null`.
   *
   * @example
   * ```ts
   * // app/api/login/route.ts
   * export async function POST(req: NextRequest) {
   *   const email = String((await req.formData()).get("email") ?? "");
   *   const res = await auth0.startEnterpriseLogin({ email, returnTo: "/dashboard" });
   *   if (res) {
   *     const redirect = NextResponse.redirect(res.headers.get("location")!, 303);
   *     for (const c of res.cookies.getAll()) redirect.cookies.set(c);
   *     return redirect;
   *   }
   *   return NextResponse.redirect(new URL("/existing-login", req.url));
   * }
   * ```
   *
   * @see [Enterprise Connect](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#enterprise-connect-b2b-integration) for the full flow.
   *
   * @category Login & Logout
   */
  async startEnterpriseLogin(
    options: StartEnterpriseLoginOptions
  ): Promise<NextResponse | null> {
    const emailDomain = options.email.split("@")[1]?.toLowerCase();
    if (!emailDomain) {
      return null;
    }

    const reqHeaders = await getHeaders();
    const authClient = await this.provider.forRequest(reqHeaders, undefined);

    const federated = await isFederatedDomain(authClient.domain, emailDomain, {
      customFetch: authClient.createWebFingerFetch()
    });
    if (!federated) {
      return null;
    }

    const { email, authorizationParameters, ...rest } = options;
    const loginOptions = {
      ...rest,
      authorizationParameters: {
        ...authorizationParameters,
        login_hint: email
      }
    };
    // Forward request cookies so stale `__txn_*` cookies can be evicted.
    return authClient.startInteractiveLogin(
      loginOptions,
      undefined,
      await cookies()
    );
  }

  /**
   * Authenticates using Client-Initiated Backchannel Authentication and returns the token set and optionally the ID token claims and authorization details.
   *
   * This method will initialize the backchannel authentication process with Auth0, and poll the token endpoint until the authentication is complete.
   *
   * Using Client-Initiated Backchannel Authentication requires the feature to be enabled in the Auth0 dashboard.
   * @see https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow
   *
   * @category Login & Logout
   */
  async getTokenByBackchannelAuth(options: BackchannelAuthenticationOptions) {
    const reqHeaders = await getHeaders();
    const authClient = await this.provider.forRequest(reqHeaders, undefined);

    const [error, response] =
      await authClient.backchannelAuthentication(options);

    if (error) {
      throw error;
    }

    return response;
  }

  /**
   * Initiates the Connect Account flow to connect a third-party account to the user's profile.
   *
   * This method can be used in Server Actions and Route Handlers in the **App Router**.
   *
   * @category Connected Accounts
   */
  async connectAccount(options: ConnectAccountOptions): Promise<NextResponse>;

  /**
   * Initiates the Connect Account flow to connect a third-party account to the user's profile.
   *
   * Pass the `req` object when calling from middleware, or when `APP_BASE_URL`
   * is configured dynamically (as an array of allowed origins), so the redirect
   * and session are resolved from the request context. The returned
   * `NextResponse` carries the redirect and the transaction cookies.
   */
  async connectAccount(
    options: ConnectAccountOptions,
    req: NextRequest | Request
  ): Promise<NextResponse>;

  /**
   * Initiates the Connect Account flow to connect a third-party account to the user's profile.
   * If the user does not have an active session, a `ConnectAccountError` is thrown.
   *
   * This method first attempts to obtain an access token with the `create:me:connected_accounts` scope
   * for the My Account API to create a connected account for the user.
   *
   * The user will then be redirected to authorize the connection with the third-party provider.
   *
   * Pass the `req` object when calling from middleware or when `APP_BASE_URL` is
   * configured dynamically (as an array of allowed origins), so the redirect and
   * session are resolved from the request context. In App Router Server Actions
   * and Route Handlers with a static `APP_BASE_URL`, omit it. Because this
   * returns a redirect `NextResponse` (rather than writing to a passed-in
   * response), a Pages Router `ServerResponse` is not accepted here; forward the
   * returned response's `Location` and `Set-Cookie` headers onto your response.
   *
   * Minting the My Account access token can rotate the refresh token. On success
   * that rotation is written onto the returned redirect response's cookies, so
   * forwarding its `Set-Cookie` headers (as above) persists it. On the error path
   * there is no response to attach to, so the rotation is persisted best-effort
   * via ambient cookies, which a React Server Component cannot write; prefer a
   * Route Handler, Server Action, API route, or middleware so a failed connect
   * does not drop the rotated token and log the user out on the next refresh.
   *
   * You must enable `Offline Access` from the Connection Permissions settings to be able to use the connection with Connected Accounts.
   */
  async connectAccount(
    options: ConnectAccountOptions,
    req?: NextRequest | Request
  ): Promise<NextResponse> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    if (!session) {
      throw new ConnectAccountError({
        code: ConnectAccountErrorCodes.MISSING_SESSION,
        message: "The user does not have an active session."
      });
    }

    // Use the full issuer URL from authClient (including any path component for
    // providers like Okta custom authorization servers, e.g.
    // https://myorg.okta.com/oauth2/default/) so the audience is correct.
    const getMyAccountTokenOpts = {
      audience: `${authClient.issuer}me/`,
      scope: "create:me:connected_accounts"
    };

    // Defer persistence: connectAccount returns its own redirect response, so a
    // rotated session must be written onto that response's cookies below (an
    // ambient cookies() write would not attach to the returned redirect, and in
    // middleware/Pages there is no response to write to here at all).
    const accessToken = await this.mintMyAccountToken(
      getMyAccountTokenOpts,
      normalizedReq,
      undefined,
      { persist: false }
    );

    const [error, connectAccountResponse] = await authClient.connectAccount(
      {
        ...options,
        tokenSet: {
          accessToken: accessToken.token,
          expiresAt: accessToken.expiresAt,
          scope: getMyAccountTokenOpts.scope,
          audience: accessToken.audience
        }
      },
      normalizedReq instanceof NextRequest ? normalizedReq : undefined
    );

    if (error) {
      // The mint may have rotated the refresh token before connectAccount
      // failed. There is no redirect response to attach cookies to on the error
      // path, so persist the rotated session best-effort (App Router ambient
      // cookies; a no-op in middleware/Pages, where there is no response to
      // write to here). This avoids dropping the rotation, which would trigger
      // reuse-detection and log the user out on the next refresh.
      if (accessToken.sessionChanged) {
        await this.saveToSession(accessToken.session, undefined, undefined);
      }
      throw error;
    }

    // If the mint rotated the refresh token, persist it onto the redirect
    // response so the rotated token is not dropped (which would trigger
    // reuse-detection and log the user out on the next refresh). Writing to the
    // response cookies works across App Router, middleware, and Pages Router
    // since the caller forwards this response's Set-Cookie headers.
    if (accessToken.sessionChanged) {
      const reqCookies =
        normalizedReq instanceof NextRequest
          ? normalizedReq.cookies
          : await cookies();
      await this.sessionStore.set(
        reqCookies,
        connectAccountResponse.cookies,
        accessToken.session
      );
    }

    return connectAccountResponse;
  }

  /**
   * Disconnects (unlinks) all connected accounts for the given connection.
   *
   * This method can be used in Server Actions and Route Handlers in the **App Router**.
   *
   * @category Connected Accounts
   */
  async disconnectAccount(options: DisconnectAccountOptions): Promise<void>;

  /**
   * Disconnects (unlinks) all connected accounts for the given connection.
   *
   * This method can be used in middleware and API routes in the **Pages Router**.
   */
  async disconnectAccount(
    options: DisconnectAccountOptions,
    req: PagesRouterRequest | NextRequest | Request,
    res: PagesRouterResponse | NextResponse
  ): Promise<void>;

  /**
   * Disconnects (unlinks) all connected accounts for the given connection.
   *
   * This revokes the connection server-side via the My Account API and removes
   * the corresponding cached connection tokens from the session so they are not
   * re-assembled on subsequent reads.
   *
   * If the user does not have an active session, a `ConnectedAccountsError` is
   * thrown with code `MISSING_SESSION`. If the server-side revoke fails, a
   * `ConnectedAccountsError` with code `FAILED_TO_DELETE` is thrown.
   *
   * **Do not call this from a React Server Component.** Minting the My Account
   * access token can rotate the refresh token, and Server Components cannot
   * write cookies, so the write is silently dropped (only warned in
   * `NODE_ENV=development`). On the next request the browser still sends the old
   * refresh token, which the authorization server rejects as replay and logs the
   * user out. Call from a Route Handler, Server Action, API route, or middleware.
   *
   * Partial-failure contract: the local cached connection tokens
   * (`connectionTokenSets`) for the connection are pruned from the session
   * regardless of whether the server-side revoke succeeded, and any rotated
   * refresh token is persisted, before the error (if any) is rethrown. So on a
   * `FAILED_TO_DELETE` the server-side state may be partially disconnected while
   * the local state is fully cleaned; a subsequent `getAccessTokenForConnection`
   * would fail-exchange and prune anyway.
   *
   * In the Pages Router (or middleware), pass the `req` and `res` objects so the
   * pruned session can be persisted to the response cookies. In App Router Server
   * Actions and Route Handlers, omit them.
   *
   * Note: disconnect is connection-scoped. All accounts connected through the
   * given connection are disconnected. Per-account disconnect is not currently
   * supported because the My Account API keys connected accounts by id and does
   * not expose the login hint used to disambiguate multiple accounts on the same
   * connection.
   */
  async disconnectAccount(
    options: DisconnectAccountOptions,
    req?: PagesRouterRequest | NextRequest | Request,
    res?: PagesRouterResponse | NextResponse
  ): Promise<void> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    if (!session) {
      throw new ConnectedAccountsError({
        code: ConnectedAccountsErrorCodes.MISSING_SESSION,
        message: "The user does not have an active session."
      });
    }

    // Use the full issuer URL from authClient (including any path component for
    // providers like Okta custom authorization servers, e.g.
    // https://myorg.okta.com/oauth2/default/) so the audience is correct.
    const getMyAccountTokenOpts = {
      audience: `${authClient.issuer}me/`,
      scope: "read:me:connected_accounts delete:me:connected_accounts"
    };

    // Defer persistence: this method may write the session again below to prune
    // connectionTokenSets. Writing once (from the mint's rotated session) avoids
    // emitting two conflicting `Set-Cookie` writes for the same cookies.
    const accessToken = await this.mintMyAccountToken(
      getMyAccountTokenOpts,
      normalizedReq,
      res,
      { persist: false }
    );

    const [error] = await authClient.disconnectAccount(
      {
        accessToken: accessToken.token,
        expiresAt: accessToken.expiresAt,
        scope: getMyAccountTokenOpts.scope,
        audience: accessToken.audience
      },
      options.connection
    );

    // Prune cached connection tokens for this connection regardless of whether
    // the loop over accounts fully succeeded. When multiple accounts share a
    // connection and only some are unlinked before an error (e.g. rate limit
    // on the second DELETE), the server-side state is partially disconnected
    // while our cached tokens for the connection are now stale. Pruning is
    // connection-scoped, so it's safe to prune all local state for the
    // connection: a subsequent getAccessTokenForConnection would fail-exchange
    // and prune anyway. Rethrow the error after pruning so the caller sees the
    // partial failure.
    //
    // Prune from the session the mint produced, not a fresh cookie re-read. In
    // the Pages Router, request cookies are rebuilt from the original request
    // headers and never reflect writes made during the mint, so a re-read would
    // clobber the rotated refresh token.
    const latestSession = accessToken.session;

    let pruned = false;
    if (latestSession.connectionTokenSets?.length) {
      const remaining = latestSession.connectionTokenSets.filter(
        (tokenSet) => tokenSet.connection !== options.connection
      );

      if (remaining.length !== latestSession.connectionTokenSets.length) {
        const { connectionTokenSets: _removed, ...rest } = latestSession;
        await this.saveToSession(
          remaining.length ? { ...rest, connectionTokenSets: remaining } : rest,
          normalizedReq,
          res
        );
        pruned = true;
      }
    }

    // If nothing was pruned, the mint may still have rotated the token set.
    // Persist it here since mintMyAccountToken was told not to (persist: false).
    // This runs before the rethrow below so a rotated refresh token is never
    // dropped on the error path (which would trigger reuse-detection and log the
    // user out on the next refresh). The prune write above already carries the
    // rotation, so at most one write happens.
    if (!pruned && accessToken.sessionChanged) {
      await this.saveToSession(latestSession, normalizedReq, res);
    }

    // Rethrow after persisting so the caller sees the partial failure.
    if (error) {
      throw error;
    }
  }

  /**
   * Lists the connected accounts for the current user from the My Account API.
   *
   * This method can be used in Server Actions and Route Handlers in the **App Router**.
   *
   * @category Connected Accounts
   */
  async getConnectedAccounts(): Promise<ConnectedAccount[]>;

  /**
   * Lists the connected accounts for the current user from the My Account API.
   *
   * This method can be used in middleware and API routes in the **Pages Router**.
   */
  async getConnectedAccounts(
    req: PagesRouterRequest | NextRequest | Request,
    res: PagesRouterResponse | NextResponse
  ): Promise<ConnectedAccount[]>;

  /**
   * Lists the connected accounts for the current user from the My Account API.
   *
   * The My Account API is the source of truth, so this also reconciles the
   * session: any locally cached connection tokens (`connectionTokenSets`) whose
   * connection is no longer present server-side are pruned, so they are not
   * re-assembled into the session on subsequent reads.
   *
   * **Do not call this from a React Server Component.** Minting the My Account
   * access token can rotate the refresh token, and Server Components cannot
   * write cookies — the write is silently dropped (only warned in
   * `NODE_ENV=development`). On the next request the browser still sends the
   * old refresh token, which the authorization server rejects as replay and
   * logs the user out. Call from a Route Handler, Server Action, API route,
   * or middleware. In the Pages Router (or middleware), pass the `req` and
   * `res` objects so the reconciled session can be persisted to the response
   * cookies.
   *
   * If the user does not have an active session, a `ConnectedAccountsError` is thrown.
   *
   * Note: reconciliation is connection-scoped. If a user has multiple accounts
   * on the same connection and only some are disconnected server-side, the
   * connection still appears in the list, so the local tokens are retained. This
   * mirrors the connection-scoped behaviour of {@link disconnectAccount}.
   */
  async getConnectedAccounts(
    req?: PagesRouterRequest | NextRequest | Request,
    res?: PagesRouterResponse | NextResponse
  ): Promise<ConnectedAccount[]> {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session = await this.getSessionFromAuthClient(
      authClient,
      normalizedReq
    );

    if (!session) {
      throw new ConnectedAccountsError({
        code: ConnectedAccountsErrorCodes.MISSING_SESSION,
        message: "The user does not have an active session."
      });
    }

    // Use the full issuer URL from authClient (including any path component for
    // providers like Okta custom authorization servers) so the audience is correct.
    const getMyAccountTokenOpts = {
      audience: `${authClient.issuer}me/`,
      scope: "read:me:connected_accounts"
    };

    // Defer persistence: this method may write the session again below to prune
    // stale connectionTokenSets. Writing once (from the mint's rotated session)
    // avoids emitting two conflicting `Set-Cookie` writes for the same cookies.
    const accessToken = await this.mintMyAccountToken(
      getMyAccountTokenOpts,
      normalizedReq,
      res,
      { persist: false }
    );

    const [error, accounts] = await authClient.listConnectedAccounts({
      accessToken: accessToken.token,
      expiresAt: accessToken.expiresAt,
      scope: getMyAccountTokenOpts.scope,
      audience: accessToken.audience
    });

    if (error) {
      // The mint may have rotated the refresh token before the list failed
      // (the first call in a session always refreshes, since the My Account
      // audience is not cached yet). Persist the rotation before rethrowing so
      // it is not dropped, which would trigger reuse-detection and log the user
      // out on the next refresh.
      if (accessToken.sessionChanged) {
        await this.saveToSession(accessToken.session, normalizedReq, res);
      }
      throw error;
    }

    // Reconcile: drop cached connection tokens whose connection is no longer
    // present server-side.
    //
    // Prune from the session the mint produced, not a fresh cookie re-read. In
    // the Pages Router, request cookies are rebuilt from the original request
    // headers and never reflect writes made during the mint, so a re-read would
    // clobber the rotated refresh token.
    const latestSession = accessToken.session;

    let reconciled = false;
    if (latestSession.connectionTokenSets?.length) {
      const serverConnections = new Set(
        accounts.map((account) => account.connection)
      );
      const remaining = latestSession.connectionTokenSets.filter((tokenSet) =>
        serverConnections.has(tokenSet.connection)
      );

      if (remaining.length !== latestSession.connectionTokenSets.length) {
        const { connectionTokenSets: _removed, ...rest } = latestSession;
        await this.saveToSession(
          remaining.length ? { ...rest, connectionTokenSets: remaining } : rest,
          normalizedReq,
          res
        );
        reconciled = true;
      }
    }

    // Nothing was reconciled, but the mint may have rotated the token set.
    // Persist it here since mintMyAccountToken was told not to (persist: false).
    if (!reconciled && accessToken.sessionChanged) {
      await this.saveToSession(latestSession, normalizedReq, res);
    }

    return accounts;
  }

  // Pages Router overload - no arguments
  /** @category Route Protection */
  withPageAuthRequired(): PageRoute<{ [key: string]: any }, ParsedUrlQuery>;
  // Pages Router overload - with options
  withPageAuthRequired<
    P extends { [key: string]: any } = { [key: string]: any },
    Q extends ParsedUrlQuery = ParsedUrlQuery
  >(opts: WithPageAuthRequiredPageRouterOptions<P, Q>): PageRoute<P, Q>;
  // App Router overload - with component function
  withPageAuthRequired<
    P extends AppRouterPageRouteOpts = AppRouterPageRouteOpts
  >(
    fn: AppRouterPageRoute<P>,
    opts?: WithPageAuthRequiredAppRouterOptions<P>
  ): AppRouterPageRoute<P>;
  // Implementation
  withPageAuthRequired(
    fnOrOpts?: WithPageAuthRequiredPageRouterOptions | AppRouterPageRoute,
    opts?: WithPageAuthRequiredAppRouterOptions
  ) {
    const config = {
      loginUrl: this.routes.login
    };
    const appRouteHandler = appRouteHandlerFactory(this, config);
    const pageRouteHandler = pageRouteHandlerFactory(this, config);

    if (typeof fnOrOpts === "function") {
      return appRouteHandler(fnOrOpts, opts);
    }

    return pageRouteHandler(fnOrOpts);
  }

  /** @category Route Protection */
  withApiAuthRequired(
    apiRoute: withApiAuthRequired.AppRouteHandlerFn | NextApiHandler
  ) {
    const pageRouteHandler = withApiAuthRequired.pageRouteHandlerFactory(this);
    const appRouteHandler = withApiAuthRequired.appRouteHandlerFactory(this);

    return (
      req: NextRequest | NextApiRequest,
      resOrParams:
        withApiAuthRequired.AppRouteHandlerFnContext | NextApiResponse
    ) => {
      if (isRequest(req)) {
        return appRouteHandler(
          apiRoute as withApiAuthRequired.AppRouteHandlerFn
        )(
          req as NextRequest,
          resOrParams as withApiAuthRequired.AppRouteHandlerFnContext
        );
      }

      return (
        pageRouteHandler as withApiAuthRequired.WithApiAuthRequiredPageRoute
      )(apiRoute as NextApiHandler)(
        req as NextApiRequest,
        resOrParams as NextApiResponse
      );
    };
  }

  private async saveToSession(
    data: SessionData,
    req?: PagesRouterRequest | NextRequest,
    res?: PagesRouterResponse | NextResponse
  ) {
    if (req && res) {
      if (isRequest(req) && res instanceof NextResponse) {
        // middleware usage
        const nextReq = toNextRequest(req);
        await this.sessionStore.set(nextReq.cookies, res.cookies, data);
      } else {
        // pages router usage
        const resHeaders = new Headers();
        const resCookies = new ResponseCookies(resHeaders);
        const pagesRouterRes = res as PagesRouterResponse;

        await this.sessionStore.set(
          this.createRequestCookies(req as PagesRouterRequest),
          resCookies,
          data
        );

        for (const cookie of resHeaders.getSetCookie()) {
          pagesRouterRes.appendHeader("set-cookie", cookie);
        }

        // Set any other headers (non-cookie)
        for (const [key, value] of resHeaders.entries()) {
          if (key.toLowerCase() !== "set-cookie") {
            pagesRouterRes.setHeader(key, value);
          }
        }
      }
    } else {
      // app router usage: Server Components, Server Actions, Route Handlers
      try {
        await this.sessionStore.set(await cookies(), await cookies(), data);
      } catch (e) {
        if (process.env.NODE_ENV === "development") {
          console.warn(
            "Failed to persist the updated token set. `getAccessToken()` was likely called from a Server Component which cannot set cookies."
          );
        }
      }
    }
  }

  /**
   * Validates and extracts required configuration options.
   * @param options The client options
   * @returns The validated required options
   * @throws ConfigurationError if any required option is missing
   */
  private validateAndExtractRequiredOptions(options: Auth0ClientOptions) {
    // Base required options that are always needed
    const requiredOptions = {
      domain: options.domain ?? process.env.AUTH0_DOMAIN,
      clientId: options.clientId ?? process.env.AUTH0_CLIENT_ID,
      secret: options.secret ?? process.env.AUTH0_SECRET
    };

    const envAppBaseUrl = process.env.APP_BASE_URL?.includes(",")
      ? process.env.APP_BASE_URL.split(",")
          .map((u) => u.trim())
          .filter(Boolean)
      : process.env.APP_BASE_URL;
    const appBaseUrl = options.appBaseUrl ?? envAppBaseUrl;

    // Check client authentication options - either clientSecret OR clientAssertionSigningKey must be provided.
    // mTLS (useMtls=true / AUTH0_MTLS=true) authenticates via a client certificate so no secret is needed.
    const clientSecret =
      options.clientSecret ?? process.env.AUTH0_CLIENT_SECRET;
    const clientAssertionSigningKey =
      options.clientAssertionSigningKey ??
      process.env.AUTH0_CLIENT_ASSERTION_SIGNING_KEY;
    const isMtls = options.useMtls ?? process.env.AUTH0_MTLS === "true";
    const hasClientAuthentication =
      !!(clientSecret || clientAssertionSigningKey) || isMtls;

    const missing = Object.entries(requiredOptions)
      .filter(([, value]) => !value)
      .map(([key]) => key);

    // Add client authentication error if neither option is provided
    if (!hasClientAuthentication) {
      missing.push("clientAuthentication");
    }

    if (missing.length) {
      // Map of option keys to their exact environment variable names
      const envVarNames: Record<string, string> = {
        domain: "AUTH0_DOMAIN",
        clientId: "AUTH0_CLIENT_ID",
        secret: "AUTH0_SECRET"
      };

      // Standard intro message explaining the issue
      let errorMessage =
        "WARNING: Not all required options were provided when creating an instance of Auth0Client. Ensure to provide all missing options, either by passing it to the Auth0Client constructor, or by setting the corresponding environment variable.\n";

      // Add specific details for each missing option
      missing.forEach((key) => {
        if (key === "clientAuthentication") {
          errorMessage += `Missing: clientAuthentication: Set either AUTH0_CLIENT_SECRET env var or AUTH0_CLIENT_ASSERTION_SIGNING_KEY env var, or pass clientSecret or clientAssertionSigningKey in options\n`;
        } else if (envVarNames[key]) {
          errorMessage += `Missing: ${key}: Set ${envVarNames[key]} env var or pass ${key} in options\n`;
        } else {
          errorMessage += `Missing: ${key}\n`;
        }
      });

      console.error(errorMessage.trim());
    }

    // Prepare the result object with all validated options
    const result = {
      ...requiredOptions,
      appBaseUrl,
      clientSecret,
      clientAssertionSigningKey
    };

    // Type-safe assignment after validation
    return result as {
      domain: NonNullable<typeof result.domain>;
      clientId: NonNullable<typeof result.clientId>;
      secret: NonNullable<typeof result.secret>;
      appBaseUrl: typeof result.appBaseUrl;
      clientSecret: typeof result.clientSecret;
      clientAssertionSigningKey: typeof result.clientAssertionSigningKey;
    };
  }

  /**
   * Creates a configured Fetcher instance for making authenticated API requests.
   *
   * This method creates a specialized HTTP client that handles:
   * - Automatic access token retrieval and injection
   * - DPoP (Demonstrating Proof-of-Possession) proof generation when enabled
   * - Token refresh and session management
   * - Error handling and retry logic for DPoP nonce errors
   * - Base URL resolution for relative requests
   *
   * The fetcher provides a high-level interface for making requests to protected resources
   * without manually handling authentication details.
   *
   * @template TOutput - Response type that extends the standard Response interface
   * @param req - Request object for session context (required for Pages Router, optional for App Router)
   * @param options - Configuration options for the fetcher
   * @param options.useDPoP - Enable DPoP for this fetcher instance (overrides global setting)
   * @param options.baseUrl - Base URL for resolving relative requests
   * @param options.getAccessToken - Custom access token factory function
   * @param options.fetch - Custom fetch implementation
   * @returns Promise that resolves to a configured Fetcher instance
   * @throws AccessTokenError when no active session exists
   *
   * @example
   * ```typescript
   * import { auth0 } from "@/lib/auth0";
   *
   * const fetcher = await auth0.createFetcher(undefined, {
   *   baseUrl: "https://api.example.com",
   *   useDPoP: true
   * });
   *
   * const response = await fetcher.fetchWithAuth("/users");
   * const users = await response.json();
   * ```
   *
   * @see {@link Fetcher} for details on using the returned fetcher instance
   * @see `FetcherMinimalConfig` for available configuration options
   *
   * @category Access Tokens
   */
  public async createFetcher<TOutput extends Response = Response>(
    req: PagesRouterRequest | NextRequest | Request | undefined,
    options: {
      /** Enable DPoP for this fetcher instance (overrides global setting) */
      useDPoP?: boolean;
      /** Custom access token factory function. If not provided, uses the default from hooks */
      getAccessToken?: AccessTokenFactory;
      /** Base URL for relative requests. Must be provided if using relative URLs */
      baseUrl?: string;
      /** Custom fetch implementation. Falls back to global fetch if not provided */
      fetch?: CustomFetchImpl<TOutput>;
    }
  ) {
    const { authClient, normalizedReq } = await this.resolveRequestContext(req);

    const session: SessionData | null = normalizedReq
      ? await this.getSession(normalizedReq)
      : await this.getSession();

    if (!session) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        "The user does not have an active session."
      );
    }

    const getAccessToken = async (
      getAccessTokenOptions: GetAccessTokenOptions
    ) => {
      const [error, getTokenSetResponse] = await authClient.getTokenSet(
        session,
        getAccessTokenOptions || {}
      );
      if (error) {
        throw error;
      }
      return getTokenSetResponse.tokenSet;
    };

    const fetcher: Fetcher<TOutput> = await authClient.fetcherFactory({
      ...options,
      getAccessToken
    });

    return fetcher;
  }

  /**
   * Resolve mfaContextTtl with validation and fallback to default.
   * Issues console warning for invalid values instead of throwing.
   */
  private resolveMfaTokenTtl(
    optionValue: number | undefined,
    envValue: string | undefined
  ): number {
    const DEFAULT_TTL = DEFAULT_MFA_CONTEXT_TTL_SECONDS;

    // Try option value first
    if (optionValue !== undefined) {
      if (Number.isFinite(optionValue) && optionValue > 0) {
        return optionValue;
      }
      console.warn(
        `[auth0-nextjs] Invalid mfaTokenTtl option value: ${optionValue}. ` +
          `Using default: ${DEFAULT_TTL} seconds.`
      );
      return DEFAULT_TTL;
    }

    // Try environment variable
    if (envValue !== undefined) {
      const parsed = parseInt(envValue, 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        return parsed;
      }
      console.warn(
        `[auth0-nextjs] Invalid AUTH0_MFA_TOKEN_TTL environment variable: ${envValue}. ` +
          `Using default: ${DEFAULT_TTL} seconds.`
      );
      return DEFAULT_TTL;
    }

    return DEFAULT_TTL;
  }
}

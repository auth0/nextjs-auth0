/**
 * Server-side API, imported from `@auth0/nextjs-auth0/server`: `Auth0Client`,
 * session and transaction stores, route protection, and related types and errors.
 *
 * @packageDocumentation
 */
export { Auth0Client } from "./client.js";

export { TransactionStore } from "./transaction-store.js";

export { AbstractSessionStore } from "./session/abstract-session-store.js";

export { filterDefaultIdTokenClaims, DEFAULT_ID_TOKEN_CLAIMS } from "./user.js";

// DPoP utilities
export { generateDpopKeyPair } from "../utils/dpopRetry.js";

// Enterprise Connect domain discovery (server-side only)
export {
  isFederatedDomain,
  type IsFederatedDomainOptions
} from "../utils/webfingerCache.js";

// MFA error classes for handling MFA step-up authentication
export {
  MfaRequiredError,
  MfaTokenExpiredError,
  MfaTokenInvalidError
} from "../errors/index.js";

// MFA types for error handling
export type { MfaRequirements } from "../errors/index.js";

export {
  GetServerSidePropsResultWithSession,
  WithPageAuthRequired,
  WithPageAuthRequiredPageRouterOptions,
  WithPageAuthRequiredAppRouterOptions,
  PageRoute,
  AppRouterPageRouteOpts,
  AppRouterPageRoute,
  WithPageAuthRequiredPageRouter,
  WithPageAuthRequiredAppRouter
} from "./helpers/with-page-auth-required.js";

export type {
  AppRouteHandlerFn,
  AppRouteHandlerFnContext,
  ProtectedAppRouteHandler,
  WithApiAuthRequired,
  WithApiAuthRequiredAppRoute,
  WithApiAuthRequiredPageRoute
} from "./helpers/with-api-auth-required.js";

// MCD (Multiple Custom Domains) public error classes
export {
  DomainResolutionError,
  DomainValidationError,
  IssuerValidationError,
  SessionDomainMismatchError
} from "../errors/mcd.js";

// MCD types and utilities
export type {
  DomainResolver,
  DiscoveryCacheOptions,
  MCDMetadata
} from "../types/mcd.js";

// Session Transfer Token (CTE Phase 2) types
export {
  TOKEN_TYPES,
  SessionTransferTokenOptions,
  SessionTransferTokenResult
} from "../types/token-vault.js";

// Session Transfer Token error codes (extends CustomTokenExchangeErrorCode)
export {
  CustomTokenExchangeError,
  CustomTokenExchangeErrorCode
} from "../errors/oauth-errors.js";

export { EnterpriseConnectError } from "../errors/oauth-errors.js";

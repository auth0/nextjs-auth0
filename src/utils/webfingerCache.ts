/**
 * Enterprise Connect domain discovery.
 *
 * The public `isFederatedDomain` over the engine's: the engine calls Auth0's WebFinger
 * endpoint (RFC 7033) and caches the result (60 s for a managed domain, 15 s for an unknown one,
 * at most 1000 entries). This wrapper keeps the option name `timeoutMs`, passed to the engine as
 * `httpTimeout`.
 */
import { isFederatedDomain as engineIsFederatedDomain } from "@auth0/auth0-server-js";

import { DEFAULT_HTTP_TIMEOUT_MS } from "./constants.js";

/**
 * Options for checking whether a domain is a federated domain.
 *
 * @category Login & Logout
 */
export interface IsFederatedDomainOptions {
  /** Override the fetch implementation (e.g. to apply proxy config or telemetry headers). */
  customFetch?: typeof fetch;
  /**
   * WebFinger request timeout in milliseconds. Defaults to 30000 (30 seconds). Must be a positive
   * integer; any other value throws a `TypeError`.
   */
  timeoutMs?: number;
}

/**
 * Checks whether an email domain is managed for enterprise SSO on an Auth0 tenant.
 *
 * This is a **routing hint, not a security control**. Always validate the
 * `org_id` claim on the resulting ID token regardless of what this returns.
 *
 * Server-side only. Calling this from the browser would expose the Auth0
 * domain and allow clients to enumerate your customers' domains.
 *
 * @param auth0Domain Your Auth0 tenant domain, e.g. `your-tenant.auth0.com`.
 *   An `https://` or `http://` prefix is removed.
 * @param emailDomain The domain part of the user's email, e.g. `acmecorp.com`.
 *   Case-insensitive.
 * @param options Optional `customFetch` and `timeoutMs` overrides.
 * @returns `true` only when Auth0 has an enterprise connection or organization
 *   domain-discovery record for the domain. Returns `false` on any network or HTTP
 *   error, so a WebFinger outage degrades to your existing login flow rather than blocking it.
 * @throws {TypeError} When `timeoutMs` is not a positive integer.
 *
 * @example
 * ```ts
 * const emailDomain = email.split("@")[1];
 * if (await isFederatedDomain(process.env.AUTH0_DOMAIN!, emailDomain)) {
 *   // route through Auth0 SSO
 * } else {
 *   // route through your existing login
 * }
 * ```
 *
 * @category Login & Logout
 */
export function isFederatedDomain(
  auth0Domain: string,
  emailDomain: string,
  options?: IsFederatedDomainOptions
): Promise<boolean> {
  const { customFetch, timeoutMs = DEFAULT_HTTP_TIMEOUT_MS } = options ?? {};
  return engineIsFederatedDomain(auth0Domain, emailDomain, {
    customFetch,
    httpTimeout: timeoutMs
  });
}

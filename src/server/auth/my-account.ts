/**
 * The My Account API: the audience of its access tokens, and the scope of the connect account
 * flow.
 */

/**
 * The audience of the My Account API for a tenant issuer: `{issuer}me/`.
 */
export function myAccountAudience(issuer: string): string {
  return `${issuer}me/`;
}

/**
 * The scope that starts and completes a connect account flow.
 */
export const CONNECT_ACCOUNT_SCOPE = "create:me:connected_accounts";

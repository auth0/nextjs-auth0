import type { User } from "../types/index.js";

/**
 * Claim holding the effective `my_org:*` permissions of the user in their
 * current organization. Auth0 only adds it to ID tokens issued for the My
 * Organization audience.
 *
 * @internal
 */
export const MY_ORG_PERMISSIONS_CLAIM =
  "urn:auth0:my_org_current_user_permissions";

/**
 * Default claims for the ID token.
 *
 * @category Session
 */
export const DEFAULT_ID_TOKEN_CLAIMS = [
  "sub",
  "name",
  "nickname",
  "given_name",
  "family_name",
  "picture",
  "email",
  "email_verified",
  "org_id",
  "act",
  "urn:auth0:my_org_current_user_permissions"
];

/**
 * Filters the claims to only include those that are considered default.
 * @param claims The claims to filter.
 * @returns The filtered claims containing only default ID token claims.
 *
 * @category Session
 */
export function filterDefaultIdTokenClaims(claims: { [key: string]: any }) {
  return Object.keys(claims).reduce((acc, key) => {
    if (DEFAULT_ID_TOKEN_CLAIMS.includes(key)) {
      acc[key] = claims[key];
    }
    return acc;
  }, {} as User);
}

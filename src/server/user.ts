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
 * Whether two users are the same identity for the purpose of keeping
 * organization-scoped data: same `sub` and same `org_id`. A value missing on
 * either side is not treated as a mismatch.
 *
 * @internal
 */
export function isSameUserAndOrg(
  a: { [key: string]: any } | undefined,
  b: { [key: string]: any } | undefined
): boolean {
  return (["sub", "org_id"] as const).every(
    (key) =>
      a?.[key] === undefined || b?.[key] === undefined || a[key] === b[key]
  );
}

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
  MY_ORG_PERMISSIONS_CLAIM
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

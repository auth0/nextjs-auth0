import { isLegacyJwe } from "../legacy/legacy-cookies.js";

/**
 * How the stores read legacy and expired values, where the engine's `decrypt` throws instead of
 * returning nothing.
 *
 * Used by the stateless, stateful, transaction and anonymous stores.
 */

/**
 * Waits for an engine decrypt and treats an expired value (`JWTExpired`) as nothing stored. The
 * browser can still send one when the cookie has no `Max-Age` (`transient`), or at the moment it
 * expires.
 */
export async function noneIfExpired<T>(
  decrypting: Promise<T>
): Promise<T | undefined> {
  try {
    return await decrypting;
  } catch (e: any) {
    if (e?.code === "ERR_JWT_EXPIRED") {
      return undefined;
    }
    throw e;
  }
}

/**
 * Decrypts a value with the engine, treating as nothing stored:
 * - a legacy JWE (no `kid`), which the engine cannot decrypt. In the chunked stores it is a
 *   legacy cookie in `name__N`, which are also the engine's chunk names there.
 * - an expired value (see {@link noneIfExpired}).
 */
export function decryptCurrent<T>(
  value: string,
  decrypt: (value: string) => Promise<T | undefined>
): Promise<T | undefined> {
  return isLegacyJwe(value)
    ? Promise.resolve(undefined)
    : noneIfExpired(decrypt(value));
}

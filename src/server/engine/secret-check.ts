import { InvalidConfigurationError } from "../../errors/index.js";

/**
 * Throws unless the secret that encrypts the cookies can be used. Called by the stores and the
 * legacy-cookie readers right before they encrypt, decrypt or verify a cookie.
 */
export type SecretCheck = () => void;

/**
 * The secret check for one `Auth0Client`, created once by `createEngine` and shared by every
 * store.
 *
 * The engine derives the cookie key from any string, an empty one included, so a blank
 * `AUTH0_SECRET` would otherwise start the app with a key that anyone can derive. A secret
 * counts as missing when it has no character other than whitespace.
 *
 * It runs when a cookie is first encrypted, decrypted or verified, not when the client is built:
 * the client is usually built when `lib/auth0.ts` is loaded, which also happens during
 * `next build`, where the environment variables may not be set. Once the secret has passed, it is
 * not checked again; a missing one throws on every call.
 */
export function createSecretCheck(secret: unknown): SecretCheck {
  let valid = false;
  return () => {
    if (valid) {
      return;
    }
    if (typeof secret !== "string" || secret.trim() === "") {
      throw new InvalidConfigurationError(
        "The secret that encrypts the cookies is missing or empty. Set the AUTH0_SECRET environment variable or pass `secret` to Auth0Client, for example the output of `openssl rand -hex 32`."
      );
    }
    valid = true;
  };
}

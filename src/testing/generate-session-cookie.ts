import { encrypt } from "../server/utils/encryption.js";
import { SessionData } from "../types/index.js";

/**
 * Configuration for generating a session cookie for tests.
 *
 * @category Testing
 */
export type GenerateSessionCookieConfig = {
  /**
   * The secret used to derive an encryption key for the session cookie.
   *
   * **IMPORTANT**: you must use the same value as in the SDK configuration.
   */
  secret: string;
};

/**
 * Generates an encrypted session cookie value for tests, so a test can act as
 * an authenticated user without going through the login flow.
 *
 * This value is meant for the stateless session store. A stateful session
 * store reads the `id` from the cookie payload and looks up a server-side
 * record. The helper adds no `id` and creates no record, so a test for a
 * stateful store has to provide both itself.
 *
 * If `session` has no `internal` property, one is added to it with a fixed
 * `sid` and the current time as `createdAt`. The cookie expires one hour after
 * it is generated.
 *
 * @param session - The session data to store in the cookie.
 * @param config - The configuration, including the `secret` that must match the SDK configuration.
 * @returns The encrypted cookie value.
 *
 * @category Testing
 */
export const generateSessionCookie = async (
  session: Partial<SessionData>,
  config: GenerateSessionCookieConfig
): Promise<string> => {
  if (!("internal" in session)) {
    session.internal = {
      sid: "auth0-sid",
      createdAt: Math.floor(Date.now() / 1000)
    };
  }

  const maxAge = 60 * 60; // 1 hour in seconds
  const expiration = Math.floor(Date.now() / 1000 + maxAge);

  return encrypt(session, config.secret, expiration);
};

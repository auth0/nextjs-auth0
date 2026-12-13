import type { CookieSerializeOptions } from "@auth0/auth0-server-js";
import { decodeProtectedHeader } from "jose";

import type { ConnectionTokenSet, SessionData } from "../../../types/index.js";
import { getAllChunkedCookies, getChunkedCookie } from "../../utils/chunks.js";
import { decrypt, verifySigned } from "../../utils/encryption.js";
import type { CookieContext } from "../adapters/context.js";
import type { NextCookieHandler } from "../adapters/cookie-handler.js";
import type { SecretCheck } from "../secret-check.js";
import {
  LEGACY_COOKIE_NAME,
  LegacySessionPayload,
  normalizeStatelessSession
} from "./normalize-session.js";

/**
 * Legacy cookies: the session cookies written by earlier SDK versions, in two formats:
 * - a JWE without `kid` in its header: in `name` / `name__N` (stateless), or holding `{ id }` in
 *   `name` (stateful); also the `__FC_<n>` connection token set cookies
 * - v3: a signed value in `appSession` / `appSession.N` (stateless), or in `appSession` or the
 *   session name (stateful)
 *
 * Read here so that upgrading does not log anyone out, and deleted by exact name once the
 * session has been saved in the engine format. Nothing here writes a legacy format.
 *
 * Remove once legacy cookies have expired (future major).
 */

const CONNECTION_TOKEN_SET_COOKIE_REGEX = /^__FC_\d+$/;

type RequestCookieSource = CookieContext["reqCookies"];

/**
 * Reads a JWE (`name` / `name__N`) or v3 (`appSession` / `appSession.N`) stateless session,
 * plus any `__FC_<n>` connection token set cookies. Returns `null` when nothing readable is
 * present. The order and checks are those earlier SDK versions used, so every cookie they
 * accepted is accepted here. `requireSecret` runs once a cookie is found, before it is decrypted.
 */
export async function readLegacySession(
  reqCookies: RequestCookieSource,
  sessionName: string,
  secret: string,
  requireSecret: SecretCheck
): Promise<SessionData | null> {
  const cookieValue =
    getChunkedCookie(sessionName, reqCookies) ??
    getChunkedCookie(LEGACY_COOKIE_NAME, reqCookies, true);

  if (!cookieValue) {
    return null;
  }

  requireSecret();
  const originalSession = await decrypt<SessionData | LegacySessionPayload>(
    cookieValue,
    secret
  );

  if (!originalSession) {
    return null;
  }

  const connectionTokenSets: ConnectionTokenSet[] = [];
  for (const cookie of reqCookies.getAll()) {
    if (!CONNECTION_TOKEN_SET_COOKIE_REGEX.test(cookie.name)) {
      continue;
    }
    const decryptedCookie = await decrypt<ConnectionTokenSet>(
      cookie.value,
      secret
    );
    if (decryptedCookie) {
      connectionTokenSets.push(decryptedCookie.payload);
    }
  }

  return {
    ...normalizeStatelessSession(originalSession),
    ...(connectionTokenSets.length ? { connectionTokenSets } : {})
  };
}

/**
 * Reads the session ID from a legacy JWE stateful cookie value (`{ id }`). Returns `null` when
 * the value cannot be decrypted. The checks are those earlier SDK versions used.
 */
export async function decryptLegacySessionId(
  value: string,
  secret: string
): Promise<string | null> {
  try {
    const sessionCookie = await decrypt<{ id: string }>(
      value,
      secret,
      undefined,
      true
    );
    return sessionCookie?.payload.id ?? null;
  } catch {
    return null;
  }
}

/**
 * Reads the session ID from a v3 signed stateful cookie, under the session name or `appSession`.
 * Returns `null` when no ID can be recovered, including when the cookie is a JWE (legacy or
 * engine format, read through `decryptLegacySessionId` or the engine). The checks are those
 * earlier SDK versions used. `requireSecret` runs once a cookie is found, before it is verified.
 */
export async function readV3SessionId(
  reqCookies: RequestCookieSource,
  sessionName: string,
  secret: string,
  requireSecret: SecretCheck
): Promise<string | null> {
  const cookie =
    reqCookies.get(sessionName) || reqCookies.get(LEGACY_COOKIE_NAME);

  if (!cookie?.value || isCompactJwe(cookie.value)) {
    return null;
  }

  requireSecret();
  return (await verifySigned(cookie.name, cookie.value, secret)) ?? null;
}

/**
 * Whether a cookie value is a legacy JWE: same compact format as the engine's, but without `kid`
 * in the header. The engine throws a plain `Error` on these instead of returning no session.
 */
export function isLegacyJwe(value: string): boolean {
  try {
    return !decodeProtectedHeader(value).kid;
  } catch {
    // Not a JWE (for example a v3 signed value).
    return false;
  }
}

// A compact JWE has five dot-separated parts; a v3 signed value is `value.signature`.
function isCompactJwe(value: string): boolean {
  return value.split(".").length === 5;
}

/**
 * Deletes every old-format cookie present in the request that is not the session's own name, by
 * exact name.
 *
 * - stateless: `__FC_<n>`
 * - both modes: `appSession` (skipped when the session name is `appSession`), `appSession.N`
 *
 * `name` and `name__N` are not deleted here. The stateless store writes `name__N` itself and
 * clears `name` and the unused `name__N`; in stateful mode the engine writes `name` itself.
 * Deleting a name written in this response would replace the write, because the
 * response keeps one entry per cookie name.
 */
export function deleteLegacyCookies(
  handler: NextCookieHandler,
  ctx: CookieContext,
  {
    sessionName,
    stateful,
    deleteOptions
  }: {
    sessionName: string;
    stateful: boolean;
    deleteOptions: CookieSerializeOptions;
  }
): void {
  const { reqCookies } = ctx;
  const names: string[] = [];

  if (!stateful) {
    for (const cookie of reqCookies.getAll()) {
      if (CONNECTION_TOKEN_SET_COOKIE_REGEX.test(cookie.name)) {
        names.push(cookie.name);
      }
    }
  }

  if (
    sessionName !== LEGACY_COOKIE_NAME &&
    reqCookies.has(LEGACY_COOKIE_NAME)
  ) {
    names.push(LEGACY_COOKIE_NAME);
  }
  for (const cookie of getAllChunkedCookies(
    reqCookies,
    LEGACY_COOKIE_NAME,
    true
  )) {
    names.push(cookie.name);
  }

  for (const name of names) {
    handler.deleteCookie(name, ctx, deleteOptions);
  }
}

import type { GetAccessTokenHooks } from "@auth0/auth0-server-js";

import { InvalidConfigurationError } from "../../errors/index.js";
import type { SessionData } from "../../types/index.js";
import type { Engine, EngineSetup } from "../engine/create-engine.js";
import type { EngineConfig } from "../engine/resolve-config.js";
import { filterDefaultIdTokenClaims } from "../user.js";

/**
 * What is saved: the `beforeSessionSaved` result, or the session with the default ID token claims.
 * `internal` is always the one the SDK built.
 *
 * `previousSession` is the session as it was stored before this update. The hook gets it as its
 * third argument when it is given, and is called with exactly two arguments otherwise, so an app
 * can tell the two apart with `previousSession === undefined`.
 *
 * Where it comes from:
 * - A token refresh (`getAccessToken()`, `requestSessionTransferToken()`) and an MFA step-up of the
 *   same session: the engine reads the stored session just before it merges the new tokens into
 *   it, and passes a copy as `previousStateData` in the context of its own `beforeSessionSaved`.
 *   The hooks below convert it and hand it on. A hook that changes it changes nothing: it is a
 *   copy.
 * - A popup login over a session: the popup route reads the session itself before the exchange
 *   (`handlePopupCallback`) and passes it here.
 * - Any other login builds a new session, so there is no previous one and the hook gets two
 *   arguments.
 *
 * This relies on the engine passing `previousStateData`, which only engine versions that have its
 * previous-state-data change do. With an engine that does not pass it, the hooks still run and the
 * session is still saved, but `previousSession` is always `undefined`, with nothing to say so. So
 * the engine version that `package.json` requires has to be one that passes it. The tests in
 * `hooks.test.ts`, `access-token.flow.test.ts` and `mfa.flow.test.ts` fail if it is missing.
 */
export async function finalizeSession(
  config: EngineConfig,
  session: SessionData,
  idToken?: string,
  previousSession?: SessionData
): Promise<SessionData> {
  const hook = config.options.beforeSessionSaved;
  let final: SessionData;
  if (hook) {
    const updated = previousSession
      ? await hook(session, idToken ?? null, previousSession)
      : await hook(session, idToken ?? null);
    final = { ...updated, internal: session.internal };
  } else {
    final = { ...session, user: filterDefaultIdTokenClaims(session.user) };
  }

  // A hook must not remove the domain record that keeps sessions apart in resolver mode.
  if (typeof config.domain === "function" && !final.internal?.mcd) {
    throw new InvalidConfigurationError(
      "beforeSessionSaved hook must not remove the internal.mcd field in resolver mode. " +
        "The internal.mcd object is required for multi-custom-domain session isolation. " +
        "If you need to modify session.internal, preserve the .mcd field."
    );
  }
  return final;
}

// The engine's `CompleteLoginOptions` (not exported by the engine).
type CompleteLoginOptions = NonNullable<Parameters<Engine["mfa"]["verify"]>[3]>;

export interface LoginHook {
  /**
   * For the engine's `beforeSessionSaved` on a login without the redirect callback (MFA verify,
   * passkey, passwordless): `beforeSessionSaved` (or the default claim filter) runs on the session
   * the engine built, as the callback's does. On an MFA step-up that continues the session the hook
   * also gets the session as stored before it as `previousSession`, as on a refresh.
   */
  beforeSessionSaved: NonNullable<CompleteLoginOptions["beforeSessionSaved"]>;
  /**
   * `true` when the hook threw. The error is the app's, so it is passed through unchanged.
   */
  readonly failed: boolean;
}

/**
 * The hook for one engine call that logs the user in and saves the session.
 *
 * `missingIdToken`: the error for a login whose response has no ID token, whether or not a session
 * exists (a login that is refused without one). `noIdToken`: the error for a login that would be
 * saved with no user (no session before and no ID token), so a step-up on a session is allowed.
 * Nothing is saved; the error reaches the caller unchanged, as `failed` says. Without them, such
 * a login is not handled here.
 */
export function createLoginHook(
  { config, sessionMapper }: EngineSetup,
  {
    noIdToken,
    missingIdToken
  }: { noIdToken?: () => Error; missingIdToken?: () => Error } = {}
): LoginHook {
  let failed = false;
  return {
    beforeSessionSaved: async (
      stateData,
      { idTokenClaims, previousStateData }
    ) => {
      try {
        if (missingIdToken && !idTokenClaims) {
          throw missingIdToken();
        }
        if (noIdToken && !stateData.user) {
          throw noIdToken();
        }
        const session = sessionMapper.toSessionData(stateData);
        const final = await finalizeSession(
          config,
          session,
          stateData.idToken,
          // Set by the engine only on an MFA step-up that continues the session, as on a refresh.
          previousStateData && sessionMapper.toSessionData(previousStateData)
        );
        return sessionMapper.toStateData(final);
      } catch (e) {
        failed = true;
        throw e;
      }
    },
    get failed() {
      return failed;
    }
  };
}

export interface RefreshHook {
  /**
   * For the engine's `beforeSessionSaved` on a refresh: `beforeSessionSaved` (or the default claim
   * filter) runs on the session the engine built. The engine has already merged the new ID token
   * claims into `user` and kept the claims the ID token does not carry (for example the My Org
   * permissions claim, which Auth0 adds only to ID tokens for the My Organization audience).
   * The hook gets the session as it was stored before the refresh as `previousSession`: the engine
   * passes it as `previousStateData`, and it is `undefined` only when the engine does not pass one
   * (see {@link finalizeSession}).
   */
  beforeSessionSaved: NonNullable<GetAccessTokenHooks["beforeSessionSaved"]>;
  /**
   * `true` once the refreshed session was handed back to the engine to be saved.
   */
  readonly ran: boolean;
  /**
   * `true` when the hook threw. The error is the app's, so it is passed through unchanged.
   */
  readonly failed: boolean;
}

/**
 * The hook for one engine call that may refresh the session (`getAccessToken`, session transfer).
 */
export function createRefreshHook({
  config,
  sessionMapper
}: EngineSetup): RefreshHook {
  let ran = false;
  let failed = false;
  return {
    beforeSessionSaved: async (stateData, { previousStateData }) => {
      try {
        const session = sessionMapper.toSessionData(stateData);
        const final = await finalizeSession(
          config,
          session,
          stateData.idToken,
          // The engine passes a copy of the session as it was stored before the refresh.
          previousStateData && sessionMapper.toSessionData(previousStateData)
        );
        ran = true;
        return sessionMapper.toStateData(final);
      } catch (e) {
        failed = true;
        throw e;
      }
    },
    get ran() {
      return ran;
    },
    get failed() {
      return failed;
    }
  };
}

import type { NextRequest, NextResponse } from "next/server.js";
import type {
  TokenSet as EngineTokenSet,
  StateData
} from "@auth0/auth0-server-js";

import {
  AccessTokenError,
  AccessTokenErrorCode,
  MfaRequiredError,
  SdkError,
  SessionDomainMismatchError,
  TokenRevocationError,
  TokenRevocationErrorCode
} from "../../errors/index.js";
import type { GetAccessTokenOptions } from "../../types/index.js";
import { MISSING_SESSION_MESSAGE } from "../../utils/constants.js";
import { getScopeForAudience } from "../../utils/scope-helpers.js";
import { mergeScopes } from "../../utils/token-set-helpers.js";
import { getDpopRequestOptions } from "../dpop/dpop-key-pair.js";
import { withCallContext } from "../engine/adapters/call-context.js";
import { readContext, type CookieContext } from "../engine/adapters/context.js";
import { ENGINE_DEFAULT_AUDIENCE } from "../engine/adapters/session-mapper.js";
import type { EngineSetup } from "../engine/create-engine.js";
import type {
  PagesRouterRequest,
  PagesRouterResponse
} from "../types/index.js";
import { createRefreshHook } from "./hooks.js";
import { readSession } from "./session.js";

export interface AccessToken {
  token: string;
  expiresAt: number;
  scope?: string;
  token_type?: string;
  audience?: string;
}

/**
 * The outcome of {@link retrieveAccessToken}. A token error is returned, not thrown, so the
 * route can answer it while anything else (a hook error) propagates.
 */
export type AccessTokenResult =
  | { accessToken: AccessToken; refreshed: boolean; error?: undefined }
  | { error: SdkError };

/**
 * `getAccessToken()` and `getAccessToken(req, res)`: the middleware and Pages Router forms write
 * to the response given, the App Router form to `cookies()`, where a Server Component refuses the
 * write and the token is still returned. The arguments are already checked.
 */
export async function getAccessToken(
  setup: EngineSetup,
  req: PagesRouterRequest | NextRequest | undefined,
  res: PagesRouterResponse | NextResponse | undefined,
  options: GetAccessTokenOptions
): Promise<AccessToken> {
  return withCallContext(req, res, async (ctx) =>
    unwrap(await retrieveAccessToken(setup, ctx, options))
  );
}

/**
 * The `scope` and `mergeScopes` for the engine. The engine merges the call's scope with the one
 * configured scope string it has, for any audience. With a scope map, the call's scope is merged
 * with the map's entry for the requested audience instead (or the configured audience, without
 * one), so that merge is done here and sent with `mergeScopes: false`. Without a call scope
 * nothing is merged.
 */
function scopeForEngine(
  config: EngineSetup["config"],
  audience: string | undefined,
  scope: string | undefined,
  merge: boolean | undefined
): { scope?: string; mergeScopes?: boolean } {
  const configured = config.authorizationParameters.scope;
  if (
    !scope ||
    merge === false ||
    typeof configured !== "object" ||
    !configured
  ) {
    return { scope, mergeScopes: merge ?? undefined };
  }
  const entry = getScopeForAudience(
    configured,
    audience ?? config.authorizationParameters.audience
  );
  return { scope: mergeScopes(entry, scope), mergeScopes: false };
}

/**
 * The access token for the signed-in user. The engine computes the scope (the call's merged with
 * the configured one, or the call's alone with `mergeScopes: false`), looks the token up, refreshes
 * it when needed and saves the session; around it, these rules:
 * 1. no session (or a ceiling reached): `missing_session`; resolver mode, stored for another
 *    domain: the `SessionDomainMismatchError`
 * 2. the caller's `audience`, `scope`, `mergeScopes` and `refresh` go to the engine as given
 * 3. on a refresh, just before the save, the new ID token claims go to `user`, then
 *    `beforeSessionSaved` (or the default claim filter) runs
 * 4. MFA required: the unchanged session is saved again, then the error is returned, its MFA
 *    token sealed with the `audience`, `scope` and `mergeScopes` given to the engine
 *
 * `refreshed` is `true` when a new token was fetched and the session saved.
 */
export async function retrieveAccessToken(
  setup: EngineSetup,
  ctx: CookieContext,
  options: GetAccessTokenOptions
): Promise<AccessTokenResult> {
  // The engine reads the session again right away, so the session read here goes to it instead of
  // a second read of the app's store (see `CookieContext.prefetched`).
  const { state, error } = await readSession(setup, ctx, { handOff: true });
  try {
    return await retrieveWithSession(setup, ctx, options, state, error);
  } finally {
    ctx.prefetched = undefined;
  }
}

async function retrieveWithSession(
  setup: EngineSetup,
  ctx: CookieContext,
  options: GetAccessTokenOptions,
  state: StateData | undefined,
  error: SessionDomainMismatchError | undefined
): Promise<AccessTokenResult> {
  const { config } = setup;
  if (error) {
    return { error };
  }
  if (!state) {
    return {
      error: new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        MISSING_SESSION_MESSAGE
      )
    };
  }

  const audience = options.audience ?? undefined;
  const scope = options.scope ?? undefined;
  const sent = scopeForEngine(config, audience, scope, options.mergeScopes);
  const engine = await setup.getEngine();
  const requestOptions = await getDpopRequestOptions(config);
  const hook = createRefreshHook(setup);
  let tokenSet: EngineTokenSet;
  try {
    tokenSet = await engine.getAccessToken(
      {
        audience,
        scope: sent.scope,
        mergeScopes: sent.mergeScopes,
        refresh: options.refresh ?? undefined
      },
      ctx,
      requestOptions,
      { beforeSessionSaved: hook.beforeSessionSaved }
    );
  } catch (e) {
    // `beforeSessionSaved` errors reach the app as thrown; nothing is saved.
    if (hook.failed) {
      throw e;
    }
    // The MFA token is sealed with what the engine was given, so the verify saves the token under
    // the same lookup key as this call.
    const mapped = await setup.errors.toSdkError(e, "refresh", {
      audience,
      scope: sent.scope,
      mergeScopes: sent.mergeScopes,
      origin: "refresh"
    });
    if (!(mapped instanceof SdkError)) {
      throw mapped;
    }
    if (mapped instanceof MfaRequiredError) {
      await setup.sessionStore.set(
        config.sessionCookie.name,
        state,
        false,
        ctx
      );
    }
    return { error: mapped };
  }

  return {
    accessToken: toAccessToken(tokenSet, audience),
    refreshed: hook.ran
  };
}

function unwrap(result: AccessTokenResult): AccessToken {
  if (result.error) {
    throw result.error;
  }
  return result.accessToken;
}

function toAccessToken(
  tokenSet: EngineTokenSet,
  audience: string | undefined
): AccessToken {
  return {
    token: tokenSet.accessToken,
    scope: tokenSet.scope,
    expiresAt: tokenSet.expiresAt,
    token_type: tokenSet.tokenType,
    // Only the engine's own placeholder is hidden; a configured or per-login audience is returned
    // as stored.
    audience:
      tokenSet.audience === ENGINE_DEFAULT_AUDIENCE
        ? audience
        : tokenSet.audience
  };
}

/**
 * Revokes the session's refresh token at Auth0. Errors: no session, in resolver mode a session
 * stored for another domain (`SessionDomainMismatchError`), no refresh token. The session is not
 * changed and no cookie is written.
 */
export async function revokeRefreshToken(
  setup: EngineSetup,
  input?: Request | PagesRouterRequest
): Promise<void> {
  const { ctx } = await readContext(input);
  const { state, error } = await readSession(setup, ctx);
  if (error) {
    throw error;
  }
  if (!state) {
    throw new TokenRevocationError(
      TokenRevocationErrorCode.MISSING_SESSION,
      MISSING_SESSION_MESSAGE
    );
  }
  if (!state.refreshToken?.trim()) {
    throw new TokenRevocationError(
      TokenRevocationErrorCode.MISSING_REFRESH_TOKEN,
      "The session does not contain a refresh token to revoke."
    );
  }

  const { refreshToken } = state;
  // Passed explicitly, so in static mode the engine does not read the session again.
  await setup.errors.callEngine("revoke", async () =>
    (await setup.getEngine()).revokeRefreshToken({ token: refreshToken }, ctx)
  );
}
